"""Deterministic, privacy-bounded report quality contracts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from personal_rag.profile_manifest import CurrentValidationError, read_current
from personal_rag.profile_types import ProfileName, make_path_identity
from personal_rag.rag_eval import RagEvalError, load_trusted_rag_eval_report
from personal_rag.safe_capture import (
    UnsafeSourceHandle,
    UnstableSource,
    capture_file,
)
from personal_rag.safety import scan_sensitive
from personal_rag.source_policy import (
    AiResearchPolicy,
    UnsafeFrontmatter,
    load_bounded_frontmatter,
)

from .markdown_wikilinks import (
    visible_markdown_lines as _visible_lines,
)
from .markdown_wikilinks import (
    without_inline_code as _without_inline_code,
)

if TYPE_CHECKING:
    from personal_rag.config import Settings
    from personal_rag.profiles import ProfileRegistry

_MAX_REPORT_BYTES = 10 * 1024 * 1024
_FRONTMATTER_WIKILINK = re.compile(
    r"^\[\[([^\[\]\n|]+)(?:\|[^\[\]\n]+)?\]\]$"
)
_CANONICAL_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REPORT_PREFIXES = (
    "04_outputs/报告/草稿/",
    "04_outputs/报告/已完成/",
)
_REQUIRED_SECTIONS = (
    "结论摘要",
    "研究问题与范围",
    "局限性",
    "参考资料",
)
_H2 = re.compile(r"^ {0,3}##(?!#)[ \t]+(.+?)[ \t]*$")
_CITATION = re.compile(r"(?<![\\!^])\[(\d+)\](?![\(\[:])")
_WIKILINK = re.compile(
    r"(?P<embed>!)?\[\[(?P<target>[^\[\]\n|]+)"
    r"(?:\|(?P<alias>[^\[\]\n]+))?\]\]"
)
_REFERENCE = re.compile(
    r"^\[(?P<number>\d+)\][ \t]+"
    r"(?P<link>!?\[\[[^\[\]\n]+\]\])[ ]{0,2}$"
)
_MARKDOWN_LINK = re.compile(
    r"!?\[[^\]\n]+\]\([^\)\n]+\)|"
    r"!?\[[^\]\n]+\]\[[^\]\n]*\]|"
    r"<(?:https?|file):[^>\n]+>|"
    r"\b[A-Za-z][A-Za-z0-9+.-]*://\S+"
)


class _ClosedModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
    )


class ReportQualityFailure(StrEnum):
    MISSING_CONCLUSION_SUMMARY = "missing_conclusion_summary"
    MISSING_RESEARCH_SCOPE = "missing_research_scope"
    MISSING_LIMITATIONS = "missing_limitations"
    MISSING_REFERENCES = "missing_references"
    INSUFFICIENT_PRIMARY_SOURCES = "insufficient_primary_sources"
    MISSING_KNOWLEDGE_EVIDENCE = "missing_knowledge_evidence"
    DUPLICATE_REQUIRED_SECTION = "duplicate_required_section"
    CITATION_REFERENCE_MISMATCH = "citation_reference_mismatch"
    FRONTMATTER_REFERENCE_MISMATCH = "frontmatter_reference_mismatch"
    BROKEN_WIKILINK = "broken_wikilink"
    FORBIDDEN_EVIDENCE_LINK = "forbidden_evidence_link"


class ReportQualityErrorCode(StrEnum):
    REPORT_INVALID = "report_invalid"
    REPORT_OUTSIDE_VAULT = "report_outside_vault"
    REPORT_MISSING = "report_missing"
    REPORT_POLICY_MISMATCH = "report_policy_mismatch"
    RAG_EVIDENCE_INVALID = "rag_evidence_invalid"
    RAG_EVIDENCE_STALE = "rag_evidence_stale"
    PROFILE_CURRENT_UNAVAILABLE = "profile_current_unavailable"
    EVIDENCE_CAPTURE_FAILED = "evidence_capture_failed"
    REPORT_CHECK_FAILED = "report_check_failed"


class ReportQualityError(RuntimeError):
    def __init__(self, code: ReportQualityErrorCode | str) -> None:
        try:
            self.code = ReportQualityErrorCode(code).value
        except (TypeError, ValueError):
            self.code = ReportQualityErrorCode.REPORT_CHECK_FAILED.value
        super().__init__(self.code)


class ReportQualityRequest(_ClosedModel):
    report_path: Path
    rag_evidence_path: Path


class ReportQualityCounts(_ClosedModel):
    source_links: int = Field(ge=0)
    knowledge_links: int = Field(ge=0)
    topic_links: int = Field(ge=0)
    body_citations: int = Field(ge=0)
    references: int = Field(ge=0)
    total_links: int = Field(ge=0)


class RagEvidenceIdentity(_ClosedModel):
    dataset_version: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")
    cases_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    gate_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    index_generation: str = Field(
        pattern=r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$"
    )
    git_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    source_tree_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ReportQualityResult(_ClosedModel):
    schema_version: Literal[1] = 1
    checker_version: Literal["1.0"] = "1.0"
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rag_evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rag_evidence: RagEvidenceIdentity
    counts: ReportQualityCounts
    passed: bool
    failures: tuple[ReportQualityFailure, ...]

    @model_validator(mode="after")
    def _closed_state_is_consistent(self) -> ReportQualityResult:
        ordered = tuple(sorted(set(self.failures), key=lambda item: item.value))
        if self.failures != ordered or self.passed is bool(self.failures):
            raise ValueError("report quality result state is inconsistent")
        return self


@dataclass(frozen=True, slots=True)
class ReportPath:
    absolute_path: Path
    boundary: Path
    relative_path: str


@dataclass(frozen=True, slots=True)
class ReportCandidate:
    path: ReportPath
    raw: bytes
    report_sha256: str
    raw_frontmatter: str
    metadata: Mapping[str, object]
    frontmatter_sources: tuple[str, ...]
    body: str


class _LinkLocation(StrEnum):
    FRONTMATTER = "frontmatter"
    BODY = "body"
    REFERENCES = "references"


@dataclass(frozen=True, slots=True)
class _LinkOccurrence:
    target: str
    location: _LinkLocation
    embedded: bool = False


@dataclass(frozen=True, slots=True)
class _ReferenceEntry:
    number: int
    target: str


@dataclass(frozen=True, slots=True)
class _ReportInspection:
    section_counts: dict[str, int]
    empty_sections: frozenset[str]
    body_citations: tuple[int, ...]
    references: tuple[_ReferenceEntry, ...]
    links: tuple[_LinkOccurrence, ...]
    invalid_reference_line: bool
    malformed_wikilink: bool
    unsupported_link_syntax: bool


@dataclass(frozen=True, slots=True)
class _NormalizedLink:
    locator: str
    spelling: str
    identity: str
    location: _LinkLocation


@dataclass(frozen=True, slots=True)
class _AdmittedLink:
    identity: str
    locator: str
    route: str


@dataclass(frozen=True, slots=True)
class _ReportEvaluation:
    counts: ReportQualityCounts
    failures: tuple[ReportQualityFailure, ...]


def _normalized_h2(line: str) -> str | None:
    match = _H2.match(line)
    if match is None:
        return None
    text = unicodedata.normalize("NFC", match.group(1))
    text = re.sub(r"[ \t]+#+$", "", text)
    return re.sub(r"\s+", " ", text).strip()


def _section_map(
    lines: tuple[str, ...],
) -> tuple[dict[str, int], dict[str, tuple[tuple[str, ...], ...]]]:
    """Return required heading counts and source-ordered bodies per occurrence."""
    counts = {section: 0 for section in _REQUIRED_SECTIONS}
    bodies: dict[str, list[list[str]]] = {
        section: [] for section in _REQUIRED_SECTIONS
    }
    active: str | None = None
    for line in lines:
        heading = _normalized_h2(line)
        if heading is not None:
            active = heading if heading in counts else None
            if active is not None:
                counts[active] += 1
                bodies[active].append([])
            continue
        if active is not None:
            bodies[active][-1].append(line)
    return counts, {
        section: tuple(tuple(body) for body in section_bodies)
        for section, section_bodies in bodies.items()
    }


def _has_meaningful_text(lines: tuple[str, ...]) -> bool:
    text = "\n".join(lines)
    text = _CITATION.sub("", text)
    text = re.sub(r"[\s`*_~#>\\\-\[\]\(\)!|]", "", text)
    return bool(text)


def _parse_references(
    lines: tuple[str, ...],
) -> tuple[tuple[_ReferenceEntry, ...], bool]:
    entries: list[_ReferenceEntry] = []
    invalid = False
    for line in lines:
        if not line.strip():
            continue
        match = _REFERENCE.fullmatch(line)
        if match is None:
            invalid = True
            continue
        wikilink = _WIKILINK.fullmatch(match.group("link"))
        if wikilink is None or "|" in (wikilink.group("alias") or ""):
            invalid = True
            continue
        entries.append(
            _ReferenceEntry(
                number=int(match.group("number")),
                target=wikilink.group("target").strip(),
            )
        )
    return tuple(entries), invalid


def _line_links(
    line: str,
    location: _LinkLocation,
) -> tuple[tuple[_LinkOccurrence, ...], bool, bool, str]:
    occurrences: list[_LinkOccurrence] = []
    malformed = False
    characters = list(line)
    for match in _WIKILINK.finditer(line):
        alias = match.group("alias")
        if alias is not None and "|" in alias:
            malformed = True
            continue
        occurrences.append(
            _LinkOccurrence(
                target=match.group("target").strip(),
                location=location,
                embedded=match.group("embed") is not None,
            )
        )
        for index in range(match.start(), match.end()):
            characters[index] = " "
    masked = "".join(characters)
    if "[[" in masked or "]]" in masked:
        malformed = True
    return (
        tuple(occurrences),
        malformed,
        _MARKDOWN_LINK.search(masked) is not None,
        masked,
    )


def _inspect_report(candidate: ReportCandidate) -> _ReportInspection:
    """Inspect constrained Markdown without reading files or applying policy."""
    lines = tuple(_without_inline_code(line) for line in _visible_lines(candidate.body))
    section_counts, sections = _section_map(lines)
    reference_bodies = sections["参考资料"]
    reference_lines = tuple(
        line for body in reference_bodies for line in body
    )
    references, invalid_reference_line = _parse_references(reference_lines)

    empty_sections: set[str] = set()
    for section in _REQUIRED_SECTIONS:
        bodies = sections[section]
        if not bodies:
            continue
        if section == "参考资料":
            if not references:
                empty_sections.add(section)
            continue
        merged = tuple(line for body in bodies for line in body)
        if not _has_meaningful_text(merged):
            empty_sections.add(section)

    links = [
        _LinkOccurrence(target=target, location=_LinkLocation.FRONTMATTER)
        for target in candidate.frontmatter_sources
    ]
    citations: list[int] = []
    malformed_wikilink = False
    unsupported_link_syntax = False
    in_references = False
    for line in lines:
        heading = _normalized_h2(line)
        if heading is not None:
            in_references = heading == "参考资料"
        location = (
            _LinkLocation.REFERENCES
            if in_references
            else _LinkLocation.BODY
        )
        line_links, malformed, unsupported, masked = _line_links(line, location)
        links.extend(line_links)
        malformed_wikilink = malformed_wikilink or malformed
        unsupported_link_syntax = unsupported_link_syntax or unsupported
        if not in_references:
            citations.extend(int(match.group(1)) for match in _CITATION.finditer(masked))

    return _ReportInspection(
        section_counts=section_counts,
        empty_sections=frozenset(empty_sections),
        body_citations=tuple(citations),
        references=references,
        links=tuple(links),
        invalid_reference_line=invalid_reference_line,
        malformed_wikilink=malformed_wikilink,
        unsupported_link_syntax=unsupported_link_syntax,
    )


def _normalize_link(occurrence: _LinkOccurrence) -> _NormalizedLink:
    target = unicodedata.normalize("NFC", occurrence.target).strip()
    if (
        occurrence.embedded
        or not target
        or "\\" in target
        or "#" in target
        or "^" in target
        or "\x00" in target
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target)
    ):
        raise ValueError("unsupported wikilink target")
    parts = target.split("/")
    path = PurePosixPath(target)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("wikilink target is not a plain relative path")

    suffix = path.suffix
    if suffix and suffix.casefold() != ".md":
        raise ValueError("wikilink target must be Markdown")
    if suffix:
        spelling = f"{target[: -len(suffix)]}.md"
        locator = spelling
    else:
        spelling = target
        locator = f"{target}.md"
    identity = make_path_identity(
        "vault-main-v1",
        locator,
    ).document_id_hash
    return _NormalizedLink(
        locator=locator,
        spelling=spelling,
        identity=identity,
        location=occurrence.location,
    )


def _route_for(locator: str, metadata: dict[str, object]) -> str:
    normalized = locator.casefold()
    routes = (
        ((
            "01_sources/论文报告/",
            "01_sources/网页剪藏/",
            "01_sources/会议纪要/",
            "01_sources/项目资料/",
        ), "source", "source"),
        (("02_knowledge/ai/",), "knowledge", "knowledge"),
        (("03_topics/ai/",), "topic", "topic"),
        (("04_outputs/报告/",), "report", "report"),
    )
    for prefixes, expected_type, route in routes:
        if any(normalized.startswith(prefix) for prefix in prefixes):
            if metadata.get("type") != expected_type:
                raise ValueError("evidence route and type disagree")
            return route
    raise ValueError("evidence route is unsupported")


def _validate_links(
    settings: Settings,
    inspection: _ReportInspection,
) -> tuple[
    dict[str, _AdmittedLink],
    tuple[_NormalizedLink, ...],
    set[ReportQualityFailure],
    int,
]:
    registry = settings.registry
    policy = AiResearchPolicy()
    admitted: dict[str, _AdmittedLink] = {}
    spellings: dict[str, str] = {}
    failures: set[ReportQualityFailure] = set()
    countable_identities: set[str] = set()
    processed_identities: set[str] = set()
    normalized_occurrences: list[_NormalizedLink] = []

    if inspection.malformed_wikilink or inspection.unsupported_link_syntax:
        failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
    for occurrence in inspection.links:
        try:
            normalized = _normalize_link(occurrence)
        except ValueError:
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        normalized_occurrences.append(normalized)
        countable_identities.add(normalized.identity)
        previous = spellings.setdefault(normalized.identity, normalized.spelling)
        if previous != normalized.spelling:
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        if normalized.identity in processed_identities:
            continue
        processed_identities.add(normalized.identity)
        decision = policy.pre_read(normalized.locator)
        if not decision.allowed:
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        path = registry.vault_root / Path(normalized.locator)
        if _has_nested_reparse(registry.vault_root, path):
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        if not path.exists():
            failures.add(ReportQualityFailure.BROKEN_WIKILINK)
            continue
        if not path.is_file():
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        try:
            policy.validate_requested_source(registry.vault_root, path)
        except ValueError:
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        except OSError:
            raise ReportQualityError("evidence_capture_failed") from None
        try:
            captured = capture_file(path, expected_root=registry.vault_root)
        except (UnsafeSourceHandle, UnstableSource, OSError):
            raise ReportQualityError("evidence_capture_failed") from None
        try:
            text = captured.raw.decode("utf-8")
            raw_frontmatter, _body = _split_frontmatter(text)
            metadata = load_bounded_frontmatter(raw_frontmatter)
            post = policy.post_parse(normalized.locator, metadata)
            if not post.allowed:
                raise ValueError("policy denied")
            route = _route_for(normalized.locator, metadata)
        except (UnicodeError, UnsafeFrontmatter, ValueError):
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        if route == "report":
            failures.add(ReportQualityFailure.FORBIDDEN_EVIDENCE_LINK)
            continue
        admitted[normalized.identity] = _AdmittedLink(
            identity=normalized.identity,
            locator=normalized.locator,
            route=route,
        )
    return (
        admitted,
        tuple(normalized_occurrences),
        failures,
        len(countable_identities),
    )


def _normalized_reference_identities(
    references: tuple[_ReferenceEntry, ...],
) -> set[str]:
    identities: set[str] = set()
    for reference in references:
        try:
            normalized = _normalize_link(
                _LinkOccurrence(
                    target=reference.target,
                    location=_LinkLocation.REFERENCES,
                )
            )
        except ValueError:
            continue
        identities.add(normalized.identity)
    return identities


def _evaluate_report(
    settings: Settings,
    candidate: ReportCandidate,
    inspection: _ReportInspection,
) -> _ReportEvaluation:
    failures: set[ReportQualityFailure] = set()
    missing_codes = {
        "结论摘要": ReportQualityFailure.MISSING_CONCLUSION_SUMMARY,
        "研究问题与范围": ReportQualityFailure.MISSING_RESEARCH_SCOPE,
        "局限性": ReportQualityFailure.MISSING_LIMITATIONS,
        "参考资料": ReportQualityFailure.MISSING_REFERENCES,
    }
    for section, failure in missing_codes.items():
        if inspection.section_counts[section] == 0 or section in inspection.empty_sections:
            failures.add(failure)
        if inspection.section_counts[section] > 1:
            failures.add(ReportQualityFailure.DUPLICATE_REQUIRED_SECTION)

    reference_numbers = tuple(item.number for item in inspection.references)
    expected_numbers = tuple(range(1, len(inspection.references) + 1))
    if (
        inspection.invalid_reference_line
        or reference_numbers != expected_numbers
        or set(inspection.body_citations) != set(reference_numbers)
    ):
        failures.add(ReportQualityFailure.CITATION_REFERENCE_MISMATCH)

    admitted, normalized_occurrences, link_failures, total_links = _validate_links(
        settings,
        inspection,
    )
    failures.update(link_failures)
    frontmatter_identities = {
        item.identity
        for item in normalized_occurrences
        if item.location is _LinkLocation.FRONTMATTER
    }
    reference_identities = _normalized_reference_identities(inspection.references)
    if frontmatter_identities != reference_identities:
        failures.add(ReportQualityFailure.FRONTMATTER_REFERENCE_MISMATCH)

    body_identities = {
        item.identity
        for item in normalized_occurrences
        if item.location is _LinkLocation.BODY
    }
    for identity in body_identities:
        link = admitted.get(identity)
        if link is not None and link.route == "source" and identity not in reference_identities:
            failures.add(ReportQualityFailure.CITATION_REFERENCE_MISMATCH)

    source_identities = {
        identity
        for identity in reference_identities
        if (link := admitted.get(identity)) is not None and link.route == "source"
    }
    knowledge_identities = {
        identity
        for identity in body_identities
        if (link := admitted.get(identity)) is not None and link.route == "knowledge"
    }
    topic_identities = {
        identity
        for identity in body_identities
        if (link := admitted.get(identity)) is not None and link.route == "topic"
    }
    if len(source_identities) < 2:
        failures.add(ReportQualityFailure.INSUFFICIENT_PRIMARY_SOURCES)
    if not knowledge_identities:
        failures.add(ReportQualityFailure.MISSING_KNOWLEDGE_EVIDENCE)

    return _ReportEvaluation(
        counts=ReportQualityCounts(
            source_links=len(source_identities),
            knowledge_links=len(knowledge_identities),
            topic_links=len(topic_identities),
            body_citations=len(inspection.body_citations),
            references=len(inspection.references),
            total_links=total_links,
        ),
        failures=tuple(sorted(failures, key=lambda item: item.value)),
    )


def _absolute_input(vault_root: Path, raw: Path) -> Path:
    candidate = raw if raw.is_absolute() else vault_root / raw
    return Path(os.path.abspath(candidate))


def _vault_relative(
    registry: ProfileRegistry,
    candidate: Path,
) -> tuple[str, Path]:
    seen: set[str] = set()
    for boundary in (registry.vault_root, registry.vault_final_root):
        key = os.path.normcase(os.fspath(boundary))
        if key in seen:
            continue
        seen.add(key)
        try:
            relative = candidate.relative_to(boundary)
        except ValueError:
            continue
        return relative.as_posix(), boundary
    raise ValueError("report is outside the registered Vault")


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return path.is_symlink()


def _has_nested_reparse(boundary: Path, candidate: Path) -> bool:
    current = candidate
    while current != boundary:
        if current == current.parent:
            return True
        if _is_reparse(current):
            return True
        current = current.parent
    return False


def _split_frontmatter(text: str) -> tuple[str, str]:
    normalized = text.replace("\r\n", "\n")
    if "\r" in normalized:
        raise ValueError("lone carriage return is forbidden")
    lines = normalized.split("\n")
    if not lines or lines[0] != "---":
        raise ValueError("frontmatter opening delimiter is missing")
    try:
        end = lines.index("---", 1)
    except ValueError as error:
        raise ValueError("frontmatter closing delimiter is missing") from error
    return "\n".join(lines[1:end]), "\n".join(lines[end + 1 :])


def _canonical_date(value: object) -> date:
    if type(value) is date:
        return value
    if type(value) is not str or not _CANONICAL_DATE.fullmatch(value):
        raise ValueError("report date is invalid")
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError("report date is not canonical")
    return parsed


def _frontmatter_source_targets(value: object) -> tuple[str, ...]:
    if type(value) is not list or not value:
        raise ValueError("report sources must be a non-empty list")
    targets: list[str] = []
    for item in value:
        if type(item) is not str:
            raise ValueError("report source must be a wikilink")
        match = _FRONTMATTER_WIKILINK.fullmatch(item.strip())
        if match is None:
            raise ValueError("report source must be a wikilink")
        target = match.group(1).strip()
        if not target:
            raise ValueError("report source target is empty")
        targets.append(target)
    return tuple(targets)


def _report_metadata(
    raw_frontmatter: str,
) -> tuple[dict[str, object], tuple[str, ...]]:
    metadata = load_bounded_frontmatter(raw_frontmatter)
    created = _canonical_date(metadata.get("created"))
    updated = _canonical_date(metadata.get("updated"))
    if updated < created:
        raise ValueError("report updated date predates creation")
    topic = metadata.get("topic")
    if type(topic) is not str or not topic.strip():
        raise ValueError("report topic is invalid")
    sources = _frontmatter_source_targets(metadata.get("source"))
    metadata["created"] = created
    metadata["updated"] = updated
    metadata["topic"] = topic.strip()
    return metadata, sources


def resolve_report_path(settings: Settings, path: Path) -> ReportPath:
    registry = settings.registry
    candidate = _absolute_input(registry.vault_root, path)
    try:
        relative, boundary = _vault_relative(registry, candidate)
    except ValueError:
        raise ReportQualityError("report_outside_vault") from None
    if _has_nested_reparse(boundary, candidate):
        raise ReportQualityError("report_invalid")
    return ReportPath(
        absolute_path=candidate,
        boundary=boundary,
        relative_path=relative,
    )


def load_report_candidate(settings: Settings, path: Path) -> ReportCandidate:
    admitted = resolve_report_path(settings, path)
    candidate = admitted.absolute_path
    relative = admitted.relative_path

    normalized_relative = relative.casefold()
    if not normalized_relative.endswith(".md") or not any(
        normalized_relative.startswith(prefix) for prefix in _REPORT_PREFIXES
    ):
        raise ReportQualityError("report_policy_mismatch")
    if not candidate.exists():
        raise ReportQualityError("report_missing")

    policy = AiResearchPolicy()
    try:
        policy.validate_requested_source(admitted.boundary, candidate)
        captured = capture_file(candidate, expected_root=admitted.boundary)
    except (
        OSError,
        UnsafeSourceHandle,
        UnstableSource,
        ValueError,
    ):
        raise ReportQualityError("report_invalid") from None
    return parse_admitted_report_candidate(admitted, captured.raw)


def parse_admitted_report_candidate(
    admitted: ReportPath,
    raw: bytes,
) -> ReportCandidate:
    """Parse bytes captured from an already-admitted, still-locked report."""

    relative = admitted.relative_path
    normalized_relative = relative.casefold()
    if not normalized_relative.endswith(".md") or not any(
        normalized_relative.startswith(prefix) for prefix in _REPORT_PREFIXES
    ):
        raise ReportQualityError("report_policy_mismatch")

    policy = AiResearchPolicy()
    if not policy.pre_read(relative).allowed:
        raise ReportQualityError("report_policy_mismatch")
    try:
        if len(raw) > _MAX_REPORT_BYTES:
            raise ValueError("report exceeds size limit")
        text = raw.decode("utf-8")
        raw_frontmatter, body = _split_frontmatter(text)
        metadata, sources = _report_metadata(raw_frontmatter)
    except (UnicodeError, UnsafeFrontmatter, ValueError):
        raise ReportQualityError("report_invalid") from None

    if not policy.post_parse(relative, metadata).allowed:
        raise ReportQualityError("report_policy_mismatch")
    return ReportCandidate(
        path=admitted,
        raw=raw,
        report_sha256=hashlib.sha256(raw).hexdigest(),
        raw_frontmatter=raw_frontmatter,
        metadata=MappingProxyType(dict(metadata)),
        frontmatter_sources=sources,
        body=body,
    )


def _assert_safe_result(result: ReportQualityResult) -> None:
    def inspect(value: object) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                inspect(key)
                inspect(item)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                inspect(item)
            return
        if not isinstance(value, str):
            return
        lowered = value.casefold()
        if (
            scan_sensitive(value)
            or value.startswith(("/", "\\"))
            or re.match(r"^[A-Za-z]:[\\/]", value)
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
            or any(
                forbidden in lowered
                for forbidden in (
                    "token",
                    "api_key",
                    "authorization",
                    "password",
                    "secret",
                )
            )
        ):
            raise ReportQualityError("report_check_failed")

    inspect(result.model_dump(mode="json"))


def check_report_candidate(
    settings: Settings,
    request: ReportQualityRequest,
    candidate: ReportCandidate,
) -> ReportQualityResult:
    try:
        inspection = _inspect_report(candidate)
        evaluation = _evaluate_report(settings, candidate, inspection)
        evidence_path = _absolute_input(
            settings.registry.vault_root,
            request.rag_evidence_path,
        )
        try:
            evidence = load_trusted_rag_eval_report(evidence_path)
        except RagEvalError:
            raise ReportQualityError("rag_evidence_invalid") from None
        ai_profile = settings.registry.get(ProfileName.AI_RESEARCH)
        try:
            current = read_current(ai_profile.root)
        except CurrentValidationError:
            raise ReportQualityError("profile_current_unavailable") from None
        if current.profile is not ProfileName.AI_RESEARCH:
            raise ReportQualityError("profile_current_unavailable")
        payload = evidence.payload
        runtime = payload["runtime"]
        if runtime["index_generation"] != current.generation:  # type: ignore[index]
            raise ReportQualityError("rag_evidence_stale")
        dataset = payload["dataset"]
        failures = tuple(sorted(evaluation.failures, key=lambda item: item.value))
        result = ReportQualityResult(
            report_sha256=candidate.report_sha256,
            rag_evidence_sha256=evidence.sha256,
            rag_evidence=RagEvidenceIdentity(
                dataset_version=dataset["version"],  # type: ignore[index]
                cases_sha256=dataset["cases_sha256"],  # type: ignore[index]
                gate_sha256=dataset["gate_sha256"],  # type: ignore[index]
                index_generation=runtime["index_generation"],  # type: ignore[index]
                git_commit=payload["git_commit"],
                source_tree_sha256=runtime["source_tree_sha256"],  # type: ignore[index]
            ),
            counts=evaluation.counts,
            passed=not failures,
            failures=failures,
        )
        _assert_safe_result(result)
        return result
    except ReportQualityError:
        raise
    except Exception:
        raise ReportQualityError("report_check_failed") from None


def check_report(
    settings: Settings,
    request: ReportQualityRequest,
) -> ReportQualityResult:
    try:
        candidate = load_report_candidate(settings, request.report_path)
    except ReportQualityError:
        raise
    except Exception:
        raise ReportQualityError("report_check_failed") from None
    return check_report_candidate(settings, request, candidate)


def render_report_quality_json(result: ReportQualityResult) -> str:
    _assert_safe_result(result)
    payload = result.model_dump(mode="json")
    payload["exit_code"] = 0 if result.passed else 1
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def render_report_quality_text(result: ReportQualityResult) -> str:
    _assert_safe_result(result)
    counts = result.counts
    lines = [
        f"Report quality gate: {'PASS' if result.passed else 'FAIL'}",
        (
            "Counts: "
            f"sources={counts.source_links} "
            f"knowledge={counts.knowledge_links} "
            f"references={counts.references} "
            f"citations={counts.body_citations}"
        ),
        f"RAG dataset: {result.rag_evidence.dataset_version}",
        f"RAG generation: {result.rag_evidence.index_generation}",
    ]
    lines.extend(f"Failure: {item.value}" for item in result.failures)
    return "\n".join(lines)
