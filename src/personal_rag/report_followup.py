"""Read-only identity and backlink primitives for completed reports."""

from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from personal_rag.documents import iter_document_paths
from personal_rag.markdown_wikilinks import normalized_wikilink_targets
from personal_rag.profile_manifest import (
    CurrentValidationError,
    ManifestDocument,
    read_current,
    read_generation_manifest,
)
from personal_rag.profile_types import ProfileName
from personal_rag.rag_eval import (
    RagEvalError,
    load_rag_eval_dataset,
    load_trusted_rag_eval_report,
    require_trusted_rag_eval_dataset,
)
from personal_rag.report_quality import (
    ReportPath,
    ReportQualityError,
    load_report_candidate,
)
from personal_rag.safe_capture import UnsafeSourceHandle, UnstableSource, capture_file
from personal_rag.safety import scan_sensitive

if TYPE_CHECKING:
    from personal_rag.config import Settings


_COMPLETED_PARTS = ("04_Outputs", "\u62a5\u544a", "\u5df2\u5b8c\u6210")
_DRAFT_PARTS = ("04_Outputs", "\u62a5\u544a", "\u8349\u7a3f")
_BACKLINK_ROOTS = (
    Path("02_Knowledge"),
    Path("03_Topics"),
    Path("04_Outputs"),
    Path("05_Review") / "\u6bcf\u65e5\u7b80\u62a5",
    Path("05_Review") / "\u6bcf\u5468\u590d\u76d8",
    Path("05_Review") / "\u6708\u5ea6\u603b\u7ed3",
)
_GENERATION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
_HASH = re.compile(r"^[0-9a-f]{64}$")
_DATASET_VERSION = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_EVIDENCE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.json$")
PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _ClosedModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
    )


class ReportFollowupFailure(StrEnum):
    REPORT_NOT_COMPLETED = "report_not_completed"
    STALE_BACKLINKS = "stale_backlinks"
    INDEX_MISSING_COMPLETED = "index_missing_completed"
    INDEX_CONTAINS_DRAFT = "index_contains_draft"
    INDEX_CONTENT_STALE = "index_content_stale"
    EVAL_DATASET_STALE = "eval_dataset_stale"
    CURRENT_EVIDENCE_MISSING = "current_evidence_missing"


class ReportFollowupErrorCode(StrEnum):
    INVALID = "report_followup_invalid"
    CURRENT_UNAVAILABLE = "report_followup_current_unavailable"
    SCAN_FAILED = "report_followup_scan_failed"
    FAILED = "report_followup_failed"


class ReportFollowupError(RuntimeError):
    def __init__(self, code: ReportFollowupErrorCode | str) -> None:
        try:
            self.code = ReportFollowupErrorCode(code).value
        except (TypeError, ValueError):
            self.code = ReportFollowupErrorCode.FAILED.value
        super().__init__(self.code)


class ReportFollowupRequest(_ClosedModel):
    report_path: Path


@dataclass(frozen=True, slots=True)
class InspectedFollowupReport:
    path: ReportPath
    completed_locator: str
    draft_locator: str
    report_sha256: str
    completed: bool


class ReportFollowupCounts(_ClosedModel):
    stale_backlinks: int = Field(ge=0)
    index_completed_matches: int = Field(ge=0)
    index_draft_matches: int = Field(ge=0)
    matching_trusted_datasets: int = Field(ge=0)
    current_evidence: int = Field(ge=0, le=1)


class ReportFollowupResult(_ClosedModel):
    schema_version: Literal[1] = 1
    auditor_version: Literal["1.0"] = "1.0"
    passed: bool
    exit_code: Literal[0, 1]
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    draft_locator: str
    current_generation: str = Field(pattern=r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
    counts: ReportFollowupCounts
    affected_locators: tuple[str, ...]
    trusted_dataset_versions: tuple[str, ...]
    evidence_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    evidence_file: str | None
    failures: tuple[ReportFollowupFailure, ...]

    @model_validator(mode="after")
    def _closed_state_is_consistent(self) -> ReportFollowupResult:
        _validate_locator(self.draft_locator)
        if not self.draft_locator.startswith("04_Outputs/\u62a5\u544a/\u8349\u7a3f/"):
            raise ValueError("draft locator is outside the draft route")
        expected_failures = tuple(
            failure for failure in ReportFollowupFailure if failure in set(self.failures)
        )
        if self.failures != expected_failures:
            raise ValueError("failures must be unique and sorted")
        if self.passed is bool(self.failures) or self.exit_code != (0 if self.passed else 1):
            raise ValueError("result state is inconsistent")
        if self.counts.stale_backlinks != len(self.affected_locators):
            raise ValueError("stale backlink count is inconsistent")
        if self.affected_locators != tuple(sorted(set(self.affected_locators))):
            raise ValueError("affected locators must be unique and sorted")
        for locator in self.affected_locators:
            _validate_locator(locator)
        if self.trusted_dataset_versions != tuple(
            sorted(set(self.trusted_dataset_versions))
        ) or any(not _DATASET_VERSION.fullmatch(item) for item in self.trusted_dataset_versions):
            raise ValueError("trusted dataset versions are invalid")
        has_evidence_hash = self.evidence_sha256 is not None
        has_evidence_file = self.evidence_file is not None
        if has_evidence_hash != has_evidence_file:
            raise ValueError("evidence fields must be present together")
        has_evidence = has_evidence_hash and has_evidence_file
        if has_evidence != (self.counts.current_evidence == 1):
            raise ValueError("evidence fields are inconsistent")
        if self.evidence_file is not None and not _EVIDENCE_FILENAME.fullmatch(self.evidence_file):
            raise ValueError("evidence filename is unsafe")
        _assert_safe_result(self)
        return self


def _validate_locator(locator: str) -> None:
    if not locator or "\\" in locator or locator.startswith("/"):
        raise ValueError("locator is unsafe")
    path = PurePosixPath(locator)
    if path.suffix.casefold() != ".md" or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        raise ValueError("locator is unsafe")


def inspect_followup_report(
    settings: Settings,
    request: ReportFollowupRequest,
) -> InspectedFollowupReport:
    """Bind one direct completed report to the exact legacy draft locator."""

    try:
        candidate = load_report_candidate(settings, request.report_path)
    except ReportQualityError:
        raise ReportFollowupError(ReportFollowupErrorCode.INVALID) from None
    try:
        relative = PurePosixPath(candidate.path.relative_path)
        if (
            relative.parts[:3] != _COMPLETED_PARTS
            or len(relative.parts) != 4
            or relative.suffix != ".md"
            or not relative.stem
        ):
            raise ValueError("report must be a direct completed Markdown file")
        draft_locator = PurePosixPath(*_DRAFT_PARTS, f"{relative.stem}-\u8349\u7a3f.md").as_posix()
        _validate_locator(draft_locator)
        return InspectedFollowupReport(
            path=candidate.path,
            completed_locator=relative.as_posix(),
            draft_locator=draft_locator,
            report_sha256=candidate.report_sha256,
            completed=candidate.metadata.get("status") == "done",
        )
    except (TypeError, ValueError):
        raise ReportFollowupError(ReportFollowupErrorCode.INVALID) from None


def scan_stale_backlinks(
    vault_root: Path,
    draft_locator: str,
    *,
    max_file_mib: int,
) -> tuple[str, ...]:
    """Find visible old-draft wikilinks in the fixed follow-up business routes."""

    try:
        _validate_locator(draft_locator)
        if max_file_mib <= 0:
            raise ValueError("file limit is invalid")
        root = Path(vault_root).resolve(strict=True)
        warnings: list[str] = []
        documents = tuple(
            path
            for route in _BACKLINK_ROOTS
            for path in iter_document_paths(root / route, warnings=warnings)
            if path.suffix.casefold() == ".md"
        )
        if warnings:
            raise ValueError("document walk was incomplete")
        max_bytes = max_file_mib * 1024 * 1024
        affected: set[str] = set()
        for document in documents:
            captured = capture_file(document, expected_root=root)
            if captured.size > max_bytes:
                raise ValueError("document exceeds configured size")
            text = captured.raw.decode("utf-8")
            if draft_locator in normalized_wikilink_targets(text):
                locator = captured.final_path.relative_to(root).as_posix()
                _validate_locator(locator)
                affected.add(locator)
        return tuple(sorted(affected))
    except (OSError, UnicodeError, UnsafeSourceHandle, UnstableSource, ValueError):
        raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED) from None


def _assert_safe_result(result: ReportFollowupResult) -> None:
    """Reject constructed results that could expose private strings in later renderers."""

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
                for forbidden in ("token", "api_key", "authorization", "password", "secret")
            )
        ):
            raise ReportFollowupError(ReportFollowupErrorCode.FAILED)

    inspect(result.model_dump(mode="json"))


@dataclass(frozen=True, slots=True)
class _TrustedDatasetIdentity:
    version: str
    cases_sha256: str
    gate_sha256: str


@dataclass(frozen=True, slots=True)
class _CurrentEvidence:
    created_at: datetime
    filename: str
    sha256: str


def audit_report_followup(
    settings: Settings,
    request: ReportFollowupRequest,
    *,
    repository_root: Path | None = None,
) -> ReportFollowupResult:
    """Audit one completed report against the current immutable retrieval state."""

    try:
        inspected = inspect_followup_report(settings, request)
        profile = settings.registry.get(ProfileName.AI_RESEARCH)
        before = read_current(profile.root)
        _generation, manifest = read_generation_manifest(
            profile.root, before.generation
        )
        affected = scan_stale_backlinks(
            inspected.path.boundary,
            inspected.draft_locator,
            max_file_mib=settings.max_file_mib,
        )
        completed_documents = tuple(
            document
            for document in manifest.documents.values()
            if document.relative_path == inspected.completed_locator
        )
        draft_documents = tuple(
            document
            for document in manifest.documents.values()
            if document.relative_path == inspected.draft_locator
        )
        datasets = _matching_trusted_datasets(
            repository_root or PROJECT_ROOT,
            inspected.path.boundary,
            inspected.completed_locator,
            inspected.draft_locator,
        )
        evidence = _latest_current_evidence(
            settings.data_dir, datasets, before.generation
        )
        after = read_current(profile.root)
        if after != before:
            raise ReportFollowupError(ReportFollowupErrorCode.CURRENT_UNAVAILABLE)
        return _build_result(
            inspected=inspected,
            generation=before.generation,
            affected=affected,
            completed_documents=completed_documents,
            draft_documents=draft_documents,
            datasets=datasets,
            evidence=evidence,
        )
    except ReportFollowupError:
        raise
    except CurrentValidationError:
        raise ReportFollowupError(ReportFollowupErrorCode.CURRENT_UNAVAILABLE) from None
    except Exception:
        raise ReportFollowupError(ReportFollowupErrorCode.FAILED) from None


def _matching_trusted_datasets(
    repository_root: Path,
    vault_root: Path,
    completed_locator: str,
    draft_locator: str,
) -> tuple[_TrustedDatasetIdentity, ...]:
    datasets_root = Path(repository_root) / "evals" / "rag"
    if not datasets_root.exists():
        return ()
    if not _ordinary_directory(datasets_root):
        raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED)
    try:
        candidates = sorted(datasets_root.iterdir(), key=lambda path: path.name.casefold())
    except OSError:
        raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED) from None

    identities: dict[tuple[str, str, str], _TrustedDatasetIdentity] = {}
    for candidate in candidates:
        if not candidate.name.startswith("ai_research-"):
            continue
        if not _DATASET_VERSION.fullmatch(candidate.name) or not _ordinary_directory(candidate):
            continue
        try:
            dataset = load_rag_eval_dataset(candidate, vault_root=vault_root)
            require_trusted_rag_eval_dataset(dataset)
        except RagEvalError:
            continue
        locators = {
            source.locator
            for case in dataset.cases
            for source in case.relevant_sources
        }
        if completed_locator not in locators or draft_locator in locators:
            continue
        identity = _TrustedDatasetIdentity(
            version=dataset.gate.dataset_version,
            cases_sha256=dataset.cases_sha256,
            gate_sha256=dataset.gate_sha256,
        )
        identities[(identity.version, identity.cases_sha256, identity.gate_sha256)] = identity
    return tuple(identities[key] for key in sorted(identities))


def _latest_current_evidence(
    data_dir: Path,
    datasets: tuple[_TrustedDatasetIdentity, ...],
    generation: str,
) -> _CurrentEvidence | None:
    if not datasets:
        return None
    audit_root = Path(data_dir) / "audit" / "rag-eval"
    if not audit_root.exists():
        return None
    if not _ordinary_directory(audit_root):
        raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED)
    by_identity = {
        (dataset.version, dataset.cases_sha256, dataset.gate_sha256): dataset
        for dataset in datasets
    }
    try:
        candidates = sorted(audit_root.iterdir(), key=lambda path: path.name.casefold())
    except OSError:
        raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED) from None

    evidence: list[_CurrentEvidence] = []
    prefixes = tuple(f"{dataset.version}-" for dataset in datasets)
    for candidate in candidates:
        if not candidate.name.startswith(prefixes) or not candidate.name.endswith(".json"):
            continue
        if candidate.parent != audit_root or not _ordinary_file(candidate):
            raise ReportFollowupError(ReportFollowupErrorCode.SCAN_FAILED)
        if not _EVIDENCE_FILENAME.fullmatch(candidate.name):
            continue
        try:
            trusted = load_trusted_rag_eval_report(candidate)
            payload = trusted.payload
            dataset_payload = payload["dataset"]
            runtime_payload = payload["runtime"]
            identity = (
                dataset_payload["version"],
                dataset_payload["cases_sha256"],
                dataset_payload["gate_sha256"],
            )
            if identity not in by_identity or runtime_payload["index_generation"] != generation:
                continue
            created_at = datetime.strptime(
                payload["created_at"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=UTC)
        except (KeyError, TypeError, ValueError, RagEvalError):
            continue
        evidence.append(
            _CurrentEvidence(
                created_at=created_at,
                filename=candidate.name,
                sha256=trusted.sha256,
            )
        )
    return max(evidence, key=lambda item: (item.created_at, item.filename)) if evidence else None


def _build_result(
    *,
    inspected: InspectedFollowupReport,
    generation: str,
    affected: tuple[str, ...],
    completed_documents: tuple[ManifestDocument, ...],
    draft_documents: tuple[ManifestDocument, ...],
    datasets: tuple[_TrustedDatasetIdentity, ...],
    evidence: _CurrentEvidence | None,
) -> ReportFollowupResult:
    failures: list[ReportFollowupFailure] = []
    if not inspected.completed:
        failures.append(ReportFollowupFailure.REPORT_NOT_COMPLETED)
    if affected:
        failures.append(ReportFollowupFailure.STALE_BACKLINKS)
    if len(completed_documents) != 1:
        failures.append(ReportFollowupFailure.INDEX_MISSING_COMPLETED)
    if draft_documents:
        failures.append(ReportFollowupFailure.INDEX_CONTAINS_DRAFT)
    if len(completed_documents) == 1 and (
        completed_documents[0].content_sha256 != inspected.report_sha256
    ):
        failures.append(ReportFollowupFailure.INDEX_CONTENT_STALE)
    if not datasets:
        failures.append(ReportFollowupFailure.EVAL_DATASET_STALE)
    if evidence is None:
        failures.append(ReportFollowupFailure.CURRENT_EVIDENCE_MISSING)

    counts = ReportFollowupCounts(
        stale_backlinks=len(affected),
        index_completed_matches=len(completed_documents),
        index_draft_matches=len(draft_documents),
        matching_trusted_datasets=len(datasets),
        current_evidence=int(evidence is not None),
    )
    result = ReportFollowupResult(
        passed=not failures,
        exit_code=0 if not failures else 1,
        report_sha256=inspected.report_sha256,
        draft_locator=inspected.draft_locator,
        current_generation=generation,
        counts=counts,
        affected_locators=tuple(sorted(set(affected))),
        trusted_dataset_versions=tuple(sorted({dataset.version for dataset in datasets})),
        evidence_sha256=evidence.sha256 if evidence is not None else None,
        evidence_file=evidence.filename if evidence is not None else None,
        failures=tuple(failures),
    )
    _assert_safe_result(result)
    return result


def render_report_followup_json(result: ReportFollowupResult) -> str:
    _assert_safe_result(result)
    return json.dumps(
        result.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def render_report_followup_text(result: ReportFollowupResult) -> str:
    _assert_safe_result(result)
    counts = result.counts
    fields = (
        ("schema_version", str(result.schema_version)),
        ("auditor_version", result.auditor_version),
        ("passed", str(result.passed).lower()),
        ("exit_code", str(result.exit_code)),
        ("report_sha256", result.report_sha256),
        ("draft_locator", result.draft_locator),
        ("current_generation", result.current_generation),
        ("stale_backlinks", str(counts.stale_backlinks)),
        ("index_completed_matches", str(counts.index_completed_matches)),
        ("index_draft_matches", str(counts.index_draft_matches)),
        ("matching_trusted_datasets", str(counts.matching_trusted_datasets)),
        ("current_evidence", str(counts.current_evidence)),
        ("affected_locators", ",".join(result.affected_locators) or "-"),
        ("trusted_dataset_versions", ",".join(result.trusted_dataset_versions) or "-"),
        ("evidence_sha256", result.evidence_sha256 or "-"),
        ("evidence_file", result.evidence_file or "-"),
        ("failures", ",".join(failure.value for failure in result.failures) or "-"),
    )
    return "\n".join(f"{name}: {value}" for name, value in fields)


def _is_reparse(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return False
    return path.is_symlink() or bool(
        attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _ordinary_directory(path: Path) -> bool:
    return not _is_reparse(path) and path.is_dir()


def _ordinary_file(path: Path) -> bool:
    return not _is_reparse(path) and path.is_file()
