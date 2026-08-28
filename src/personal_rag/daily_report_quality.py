"""Deterministic, offline quality checks for admitted daily reports."""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from difflib import SequenceMatcher
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from personal_rag.daily_report_models import (
    FINDING_MESSAGES,
    FINDING_SEVERITIES,
    CheckFinding,
    DailyReportItem,
    DailyReportQualityResult,
    FindingCode,
    Origin,
    Relevance,
    SourceType,
    Timeliness,
    make_daily_item_id,
    render_safe_json,
)
from personal_rag.source_policy import UnsafeFrontmatter, load_bounded_frontmatter

REQUIRED_FIELDS = {
    "type",
    "status",
    "topic",
    "scope",
    "local_only",
    "source",
    "published",
    "tags",
}
ALLOWED_FIELDS = REQUIRED_FIELDS | {
    "created",
    "updated",
    "source_url",
    "relevance",
    "freshness",
    "credibility",
    "retrieved",
    "review_status",
    "backfilled",
    "report_origin",
}

PRIMARY_HOSTS = frozenset(
    {
        "arxiv.org",
        "aclanthology.org",
        "aclweb.org",
        "openreview.net",
        "neurips.cc",
        "icml.cc",
        "github.com",
        "gitlab.com",
        "huggingface.co",
        "openai.com",
        "platform.openai.com",
        "anthropic.com",
        "deepmind.google",
        "ai.google.dev",
        "blog.google",
        "meta.com",
        "microsoft.com",
        "pytorch.org",
        "tensorflow.org",
        "metr.org",
        "science.org",
    }
)
SECONDARY_HOSTS = frozenset(
    {
        "techcrunch.com",
        "theverge.com",
        "wired.com",
        "politico.com",
        "hacker-news.ycombinator.com",
        "news.ycombinator.com",
        "reddit.com",
        "old.reddit.com",
        "x.com",
        "twitter.com",
        "medium.com",
        "dev.to",
        "simonwillison.net",
        "blog.cryptographyengineering.com",
    }
)

_REPORT_PATH = re.compile(r"^05_Review/每日简报/(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) AI 日报\.md$")
_ITEM_ANCHOR = re.compile(r"^<a id=[\"']item-(?P<ordinal>[0-9]+)[\"']></a>$")
_ITEM_HEADING = re.compile(
    r"^##\s+\[(?P<title>[^\]\r\n]+)\]\((?P<url>https?://[^)\s]+)\)"
    r"(?:\s+.*)?$"
)
_HEADING_LIKE = re.compile(r"^##\s+\[")
_DATE_ISO = re.compile(r"(?<![0-9])(?P<value>[0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])")
_DATE_MONTH_FIRST = re.compile(
    r"(?P<month>January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?P<day>[0-9]{1,2}),\s+(?P<year>[0-9]{4})",
    re.IGNORECASE,
)
_DATE_DAY_FIRST = re.compile(
    r"(?P<day>[0-9]{1,2})\s+"
    r"(?P<month>January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+(?P<year>[0-9]{4})",
    re.IGNORECASE,
)


class _FrontmatterMissing(ValueError):
    pass


class _InvalidFrontmatter(ValueError):
    pass


class _DuplicateFrontmatter(ValueError):
    pass

_HIGH = (
    "ai",
    "ml",
    "机器学习",
    "深度学习",
    "神经网络",
    "模型",
    "llm",
    "大语言模型",
    "transformer",
    "智能体",
    "agent",
    "agentic",
    "autonomous",
    "评估",
    "benchmark",
    "evaluation",
    "测试集",
    "训练",
    "推理",
    "微调",
    "fine-tuning",
    "rl",
)
_MEDIUM = (
    "数据集",
    "dataset",
    "corpus",
    "工具",
    "framework",
    "library",
    "sdk",
    "开源",
    "open source",
    "github",
    "论文",
    "paper",
    "research",
    "arxiv",
)
_LOW = (
    "软件工程",
    "开发",
    "编程",
    "硬件",
    "gpu",
    "芯片",
    "法律",
    "政策",
    "监管",
)
_MONTHS = {
    month.casefold(): index
    for index, month in enumerate(
        (
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ),
        1,
    )
}


class DailyReportQualityError(RuntimeError):
    """A path or read failure that cannot safely become a quality result."""

    code: Literal["daily_report_input_invalid", "daily_report_read_failed"]

    def __init__(
        self,
        code: Literal["daily_report_input_invalid", "daily_report_read_failed"],
    ) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _AdmittedPath:
    root: Path
    candidate: Path
    resolved: Path
    locator: str
    report_date: date


@dataclass(frozen=True, slots=True)
class _Candidate:
    ordinal: int
    title: str
    canonical_url: str
    body: str


@dataclass(frozen=True, slots=True)
class _Document:
    metadata: dict[str, object]
    body: str
    report_date: date


@dataclass(frozen=True, slots=True)
class _MetadataState:
    origin: Origin
    errors: tuple[CheckFinding, ...]
    warnings: tuple[CheckFinding, ...]
    crawl_failed: bool


def _resolve_path(path: Path) -> Path:
    return path.resolve(strict=True)


def _finding(code: FindingCode, ordinal: int | None = None) -> CheckFinding:
    return CheckFinding(
        code=code,
        severity=FINDING_SEVERITIES[code],
        item_ordinal=ordinal,
        message=FINDING_MESSAGES[code],
    )


def _append_finding(
    findings: list[CheckFinding],
    code: FindingCode,
    ordinal: int | None = None,
) -> None:
    finding = _finding(code, ordinal)
    if not any(
        existing.code is finding.code and existing.item_ordinal == finding.item_ordinal
        for existing in findings
    ):
        findings.append(finding)


def _sort_findings(findings: Sequence[CheckFinding]) -> tuple[CheckFinding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda finding: (
                finding.code.value,
                finding.item_ordinal is not None,
                finding.item_ordinal if finding.item_ordinal is not None else -1,
            ),
        )
    )


def _is_reparse(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return True
    return path.is_symlink() or bool(attributes & 0x400)


def _admit_path(vault_root: Path, report_path: Path) -> _AdmittedPath:
    try:
        root = Path(vault_root).absolute()
        candidate = Path(report_path).absolute()
    except (TypeError, ValueError, OSError):
        raise DailyReportQualityError("daily_report_input_invalid") from None

    try:
        candidate.relative_to(root)
    except ValueError:
        raise DailyReportQualityError("daily_report_input_invalid") from None

    try:
        resolved_root = _resolve_path(root)
        resolved_candidate = _resolve_path(candidate)
        resolved_candidate.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        raise DailyReportQualityError("daily_report_input_invalid") from None

    current = candidate
    while True:
        if _is_reparse(current):
            raise DailyReportQualityError("daily_report_input_invalid")
        if current == root:
            break
        parent = current.parent
        if parent == current:
            raise DailyReportQualityError("daily_report_input_invalid")
        current = parent

    if not candidate.is_file() or candidate.is_symlink():
        raise DailyReportQualityError("daily_report_input_invalid")

    locator = candidate.relative_to(root).as_posix()
    path_parts = {
        part.casefold()
        for path in (root, candidate)
        for part in path.parts
    }
    if (
        "personal_memory" in path_parts
        or
        "personal_memory" in {part.casefold() for part in locator.split("/")}
        or _REPORT_PATH.fullmatch(locator) is None
    ):
        raise DailyReportQualityError("daily_report_input_invalid")
    try:
        report_date = date.fromisoformat(_REPORT_PATH.fullmatch(locator).group("date"))  # type: ignore[union-attr]
    except (AttributeError, ValueError):
        raise DailyReportQualityError("daily_report_input_invalid") from None
    return _AdmittedPath(root, candidate, resolved_candidate, locator, report_date)


def _read_bytes(admitted: _AdmittedPath) -> bytes:
    try:
        return admitted.candidate.read_bytes()
    except OSError:
        raise DailyReportQualityError("daily_report_read_failed") from None


def _decode_and_split(raw: bytes) -> tuple[str, str] | None:
    try:
        decoded = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0] != "---":
        raise _FrontmatterMissing("frontmatter missing")
    try:
        closing = next(index for index in range(1, len(lines)) if lines[index] == "---")
    except StopIteration:
        raise _FrontmatterMissing("frontmatter missing") from None
    return "\n".join(lines[1:closing]), "\n".join(lines[closing + 1 :])


def _parse_document(raw: bytes, report_date: date) -> _Document | None:
    split = _decode_and_split(raw)
    if split is None:
        return None
    frontmatter_text, body = split
    try:
        metadata = load_bounded_frontmatter(frontmatter_text)
    except UnsafeFrontmatter as error:
        if error.args == ("duplicate frontmatter key",):
            raise _DuplicateFrontmatter("duplicate frontmatter key") from None
        raise _InvalidFrontmatter("invalid frontmatter") from None
    return _Document(metadata, body, report_date)


def _parse_date_value(value: object) -> date | None:
    if type(value) is date:
        return value
    if type(value) is not str or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _safe_scalar_text(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    return not any(
        character == "\t" or unicodedata.category(character) in {"Cc", "Cf"}
        for character in value
    )


def _unsafe_absolute_path_text(value: str) -> bool:
    return (
        value.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:[\\/]", value) is not None
    )


def _valid_top_level_url(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if "?" in value or "#" in value:
        return False
    if any(
        character.isspace()
        or unicodedata.category(character) in {"Cc", "Cf"}
        or character == "\x7f"
        for character in value
    ):
        return False
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.netloc)
            and bool(hostname)
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def _validate_metadata(metadata: dict[str, object], report_date: date) -> _MetadataState:
    errors: list[CheckFinding] = []
    warnings: list[CheckFinding] = []
    if not set(metadata).issubset(ALLOWED_FIELDS):
        _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
        return _MetadataState(Origin.UNKNOWN, tuple(errors), tuple(warnings), False)

    missing = REQUIRED_FIELDS - set(metadata)
    for _field in sorted(missing - {"source", "published"}):
        _append_finding(errors, FindingCode.REQUIRED_FIELD_MISSING)
    if "source" not in metadata or not metadata["source"]:
        _append_finding(errors, FindingCode.MISSING_SOURCE)

    if "type" in metadata and metadata["type"] != "review":
        _append_finding(errors, FindingCode.METADATA_MISMATCH)
    if "status" in metadata:
        if not isinstance(metadata["status"], str):
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
        elif metadata["status"] not in {"inbox", "active"}:
            _append_finding(errors, FindingCode.METADATA_MISMATCH)
    topic = metadata.get("topic")
    if "topic" in metadata:
        if topic == "":
            _append_finding(errors, FindingCode.REQUIRED_FIELD_MISSING)
        elif not _safe_scalar_text(topic) or _unsafe_absolute_path_text(topic):
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
    if "scope" in metadata:
        if not isinstance(metadata["scope"], str):
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
        elif metadata["scope"] != "ai_research":
            _append_finding(errors, FindingCode.METADATA_MISMATCH)
    if (
        "local_only" in metadata
        and (type(metadata["local_only"]) is not bool or metadata["local_only"] is not False)
    ):
        _append_finding(errors, FindingCode.METADATA_MISMATCH)
    if "source" in metadata:
        source = metadata["source"]
        if not isinstance(source, str):
            _append_finding(errors, FindingCode.METADATA_MISMATCH)
        elif source and source not in {"Horizon", "人工补录"}:
            _append_finding(errors, FindingCode.METADATA_MISMATCH)

    published = _parse_date_value(metadata.get("published"))
    if published is None or published != report_date:
        _append_finding(errors, FindingCode.PUBLISHED_DATE_MISMATCH)

    if "tags" in metadata:
        tags = metadata["tags"]
        if not isinstance(tags, (list, tuple)) or not all(isinstance(tag, str) for tag in tags):
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
        elif "AI" not in tags or "日报" not in tags:
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)

    parsed_optional_dates: dict[str, date] = {}
    for field in ("created", "updated", "retrieved", "backfilled"):
        if field not in metadata:
            if field in {"created", "updated", "retrieved"}:
                _append_finding(warnings, FindingCode.OPTIONAL_FIELD_MISSING)
            continue
        parsed = _parse_date_value(metadata[field])
        if parsed is None:
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
        else:
            parsed_optional_dates[field] = parsed
    if (
        "created" in parsed_optional_dates
        and "updated" in parsed_optional_dates
        and parsed_optional_dates["updated"] < parsed_optional_dates["created"]
    ):
        _append_finding(errors, FindingCode.METADATA_MISMATCH)

    source_url = metadata.get("source_url")
    source_url_missing = (
        "source_url" not in metadata
        or source_url is None
        or (isinstance(source_url, str) and not source_url.strip())
    )
    if source_url_missing:
        _append_finding(warnings, FindingCode.MISSING_SOURCE_URL)
    elif not _valid_top_level_url(source_url):
        _append_finding(errors, FindingCode.INVALID_FRONTMATTER)

    for field, allowed in (
        ("relevance", {"high", "medium", "low"}),
        ("freshness", {"current", "dated"}),
        ("review_status", {"reviewed", "crawl_failed", "manually_backfilled"}),
    ):
        if field not in metadata:
            _append_finding(warnings, FindingCode.OPTIONAL_FIELD_MISSING)
        elif not isinstance(metadata[field], str) or metadata[field] not in allowed:
            _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
    if "credibility" not in metadata:
        _append_finding(warnings, FindingCode.OPTIONAL_FIELD_MISSING)
    elif not _safe_scalar_text(metadata["credibility"]):
        _append_finding(errors, FindingCode.INVALID_FRONTMATTER)

    origin_value = metadata.get("report_origin")
    if "report_origin" not in metadata or origin_value == "unknown":
        origin = Origin.UNKNOWN
        _append_finding(warnings, FindingCode.UNKNOWN_ORIGIN)
    elif not isinstance(origin_value, str) or origin_value not in {
        "original",
        "backfill",
        "diagnostic_failure",
    }:
        origin = Origin.UNKNOWN
        _append_finding(errors, FindingCode.INVALID_FRONTMATTER)
    else:
        origin = Origin(origin_value)

    review_status = metadata.get("review_status")
    crawl_failed = review_status == "crawl_failed"
    if crawl_failed:
        _append_finding(errors, FindingCode.CRAWL_FAILED)
        if origin is not Origin.DIAGNOSTIC_FAILURE:
            _append_finding(errors, FindingCode.METADATA_MISMATCH)
    elif origin is Origin.DIAGNOSTIC_FAILURE:
        _append_finding(errors, FindingCode.METADATA_MISMATCH)
    if metadata.get("source") == "人工补录" and origin is Origin.ORIGINAL:
        _append_finding(errors, FindingCode.METADATA_MISMATCH)

    return _MetadataState(origin, tuple(errors), tuple(warnings), crawl_failed)


def _normalize_title(value: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", html.unescape(value))).strip()


def _canonical_candidate_url(raw_url: str) -> str | None:
    if any(
        character.isspace()
        or unicodedata.category(character) in {"Cc", "Cf"}
        or character == "\x7f"
        for character in raw_url
    ):
        return None
    try:
        parsed = urlsplit(raw_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        if not parsed.hostname:
            return None
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    except ValueError:
        return None


def _extract_candidates(
    body: str,
) -> tuple[tuple[_Candidate, ...], list[CheckFinding], list[CheckFinding]]:
    lines = body.split("\n")
    anchors: list[tuple[int, int]] = []
    invalid_anchor_indices: list[int] = []
    errors: list[CheckFinding] = []
    empty: list[CheckFinding] = []
    for index, line in enumerate(lines):
        stripped = line.strip()
        match = _ITEM_ANCHOR.fullmatch(stripped)
        if match:
            anchors.append((index, int(match.group("ordinal"))))
        elif stripped.startswith("<a id=") and "item-" in stripped:
            invalid_anchor_indices.append(index)
            _append_finding(errors, FindingCode.INVALID_ITEM)

    if anchors and [ordinal for _, ordinal in anchors] != list(range(1, len(anchors) + 1)):
        _append_finding(errors, FindingCode.INVALID_ITEM)
    for index in invalid_anchor_indices:
        del index

    anchor_indices = {index for index, _ in anchors}
    for index, line in enumerate(lines):
        if _HEADING_LIKE.match(line.strip()) and index - 1 not in anchor_indices:
            _append_finding(errors, FindingCode.INVALID_ITEM)

    candidates: list[_Candidate] = []
    for anchor_index, ordinal in anchors:
        if ordinal <= 0 or anchor_index + 1 >= len(lines):
            _append_finding(errors, FindingCode.INVALID_ITEM, ordinal if ordinal > 0 else None)
            continue
        heading_match = _ITEM_HEADING.fullmatch(lines[anchor_index + 1].strip())
        if heading_match is None:
            _append_finding(errors, FindingCode.INVALID_ITEM, ordinal)
            continue
        end = len(lines)
        for index in range(anchor_index + 2, len(lines)):
            if lines[index].strip() == "---" or _ITEM_ANCHOR.fullmatch(lines[index].strip()):
                end = index
                break
        section_lines = lines[anchor_index + 2 : end]
        section_body = "\n".join(section_lines).strip()
        if not section_body:
            _append_finding(empty, FindingCode.EMPTY_CANDIDATE_SECTION, ordinal)
            continue
        if any(_HEADING_LIKE.match(line.strip()) for line in section_lines):
            _append_finding(errors, FindingCode.INVALID_ITEM, ordinal)
            continue
        title = _normalize_title(heading_match.group("title"))
        canonical_url = _canonical_candidate_url(heading_match.group("url"))
        if not title or canonical_url is None:
            _append_finding(errors, FindingCode.INVALID_ITEM, ordinal)
            continue
        candidates.append(_Candidate(ordinal, title, canonical_url, section_body))
    if not anchors and not any(_HEADING_LIKE.match(line.strip()) for line in lines):
        _append_finding(empty, FindingCode.EMPTY_CANDIDATE_SECTION)
    return tuple(candidates), errors, empty


def _keyword_hits(text: str, keyword: str) -> int:
    if keyword.isascii() and re.fullmatch(r"[A-Za-z0-9 -]+", keyword):
        return len(re.findall(rf"\b{re.escape(keyword)}\b", text, flags=re.IGNORECASE))
    count = 0
    start = 0
    while True:
        found = text.find(keyword, start)
        if found < 0:
            return count
        count += 1
        start = found + len(keyword)


def _relevance(title: str, body: str) -> tuple[Relevance, int]:
    text = re.sub(
        r"\s+",
        " ",
        unicodedata.normalize("NFKC", html.unescape(f"{title} {body}")),
    ).casefold()
    score = 3 * sum(_keyword_hits(text, keyword.casefold()) for keyword in _HIGH)
    score += 2 * sum(_keyword_hits(text, keyword.casefold()) for keyword in _MEDIUM)
    score += sum(_keyword_hits(text, keyword.casefold()) for keyword in _LOW)
    if score >= 6:
        return Relevance.HIGH, score
    if score >= 3:
        return Relevance.MEDIUM, score
    return Relevance.LOW, score


def _date_matches(text: str) -> list[date]:
    matches: list[tuple[int, date]] = []
    for match in _DATE_ISO.finditer(text):
        try:
            matches.append((match.start(), date.fromisoformat(match.group("value"))))
        except ValueError:
            pass
    for pattern in (_DATE_MONTH_FIRST, _DATE_DAY_FIRST):
        for match in pattern.finditer(text):
            try:
                matches.append(
                    (
                        match.start(),
                        date(
                            int(match.group("year")),
                            _MONTHS[match.group("month").casefold()],
                            int(match.group("day")),
                        ),
                    )
                )
            except (KeyError, ValueError):
                pass
    return [value for _, value in sorted(matches, key=lambda pair: pair[0])]


def _source_tier(url: str) -> SourceType:
    host = (urlsplit(url).hostname or "").casefold().rstrip(".")
    if any(host == domain or host.endswith("." + domain) for domain in PRIMARY_HOSTS):
        return SourceType.PRIMARY
    if any(host == domain or host.endswith("." + domain) for domain in SECONDARY_HOSTS):
        return SourceType.SECONDARY
    return SourceType.UNKNOWN


def _make_items(
    admitted: _AdmittedPath,
    candidates: Sequence[_Candidate],
    origin: Origin,
    errors: list[CheckFinding],
    warnings: list[CheckFinding],
) -> tuple[tuple[DailyReportItem, ...], tuple[Timeliness, ...]]:
    seen_urls: set[str] = set()
    items: list[DailyReportItem] = []
    timeliness_values: list[Timeliness] = []
    has_secondary = False
    scores: list[int] = []
    for candidate in candidates:
        if candidate.canonical_url in seen_urls:
            _append_finding(errors, FindingCode.DUPLICATE_LINK, candidate.ordinal)
        seen_urls.add(candidate.canonical_url)
        source_type = _source_tier(candidate.canonical_url)
        has_secondary = has_secondary or source_type is SourceType.SECONDARY
        relevance, score = _relevance(candidate.title, candidate.body)
        scores.append(score)
        if relevance is Relevance.LOW:
            _append_finding(warnings, FindingCode.LOW_RELEVANCE, candidate.ordinal)
        dates = _date_matches(f"{candidate.title} {candidate.body}")
        candidate_timeliness = Timeliness.UNKNOWN
        if dates:
            delta = (admitted.report_date - dates[0]).days
            if delta < 0:
                _append_finding(errors, FindingCode.PUBLISHED_DATE_MISMATCH, candidate.ordinal)
            elif delta <= 30:
                candidate_timeliness = Timeliness.CURRENT
            else:
                candidate_timeliness = Timeliness.DATED
                if delta <= 90:
                    _append_finding(warnings, FindingCode.STALE_SOURCE_30D, candidate.ordinal)
                else:
                    _append_finding(warnings, FindingCode.STALE_SOURCE_90D, candidate.ordinal)
        timeliness_values.append(candidate_timeliness)
        items.append(
            DailyReportItem(
                item_id=make_daily_item_id(admitted.locator, candidate.ordinal, candidate.title),
                report_locator=admitted.locator,
                report_date=admitted.report_date,
                ordinal=candidate.ordinal,
                title=candidate.title,
                source_urls=(candidate.canonical_url,),
                source_type=source_type,
                relevance=relevance,
                timeliness=candidate_timeliness,
                origin=origin,
            )
        )
    if items and sum(scores) / len(scores) < 4:
        _append_finding(warnings, FindingCode.OVERALL_LOW_RELEVANCE)
    if has_secondary:
        _append_finding(warnings, FindingCode.SECONDARY_SOURCE)
    return tuple(items), tuple(timeliness_values)


def _parse_current(
    admitted: _AdmittedPath,
    raw: bytes,
) -> DailyReportQualityResult:
    report_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        document = _parse_document(raw, admitted.report_date)
    except _DuplicateFrontmatter:
        return DailyReportQualityResult(
            report_locator=admitted.locator,
            report_sha256=report_sha256,
            report_date=admitted.report_date,
            report_origin=Origin.UNKNOWN,
            observed_item_count=0,
            items=(),
            errors=_sort_findings((_finding(FindingCode.FRONTMATTER_DUPLICATE_KEY),)),
            warnings=(),
        )
    except _FrontmatterMissing:
        return DailyReportQualityResult(
            report_locator=admitted.locator,
            report_sha256=report_sha256,
            report_date=admitted.report_date,
            report_origin=Origin.UNKNOWN,
            observed_item_count=0,
            items=(),
            errors=_sort_findings((_finding(FindingCode.FRONTMATTER_MISSING),)),
            warnings=(),
        )
    except _InvalidFrontmatter:
        return DailyReportQualityResult(
            report_locator=admitted.locator,
            report_sha256=report_sha256,
            report_date=admitted.report_date,
            report_origin=Origin.UNKNOWN,
            observed_item_count=0,
            items=(),
            errors=_sort_findings((_finding(FindingCode.INVALID_FRONTMATTER),)),
            warnings=(),
        )
    if document is None:
        return DailyReportQualityResult(
            report_locator=admitted.locator,
            report_sha256=report_sha256,
            report_date=admitted.report_date,
            report_origin=Origin.UNKNOWN,
            observed_item_count=0,
            items=(),
            errors=_sort_findings((_finding(FindingCode.NON_UTF8),)),
            warnings=(),
        )

    state = _validate_metadata(document.metadata, admitted.report_date)
    if state.errors and set(document.metadata).isdisjoint(ALLOWED_FIELDS):
        return DailyReportQualityResult(
            report_locator=admitted.locator,
            report_sha256=report_sha256,
            report_date=admitted.report_date,
            report_origin=state.origin,
            observed_item_count=0,
            items=(),
            errors=_sort_findings(state.errors),
            warnings=_sort_findings(state.warnings),
        )
    errors = list(state.errors)
    warnings = list(state.warnings)
    h1_dates: list[date] = []
    for line in document.body.split("\n"):
        if not line.startswith("# "):
            continue
        match = _DATE_ISO.search(line.rstrip())
        if match is None:
            continue
        parsed_date = _parse_date_value(match.group("value"))
        if parsed_date is not None:
            h1_dates.append(parsed_date)
    if h1_dates and h1_dates[-1] != admitted.report_date:
        _append_finding(errors, FindingCode.PUBLISHED_DATE_MISMATCH)

    if state.crawl_failed:
        items: tuple[DailyReportItem, ...] = ()
    else:
        candidates, candidate_errors, empty_errors = _extract_candidates(document.body)
        errors.extend(candidate_errors)
        errors.extend(empty_errors)
        items, _ = _make_items(admitted, candidates, state.origin, errors, warnings)

    return DailyReportQualityResult(
        report_locator=admitted.locator,
        report_sha256=report_sha256,
        report_date=admitted.report_date,
        report_origin=state.origin,
        observed_item_count=len(items),
        items=items,
        errors=_sort_findings(errors),
        warnings=_sort_findings(warnings),
    )


def _previous_titles(
    vault_root: Path,
    current_date: date,
    previous_reports: Sequence[Path],
) -> tuple[str, ...]:
    admitted_paths: dict[str, _AdmittedPath] = {}
    for previous in previous_reports:
        admitted = _admit_path(vault_root, previous)
        admitted_paths[str(admitted.resolved).casefold()] = admitted
    titles: list[str] = []
    for admitted in sorted(admitted_paths.values(), key=lambda path: path.locator):
        raw = _read_bytes(admitted)
        try:
            document = _parse_document(raw, admitted.report_date)
        except (_DuplicateFrontmatter, _FrontmatterMissing, _InvalidFrontmatter):
            raise DailyReportQualityError("daily_report_input_invalid") from None
        if document is None:
            raise DailyReportQualityError("daily_report_input_invalid")
        state = _validate_metadata(document.metadata, admitted.report_date)
        if state.errors:
            raise DailyReportQualityError("daily_report_input_invalid")
        if 1 <= (current_date - admitted.report_date).days <= 7:
            candidates, candidate_errors, _ = _extract_candidates(document.body)
            if candidate_errors:
                raise DailyReportQualityError("daily_report_input_invalid")
            titles.extend(candidate.title for candidate in candidates)
    return tuple(titles)


def check_daily_report(
    vault_root: Path,
    report_path: Path,
    *,
    previous_reports: Sequence[Path] = (),
) -> DailyReportQualityResult:
    """Check one admitted daily report without writing or network access."""
    admitted = _admit_path(vault_root, report_path)
    raw = _read_bytes(admitted)
    result = _parse_current(admitted, raw)
    previous_titles = _previous_titles(admitted.root, admitted.report_date, previous_reports)
    if result.items and previous_titles:
        warnings = list(result.warnings)
        previous_normalized = tuple(_normalize_title(title).casefold() for title in previous_titles)
        for item in result.items:
            current_title = _normalize_title(item.title).casefold()
            if any(
                SequenceMatcher(None, current_title, previous).ratio() >= 0.80
                for previous in previous_normalized
            ):
                _append_finding(warnings, FindingCode.DUPLICATE_TITLE, item.ordinal)
        result = DailyReportQualityResult(
            **result.model_dump(exclude={"warnings"}),
            warnings=_sort_findings(warnings),
        )
    return result


def render_daily_report_json(result: DailyReportQualityResult) -> str:
    """Render exactly one safe deterministic JSON object."""
    return render_safe_json(result)


def render_daily_report_text(result: DailyReportQualityResult) -> str:
    """Render a deterministic bodyless human-readable summary."""
    render_safe_json(result)
    errors = sorted(
        result.errors,
        key=lambda finding: (
            finding.code.value,
            finding.item_ordinal is not None,
            finding.item_ordinal if finding.item_ordinal is not None else -1,
        ),
    )
    warnings = sorted(
        result.warnings,
        key=lambda finding: (
            finding.code.value,
            finding.item_ordinal is not None,
            finding.item_ordinal if finding.item_ordinal is not None else -1,
        ),
    )
    error_text = ", ".join(finding.code.value for finding in errors) or "none"
    warning_text = ", ".join(finding.code.value for finding in warnings) or "none"
    state = "PASS" if result.passed else "FAIL"
    return "\n".join(
        (
            f"Daily report quality: {state}",
            f"Report date: {result.report_date.isoformat()}",
            f"Observed items: {result.observed_item_count}",
            f"Errors: {error_text}",
            f"Warnings: {warning_text}",
            f"Exit code: {result.exit_code}",
        )
    )
