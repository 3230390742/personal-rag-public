"""Closed, serializable contracts for the daily-report audit pipeline."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import date
from enum import StrEnum
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class _ClosedModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )


class SourceType(StrEnum):
    PRIMARY = "primary"
    SECONDARY = "secondary"
    UNKNOWN = "unknown"


class Relevance(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class Timeliness(StrEnum):
    CURRENT = "current"
    DATED = "dated"
    UNKNOWN = "unknown"


class Origin(StrEnum):
    ORIGINAL = "original"
    BACKFILL = "backfill"
    DIAGNOSTIC_FAILURE = "diagnostic_failure"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class FindingCode(StrEnum):
    INVALID_ITEM = "invalid_item"
    INVALID_LOCATOR = "invalid_locator"
    MISSING_SOURCE = "missing_source"
    METADATA_MISMATCH = "metadata_mismatch"
    INDEX_MISMATCH = "index_mismatch"
    DUPLICATE_LINK = "duplicate_link"
    UNLINKED_CANDIDATE = "unlinked_candidate"
    QUALITY_FAILURE = "quality_failure"
    NON_UTF8 = "non_utf8"
    FRONTMATTER_MISSING = "frontmatter_missing"
    FRONTMATTER_DUPLICATE_KEY = "frontmatter_duplicate_key"
    PUBLISHED_DATE_MISMATCH = "published_date_mismatch"
    REQUIRED_FIELD_MISSING = "required_field_missing"
    INVALID_FRONTMATTER = "invalid_frontmatter"
    CRAWL_FAILED = "crawl_failed"
    EMPTY_CANDIDATE_SECTION = "empty_candidate_section"
    UNSAFE_OUTPUT = "unsafe_output"
    OPTIONAL_FIELD_MISSING = "optional_field_missing"
    LOW_RELEVANCE = "low_relevance"
    OVERALL_LOW_RELEVANCE = "overall_low_relevance"
    SECONDARY_SOURCE = "secondary_source"
    MISSING_SOURCE_URL = "missing_source_url"
    STALE_SOURCE_30D = "stale_source_30d"
    STALE_SOURCE_90D = "stale_source_90d"
    DUPLICATE_TITLE = "duplicate_title"
    UNKNOWN_ORIGIN = "unknown_origin"


class QualityState(StrEnum):
    PASSED = "passed"
    WARNING = "warning"
    ERROR = "error"
    UNKNOWN = "unknown"


class Evidence(StrEnum):
    EXPLICIT_FRONTMATTER = "explicit_frontmatter"
    EXPLICIT_TOPIC_INHERITANCE = "explicit_topic_inheritance"


# Explicit aliases keep the public vocabulary usable by downstream slices.
ReportOrigin = Origin

FINDING_MESSAGES = MappingProxyType(
    {
        FindingCode.INVALID_ITEM: "日报条目无效",
        FindingCode.INVALID_LOCATOR: "日报 locator 无效",
        FindingCode.MISSING_SOURCE: "日报来源缺失",
        FindingCode.METADATA_MISMATCH: "日报元数据不一致",
        FindingCode.INDEX_MISMATCH: "日报索引不一致",
        FindingCode.DUPLICATE_LINK: "日报链接重复",
        FindingCode.UNLINKED_CANDIDATE: "日报候选未关联",
        FindingCode.QUALITY_FAILURE: "日报质量检查失败",
        FindingCode.NON_UTF8: "来源编码不是 UTF-8",
        FindingCode.FRONTMATTER_MISSING: "frontmatter 缺失",
        FindingCode.FRONTMATTER_DUPLICATE_KEY: "frontmatter 键重复",
        FindingCode.PUBLISHED_DATE_MISMATCH: "发布日期不匹配",
        FindingCode.REQUIRED_FIELD_MISSING: "必填字段缺失",
        FindingCode.INVALID_FRONTMATTER: "frontmatter 无效",
        FindingCode.CRAWL_FAILED: "来源抓取失败",
        FindingCode.EMPTY_CANDIDATE_SECTION: "候选区为空",
        FindingCode.UNSAFE_OUTPUT: "输出不安全",
        FindingCode.OPTIONAL_FIELD_MISSING: "可选字段缺失",
        FindingCode.LOW_RELEVANCE: "相关性较低",
        FindingCode.OVERALL_LOW_RELEVANCE: "总体相关性较低",
        FindingCode.SECONDARY_SOURCE: "来源为二手",
        FindingCode.MISSING_SOURCE_URL: "来源 URL 缺失",
        FindingCode.STALE_SOURCE_30D: "来源超过 30 天",
        FindingCode.STALE_SOURCE_90D: "来源超过 90 天",
        FindingCode.DUPLICATE_TITLE: "标题重复",
        FindingCode.UNKNOWN_ORIGIN: "来源起源未知",
    }
)

FINDING_SEVERITIES = MappingProxyType(
    {
        FindingCode.INVALID_ITEM: Severity.ERROR,
        FindingCode.INVALID_LOCATOR: Severity.ERROR,
        FindingCode.MISSING_SOURCE: Severity.ERROR,
        FindingCode.METADATA_MISMATCH: Severity.ERROR,
        FindingCode.INDEX_MISMATCH: Severity.ERROR,
        FindingCode.DUPLICATE_LINK: Severity.ERROR,
        FindingCode.UNLINKED_CANDIDATE: Severity.WARNING,
        FindingCode.QUALITY_FAILURE: Severity.ERROR,
        FindingCode.NON_UTF8: Severity.ERROR,
        FindingCode.FRONTMATTER_MISSING: Severity.ERROR,
        FindingCode.FRONTMATTER_DUPLICATE_KEY: Severity.ERROR,
        FindingCode.PUBLISHED_DATE_MISMATCH: Severity.ERROR,
        FindingCode.REQUIRED_FIELD_MISSING: Severity.ERROR,
        FindingCode.INVALID_FRONTMATTER: Severity.ERROR,
        FindingCode.CRAWL_FAILED: Severity.ERROR,
        FindingCode.EMPTY_CANDIDATE_SECTION: Severity.ERROR,
        FindingCode.UNSAFE_OUTPUT: Severity.ERROR,
        FindingCode.OPTIONAL_FIELD_MISSING: Severity.WARNING,
        FindingCode.LOW_RELEVANCE: Severity.WARNING,
        FindingCode.OVERALL_LOW_RELEVANCE: Severity.WARNING,
        FindingCode.SECONDARY_SOURCE: Severity.WARNING,
        FindingCode.MISSING_SOURCE_URL: Severity.WARNING,
        FindingCode.STALE_SOURCE_30D: Severity.WARNING,
        FindingCode.STALE_SOURCE_90D: Severity.WARNING,
        FindingCode.DUPLICATE_TITLE: Severity.WARNING,
        FindingCode.UNKNOWN_ORIGIN: Severity.WARNING,
    }
)

_SAFE_JSON_ERROR = "safe JSON output rejected"
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(?:api[ _-]?key|token|password|authorization|secret)\s*[:=]\s*\S+"
)
_BEARER_VALUE = re.compile(r"(?i)\bbearer\s+\S+")
_SECRET_KEY = re.compile(r"(?i)\bsk-[a-z0-9_-]{16,}")
_DRIVE_PATH = re.compile(r"(?i)(?<![a-z0-9])[a-z]:[\\/]")
_UNC_PATH = re.compile(r"(?<!\S)\\\\[^\\\s]+[\\/][^\\\s]+")
_POSIX_PATH = re.compile(
    r"(?<!\S)/(?!/)[^\s]*|(?<!\S)\\(?!\\)[^\s]*",
    re.IGNORECASE,
)
_TRACEBACK = re.compile(r"(?i)\btraceback\b")
_EXCEPTION_REPR = re.compile(r"\b[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)\s*\(")
_LINE_SEPARATORS = frozenset(("\u0085", "\u2028", "\u2029"))
_WINDOWS_DEVICE_NAME = re.compile(
    r"(?i)^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9]|lpt[1-9])(?:\..*)?$"
)

_ITEM_ID = re.compile(r"^dr1-[0-9a-f]{64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REPORT_LOCATOR = re.compile(
    r"^05_Review/每日简报/(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) AI 日报\.md$"
)
_REPORT_PREFIXES = (
    "04_Outputs/报告/草稿/",
    "04_Outputs/报告/已完成/",
)
_TOPIC_PREFIX = "03_Topics/AI/"


def _is_control(character: str) -> bool:
    return (
        character != "\t"
        and unicodedata.category(character) in {"Cc", "Cf"}
    ) or character == "\x7f"


def _contains_output_risk(value: str) -> bool:
    return any(
        pattern.search(value) is not None
        for pattern in (
            _SENSITIVE_ASSIGNMENT,
            _BEARER_VALUE,
            _SECRET_KEY,
            _DRIVE_PATH,
            _UNC_PATH,
            _POSIX_PATH,
            _TRACEBACK,
            _EXCEPTION_REPR,
        )
    )


def _safe_text(value: str, field_name: str) -> str:
    del field_name
    if (
        not value
        or not value.strip()
        or "\t" in value
        or any(character in _LINE_SEPARATORS for character in value)
        or any(_is_control(character) for character in value)
        or "\n" in value
        or "\r" in value
        or _contains_output_risk(value)
    ):
        raise ValueError("safe text rejected")
    return value


def _validate_vault_locator(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("locator must be a non-empty relative POSIX path")
    if unicodedata.normalize("NFC", value) != value:
        raise ValueError("locator must use NFC normalization")
    if (
        value != value.strip()
        or "\t" in value
        or any(_is_control(character) for character in value)
    ):
        raise ValueError("locator contains unsafe whitespace or control characters")
    if "\\" in value or "://" in value or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        raise ValueError("locator must be a POSIX path, not a URL or Windows path")
    if value.startswith("/") or value.endswith("/") or value.startswith("//"):
        raise ValueError("locator must be relative and slash-normalized")
    if ":" in value.split("/", 1)[0]:
        raise ValueError("locator must not contain a drive prefix")
    if "%" in value or "#" in value or "?" in value:
        raise ValueError("locator contains ambiguous encoded or URL syntax")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("locator contains an unsafe path segment")
    for part in parts:
        if ":" in part or part != part.rstrip() or part.endswith("."):
            raise ValueError("locator contains Windows-ambiguous segment syntax")
        if _WINDOWS_DEVICE_NAME.fullmatch(part):
            raise ValueError("locator contains a reserved Windows device name")
    if PurePosixPath(value).is_absolute():
        raise ValueError("locator must be relative")
    if any(part.casefold() == "personal_memory" for part in parts):
        raise ValueError("personal_memory route is forbidden")
    return value


def _daily_report_date(locator: str) -> date:
    _validate_vault_locator(locator)
    match = _REPORT_LOCATOR.fullmatch(locator)
    if match is None:
        raise ValueError("locator is not a daily report path")
    try:
        return date.fromisoformat(match.group("date"))
    except ValueError as error:
        raise ValueError("daily report locator contains an invalid date") from error


def _daily_report_locator(locator: str) -> str:
    _daily_report_date(locator)
    return locator


def _validate_item_id(value: str) -> str:
    if _ITEM_ID.fullmatch(value) is None:
        raise ValueError("item_id must be dr1- followed by 64 lowercase hex characters")
    return value


def _validate_sha256(value: str) -> str:
    if _SHA256.fullmatch(value) is None:
        raise ValueError("value must be a lowercase SHA-256 digest")
    return value


def _normalize_title(title: str) -> str:
    normalized = unicodedata.normalize("NFKC", title).strip()
    return re.sub(r"\s+", " ", normalized)


def make_daily_item_id(report_locator: str, ordinal: int, title: str) -> str:
    """Return the stable identity for one daily-report item."""
    _daily_report_locator(report_locator)
    if type(ordinal) is not int or ordinal <= 0:
        raise ValueError("ordinal must be a positive integer")
    if not isinstance(title, str):
        raise TypeError("title must be text")
    normalized_title = _normalize_title(title)
    if not normalized_title:
        raise ValueError("title must contain non-whitespace text")
    payload = f"{report_locator}\n{ordinal}\n{normalized_title}".encode()
    return f"dr1-{hashlib.sha256(payload).hexdigest()}"


def _validate_urls(value: tuple[str, ...]) -> tuple[str, ...]:
    for url in value:
        if (
            not url
            or "?" in url
            or "#" in url
            or any(_is_control(character) or character.isspace() for character in url)
        ):
            raise ValueError("source_urls must contain safe URLs")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("source_urls must contain absolute HTTP(S) URLs")
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("source URL rejected")
    return value


class DailyReportItem(_ClosedModel):
    item_id: str
    report_locator: str
    report_date: date
    ordinal: int = Field(gt=0)
    title: str
    source_urls: tuple[str, ...]
    source_type: SourceType
    relevance: Relevance
    timeliness: Timeliness
    origin: Origin

    _item_id = field_validator("item_id")(_validate_item_id)
    _report_locator = field_validator("report_locator")(_daily_report_locator)

    @field_validator("source_type", "relevance", "timeliness", "origin", mode="before")
    @classmethod
    def _coerce_known_enums(cls, value: object, info: object) -> object:
        enum_types = {
            "source_type": SourceType,
            "relevance": Relevance,
            "timeliness": Timeliness,
            "origin": Origin,
        }
        enum_type = enum_types[info.field_name]  # type: ignore[attr-defined]
        if isinstance(value, enum_type):
            return value
        try:
            return enum_type(value)
        except (TypeError, ValueError) as error:
            raise ValueError(f"{info.field_name} is not a closed enum value") from error

    @field_validator("title")
    @classmethod
    def _safe_title(cls, value: str) -> str:
        return _safe_text(value, "title")

    @field_validator("source_urls")
    @classmethod
    def _safe_source_urls(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _validate_urls(value)

    @model_validator(mode="after")
    def _identity_and_date_are_consistent(self) -> DailyReportItem:
        if self.report_date != _daily_report_date(self.report_locator):
            raise ValueError("report_date must match report_locator")
        if self.item_id != make_daily_item_id(self.report_locator, self.ordinal, self.title):
            raise ValueError("item_id does not match report locator, ordinal, and title")
        return self


class CheckFinding(_ClosedModel):
    code: FindingCode
    severity: Severity
    item_ordinal: int | None = Field(gt=0)
    message: str

    @field_validator("code", "severity", mode="before")
    @classmethod
    def _coerce_known_enums(cls, value: object, info: object) -> object:
        enum_type = {"code": FindingCode, "severity": Severity}[info.field_name]  # type: ignore[attr-defined]
        if isinstance(value, enum_type):
            return value
        try:
            return enum_type(value)
        except (TypeError, ValueError) as error:
            raise ValueError(f"{info.field_name} is not a closed enum value") from error

    @field_validator("message")
    @classmethod
    def _safe_message(cls, value: str) -> str:
        return _safe_text(value, "message")

    @model_validator(mode="after")
    def _message_matches_code(self) -> CheckFinding:
        if self.message != FINDING_MESSAGES[self.code]:
            raise ValueError("finding message does not match code")
        if self.severity is not FINDING_SEVERITIES[self.code]:
            raise ValueError("finding severity does not match code")
        return self


class DailyReportQualityResult(_ClosedModel):
    schema_version: Literal[1] = 1
    report_locator: str
    report_sha256: str
    report_date: date
    report_origin: Origin
    observed_item_count: int = Field(ge=0)
    items: tuple[DailyReportItem, ...]
    errors: tuple[CheckFinding, ...]
    warnings: tuple[CheckFinding, ...]
    passed: bool | None = None
    exit_code: int | None = None

    _report_locator = field_validator("report_locator")(_daily_report_locator)
    _report_sha256 = field_validator("report_sha256")(_validate_sha256)

    @field_validator("report_origin", mode="before")
    @classmethod
    def _coerce_origin(cls, value: object) -> object:
        if isinstance(value, Origin):
            return value
        try:
            return Origin(value)
        except (TypeError, ValueError) as error:
            raise ValueError("report_origin is not a closed enum value") from error

    @model_validator(mode="after")
    def _closed_state_is_derived(self) -> DailyReportQualityResult:
        expected_date = _daily_report_date(self.report_locator)
        if self.report_date != expected_date:
            raise ValueError("report_date must match report_locator")
        if self.observed_item_count != len(self.items):
            raise ValueError("observed_item_count must equal the item sequence length")
        if any(item.report_locator != self.report_locator for item in self.items):
            raise ValueError("all items must belong to report_locator")
        if any(finding.severity is not Severity.ERROR for finding in self.errors):
            raise ValueError("errors may contain only error findings")
        if any(finding.severity is not Severity.WARNING for finding in self.warnings):
            raise ValueError("warnings may contain only warning findings")

        passed = not self.errors
        exit_code = 0 if passed else 1
        if self.passed is not None and self.passed is not passed:
            raise ValueError("passed is derived from errors")
        if self.exit_code is not None and self.exit_code != exit_code:
            raise ValueError("exit_code is derived from errors")
        object.__setattr__(self, "passed", passed)
        object.__setattr__(self, "exit_code", exit_code)
        return self


class OriginCounts(_ClosedModel):
    original: int = Field(ge=0)
    backfill: int = Field(ge=0)
    diagnostic_failure: int = Field(ge=0)
    unknown: int = Field(ge=0)

    def total(self) -> int:
        return self.original + self.backfill + self.diagnostic_failure + self.unknown


class DailyIndexSnapshot(_ClosedModel):
    schema_version: Literal[1] = 1
    matched_file_count: int = Field(ge=0)
    valid_report_count: int = Field(ge=0)
    indexed_report_count: int = Field(ge=0)
    unindexed_report_count: int = Field(ge=0)
    missing_dates: tuple[date, ...]
    orphan_index_rows: int = Field(ge=0)
    observed_candidate_count: int = Field(ge=0)
    indexed_candidate_count: int = Field(ge=0)
    origin_counts: OriginCounts
    metadata_consistent: bool
    review_notes_preserved: bool
    write_performed: bool

    @model_validator(mode="after")
    def _counts_are_closed(self) -> DailyIndexSnapshot:
        if any(
            earlier >= later
            for earlier, later in zip(
                self.missing_dates,
                self.missing_dates[1:],
                strict=False,
            )
        ):
            raise ValueError("missing_dates must be strictly ascending and unique")
        if self.valid_report_count > self.matched_file_count:
            raise ValueError("valid_report_count cannot exceed matched_file_count")
        if self.unindexed_report_count > self.matched_file_count:
            raise ValueError("unindexed_report_count cannot exceed matched_file_count")
        if self.orphan_index_rows > self.indexed_report_count:
            raise ValueError("orphan_index_rows cannot exceed indexed_report_count")
        if self.matched_file_count != (
            self.indexed_report_count
            + self.unindexed_report_count
            - self.orphan_index_rows
        ):
            raise ValueError("report index counts do not close")
        if self.origin_counts.total() != self.matched_file_count:
            raise ValueError("origin counts do not close over matched files")
        return self


def _unique_item_ids(value: tuple[str, ...]) -> tuple[str, ...]:
    for item_id in value:
        _validate_item_id(item_id)
    if len(value) != len(set(value)):
        raise ValueError("daily_report_items must contain unique item IDs")
    return value


def _validate_prefixed_locator(value: str, prefix: str, label: str) -> str:
    _validate_vault_locator(value)
    if not value.startswith(prefix):
        raise ValueError(f"{label} must be under {prefix}")
    return value


class ItemLink(_ClosedModel):
    item_id: str
    report_locator: str
    ordinal: int = Field(gt=0)
    title: str
    origin: Origin
    quality_state: QualityState

    _item_id = field_validator("item_id")(_validate_item_id)
    _report_locator = field_validator("report_locator")(_daily_report_locator)

    @field_validator("origin", "quality_state", mode="before")
    @classmethod
    def _coerce_known_enums(cls, value: object, info: object) -> object:
        enum_type = {"origin": Origin, "quality_state": QualityState}[info.field_name]  # type: ignore[attr-defined]
        if isinstance(value, enum_type):
            return value
        try:
            return enum_type(value)
        except (TypeError, ValueError) as error:
            raise ValueError(f"{info.field_name} is not a closed enum value") from error

    @field_validator("title")
    @classmethod
    def _safe_title(cls, value: str) -> str:
        return _safe_text(value, "title")

    @model_validator(mode="after")
    def _identity_is_consistent(self) -> ItemLink:
        if self.item_id != make_daily_item_id(self.report_locator, self.ordinal, self.title):
            raise ValueError("item link identity does not match its fields")
        return self


class TopicLink(_ClosedModel):
    topic_locator: str
    daily_report_items: tuple[str, ...]
    evidence: Literal[Evidence.EXPLICIT_FRONTMATTER]

    _topic_locator = field_validator("topic_locator")(
        lambda value: _validate_prefixed_locator(value, _TOPIC_PREFIX, "topic_locator")
    )
    _daily_report_items = field_validator("daily_report_items")(_unique_item_ids)

    @field_validator("evidence", mode="before")
    @classmethod
    def _coerce_evidence(cls, value: object) -> object:
        if isinstance(value, Evidence):
            return value
        try:
            return Evidence(value)
        except (TypeError, ValueError) as error:
            raise ValueError("evidence is not a closed enum value") from error


class ReportLink(_ClosedModel):
    report_locator: str
    topic_locator: str | None
    daily_report_items: tuple[str, ...]
    evidence: Literal[
        Evidence.EXPLICIT_FRONTMATTER,
        Evidence.EXPLICIT_TOPIC_INHERITANCE,
    ]

    @field_validator("report_locator")
    @classmethod
    def _report_route(cls, value: str) -> str:
        _validate_vault_locator(value)
        if not value.startswith(_REPORT_PREFIXES):
            raise ValueError("report_locator must be under a report output route")
        return value

    @field_validator("topic_locator")
    @classmethod
    def _topic_route(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_prefixed_locator(value, _TOPIC_PREFIX, "topic_locator")

    _daily_report_items = field_validator("daily_report_items")(_unique_item_ids)

    @field_validator("evidence", mode="before")
    @classmethod
    def _coerce_evidence(cls, value: object) -> object:
        if isinstance(value, Evidence):
            return value
        try:
            return Evidence(value)
        except (TypeError, ValueError) as error:
            raise ValueError("evidence is not a closed enum value") from error


class ImpactTrace(_ClosedModel):
    schema_version: Literal[1] = 1
    range_start: date
    range_end: date
    source_index_sha256: str
    report_count: int = Field(ge=0)
    candidate_count: int = Field(ge=0)
    topic_count: int = Field(ge=0)
    linked_candidate_count: int = Field(ge=0)
    unlinked_candidate_count: int = Field(ge=0)
    item_links: tuple[ItemLink, ...]
    topic_links: tuple[TopicLink, ...]
    report_links: tuple[ReportLink, ...]

    _source_index_sha256 = field_validator("source_index_sha256")(_validate_sha256)

    @model_validator(mode="after")
    def _trace_is_closed(self) -> ImpactTrace:
        if self.range_start > self.range_end:
            raise ValueError("trace range is reversed")
        if self.linked_candidate_count + self.unlinked_candidate_count != self.candidate_count:
            raise ValueError("candidate link counts do not close")

        item_ids = [link.item_id for link in self.item_links]
        if len(item_ids) != len(set(item_ids)):
            raise ValueError("item_links must contain unique item IDs")
        for links in (self.topic_links, self.report_links):
            identities = [
                (
                    getattr(link, "topic_locator", None),
                    getattr(link, "report_locator", None),
                    link.daily_report_items,
                )
                for link in links
            ]
            if len(identities) != len(set(identities)):
                raise ValueError("trace links must be unique")
        return self


def render_safe_json(model: _ClosedModel) -> str:
    """Render only a validated contract model as deterministic UTF-8 JSON."""
    if not isinstance(model, _ClosedModel):
        raise TypeError("render_safe_json accepts only closed contract models")
    try:
        payload = model.model_dump()
        validated = model.__class__.model_validate(payload)
        json_payload = validated.model_dump(mode="json")
        _assert_safe_output(json_payload)
        return json.dumps(
            json_payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except ValueError:
        raise ValueError(_SAFE_JSON_ERROR) from None
    except Exception:
        raise ValueError(_SAFE_JSON_ERROR) from None


def _assert_safe_output(value: object, field_name: str | None = None) -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            _assert_safe_output(key, "key")
            _assert_safe_output(nested, str(key))
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            _assert_safe_output(nested, field_name)
        return
    if not isinstance(value, str):
        return
    if (
        "\t" in value
        or any(character in _LINE_SEPARATORS for character in value)
        or _contains_output_risk(value)
        or any(_is_control(character) for character in value)
    ):
        raise ValueError(_SAFE_JSON_ERROR)
    if field_name == "source_urls":
        try:
            _validate_urls((value,))
        except ValueError:
            raise ValueError(_SAFE_JSON_ERROR) from None
