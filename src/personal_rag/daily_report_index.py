"""Read-only daily-report scanning and deterministic index updates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unicodedata
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Literal

from pydantic import ValidationError, computed_field, field_validator

from personal_rag.daily_report_models import (
    FINDING_MESSAGES,
    FINDING_SEVERITIES,
    CheckFinding,
    DailyIndexSnapshot,
    DailyReportItem,
    DailyReportQualityResult,
    FindingCode,
    Origin,
    OriginCounts,
    Relevance,
    Severity,
    SourceType,
    Timeliness,
    make_daily_item_id,
    render_safe_json,
)
from personal_rag.daily_report_quality import check_daily_report
from personal_rag.source_policy import UnsafeFrontmatter, load_bounded_frontmatter

_REPORT_NAME = re.compile(r"^(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) AI 日报\.md$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_INDEX_NAME = "AI 日报索引.md"
_ROUTE_PARTS = ("05_Review", "每日简报")
_FIXED_MESSAGES = {
    "daily_index_input_invalid": "daily index input invalid",
    "daily_index_read_failed": "daily index read failed",
    "daily_index_concurrent_change": "daily index concurrent change",
    "daily_index_apply_failed": "daily index apply failed",
    "daily_index_cleanup_failed": "daily index cleanup failed",
}


class DailyIndexError(RuntimeError):
    """A fixed, safe operational error for the index boundary."""

    code: Literal[
        "daily_index_input_invalid",
        "daily_index_read_failed",
        "daily_index_concurrent_change",
        "daily_index_apply_failed",
        "daily_index_cleanup_failed",
    ]
    _CODES = frozenset(_FIXED_MESSAGES)

    def __init__(self, code: str) -> None:
        if code not in self._CODES:
            raise ValueError("unknown daily index error code")
        self.code = code
        super().__init__(_FIXED_MESSAGES[code])


@dataclass(frozen=True, slots=True)
class DailyReportDocument:
    report_locator: str
    report_date: date
    quality_result: DailyReportQualityResult
    generation_status: Literal["Horizon", "人工补录", "抓取失败", "unknown"]
    indexable: bool


class DailyIndexUpdate(DailyIndexSnapshot):
    """Task 1 snapshot extended with safe operation metadata."""

    operation: Literal["dry_run", "apply"]
    apply_status: Literal["not_attempted", "applied", "refused"]
    original_index_sha256: str
    proposed_index_sha256: str
    scan_binding_sha256: str
    review_binding_sha256: str
    errors: tuple[CheckFinding, ...] = ()
    warnings: tuple[CheckFinding, ...] = ()
    repaired_metadata_mismatch: bool = False

    @field_validator(
        "original_index_sha256",
        "proposed_index_sha256",
        "scan_binding_sha256",
        "review_binding_sha256",
    )
    @classmethod
    def _sha_is_lowercase_hex(cls, value: str) -> str:
        if _SHA256.fullmatch(value) is None:
            raise ValueError("value must be a lowercase SHA-256 digest")
        return value

    @field_validator("errors")
    @classmethod
    def _errors_are_errors(cls, value: tuple[CheckFinding, ...]) -> tuple[CheckFinding, ...]:
        if any(finding.severity is not Severity.ERROR for finding in value):
            raise ValueError("errors may contain only error findings")
        return value

    @field_validator("warnings")
    @classmethod
    def _warnings_are_warnings(cls, value: tuple[CheckFinding, ...]) -> tuple[CheckFinding, ...]:
        if any(finding.severity is not Severity.WARNING for finding in value):
            raise ValueError("warnings may contain only warning findings")
        return value

    @computed_field
    @property
    def exit_code(self) -> Literal[0, 1]:
        return 0 if not self.errors else 1

    @classmethod
    def model_validate(cls, obj: object, *args: object, **kwargs: object) -> DailyIndexUpdate:
        if isinstance(obj, dict) and "exit_code" in obj:
            expected = 0 if not obj.get("errors") else 1
            if obj["exit_code"] != expected:
                raise ValueError("exit_code is derived from errors")
            obj = dict(obj)
            obj.pop("exit_code", None)
        return super().model_validate(obj, *args, **kwargs)  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class _IndexRow:
    report_date: date
    candidate_count: int
    generation_status: str
    review_cell: str
    line_index: int


@dataclass(frozen=True, slots=True)
class _ParsedIndex:
    original_bytes: bytes
    text: str
    rows: tuple[_IndexRow, ...]
    statistics: tuple[int, int]
    separator_line_index: int
    row_line_indexes: tuple[int, ...]
    stats_line_indexes: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _IndexPlan:
    parsed: _ParsedIndex
    documents: tuple[DailyReportDocument, ...]
    proposed_bytes: bytes
    snapshot: DailyIndexSnapshot
    errors: tuple[CheckFinding, ...]
    warnings: tuple[CheckFinding, ...]
    scan_binding_sha256: str
    review_binding_sha256: str


def _fixed_error(code: str) -> DailyIndexError:
    return DailyIndexError(code)


def _contains_personal_memory(path: Path) -> bool:
    return any(part.casefold() == "personal_memory" for part in path.parts)


def _is_reparse(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return True
    return path.is_symlink() or bool(attributes & 0x400)


def _check_ancestors(root: Path, candidate: Path) -> None:
    current = candidate
    while True:
        if _is_reparse(current):
            raise _fixed_error("daily_index_input_invalid")
        if current == root:
            return
        parent = current.parent
        if parent == current:
            raise _fixed_error("daily_index_input_invalid")
        current = parent


def _admit_root(vault_root: Path) -> tuple[Path, Path]:
    try:
        root = Path(vault_root).absolute()
    except (TypeError, ValueError, OSError):
        raise _fixed_error("daily_index_input_invalid") from None
    if _contains_personal_memory(root):
        raise _fixed_error("daily_index_input_invalid")
    try:
        resolved = root.resolve(strict=True)
    except (OSError, RuntimeError):
        raise _fixed_error("daily_index_input_invalid") from None
    if not resolved.is_dir():
        raise _fixed_error("daily_index_input_invalid")
    _check_ancestors(root, root)
    return root, resolved


def _admit_candidate(root: Path, resolved_root: Path, candidate: Path) -> tuple[Path, str]:
    try:
        lexical = candidate.absolute()
        lexical.relative_to(root)
        resolved = lexical.resolve(strict=True)
        resolved.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        raise _fixed_error("daily_index_input_invalid") from None
    if _contains_personal_memory(lexical) or _contains_personal_memory(resolved):
        raise _fixed_error("daily_index_input_invalid")
    _check_ancestors(root, lexical)
    if not lexical.is_file() or lexical.is_symlink():
        raise _fixed_error("daily_index_input_invalid")
    locator = lexical.relative_to(root).as_posix()
    if any(part.casefold() == "personal_memory" for part in locator.split("/")):
        raise _fixed_error("daily_index_input_invalid")
    return lexical, unicodedata.normalize("NFC", locator)


def _admit_directory(root: Path, resolved_root: Path, directory: Path) -> Path:
    try:
        lexical = directory.absolute()
        lexical.relative_to(root)
        resolved = lexical.resolve(strict=True)
        resolved.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        raise _fixed_error("daily_index_input_invalid") from None
    if _contains_personal_memory(lexical) or _contains_personal_memory(resolved):
        raise _fixed_error("daily_index_input_invalid")
    _check_ancestors(root, lexical)
    if not lexical.is_dir() or lexical.is_symlink():
        raise _fixed_error("daily_index_input_invalid")
    return lexical


def _read_bound_metadata(path: Path, expected_sha256: str) -> dict[str, object]:
    try:
        raw = path.read_bytes()
    except OSError:
        raise _fixed_error("daily_index_read_failed") from None
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise _fixed_error("daily_index_concurrent_change")
    try:
        decoded = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _fixed_error("daily_index_read_failed") from None
    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0] != "---":
        raise _fixed_error("daily_index_input_invalid")
    try:
        closing = next(index for index in range(1, len(lines)) if lines[index] == "---")
    except StopIteration:
        raise _fixed_error("daily_index_input_invalid") from None
    try:
        return load_bounded_frontmatter("\n".join(lines[1:closing]))
    except UnsafeFrontmatter:
        raise _fixed_error("daily_index_input_invalid") from None


def _generation_status(
    metadata: dict[str, object],
) -> Literal["Horizon", "人工补录", "抓取失败", "unknown"]:
    if metadata.get("review_status") == "crawl_failed":
        return "抓取失败"
    source = metadata.get("source")
    if source == "Horizon":
        return "Horizon"
    if source == "人工补录":
        return "人工补录"
    raise _fixed_error("daily_index_input_invalid")


def _is_admitted_diagnostic(result: DailyReportQualityResult, status: str) -> bool:
    return (
        len(result.errors) == 1
        and result.errors[0].code is FindingCode.CRAWL_FAILED
        and result.errors[0].severity is Severity.ERROR
        and result.report_origin is Origin.DIAGNOSTIC_FAILURE
        and status == "抓取失败"
        and result.observed_item_count == 0
        and result.items == ()
    )


def _scan_one(
    root: Path,
    resolved_root: Path,
    path: Path,
    locator: str,
    report_date: date,
    previous_reports: tuple[Path, ...],
) -> DailyReportDocument:
    del resolved_root
    result = check_daily_report(root, path, previous_reports=previous_reports)
    _, raw_locator = _admit_candidate(root, root.resolve(strict=True), path)
    del raw_locator
    metadata = _read_bound_metadata(path, result.report_sha256)
    status = _generation_status(metadata)
    if result.report_locator != locator or result.report_date != report_date:
        raise _fixed_error("daily_index_input_invalid")
    return DailyReportDocument(
        report_locator=locator,
        report_date=report_date,
        quality_result=result,
        generation_status=status,
        indexable=not result.errors or _is_admitted_diagnostic(result, status),
    )


def scan_daily_reports(vault_root: Path) -> tuple[DailyReportDocument, ...]:
    root, resolved_root = _admit_root(vault_root)
    route = root.joinpath(*_ROUTE_PARTS)
    try:
        route_present = os.path.lexists(route)
    except OSError:
        raise _fixed_error("daily_index_input_invalid") from None
    if not route_present:
        return ()
    route = _admit_directory(root, resolved_root, route)
    candidates: list[tuple[date, str, Path]] = []
    try:
        children = tuple(route.iterdir())
    except OSError:
        raise _fixed_error("daily_index_read_failed") from None
    for path in children:
        match = _REPORT_NAME.fullmatch(path.name)
        if match is None:
            continue
        if path.is_dir() and not path.is_symlink():
            continue
        try:
            report_date = date.fromisoformat(match.group("date"))
        except ValueError:
            continue
        admitted, locator = _admit_candidate(root, resolved_root, path)
        candidates.append((report_date, unicodedata.normalize("NFC", locator).casefold(), admitted))
    candidates.sort(key=lambda item: (item[0], item[1]))
    documents: list[DailyReportDocument] = []
    for index, (report_date, _, path) in enumerate(candidates):
        locator = path.relative_to(root).as_posix()
        previous = tuple(previous_path for _, _, previous_path in candidates[:index])
        documents.append(_scan_one(root, resolved_root, path, locator, report_date, previous))
    return tuple(documents)


def _binding_finding(finding: CheckFinding) -> dict[str, object]:
    if not isinstance(finding, CheckFinding):
        raise _fixed_error("daily_index_input_invalid")
    if (
        not isinstance(finding.code, FindingCode)
        or not isinstance(finding.severity, Severity)
        or not isinstance(finding.message, str)
        or (
            finding.item_ordinal is not None
            and (type(finding.item_ordinal) is not int or finding.item_ordinal <= 0)
        )
    ):
        raise _fixed_error("daily_index_input_invalid")
    try:
        code = finding.code.value
        severity = finding.severity.value
    except AttributeError:
        raise _fixed_error("daily_index_input_invalid") from None
    return {
        "code": code,
        "severity": severity,
        "item_ordinal": finding.item_ordinal,
    }


def _revalidate_quality_result(result: object) -> DailyReportQualityResult:
    if not isinstance(result, DailyReportQualityResult):
        raise _fixed_error("daily_index_input_invalid")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", UserWarning)
            payload = result.model_dump()
        return DailyReportQualityResult.model_validate(payload)
    except (ValidationError, TypeError, ValueError, UserWarning):
        raise _fixed_error("daily_index_input_invalid") from None


def _binding_item(document: DailyReportDocument, item: DailyReportItem) -> dict[str, object]:
    if not isinstance(item, DailyReportItem):
        raise _fixed_error("daily_index_input_invalid")
    if item.report_locator != document.report_locator or item.report_date != document.report_date:
        raise _fixed_error("daily_index_input_invalid")
    if (
        not isinstance(item.item_id, str)
        or not isinstance(item.report_locator, str)
        or type(item.report_date) is not date
        or type(item.ordinal) is not int
        or item.ordinal <= 0
        or not isinstance(item.title, str)
        or not isinstance(item.source_urls, tuple)
        or not all(isinstance(url, str) for url in item.source_urls)
        or not isinstance(item.source_type, SourceType)
        or not isinstance(item.relevance, Relevance)
        or not isinstance(item.timeliness, Timeliness)
        or not isinstance(item.origin, Origin)
    ):
        raise _fixed_error("daily_index_input_invalid")
    if item.item_id != make_daily_item_id(item.report_locator, item.ordinal, item.title):
        raise _fixed_error("daily_index_input_invalid")
    try:
        source_type = item.source_type.value
        relevance = item.relevance.value
        timeliness = item.timeliness.value
        origin = item.origin.value
    except AttributeError:
        raise _fixed_error("daily_index_input_invalid") from None
    return {
        "item_id": item.item_id,
        "report_locator": item.report_locator,
        "report_date": item.report_date.isoformat(),
        "ordinal": item.ordinal,
        "title": item.title,
        "source_urls": list(item.source_urls),
        "source_type": source_type,
        "relevance": relevance,
        "timeliness": timeliness,
        "origin": origin,
    }


def make_daily_scan_binding(report_documents: Sequence[DailyReportDocument]) -> str:
    try:
        documents = tuple(report_documents)
    except TypeError:
        raise _fixed_error("daily_index_input_invalid") from None
    validated_results: list[DailyReportQualityResult] = []
    for document in documents:
        if (
            not isinstance(document, DailyReportDocument)
            or not isinstance(document.report_locator, str)
            or type(document.report_date) is not date
            or not isinstance(document.generation_status, str)
            or document.generation_status not in {"Horizon", "人工补录", "抓取失败", "unknown"}
            or type(document.indexable) is not bool
            or not isinstance(document.quality_result, DailyReportQualityResult)
        ):
            raise _fixed_error("daily_index_input_invalid")
        validated_results.append(_revalidate_quality_result(document.quality_result))
    try:
        expected_order = tuple(
            sorted(
                documents,
                key=lambda document: (
                    document.report_date,
                    unicodedata.normalize("NFC", document.report_locator).casefold(),
                ),
            )
        )
    except (AttributeError, TypeError, ValueError):
        raise _fixed_error("daily_index_input_invalid") from None
    if documents != expected_order:
        raise _fixed_error("daily_index_input_invalid")
    seen_pairs: set[tuple[date, str]] = set()
    seen_locators: set[str] = set()
    reports: list[dict[str, object]] = []
    for document, result in zip(documents, validated_results, strict=True):
        if (
            document.report_locator != result.report_locator
            or document.report_date != result.report_date
        ):
            raise _fixed_error("daily_index_input_invalid")
        if (
            not isinstance(result.report_origin, Origin)
            or type(result.observed_item_count) is not int
            or result.observed_item_count < 0
            or not isinstance(result.report_locator, str)
            or type(result.report_date) is not date
            or not isinstance(result.report_sha256, str)
            or not isinstance(result.items, tuple)
            or not isinstance(result.errors, tuple)
            or not isinstance(result.warnings, tuple)
        ):
            raise _fixed_error("daily_index_input_invalid")
        if _SHA256.fullmatch(result.report_sha256) is None:
            raise _fixed_error("daily_index_input_invalid")
        pair = (document.report_date, document.report_locator)
        if pair in seen_pairs or document.report_locator in seen_locators:
            raise _fixed_error("daily_index_input_invalid")
        seen_pairs.add(pair)
        seen_locators.add(document.report_locator)
        for finding in (*result.errors, *result.warnings):
            _binding_finding(finding)
        items = tuple(result.items)
        for item in items:
            _binding_item(document, item)
        if tuple(item.ordinal for item in items) != tuple(range(1, len(items) + 1)):
            raise _fixed_error("daily_index_input_invalid")
        item_ids = [item.item_id for item in items]
        if len(item_ids) != len(set(item_ids)):
            raise _fixed_error("daily_index_input_invalid")
        errors = tuple(
            sorted(
                (_binding_finding(finding) for finding in result.errors),
                key=lambda finding: (
                    finding["item_ordinal"] is not None,
                    finding["item_ordinal"] or 0,
                    finding["code"],
                    finding["severity"],
                ),
            )
        )
        warnings = tuple(
            sorted(
                (_binding_finding(finding) for finding in result.warnings),
                key=lambda finding: (
                    finding["item_ordinal"] is not None,
                    finding["item_ordinal"] or 0,
                    finding["code"],
                    finding["severity"],
                ),
            )
        )
        reports.append(
            {
                "report_locator": document.report_locator,
                "report_sha256": result.report_sha256,
                "report_date": document.report_date.isoformat(),
                "report_origin": result.report_origin.value,
                "observed_item_count": result.observed_item_count,
                "generation_status": document.generation_status,
                "indexable": document.indexable,
                "items": tuple(_binding_item(document, item) for item in items),
                "errors": errors,
                "warnings": warnings,
            }
        )
    payload = {"schema": "pkb-daily-scan-v1", "reports": tuple(reports)}
    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise _fixed_error("daily_index_input_invalid") from None
    return hashlib.sha256(encoded).hexdigest()


def _index_path(vault_root: Path) -> tuple[Path, Path, Path]:
    root, resolved_root = _admit_root(vault_root)
    route = _admit_directory(root, resolved_root, root.joinpath(*_ROUTE_PARTS))
    index_path, _ = _admit_candidate(root, resolved_root, route / _INDEX_NAME)
    return root, resolved_root, index_path


def _split_table_row(line: str) -> tuple[str, ...] | None:
    if not line.startswith("|") or not line.endswith("|"):
        return None
    delimiters: list[int] = []
    for index, character in enumerate(line):
        if character != "|":
            continue
        backslashes = 0
        cursor = index - 1
        while cursor >= 0 and line[cursor] == "\\":
            backslashes += 1
            cursor -= 1
        if backslashes % 2 == 0:
            delimiters.append(index)
    if len(delimiters) < 2 or delimiters[0] != 0 or delimiters[-1] != len(line) - 1:
        return None
    if len(delimiters) != 5:
        return tuple()
    return tuple(
        line[start + 1 : end]
        for start, end in zip(delimiters[:-1], delimiters[1:], strict=True)
    )


def _is_separator_row(cells: tuple[str, ...] | None) -> bool:
    if cells is None or len(cells) != 4:
        return False
    return all(re.fullmatch(r"\s*:?-+:?\s*", cell) is not None for cell in cells)


def _parse_index_date(value: str) -> date:
    match = re.fullmatch(
        r"\[\[([0-9]{4}-[0-9]{2}-[0-9]{2})\\\|([0-9]{4}-[0-9]{2}-[0-9]{2})\]\]", value
    )
    if match is None or match.group(1) != match.group(2):
        raise _fixed_error("daily_index_input_invalid")
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        raise _fixed_error("daily_index_input_invalid") from None


def _read_index_bytes(index_path: Path) -> bytes:
    try:
        return index_path.read_bytes()
    except OSError:
        raise _fixed_error("daily_index_read_failed") from None


def _parse_current_index(index_path: Path) -> _ParsedIndex:
    original_bytes = _read_index_bytes(index_path)
    if original_bytes.startswith(b"\xef\xbb\xbf\xef\xbb\xbf"):
        raise _fixed_error("daily_index_read_failed")
    try:
        text = original_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _fixed_error("daily_index_read_failed") from None
    if text.startswith("\ufeff"):
        raise _fixed_error("daily_index_read_failed")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    header_indexes: list[int] = []
    for line_index, line in enumerate(lines):
        cells = _split_table_row(line.strip(" \t"))
        if cells is not None and len(cells) == 4:
            semantic = tuple(cell.strip() for cell in cells)
            if semantic == ("日期", "候选条目", "生成状态", "审核结果"):
                header_indexes.append(line_index)
    if len(header_indexes) != 1:
        raise _fixed_error("daily_index_input_invalid")
    header_index = header_indexes[0]
    separator_index = header_index + 1
    if separator_index >= len(lines) or not _is_separator_row(
        _split_table_row(lines[separator_index].strip(" \t"))
    ):
        raise _fixed_error("daily_index_input_invalid")
    if separator_index + 1 < len(lines):
        next_cells = _split_table_row(lines[separator_index + 1].strip(" \t"))
        if _is_separator_row(next_cells):
            raise _fixed_error("daily_index_input_invalid")
    report_stat_lines: list[tuple[int, int]] = []
    candidate_stat_lines: list[tuple[int, int]] = []
    for line_index, line in enumerate(lines):
        report_match = re.fullmatch(r"\s*>\s*总日报数:\s*([0-9]+)\s*", line)
        candidate_match = re.fullmatch(r"\s*>\s*总候选条目数:\s*([0-9]+)\s*", line)
        if report_match:
            report_stat_lines.append((line_index, int(report_match.group(1))))
        if candidate_match:
            candidate_stat_lines.append((line_index, int(candidate_match.group(1))))
    if len(report_stat_lines) != 1 or len(candidate_stat_lines) != 1:
        raise _fixed_error("daily_index_input_invalid")
    rows: list[_IndexRow] = []
    row_line_indexes: list[int] = []
    seen_dates: set[date] = set()
    line_index = separator_index + 1
    while line_index < len(lines):
        line = lines[line_index]
        stripped = line.strip(" \t")
        if not stripped:
            break
        cells = _split_table_row(stripped)
        if cells is None:
            if stripped.startswith("|"):
                raise _fixed_error("daily_index_input_invalid")
            break
        if cells == tuple() or len(cells) != 4:
            raise _fixed_error("daily_index_input_invalid")
        first = cells[0].strip()
        report_date = _parse_index_date(first)
        count_text = cells[1].strip()
        if re.fullmatch(r"0|[1-9][0-9]*", count_text) is None:
            raise _fixed_error("daily_index_input_invalid")
        generation_status = cells[2].strip()
        if generation_status not in {"Horizon", "人工补录", "抓取失败"}:
            raise _fixed_error("daily_index_input_invalid")
        if "\n" in cells[3] or "\r" in cells[3]:
            raise _fixed_error("daily_index_input_invalid")
        if report_date in seen_dates:
            raise _fixed_error("daily_index_input_invalid")
        seen_dates.add(report_date)
        rows.append(
            _IndexRow(
                report_date=report_date,
                candidate_count=int(count_text),
                generation_status=generation_status,
                review_cell=cells[3],
                line_index=line_index,
            )
        )
        row_line_indexes.append(line_index)
        line_index += 1
    return _ParsedIndex(
        original_bytes=original_bytes,
        text=text,
        rows=tuple(rows),
        statistics=(report_stat_lines[0][1], candidate_stat_lines[0][1]),
        separator_line_index=separator_index,
        row_line_indexes=tuple(row_line_indexes),
        stats_line_indexes=(report_stat_lines[0][0], candidate_stat_lines[0][0]),
    )


def _finding(code: FindingCode, item_ordinal: int | None = None) -> CheckFinding:
    return CheckFinding(
        code=code,
        severity=FINDING_SEVERITIES[code],
        item_ordinal=item_ordinal,
        message=FINDING_MESSAGES[code],
    )


def _missing_dates(documents: Sequence[DailyReportDocument]) -> tuple[date, ...]:
    if len(documents) < 2:
        return ()
    dates = {document.report_date for document in documents}
    first = min(dates)
    last = max(dates)
    return tuple(
        first + timedelta(days=offset)
        for offset in range((last - first).days + 1)
        if first + timedelta(days=offset) not in dates
    )


def _review_binding(rows: Sequence[_IndexRow]) -> str:
    payload = tuple(
        (row.report_date.isoformat(), row.review_cell.encode("utf-8").hex())
        for row in sorted(rows, key=lambda row: row.report_date)
    )
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _format_index_row(row: _IndexRow) -> str:
    date_text = row.report_date.isoformat()
    date_link = f"[[{date_text}\\|{date_text}]]"
    return (
        f"| {date_link} | {row.candidate_count} | {row.generation_status} |"
        f"{row.review_cell}|"
    )


def _render_index_plan(
    parsed: _ParsedIndex, documents: tuple[DailyReportDocument, ...]
) -> tuple[bytes, tuple[_IndexRow, ...]]:
    document_by_date = {document.report_date: document for document in documents}
    rows_by_date = {row.report_date: row for row in parsed.rows}
    proposed_rows: list[_IndexRow] = []
    for row in parsed.rows:
        document = document_by_date.get(row.report_date)
        if document is None:
            proposed_rows.append(row)
            continue
        proposed_rows.append(
            _IndexRow(
                report_date=row.report_date,
                candidate_count=document.quality_result.observed_item_count,
                generation_status=document.generation_status,
                review_cell=row.review_cell,
                line_index=row.line_index,
            )
        )
    for document in documents:
        if document.report_date not in rows_by_date and document.indexable:
            proposed_rows.append(
                _IndexRow(
                    report_date=document.report_date,
                    candidate_count=document.quality_result.observed_item_count,
                    generation_status=document.generation_status,
                    review_cell=" 待审核 ",
                    line_index=-1,
                )
            )
    proposed_rows.sort(key=lambda row: row.report_date)
    lines = parsed.text.split("\n")
    body_start = parsed.separator_line_index + 1
    body_end = max(parsed.row_line_indexes, default=body_start)
    body_end += 1 if parsed.row_line_indexes else 0
    lines[body_start:body_end] = [_format_index_row(row) for row in proposed_rows]
    body_delta = len(proposed_rows) - len(parsed.rows)
    report_stat, candidate_stat = parsed.stats_line_indexes
    if report_stat >= body_end:
        report_stat += body_delta
    if candidate_stat >= body_end:
        candidate_stat += body_delta
    lines[report_stat] = f"> 总日报数: {len(proposed_rows)}"
    lines[candidate_stat] = f"> 总候选条目数: {sum(row.candidate_count for row in proposed_rows)}"
    return "\n".join(lines).encode("utf-8"), tuple(proposed_rows)


def _build_plan(vault_root: Path) -> _IndexPlan:
    documents = scan_daily_reports(vault_root)
    _, _, index_path = _index_path(vault_root)
    parsed = _parse_current_index(index_path)
    proposed_bytes, proposed_rows = _render_index_plan(parsed, documents)
    document_dates = {document.report_date for document in documents}
    row_dates = {row.report_date for row in parsed.rows}
    errors: list[CheckFinding] = []
    warnings: list[CheckFinding] = []
    if parsed.statistics[0] != len(parsed.rows):
        errors.append(_finding(FindingCode.INDEX_MISMATCH))
    if parsed.statistics[1] != sum(row.candidate_count for row in parsed.rows):
        errors.append(_finding(FindingCode.INDEX_MISMATCH))
    orphan_rows = sum(row.report_date not in document_dates for row in parsed.rows)
    if orphan_rows:
        errors.append(_finding(FindingCode.INDEX_MISMATCH))
    for document in documents:
        result = document.quality_result
        if document.report_date in row_dates:
            row = next(row for row in parsed.rows if row.report_date == document.report_date)
            if row.candidate_count != result.observed_item_count:
                errors.append(_finding(FindingCode.INDEX_MISMATCH))
        if not _is_admitted_diagnostic(result, document.generation_status):
            errors.extend(result.errors)
        warnings.extend(result.warnings)
    valid_count = sum(1 for document in documents if not document.quality_result.errors)
    origin_values = {origin: 0 for origin in Origin}
    for document in documents:
        origin_values[document.quality_result.report_origin] += 1
    snapshot = DailyIndexSnapshot(
        matched_file_count=len(documents),
        valid_report_count=valid_count,
        indexed_report_count=len(parsed.rows),
        unindexed_report_count=sum(document.report_date not in row_dates for document in documents),
        missing_dates=_missing_dates(documents),
        orphan_index_rows=orphan_rows,
        observed_candidate_count=sum(
            document.quality_result.observed_item_count for document in documents
        ),
        indexed_candidate_count=sum(row.candidate_count for row in parsed.rows),
        origin_counts=OriginCounts(
            original=origin_values[Origin.ORIGINAL],
            backfill=origin_values[Origin.BACKFILL],
            diagnostic_failure=origin_values[Origin.DIAGNOSTIC_FAILURE],
            unknown=origin_values[Origin.UNKNOWN],
        ),
        metadata_consistent=(
            parsed.statistics[0] == len(parsed.rows)
            and parsed.statistics[1] == sum(row.candidate_count for row in parsed.rows)
        ),
        review_notes_preserved=True,
        write_performed=False,
    )
    return _IndexPlan(
        parsed=parsed,
        documents=documents,
        proposed_bytes=proposed_bytes,
        snapshot=snapshot,
        errors=tuple(errors),
        warnings=tuple(warnings),
        scan_binding_sha256=make_daily_scan_binding(documents),
        review_binding_sha256=_review_binding(parsed.rows),
    )


def _make_update(
    plan: _IndexPlan,
    *,
    operation: Literal["dry_run", "apply"],
    apply_status: Literal["not_attempted", "applied", "refused"],
    write_performed: bool = False,
    errors: tuple[CheckFinding, ...] | None = None,
    repaired_metadata_mismatch: bool = False,
) -> DailyIndexUpdate:
    values = plan.snapshot.model_dump()
    values["write_performed"] = write_performed
    return DailyIndexUpdate(
        **values,
        operation=operation,
        apply_status=apply_status,
        original_index_sha256=hashlib.sha256(plan.parsed.original_bytes).hexdigest(),
        proposed_index_sha256=hashlib.sha256(plan.proposed_bytes).hexdigest(),
        scan_binding_sha256=plan.scan_binding_sha256,
        review_binding_sha256=plan.review_binding_sha256,
        errors=plan.errors if errors is None else errors,
        warnings=plan.warnings,
        repaired_metadata_mismatch=repaired_metadata_mismatch,
    )


def read_index_snapshot(vault_root: Path) -> DailyIndexSnapshot:
    return _build_plan(vault_root).snapshot


def _summary_only(plan: _IndexPlan) -> bool:
    return (
        bool(plan.errors)
        and not plan.snapshot.orphan_index_rows
        and all(
            finding.code is FindingCode.INDEX_MISMATCH and finding.item_ordinal is None
            for finding in plan.errors
        )
        and all(
            row.candidate_count
            == next(
                document.quality_result.observed_item_count
                for document in plan.documents
                if document.report_date == row.report_date
            )
            for row in plan.parsed.rows
            if row.report_date in {document.report_date for document in plan.documents}
        )
        and all(not document.quality_result.errors for document in plan.documents)
    )


def _atomic_replace(index_path: Path, proposed_bytes: bytes, expected_sha256: str) -> None:
    temporary: Path | None = None
    replaced = False
    pending: DailyIndexError | None = None
    try:
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                dir=str(index_path.parent),
                prefix=f".{index_path.name}.",
                suffix=".tmp",
            )
            temporary = Path(temporary_name)
            try:
                stream = os.fdopen(descriptor, "wb")
            except OSError:
                os.close(descriptor)
                raise
            with stream:
                stream.write(proposed_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            if temporary.read_bytes() != proposed_bytes:
                raise _fixed_error("daily_index_apply_failed")
            if (
                hashlib.sha256(temporary.read_bytes()).hexdigest()
                != hashlib.sha256(proposed_bytes).hexdigest()
            ):
                raise _fixed_error("daily_index_apply_failed")
            current = index_path.read_bytes()
            current_hash = hashlib.sha256(current).hexdigest()
            if current_hash != expected_sha256:
                raise _fixed_error("daily_index_concurrent_change")
            os.replace(temporary, index_path)
            replaced = True
        except DailyIndexError:
            raise
        except OSError:
            raise _fixed_error("daily_index_apply_failed") from None
    except DailyIndexError as error:
        pending = error
    finally:
        if temporary is not None and not replaced and temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                raise _fixed_error("daily_index_cleanup_failed") from None
    if pending is not None:
        raise pending


def _apply_plan(
    vault_root: Path,
    plan: _IndexPlan,
    *,
    errors: tuple[CheckFinding, ...],
) -> DailyIndexUpdate:
    _, _, index_path = _index_path(vault_root)
    _atomic_replace(
        index_path,
        plan.proposed_bytes,
        hashlib.sha256(plan.parsed.original_bytes).hexdigest(),
    )
    return _make_update(
        plan,
        operation="apply",
        apply_status="applied",
        write_performed=True,
        errors=errors,
        repaired_metadata_mismatch=not plan.snapshot.metadata_consistent,
    )


def update_daily_index(
    vault_root: Path,
    *,
    dry_run: bool = True,
    prior_dry_run: DailyIndexUpdate | None = None,
) -> DailyIndexUpdate:
    if type(dry_run) is not bool:
        raise _fixed_error("daily_index_input_invalid")
    if prior_dry_run is not None and not isinstance(prior_dry_run, DailyIndexUpdate):
        raise _fixed_error("daily_index_input_invalid")
    plan = _build_plan(vault_root)
    if dry_run:
        return _make_update(plan, operation="dry_run", apply_status="not_attempted")
    if plan.errors:
        if not _summary_only(plan) or prior_dry_run is None:
            return _make_update(plan, operation="apply", apply_status="refused")
        current = _make_update(plan, operation="dry_run", apply_status="not_attempted")
        if (
            prior_dry_run.operation != "dry_run"
            or prior_dry_run.apply_status != "not_attempted"
            or prior_dry_run.write_performed
            or prior_dry_run.original_index_sha256 != current.original_index_sha256
            or prior_dry_run.proposed_index_sha256 != current.proposed_index_sha256
            or prior_dry_run.scan_binding_sha256 != current.scan_binding_sha256
            or prior_dry_run.review_binding_sha256 != current.review_binding_sha256
            or prior_dry_run.errors != current.errors
            or any(
                getattr(prior_dry_run, field) != getattr(current, field)
                for field in (
                    "matched_file_count",
                    "valid_report_count",
                    "indexed_report_count",
                    "unindexed_report_count",
                    "missing_dates",
                    "orphan_index_rows",
                    "observed_candidate_count",
                    "indexed_candidate_count",
                    "origin_counts",
                    "metadata_consistent",
                    "review_notes_preserved",
                )
            )
        ):
            return _make_update(plan, operation="apply", apply_status="refused")
        return _apply_plan(vault_root, plan, errors=())
    return _apply_plan(vault_root, plan, errors=())


def render_index_dry_run_json(result: DailyIndexUpdate) -> str:
    if (
        not isinstance(result, DailyIndexUpdate)
        or result.operation != "dry_run"
        or result.apply_status != "not_attempted"
        or result.write_performed
    ):
        raise _fixed_error("daily_index_input_invalid")
    try:
        return render_safe_json(result)
    except (TypeError, ValueError):
        raise _fixed_error("daily_index_input_invalid") from None
