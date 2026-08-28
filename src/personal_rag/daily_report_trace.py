from __future__ import annotations

import re
import stat
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Literal

from personal_rag.daily_report_index import (
    DailyIndexUpdate,
    DailyReportDocument,
    make_daily_scan_binding,
    scan_daily_reports,
    update_daily_index,
)
from personal_rag.daily_report_models import (
    DailyReportItem,
    DailyReportQualityResult,
    Evidence,
    FindingCode,
    ImpactTrace,
    ItemLink,
    Origin,
    QualityState,
    ReportLink,
    TopicLink,
    render_safe_json,
)
from personal_rag.source_policy import UnsafeFrontmatter, load_bounded_frontmatter


class DailyTraceError(RuntimeError):
    code: Literal[
        "daily_trace_input_invalid",
        "daily_trace_dependency_invalid",
        "daily_trace_read_failed",
    ]

    _MESSAGES = {
        "daily_trace_input_invalid": "daily trace input invalid",
        "daily_trace_dependency_invalid": "daily trace dependency invalid",
        "daily_trace_read_failed": "daily trace read failed",
    }

    def __init__(self, code: str) -> None:
        if code not in self._MESSAGES:
            raise ValueError("unknown daily trace error code")
        self.code = code  # type: ignore[assignment]
        super().__init__(self._MESSAGES[code])


@dataclass(frozen=True, slots=True)
class VerifiedDailyImpactContext:
    index_update: DailyIndexUpdate
    report_documents: tuple[DailyReportDocument, ...]


@dataclass(frozen=True, slots=True)
class _AssociationFile:
    locator: str
    kind: Literal["topic", "report"]
    metadata: MappingProxyType[str, object]


_TOPIC_ROUTE = "03_Topics/AI"
_REPORT_ROUTES = (
    "04_Outputs/报告/草稿",
    "04_Outputs/报告/已完成",
)
_LINE_SEPARATORS = frozenset(("\u0085", "\u2028", "\u2029"))
_WINDOWS_DEVICE_NAME = re.compile(
    r"(?i)^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9]|lpt[1-9])(?:\..*)?$"
)


def _dependency_failure() -> DailyTraceError:
    return DailyTraceError("daily_trace_dependency_invalid")


def _input_failure() -> DailyTraceError:
    return DailyTraceError("daily_trace_input_invalid")


def _read_failure() -> DailyTraceError:
    return DailyTraceError("daily_trace_read_failed")


def _contains_personal_memory(path: Path) -> bool:
    return any(part.casefold() == "personal_memory" for part in path.parts)


def _is_control(character: str) -> bool:
    return (
        character != "\t"
        and unicodedata.category(character) in {"Cc", "Cf"}
    ) or character == "\x7f"


def _is_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x40000000
    )


def _assert_contained(root: Path, candidate: Path, *, require_file: bool) -> tuple[Path, Path]:
    root_absolute = root.absolute()
    candidate_absolute = candidate.absolute()
    if _contains_personal_memory(root_absolute) or _contains_personal_memory(candidate_absolute):
        raise _input_failure()
    try:
        relative = candidate_absolute.relative_to(root_absolute)
    except ValueError:
        raise _input_failure() from None
    current = root_absolute
    for part in (".", *relative.parts):
        if part == ".":
            current = root_absolute
        else:
            current = current / part
        if _is_reparse(current):
            raise _input_failure()
    try:
        resolved_root = root_absolute.resolve(strict=True)
        resolved_candidate = candidate_absolute.resolve(strict=True)
        resolved_candidate.relative_to(resolved_root)
    except ValueError:
        raise _input_failure() from None
    except OSError:
        raise _read_failure() from None
    if require_file:
        try:
            info = candidate_absolute.stat()
        except OSError:
            raise _read_failure() from None
        if not stat.S_ISREG(info.st_mode) or _is_reparse(candidate_absolute):
            raise _input_failure()
    return root_absolute, candidate_absolute


def _admit_route(root: Path, relative_route: str) -> Path:
    route = root / Path(*relative_route.split("/"))
    if _is_reparse(route):
        raise _input_failure()
    _assert_contained(root, route, require_file=False)
    if not route.exists():
        raise _read_failure()
    if not route.is_dir():
        raise _read_failure()
    return route


def _read_file_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        raise _read_failure() from None


def _decode_frontmatter(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _read_failure() from None
    if text.startswith("\ufeff"):
        raise _read_failure()
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0] != "---":
        raise _input_failure()
    try:
        closing = next(index for index in range(1, len(lines)) if lines[index] == "---")
    except StopIteration:
        raise _input_failure() from None
    return "\n".join(lines[1:closing])


def _safe_locator(locator: object, prefix: str) -> str:
    if not isinstance(locator, str) or not locator:
        raise _input_failure()
    if unicodedata.normalize("NFC", locator) != locator:
        raise _input_failure()
    if (
        locator != locator.strip()
        or "\t" in locator
        or any(_is_control(character) for character in locator)
        or any(character in _LINE_SEPARATORS for character in locator)
    ):
        raise _input_failure()
    if (
        "\\" in locator
        or "://" in locator
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", locator)
    ):
        raise _input_failure()
    if locator.startswith("/") or locator.endswith("/") or locator.startswith("//"):
        raise _input_failure()
    if ":" in locator.split("/", 1)[0]:
        raise _input_failure()
    if "%" in locator or "#" in locator or "?" in locator:
        raise _input_failure()
    parts = locator.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        raise _input_failure()
    for part in parts:
        if ":" in part or part != part.rstrip() or part.endswith("."):
            raise _input_failure()
        if _WINDOWS_DEVICE_NAME.fullmatch(part):
            raise _input_failure()
    if PurePosixPath(locator).is_absolute() or not locator.startswith(f"{prefix}/"):
        raise _input_failure()
    if _contains_personal_memory(Path(*parts)):
        raise _input_failure()
    return locator


def _validate_metadata(
    metadata: object, kind: Literal["topic", "report"]
) -> MappingProxyType[str, object]:
    if not isinstance(metadata, dict):
        raise _input_failure()
    expected_type = "topic" if kind == "topic" else "report"
    if metadata.get("type") != expected_type:
        raise _input_failure()
    if metadata.get("scope") == "personal_memory" or metadata.get("scope") != "ai_research":
        raise _input_failure()
    if type(metadata.get("local_only")) is not bool or metadata.get("local_only") is not False:
        raise _input_failure()
    items = metadata.get("daily_report_items")
    if items is not None:
        if isinstance(items, (str, bytes, bytearray)) or not isinstance(items, Sequence):
            raise _input_failure()
        item_ids = tuple(items)
        if not all(isinstance(item_id, str) and item_id for item_id in item_ids):
            raise _input_failure()
        if len(item_ids) != len(set(item_ids)):
            raise _input_failure()
    locator = metadata.get("topic_locator")
    if locator is not None:
        _safe_locator(locator, _TOPIC_ROUTE)
    safe = {
        key: value
        for key, value in metadata.items()
        if key in {"type", "scope", "local_only", "daily_report_items", "topic_locator"}
    }
    return MappingProxyType(safe)


def _parse_association_file(
    vault_root: Path,
    path: Path,
    kind: Literal["topic", "report"],
) -> _AssociationFile:
    root, admitted = _assert_contained(vault_root, path, require_file=True)
    locator = admitted.relative_to(root).as_posix()
    if kind == "topic":
        _safe_locator(locator, _TOPIC_ROUTE)
    else:
        report_route = next(
            (
                route
                for route in _REPORT_ROUTES
                if locator.startswith(f"{route}/")
            ),
            None,
        )
        if report_route is None:
            raise _input_failure()
        _safe_locator(locator, report_route)
    try:
        raw = _read_file_bytes(admitted)
    except OSError:
        raise _read_failure() from None
    frontmatter = _decode_frontmatter(raw)
    try:
        metadata = load_bounded_frontmatter(frontmatter)
    except (UnsafeFrontmatter, TypeError, ValueError):
        raise _input_failure() from None
    return _AssociationFile(
        locator=locator,
        kind=kind,
        metadata=_validate_metadata(metadata, kind),
    )


def _enumerate_route(
    root: Path, route: Path, kind: Literal["topic", "report"]
) -> tuple[_AssociationFile, ...]:
    try:
        children = tuple(route.iterdir())
    except OSError:
        raise _read_failure() from None
    records: list[_AssociationFile] = []
    for child in children:
        if child.suffix.casefold() != ".md":
            continue
        records.append(_parse_association_file(root, child, kind))
    return tuple(
        sorted(
            records,
            key=_association_sort_key,
        )
    )


def _association_sort_key(record: _AssociationFile) -> tuple[str, str]:
    return (
        unicodedata.normalize("NFC", record.locator).casefold(),
        record.locator,
    )


def _is_admitted_diagnostic(document: DailyReportDocument) -> bool:
    result = document.quality_result
    return (
        len(result.errors) == 1
        and result.errors[0].code is FindingCode.CRAWL_FAILED
        and result.report_origin is Origin.DIAGNOSTIC_FAILURE
        and document.generation_status == "抓取失败"
        and result.observed_item_count == 0
        and result.items == ()
        and document.indexable is True
    )


def _validate_documents(
    report_documents: tuple[DailyReportDocument, ...],
    index_update: DailyIndexUpdate,
) -> None:
    if type(report_documents) is not tuple:
        raise _dependency_failure()
    for document in report_documents:
        if (
            not isinstance(document, DailyReportDocument)
            or not isinstance(document.report_locator, str)
            or not document.report_locator
            or type(document.report_date) is not date
            or not isinstance(document.generation_status, str)
            or document.generation_status not in {"Horizon", "人工补录", "抓取失败", "unknown"}
            or type(document.indexable) is not bool
            or not isinstance(document.quality_result, DailyReportQualityResult)
        ):
            raise _dependency_failure()
    if tuple(
        sorted(
            report_documents,
            key=lambda document: (
                document.report_date,
                document.report_locator.casefold(),
            ),
        )
    ) != report_documents:
        raise _dependency_failure()
    if len(report_documents) != index_update.matched_file_count:
        raise _dependency_failure()
    if sum(
        document.quality_result.observed_item_count for document in report_documents
    ) != index_update.observed_candidate_count:
        raise _dependency_failure()

    seen_locators: set[str] = set()
    seen_pairs: set[tuple[date, str]] = set()
    seen_item_ids: set[str] = set()
    origin_counts = {origin: 0 for origin in Origin}
    for document in report_documents:
        result = document.quality_result
        if (
            document.report_locator != result.report_locator
            or document.report_date != result.report_date
        ):
            raise _dependency_failure()
        if document.report_locator in seen_locators or (
            document.report_date,
            document.report_locator,
        ) in seen_pairs:
            raise _dependency_failure()
        seen_locators.add(document.report_locator)
        seen_pairs.add((document.report_date, document.report_locator))
        origin_counts[result.report_origin] += 1
        if result.errors:
            if not _is_admitted_diagnostic(document):
                raise _dependency_failure()
        elif document.indexable is not True:
            raise _dependency_failure()
        if result.observed_item_count != len(result.items):
            raise _dependency_failure()
        expected_ordinals = tuple(range(1, len(result.items) + 1))
        if tuple(item.ordinal for item in result.items) != expected_ordinals:
            raise _dependency_failure()
        for item in result.items:
            if not isinstance(item, DailyReportItem):
                raise _dependency_failure()
            if (
                item.report_locator != document.report_locator
                or item.report_date != document.report_date
            ):
                raise _dependency_failure()
            if item.item_id in seen_item_ids:
                raise _dependency_failure()
            seen_item_ids.add(item.item_id)

    if index_update.valid_report_count != sum(
        not document.quality_result.errors for document in report_documents
    ):
        raise _dependency_failure()
    if index_update.indexed_report_count != index_update.matched_file_count:
        raise _dependency_failure()
    if index_update.indexed_candidate_count != index_update.observed_candidate_count:
        raise _dependency_failure()
    if index_update.unindexed_report_count != 0 or index_update.orphan_index_rows != 0:
        raise _dependency_failure()
    if index_update.origin_counts.total() != index_update.matched_file_count:
        raise _dependency_failure()
    if any(
        getattr(index_update.origin_counts, field) != origin_counts[origin]
        for field, origin in (
            ("original", Origin.ORIGINAL),
            ("backfill", Origin.BACKFILL),
            ("diagnostic_failure", Origin.DIAGNOSTIC_FAILURE),
            ("unknown", Origin.UNKNOWN),
        )
    ):
        raise _dependency_failure()


def _validate_update(
    index_update: object,
    report_documents: tuple[DailyReportDocument, ...],
) -> DailyIndexUpdate:
    if not isinstance(index_update, DailyIndexUpdate):
        raise _dependency_failure()
    if (
        index_update.operation != "dry_run"
        or index_update.apply_status != "not_attempted"
        or index_update.write_performed is not False
        or index_update.errors != ()
        or index_update.original_index_sha256 != index_update.proposed_index_sha256
        or index_update.metadata_consistent is not True
        or index_update.review_notes_preserved is not True
        or index_update.unindexed_report_count != 0
        or index_update.orphan_index_rows != 0
    ):
        raise _dependency_failure()
    _validate_documents(report_documents, index_update)
    return index_update


def _validate_context(context: VerifiedDailyImpactContext) -> None:
    if type(context.report_documents) is not tuple:
        raise _dependency_failure()
    index_update = _validate_update(context.index_update, context.report_documents)
    if make_daily_scan_binding(context.report_documents) != index_update.scan_binding_sha256:
        raise _dependency_failure()


def load_verified_daily_impact_context(
    vault_root: Path,
) -> VerifiedDailyImpactContext:
    report_documents = tuple(scan_daily_reports(vault_root))
    index_update = update_daily_index(vault_root, dry_run=True)
    _validate_update(index_update, report_documents)
    if make_daily_scan_binding(report_documents) != index_update.scan_binding_sha256:
        raise _dependency_failure()
    rechecked_update = update_daily_index(vault_root, dry_run=True)
    _validate_update(rechecked_update, report_documents)
    if rechecked_update != index_update:
        raise _dependency_failure()
    return VerifiedDailyImpactContext(
        index_update=index_update,
        report_documents=report_documents,
    )


def _read_association_files(
    vault_root: Path,
) -> tuple[tuple[_AssociationFile, ...], tuple[_AssociationFile, ...]]:
    root = Path(vault_root).absolute()
    if _contains_personal_memory(root):
        raise _input_failure()
    if not root.exists() or not root.is_dir():
        raise _read_failure()
    _assert_contained(root, root, require_file=False)
    topics = _enumerate_route(root, _admit_route(root, _TOPIC_ROUTE), "topic")
    reports = tuple(
        sorted(
            (
                record
                for relative_route in _REPORT_ROUTES
                for record in _enumerate_route(
                    root,
                    _admit_route(root, relative_route),
                    "report",
                )
            ),
            key=_association_sort_key,
        )
    )
    return topics, reports


def _association_ids(groups: Sequence[object]) -> tuple[str, ...]:
    values: list[str] = []
    for group in groups:
        if isinstance(group, _AssociationFile):
            item_ids = group.metadata.get("daily_report_items")
            if item_ids is None:
                continue
            if not isinstance(item_ids, Sequence) or isinstance(item_ids, (str, bytes, bytearray)):
                raise _input_failure()
            values.extend(item_ids)
            continue
        if isinstance(group, str):
            values.append(group)
            continue
        if isinstance(group, Sequence) and not isinstance(group, (str, bytes, bytearray)):
            for value in group:
                if not isinstance(value, str):
                    raise _input_failure()
                values.append(value)
            continue
        raise _input_failure()
    return tuple(values)


def _validated_associations(
    topic_records: Sequence[object],
    report_records: Sequence[object],
    item_by_id: dict[str, DailyReportItem],
) -> tuple[
    tuple[tuple[str, tuple[str, ...]], ...],
    tuple[tuple[str, tuple[str, ...], str | None, Evidence], ...],
]:
    topic_links: list[tuple[str, tuple[str, ...]]] = []
    claimed_topic_ids: set[str] = set()
    topic_ids_by_locator: dict[str, tuple[str, ...]] = {}

    def validate_ids(values: object) -> tuple[str, ...]:
        if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
            raise _input_failure()
        item_ids = tuple(values)
        if not all(isinstance(item_id, str) and item_id for item_id in item_ids):
            raise _input_failure()
        if len(item_ids) != len(set(item_ids)):
            raise _input_failure()
        if any(item_id not in item_by_id for item_id in item_ids):
            raise _input_failure()
        return item_ids

    for record in topic_records:
        if not isinstance(record, _AssociationFile):
            for item_id in _association_ids((record,)):
                if item_id not in item_by_id:
                    raise _input_failure()
            continue
        metadata = record.metadata
        if "daily_report_items" not in metadata:
            continue
        item_ids = validate_ids(metadata["daily_report_items"])
        if any(item_id in claimed_topic_ids for item_id in item_ids):
            raise _input_failure()
        claimed_topic_ids.update(item_ids)
        topic_ids_by_locator[record.locator] = item_ids
        if item_ids:
            topic_links.append((record.locator, item_ids))

    report_links: list[tuple[str, tuple[str, ...], str | None, Evidence]] = []
    for record in report_records:
        if not isinstance(record, _AssociationFile):
            for item_id in _association_ids((record,)):
                if item_id not in item_by_id:
                    raise _input_failure()
            continue
        metadata = record.metadata
        if "daily_report_items" in metadata:
            item_ids = validate_ids(metadata["daily_report_items"])
            if item_ids:
                report_links.append(
                    (record.locator, item_ids, None, Evidence.EXPLICIT_FRONTMATTER)
                )
            continue
        if "topic_locator" not in metadata:
            continue
        topic_locator = metadata["topic_locator"]
        if not isinstance(topic_locator, str) or topic_locator not in topic_ids_by_locator:
            raise _input_failure()
        item_ids = topic_ids_by_locator[topic_locator]
        if not item_ids:
            raise _input_failure()
        report_links.append(
            (
                record.locator,
                item_ids,
                topic_locator,
                Evidence.EXPLICIT_TOPIC_INHERITANCE,
            )
        )
    return tuple(topic_links), tuple(report_links)


def _sort_association_ids(item_ids: Sequence[str], item_order: dict[str, int]) -> tuple[str, ...]:
    return tuple(sorted(item_ids, key=lambda item_id: item_order[item_id]))


def trace_daily_impact(
    vault_root: Path,
    start: date,
    end: date,
    *,
    context: VerifiedDailyImpactContext,
    dry_run: bool = True,
) -> ImpactTrace:
    if type(dry_run) is not bool or dry_run is not True:
        raise _input_failure()
    if type(start) is not date or type(end) is not date or start > end:
        raise _input_failure()
    if not isinstance(context, VerifiedDailyImpactContext):
        raise _dependency_failure()
    _validate_context(context)

    fresh_context = load_verified_daily_impact_context(vault_root)
    if not isinstance(fresh_context, VerifiedDailyImpactContext):
        raise _dependency_failure()
    _validate_context(fresh_context)
    if fresh_context != context:
        raise _dependency_failure()

    documents = fresh_context.report_documents
    item_by_id: dict[str, DailyReportItem] = {}
    item_order: list[str] = []
    for document in documents:
        for item in document.quality_result.items:
            if item.item_id in item_by_id:
                raise _dependency_failure()
            item_by_id[item.item_id] = item
            item_order.append(item.item_id)

    topic_groups, report_groups = _read_association_files(vault_root)
    topic_associations, report_associations = _validated_associations(
        topic_groups,
        report_groups,
        item_by_id,
    )
    item_order_by_id = {item_id: index for index, item_id in enumerate(item_order)}

    in_range_ids = {
        item_id
        for item_id in item_order
        if start <= item_by_id[item_id].report_date <= end
    }
    item_link_values: list[ItemLink] = []
    try:
        for item_id in item_order:
            if item_id in in_range_ids:
                item = item_by_id[item_id]
                item_link_values.append(
                    ItemLink(
                        item_id=item_id,
                        report_locator=item.report_locator,
                        ordinal=item.ordinal,
                        title=item.title,
                        origin=item.origin,
                        quality_state=QualityState.PASSED,
                    )
                )
    except (TypeError, ValueError):
        raise _dependency_failure() from None

    item_links = tuple(item_link_values)
    retained_topic_values = tuple(
        (
            locator,
            _sort_association_ids(
                tuple(item_id for item_id in item_ids if item_id in in_range_ids),
                item_order_by_id,
            ),
        )
        for locator, item_ids in topic_associations
    )
    retained_report_values = tuple(
        (
            locator,
            _sort_association_ids(
                tuple(item_id for item_id in item_ids if item_id in in_range_ids),
                item_order_by_id,
            ),
            topic_locator,
            evidence,
        )
        for locator, item_ids, topic_locator, evidence in report_associations
    )
    linked_ids = {
        item_id
        for _, item_ids in retained_topic_values
        for item_id in item_ids
    }
    linked_ids.update(
        item_id
        for _, item_ids, _, _ in retained_report_values
        for item_id in item_ids
    )
    try:
        topic_links = tuple(
            TopicLink(
                topic_locator=locator,
                daily_report_items=item_ids,
                evidence=Evidence.EXPLICIT_FRONTMATTER,
            )
            for locator, item_ids in retained_topic_values
            if item_ids
        )
        report_links = tuple(
            ReportLink(
                report_locator=locator,
                topic_locator=topic_locator,
                daily_report_items=item_ids,
                evidence=evidence,
            )
            for locator, item_ids, topic_locator, evidence in retained_report_values
            if item_ids
        )
        return ImpactTrace(
            range_start=start,
            range_end=end,
            source_index_sha256=fresh_context.index_update.proposed_index_sha256,
            report_count=sum(start <= document.report_date <= end for document in documents),
            candidate_count=len(item_links),
            topic_count=len(topic_links),
            linked_candidate_count=len(linked_ids),
            unlinked_candidate_count=len(set(item_order) & in_range_ids) - len(linked_ids),
            item_links=item_links,
            topic_links=topic_links,
            report_links=report_links,
        )
    except (TypeError, ValueError):
        raise _dependency_failure() from None


def render_impact_trace_json(trace: ImpactTrace) -> str:
    if not isinstance(trace, ImpactTrace):
        raise _input_failure()
    return render_safe_json(trace)


def render_impact_trace_markdown(trace: ImpactTrace) -> str:
    if not isinstance(trace, ImpactTrace):
        raise _input_failure()
    render_safe_json(trace)
    lines = [
        "# Daily impact trace",
        f"Range: {trace.range_start.isoformat()} to {trace.range_end.isoformat()}",
        f"Source index SHA-256: {trace.source_index_sha256}",
        f"Reports: {trace.report_count}",
        f"Candidates: {trace.candidate_count}",
        f"Topics: {trace.topic_count}",
        f"Linked candidates: {trace.linked_candidate_count}",
        f"Unlinked candidates: {trace.unlinked_candidate_count}",
        "",
        "## Item links",
        "| item_id | report_locator | ordinal | origin | quality_state |",
        "|---|---|---:|---|---|",
    ]
    lines.extend(
        f"| {link.item_id} | {link.report_locator} | {link.ordinal} | "
        f"{link.origin.value} | {link.quality_state.value} |"
        for link in trace.item_links
    )
    lines.extend(
        [
            "",
            "## Topic links",
            "| topic_locator | daily_report_items | evidence |",
            "|---|---|---|",
        ]
    )
    lines.extend(
        f"| {link.topic_locator} | {','.join(link.daily_report_items)} | {link.evidence.value} |"
        for link in trace.topic_links
    )
    lines.extend(
        [
            "",
            "## Report links",
            "| report_locator | topic_locator | daily_report_items | evidence |",
            "|---|---|---|---|",
        ]
    )
    lines.extend(
        f"| {link.report_locator} | {link.topic_locator or ''} | "
        f"{','.join(link.daily_report_items)} | {link.evidence.value} |"
        for link in trace.report_links
    )
    return "\n".join(lines) + "\n"
