"""Deterministic completion contracts for quality-gated AI research reports."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal, Protocol
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from personal_rag.profile_locks import KernelLock, KernelLockBusy
from personal_rag.report_quality import (
    ReportCandidate,
    ReportPath,
    ReportQualityError,
    ReportQualityRequest,
    ReportQualityResult,
    check_report_candidate,
    parse_admitted_report_candidate,
    resolve_report_path,
)
from personal_rag.safety import scan_sensitive
from personal_rag.windows_report_fs import (
    LockedWindowsFile,
    PinnedReportTransition,
    WindowsDestinationConflict,
    WindowsReportFsChanged,
    WindowsReportFsNotAtomic,
    pinned_report_transition,
)

if TYPE_CHECKING:
    from personal_rag.config import Settings


class ReportEvidenceSelection(Protocol):
    @property
    def path(self) -> Path: ...

    @property
    def sha256(self) -> str: ...

    @property
    def index_generation(self) -> str: ...


ReportEvidenceSelector = Callable[[], ReportEvidenceSelection]


class _ClosedModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        allow_inf_nan=False,
    )


class CompletionOutcome(StrEnum):
    COMPLETED = "completed"
    ALREADY_COMPLETED = "already_completed"


class ReportCompletionErrorCode(StrEnum):
    BUSY = "report_completion_busy"
    SOURCE_INVALID = "report_completion_source_invalid"
    DESTINATION_CONFLICT = "report_completion_destination_conflict"
    CHANGED = "report_completion_changed"
    NOT_ATOMIC = "report_completion_not_atomic"
    FAILED = "report_completion_failed"


class ReportCompletionError(RuntimeError):
    def __init__(self, code: ReportCompletionErrorCode | str) -> None:
        try:
            self.code = ReportCompletionErrorCode(code).value
        except (TypeError, ValueError):
            self.code = ReportCompletionErrorCode.FAILED.value
        super().__init__(self.code)


class ReportCompletionQualityFailed(RuntimeError):
    def __init__(self, result: ReportQualityResult) -> None:
        self.result = result
        super().__init__("report_quality_failed")


class _ExpectedRevisionChanged(ReportCompletionError):
    def __init__(self) -> None:
        super().__init__(ReportCompletionErrorCode.CHANGED)


class ReportCompletionRequest(_ClosedModel):
    report_path: Path
    rag_evidence_path: Path
    expected_report_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )
    expected_rag_evidence_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )
    expected_index_generation: str | None = Field(
        default=None,
        pattern=r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$",
    )

    @model_validator(mode="after")
    def _expected_revision_is_all_or_none(self) -> ReportCompletionRequest:
        values = (
            self.expected_report_sha256,
            self.expected_rag_evidence_sha256,
            self.expected_index_generation,
        )
        if any(value is not None for value in values) and not all(
            value is not None for value in values
        ):
            raise ValueError("expected revision must be complete")
        return self


class ReportCompletionResult(_ClosedModel):
    schema_version: Literal[1] = 1
    outcome: CompletionOutcome
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rag_evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    index_generation: str = Field(
        pattern=r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$"
    )
    exit_code: Literal[0] = 0


@dataclass(frozen=True, slots=True)
class CompletionPaths:
    source: ReportPath
    target: ReportPath


def resolve_completion_paths(
    settings: Settings,
    report_path: Path,
) -> CompletionPaths:
    try:
        source = resolve_report_path(settings, report_path)
    except ReportQualityError as error:
        if error.code == "report_outside_vault":
            raise ReportCompletionError("report_completion_source_invalid") from None
        raise

    parts = PurePosixPath(source.relative_path).parts
    if (
        len(parts) != 4
        or tuple(part.casefold() for part in parts[:3])
        != ("04_outputs", "报告", "草稿")
        or not parts[3].endswith(".md")
    ):
        raise ReportCompletionError("report_completion_source_invalid")

    stem = parts[3][:-3]
    if stem.endswith("-草稿"):
        stem = stem[:-3]
    if not stem or stem in {".", ".."}:
        raise ReportCompletionError("report_completion_source_invalid")

    target_relative = PurePosixPath(
        "04_Outputs",
        "报告",
        "已完成",
        f"{stem}.md",
    )
    target = resolve_report_path(
        settings,
        source.boundary / Path(*target_relative.parts),
    )
    return CompletionPaths(source=source, target=target)


_TOP_LEVEL_MUTABLE = re.compile(r"^(status|updated):(?:[ \t].*)?$")


def _ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    return ""


def render_completed_report_bytes(candidate: ReportCandidate, today: date) -> bytes:
    updated = candidate.metadata.get("updated")
    status = candidate.metadata.get("status")
    if (
        type(updated) is not date
        or type(status) is not str
        or status not in {"draft", "done"}
    ):
        raise ReportCompletionError("report_completion_source_invalid")
    try:
        lines = candidate.raw.decode("utf-8").splitlines(keepends=True)
    except UnicodeError:
        raise ReportCompletionError("report_completion_source_invalid") from None
    if not lines or lines[0].removesuffix(_ending(lines[0])) != "---":
        raise ReportCompletionError("report_completion_source_invalid")
    closing = next(
        (
            index
            for index, line in enumerate(lines[1:], start=1)
            if line.removesuffix(_ending(line)) == "---"
        ),
        None,
    )
    if closing is None:
        raise ReportCompletionError("report_completion_source_invalid")

    indexes: dict[str, int] = {}
    for index in range(1, closing):
        value = lines[index].removesuffix(_ending(lines[index]))
        match = _TOP_LEVEL_MUTABLE.fullmatch(value)
        if match is None:
            continue
        key = match.group(1)
        if key in indexes:
            raise ReportCompletionError("report_completion_source_invalid")
        indexes[key] = index
    if set(indexes) != {"status", "updated"}:
        raise ReportCompletionError("report_completion_source_invalid")
    if status == "done" and updated >= today:
        return candidate.raw

    status_index = indexes["status"]
    updated_index = indexes["updated"]
    lines[status_index] = f"status: done{_ending(lines[status_index])}"
    lines[updated_index] = (
        f"updated: {max(updated, today).isoformat()}"
        f"{_ending(lines[updated_index])}"
    )
    return "".join(lines).encode("utf-8")


def _assert_safe_result(result: ReportCompletionResult) -> None:
    payload = result.model_dump(mode="json")
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        allow_nan=False,
    )
    if scan_sensitive(encoded) or any(
        marker in encoded.casefold()
        for marker in (
            "\\",
            "/",
            "path",
            "title",
            "topic",
            "source",
            "metadata",
        )
    ):
        raise ReportCompletionError("report_completion_failed")


def render_report_completion_json(result: ReportCompletionResult) -> str:
    _assert_safe_result(result)
    return json.dumps(
        result.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def render_report_completion_text(result: ReportCompletionResult) -> str:
    _assert_safe_result(result)
    return "\n".join(
        (
            f"Report completion: {result.outcome.value.upper()}",
            f"Report SHA-256: {result.report_sha256}",
            f"RAG evidence SHA-256: {result.rag_evidence_sha256}",
            f"RAG generation: {result.index_generation}",
        )
    )


def _passed_gate(
    settings: Settings,
    request: ReportCompletionRequest,
    path: Path,
    candidate: ReportCandidate,
) -> ReportQualityResult:
    result = check_report_candidate(
        settings,
        ReportQualityRequest(
            report_path=path,
            rag_evidence_path=request.rag_evidence_path,
        ),
        candidate,
    )
    if not result.passed:
        raise ReportCompletionQualityFailed(result)
    return result


def _require_expected_revision(
    request: ReportCompletionRequest,
    result: ReportQualityResult,
    *,
    compare_report: bool,
) -> None:
    if request.expected_report_sha256 is None:
        return
    if (
        (compare_report and result.report_sha256 != request.expected_report_sha256)
        or result.rag_evidence_sha256 != request.expected_rag_evidence_sha256
        or result.rag_evidence.index_generation != request.expected_index_generation
    ):
        raise _ExpectedRevisionChanged


def _write_synced_temporary(temporary: Path, raw: bytes) -> None:
    with temporary.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def _locked_candidate(
    admitted: ReportPath,
    locked: LockedWindowsFile,
    expected_sha256: str | None = None,
) -> ReportCandidate:
    captured = locked.capture()
    if expected_sha256 is not None and captured.sha256 != expected_sha256:
        raise ReportCompletionError("report_completion_changed")
    try:
        candidate = parse_admitted_report_candidate(admitted, captured.raw)
    except ReportQualityError:
        raise ReportCompletionError("report_completion_changed") from None
    if candidate.report_sha256 != captured.sha256:
        raise ReportCompletionError("report_completion_changed")
    return candidate


@contextmanager
def _write_replacement(
    transition: PinnedReportTransition,
    locked: LockedWindowsFile,
    candidate: ReportCandidate,
    raw: bytes,
) -> Iterator[LockedWindowsFile]:
    source = candidate.path.absolute_path
    temporary = source.with_name(f".{source.name}.{uuid4().hex}.tmp")
    replacement_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        _write_synced_temporary(temporary, raw)
    except Exception:
        transition.discard_verified(temporary, replacement_sha256)
        raise
    with transition.replace_source(
        locked,
        temporary,
        expected_original_sha256=candidate.report_sha256,
        expected_replacement_sha256=replacement_sha256,
    ) as replacement:
        yield replacement


def _success(
    outcome: CompletionOutcome,
    result: ReportQualityResult,
) -> ReportCompletionResult:
    return ReportCompletionResult(
        outcome=outcome,
        report_sha256=result.report_sha256,
        rag_evidence_sha256=result.rag_evidence_sha256,
        index_generation=result.rag_evidence.index_generation,
    )


def _already_completed(
    settings: Settings,
    request: ReportCompletionRequest,
    transition: PinnedReportTransition,
) -> ReportCompletionResult:
    target = transition.target
    if not target.exists():
        raise ReportQualityError("report_missing")
    # The completed-file format does not carry source provenance. A revision-bound
    # retry therefore cannot prove that this target originated from the confirmed
    # bytes; preserve idempotency only for unbound CLI callers.
    if request.expected_report_sha256 is not None:
        raise ReportCompletionError("report_completion_changed")
    with transition.open_target() as locked:
        admitted = resolve_report_path(settings, target)
        candidate = _locked_candidate(admitted, locked)
        if candidate.metadata.get("status") != "done":
            raise ReportCompletionError("report_completion_source_invalid")
        result = _passed_gate(settings, request, target, candidate)
        _require_expected_revision(request, result, compare_report=False)
        _locked_candidate(admitted, locked, result.report_sha256)
        if transition.source.exists():
            raise ReportCompletionError("report_completion_destination_conflict")
    return _success(CompletionOutcome.ALREADY_COMPLETED, result)


def _finish_locked(
    settings: Settings,
    request: ReportCompletionRequest,
    transition: PinnedReportTransition,
    locked: LockedWindowsFile,
    admitted: ReportPath,
    evidence_selector: ReportEvidenceSelector | None = None,
) -> ReportCompletionResult:
    candidate = _locked_candidate(admitted, locked)
    second = _passed_gate(settings, request, transition.source, candidate)
    _require_expected_revision(request, second, compare_report=False)
    _locked_candidate(admitted, locked, second.report_sha256)
    if evidence_selector is not None:
        try:
            latest = evidence_selector()
            evidence_matches = (
                latest.sha256 == request.expected_rag_evidence_sha256
                and latest.index_generation == request.expected_index_generation
                and latest.path == request.rag_evidence_path
            )
        except ReportCompletionError:
            raise
        except Exception:
            raise _ExpectedRevisionChanged from None
        if not evidence_matches:
            raise _ExpectedRevisionChanged
    try:
        transition.move_source(locked, expected_sha256=second.report_sha256)
    except WindowsDestinationConflict:
        raise ReportCompletionError(
            "report_completion_destination_conflict"
        ) from None
    return _success(CompletionOutcome.COMPLETED, second)


def _complete_locked(
    settings: Settings,
    request: ReportCompletionRequest,
    today: date,
    evidence_selector: ReportEvidenceSelector | None = None,
) -> ReportCompletionResult:
    paths = resolve_completion_paths(settings, request.report_path)
    try:
        with pinned_report_transition(
            paths.source.boundary,
            paths.source.absolute_path,
            paths.target.absolute_path,
        ) as transition:
            if not transition.source.exists():
                return _already_completed(settings, request, transition)
            with transition.protect_active_transition():
                if transition.target.exists():
                    raise ReportCompletionError(
                        "report_completion_destination_conflict"
                    )

                admitted = resolve_report_path(settings, transition.source)
                with transition.open_source() as locked:
                    candidate = _locked_candidate(
                        admitted,
                        locked,
                        request.expected_report_sha256,
                    )
                    first = _passed_gate(
                        settings,
                        request,
                        transition.source,
                        candidate,
                    )
                    _require_expected_revision(request, first, compare_report=True)
                    candidate = _locked_candidate(
                        admitted,
                        locked,
                        first.report_sha256,
                    )
                    rendered = render_completed_report_bytes(candidate, today)
                    if rendered == candidate.raw:
                        return _finish_locked(
                            settings,
                            request,
                            transition,
                            locked,
                            admitted,
                            evidence_selector,
                        )
                    with _write_replacement(
                        transition,
                        locked,
                        candidate,
                        rendered,
                    ) as replacement:
                        try:
                            return _finish_locked(
                                settings,
                                request,
                                transition,
                                replacement,
                                admitted,
                                evidence_selector,
                            )
                        except (
                            ReportCompletionError,
                            ReportCompletionQualityFailed,
                            ReportQualityError,
                        ):
                            if request.expected_report_sha256 is None:
                                raise
                            rendered_candidate = _locked_candidate(admitted, replacement)
                            with _write_replacement(
                                transition,
                                replacement,
                                rendered_candidate,
                                candidate.raw,
                            ) as restored:
                                _locked_candidate(
                                    admitted,
                                    restored,
                                    request.expected_report_sha256,
                                )
                            raise
    except WindowsReportFsChanged:
        raise ReportCompletionError("report_completion_changed") from None
    except WindowsReportFsNotAtomic:
        raise ReportCompletionError("report_completion_not_atomic") from None


def complete_report(
    settings: Settings,
    request: ReportCompletionRequest,
    *,
    today: date | None = None,
    evidence_selector: ReportEvidenceSelector | None = None,
) -> ReportCompletionResult:
    lock_path = settings.data_dir / "locks" / "report-completion.lock"
    try:
        with KernelLock(lock_path, blocking=False):
            return _complete_locked(
                settings,
                request,
                today or date.today(),
                evidence_selector,
            )
    except KernelLockBusy:
        raise ReportCompletionError("report_completion_busy") from None
    except (ReportCompletionError, ReportCompletionQualityFailed, ReportQualityError):
        raise
    except Exception:
        raise ReportCompletionError("report_completion_failed") from None
