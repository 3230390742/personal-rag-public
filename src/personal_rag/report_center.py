"""Closed application service for desktop report inventory and quality checks."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field

from personal_rag.report_completion import (
    CompletionOutcome,
    ReportCompletionError,
    ReportCompletionQualityFailed,
    ReportCompletionRequest,
    complete_report,
    resolve_completion_paths,
)
from personal_rag.report_evidence import (
    ReportEvidenceError,
    select_current_report_evidence,
)
from personal_rag.report_followup import (
    ReportFollowupCounts,
    ReportFollowupFailure,
    ReportFollowupRequest,
    audit_report_followup,
)
from personal_rag.report_quality import (
    ReportQualityCounts,
    ReportQualityError,
    ReportQualityFailure,
    ReportQualityRequest,
    check_report,
)
from personal_rag.safe_capture import capture_file
from personal_rag.safety import scan_sensitive

if TYPE_CHECKING:
    from personal_rag.config import Settings


_REPORT_ID = re.compile(r"^[0-9a-f]{64}$")
_GENERATION = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
_REPORT_DIRECTORIES = {
    "draft": ("04_Outputs", "报告", "草稿"),
    "completed": ("04_Outputs", "报告", "已完成"),
}


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class ReportBucket(StrEnum):
    DRAFT = "draft"
    COMPLETED = "completed"


class ReportCenterErrorCode(StrEnum):
    INVENTORY_UNAVAILABLE = "report_inventory_unavailable"
    NOT_FOUND = "report_not_found"
    INVALID = "report_invalid"
    EVIDENCE_UNAVAILABLE = "report_evidence_unavailable"
    CONFIRMATION_REQUIRED = "report_confirmation_required"
    CHANGED = "report_changed"
    COMPLETION_BUSY = "report_completion_busy"
    DESTINATION_CONFLICT = "report_destination_conflict"
    QUALITY_FAILED = "report_quality_failed"
    FOLLOWUP_UNAVAILABLE = "report_followup_unavailable"
    OPEN_UNAVAILABLE = "report_open_unavailable"
    FAILED = "report_center_failed"


class ReportCenterError(RuntimeError):
    def __init__(self, code: ReportCenterErrorCode | str) -> None:
        try:
            self.code = ReportCenterErrorCode(code).value
        except (TypeError, ValueError):
            self.code = ReportCenterErrorCode.FAILED.value
        super().__init__(self.code)


class ReportSummaryView(_ClosedModel):
    id: str = Field(pattern=r"^[0-9a-f]{64}$")
    bucket: ReportBucket
    display_name: str = Field(min_length=1, max_length=255)
    filename: str = Field(min_length=1, max_length=255)
    modified_at: datetime


class ReportInventoryView(_ClosedModel):
    drafts: tuple[ReportSummaryView, ...]
    completed: tuple[ReportSummaryView, ...]
    read_at: datetime


class ReportRevision(_ClosedModel):
    report_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rag_evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    index_generation: str = Field(pattern=_GENERATION.pattern)


class ReportQualityView(_ClosedModel):
    passed: bool
    counts: ReportQualityCounts
    failures: tuple[ReportQualityFailure, ...]
    dataset_version: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")
    index_generation: str = Field(pattern=_GENERATION.pattern)
    revision: ReportRevision | None


class ReportFollowupView(_ClosedModel):
    status: Literal["ready"] = "ready"
    passed: bool
    counts: ReportFollowupCounts
    failures: tuple[ReportFollowupFailure, ...]
    affected_locators: tuple[str, ...]
    trusted_dataset_versions: tuple[str, ...]


class ReportFollowupUnavailableView(_ClosedModel):
    status: Literal["unavailable"] = "unavailable"
    error_code: Literal["report_followup_unavailable"] = "report_followup_unavailable"


class ReportCompletionView(_ClosedModel):
    outcome: CompletionOutcome
    report: ReportSummaryView
    followup: ReportFollowupView | ReportFollowupUnavailableView


@dataclass(frozen=True, slots=True)
class _ResolvedReport:
    summary: ReportSummaryView
    path: Path


def report_id(bucket: ReportBucket, filename: str) -> str:
    normalized = unicodedata.normalize("NFC", filename)
    payload = f"report-center-v1\0{bucket.value}\0{normalized}".encode()
    return hashlib.sha256(payload).hexdigest()


def _ordinary_kind(path: Path) -> tuple[str | None, os.stat_result]:
    metadata = path.lstat()
    attributes = getattr(metadata, "st_file_attributes", 0)
    if attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        return None, metadata
    if stat.S_ISDIR(metadata.st_mode):
        return "directory", metadata
    if stat.S_ISREG(metadata.st_mode):
        return "file", metadata
    return None, metadata


def _safe_filename(filename: str) -> bool:
    normalized = unicodedata.normalize("NFC", filename)
    return (
        filename == normalized
        and 1 <= len(filename) <= 255
        and filename not in {".", ".."}
        and "/" not in filename
        and "\\" not in filename
        and not any(ord(character) < 32 or ord(character) == 127 for character in filename)
        and not scan_sensitive(filename)
    )


def _display_name(bucket: ReportBucket, filename: str) -> str:
    stem = filename.removesuffix(".md")
    if bucket is ReportBucket.DRAFT:
        stem = stem.removesuffix("-草稿")
    if not stem:
        raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
    return stem


class ReportCenterService:
    def __init__(
        self,
        settings: Settings,
        *,
        opener: Callable[[Path], None] | None = None,
    ) -> None:
        self.settings = settings
        self.opener = opener

    def _report_directory(self, bucket: ReportBucket) -> Path:
        registry = self.settings.registry
        vault = Path(os.path.abspath(registry.vault_final_root))
        if _ordinary_kind(vault)[0] != "directory":
            raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
        current = vault
        for part in _REPORT_DIRECTORIES[bucket.value]:
            current = current / part
            if _ordinary_kind(current)[0] != "directory":
                raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
        resolved_vault = vault.resolve(strict=True)
        resolved_directory = current.resolve(strict=True)
        if resolved_directory != resolved_vault.joinpath(*_REPORT_DIRECTORIES[bucket.value]):
            raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
        return current

    def _scan_bucket(self, bucket: ReportBucket) -> tuple[_ResolvedReport, ...]:
        directory = self._report_directory(bucket)
        resolved_directory = directory.resolve(strict=True)
        reports: list[_ResolvedReport] = []
        for candidate in directory.iterdir():
            if candidate.suffix != ".md":
                continue
            reports.append(
                self._admit_candidate(
                    bucket,
                    candidate,
                    directory=directory,
                    resolved_directory=resolved_directory,
                )
            )
        reports.sort(
            key=lambda item: (
                -item.summary.modified_at.timestamp(),
                unicodedata.normalize("NFC", item.summary.filename),
            )
        )
        return tuple(reports)

    def _admit_candidate(
        self,
        bucket: ReportBucket,
        candidate: Path,
        *,
        directory: Path,
        resolved_directory: Path,
    ) -> _ResolvedReport:
        if candidate.parent != directory or not _safe_filename(candidate.name):
            raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
        kind, metadata = _ordinary_kind(candidate)
        if kind != "file" or candidate.resolve(strict=True).parent != resolved_directory:
            raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE)
        return _ResolvedReport(
            summary=ReportSummaryView(
                id=report_id(bucket, candidate.name),
                bucket=bucket,
                display_name=_display_name(bucket, candidate.name),
                filename=candidate.name,
                modified_at=datetime.fromtimestamp(metadata.st_mtime, tz=UTC),
            ),
            path=candidate,
        )

    def _scan(self) -> tuple[tuple[_ResolvedReport, ...], tuple[_ResolvedReport, ...]]:
        try:
            return (
                self._scan_bucket(ReportBucket.DRAFT),
                self._scan_bucket(ReportBucket.COMPLETED),
            )
        except ReportCenterError:
            raise
        except Exception:
            raise ReportCenterError(ReportCenterErrorCode.INVENTORY_UNAVAILABLE) from None

    def list_reports(self) -> ReportInventoryView:
        drafts, completed = self._scan()
        return ReportInventoryView(
            drafts=tuple(item.summary for item in drafts),
            completed=tuple(item.summary for item in completed),
            read_at=datetime.now(UTC),
        )

    def _resolve(
        self,
        report_id_value: str,
        *,
        expected: ReportBucket | None = None,
    ) -> _ResolvedReport:
        if not _REPORT_ID.fullmatch(report_id_value):
            raise ReportCenterError(ReportCenterErrorCode.NOT_FOUND)
        drafts, completed = self._scan()
        matches = tuple(
            item
            for item in (*drafts, *completed)
            if item.summary.id == report_id_value
        )
        if len(matches) != 1:
            raise ReportCenterError(ReportCenterErrorCode.NOT_FOUND)
        resolved = matches[0]
        if expected is not None and resolved.summary.bucket is not expected:
            raise ReportCenterError(ReportCenterErrorCode.INVALID)
        return resolved

    def check_report(self, report_id_value: str) -> ReportQualityView:
        resolved = self._resolve(report_id_value, expected=ReportBucket.DRAFT)
        try:
            evidence = select_current_report_evidence(self.settings)
            result = check_report(
                self.settings,
                ReportQualityRequest(
                    report_path=resolved.path,
                    rag_evidence_path=evidence.path,
                ),
            )
            if (
                result.rag_evidence_sha256 != evidence.sha256
                or result.rag_evidence.index_generation != evidence.index_generation
            ):
                raise ReportCenterError(ReportCenterErrorCode.CHANGED)
            return _quality_view(resolved, result)
        except ReportEvidenceError as error:
            code = (
                ReportCenterErrorCode.CHANGED
                if error.code == "report_evidence_changed"
                else ReportCenterErrorCode.EVIDENCE_UNAVAILABLE
            )
            raise ReportCenterError(code) from None
        except ReportQualityError as error:
            raise ReportCenterError(_quality_error_code(error.code)) from None
        except ReportCenterError:
            raise
        except Exception:
            raise ReportCenterError(ReportCenterErrorCode.FAILED) from None

    def complete_report(
        self,
        report_id_value: str,
        revision: ReportRevision,
        *,
        confirm: bool,
    ) -> ReportCompletionView:
        if confirm is not True:
            raise ReportCenterError(ReportCenterErrorCode.CONFIRMATION_REQUIRED)
        resolved = self._resolve(report_id_value, expected=ReportBucket.DRAFT)
        if revision.report_id != resolved.summary.id:
            raise ReportCenterError(ReportCenterErrorCode.CHANGED)
        evidence = self._select_evidence()
        if (
            evidence.sha256 != revision.rag_evidence_sha256
            or evidence.index_generation != revision.index_generation
        ):
            raise ReportCenterError(ReportCenterErrorCode.CHANGED)
        try:
            paths = resolve_completion_paths(self.settings, resolved.path)

            def revalidate_evidence():
                try:
                    return self._select_evidence()
                except ReportCenterError as error:
                    if error.code in {
                        ReportCenterErrorCode.CHANGED,
                        ReportCenterErrorCode.EVIDENCE_UNAVAILABLE,
                    }:
                        raise ReportCompletionError(
                            "report_completion_changed"
                        ) from None
                    raise

            completion_request = ReportCompletionRequest(
                report_path=resolved.path,
                rag_evidence_path=evidence.path,
                expected_report_sha256=revision.report_sha256,
                expected_rag_evidence_sha256=revision.rag_evidence_sha256,
                expected_index_generation=revision.index_generation,
            )
            completed = complete_report(
                self.settings,
                completion_request,
                evidence_selector=revalidate_evidence,
            )
        except ReportCompletionQualityFailed:
            raise ReportCenterError(ReportCenterErrorCode.QUALITY_FAILED) from None
        except ReportCompletionError as error:
            raise ReportCenterError(_completion_error_code(error.code)) from None
        except ReportQualityError as error:
            raise ReportCenterError(_quality_error_code(error.code)) from None
        except ReportCenterError:
            raise
        except Exception:
            raise ReportCenterError(ReportCenterErrorCode.FAILED) from None

        completed_filename = paths.target.absolute_path.name
        completed_summary = ReportSummaryView(
            id=report_id(ReportBucket.COMPLETED, completed_filename),
            bucket=ReportBucket.COMPLETED,
            display_name=_display_name(ReportBucket.COMPLETED, completed_filename),
            filename=completed_filename,
            modified_at=datetime.now(UTC),
        )
        try:
            completed_directory = self._report_directory(ReportBucket.COMPLETED)
            completed_report = self._admit_candidate(
                ReportBucket.COMPLETED,
                paths.target.absolute_path,
                directory=completed_directory,
                resolved_directory=completed_directory.resolve(strict=True),
            )
            completed_summary = completed_report.summary
            followup: ReportFollowupView | ReportFollowupUnavailableView = (
                self._audit_resolved(completed_report)
            )
        except Exception:
            followup = ReportFollowupUnavailableView()
        return ReportCompletionView(
            outcome=completed.outcome,
            report=completed_summary,
            followup=followup,
        )

    def audit_report(self, report_id_value: str) -> ReportFollowupView:
        resolved = self._resolve(report_id_value, expected=ReportBucket.COMPLETED)
        try:
            return self._audit_resolved(resolved)
        except ReportCenterError:
            raise
        except Exception:
            raise ReportCenterError(ReportCenterErrorCode.FOLLOWUP_UNAVAILABLE) from None

    def open_report(self, report_id_value: str) -> None:
        resolved = self._resolve(report_id_value)
        if self.opener is None:
            raise ReportCenterError(ReportCenterErrorCode.OPEN_UNAVAILABLE)
        try:
            captured = capture_file(
                resolved.path,
                expected_root=self._report_directory(resolved.summary.bucket),
            )
            self.opener(captured.final_path)
        except Exception:
            raise ReportCenterError(ReportCenterErrorCode.OPEN_UNAVAILABLE) from None

    def _audit_resolved(self, resolved: _ResolvedReport) -> ReportFollowupView:
        result = audit_report_followup(
            self.settings,
            ReportFollowupRequest(report_path=resolved.path),
        )
        return ReportFollowupView(
            passed=result.passed,
            counts=result.counts,
            failures=result.failures,
            affected_locators=result.affected_locators,
            trusted_dataset_versions=result.trusted_dataset_versions,
        )

    def _select_evidence(self):
        try:
            return select_current_report_evidence(self.settings)
        except ReportEvidenceError as error:
            code = (
                ReportCenterErrorCode.CHANGED
                if error.code == "report_evidence_changed"
                else ReportCenterErrorCode.EVIDENCE_UNAVAILABLE
            )
            raise ReportCenterError(code) from None


def _quality_error_code(code: str) -> ReportCenterErrorCode:
    if code == "report_missing":
        return ReportCenterErrorCode.NOT_FOUND
    if code in {"report_invalid", "report_outside_vault", "report_policy_mismatch"}:
        return ReportCenterErrorCode.INVALID
    if code == "rag_evidence_stale":
        return ReportCenterErrorCode.CHANGED
    if code in {
        "rag_evidence_invalid",
        "profile_current_unavailable",
        "evidence_capture_failed",
    }:
        return ReportCenterErrorCode.EVIDENCE_UNAVAILABLE
    return ReportCenterErrorCode.FAILED


def _completion_error_code(code: str) -> ReportCenterErrorCode:
    if code == "report_completion_busy":
        return ReportCenterErrorCode.COMPLETION_BUSY
    if code == "report_completion_destination_conflict":
        return ReportCenterErrorCode.DESTINATION_CONFLICT
    if code == "report_completion_changed":
        return ReportCenterErrorCode.CHANGED
    if code == "report_completion_source_invalid":
        return ReportCenterErrorCode.INVALID
    return ReportCenterErrorCode.FAILED


def _quality_view(resolved: _ResolvedReport, result) -> ReportQualityView:
    revision = None
    if result.passed:
        revision = ReportRevision(
            report_id=resolved.summary.id,
            report_sha256=result.report_sha256,
            rag_evidence_sha256=result.rag_evidence_sha256,
            index_generation=result.rag_evidence.index_generation,
        )
    return ReportQualityView(
        passed=result.passed,
        counts=result.counts,
        failures=result.failures,
        dataset_version=result.rag_evidence.dataset_version,
        index_generation=result.rag_evidence.index_generation,
        revision=revision,
    )
