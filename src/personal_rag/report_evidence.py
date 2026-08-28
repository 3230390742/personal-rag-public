"""Select current, trusted RAG evaluation evidence for report workflows."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from personal_rag.profile_manifest import read_current
from personal_rag.profile_types import ProfileName
from personal_rag.rag_eval import RagEvalError, load_trusted_rag_eval_report

if TYPE_CHECKING:
    from personal_rag.config import Settings


_CANONICAL_JSON_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.json$")


class ReportEvidenceErrorCode(StrEnum):
    UNAVAILABLE = "report_evidence_unavailable"
    CHANGED = "report_evidence_changed"


class ReportEvidenceError(RuntimeError):
    def __init__(self, code: ReportEvidenceErrorCode | str) -> None:
        try:
            self.code = ReportEvidenceErrorCode(code).value
        except (TypeError, ValueError):
            self.code = ReportEvidenceErrorCode.UNAVAILABLE.value
        super().__init__(self.code)


@dataclass(frozen=True, slots=True)
class SelectedReportEvidence:
    path: Path
    sha256: str
    dataset_version: str
    index_generation: str
    created_at: datetime


def select_current_report_evidence(settings: Settings) -> SelectedReportEvidence:
    """Return the newest trusted passed Both evidence for the stable AI generation."""

    try:
        profile = settings.registry.get(ProfileName.AI_RESEARCH)
        before = read_current(profile.root)
        if before.profile is not ProfileName.AI_RESEARCH:
            raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
        audit_root = _validated_audit_root(settings.data_dir)
        candidates = sorted(audit_root.iterdir(), key=lambda path: path.name.casefold())
        selected: SelectedReportEvidence | None = None
        for candidate in candidates:
            if not _CANONICAL_JSON_NAME.fullmatch(candidate.name):
                continue
            if candidate.parent != audit_root or not _ordinary_file(candidate):
                raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
            try:
                trusted = load_trusted_rag_eval_report(candidate)
                payload = trusted.payload
                runtime = payload["runtime"]
                dataset = payload["dataset"]
                generation = runtime["index_generation"]
                dataset_version = dataset["version"]
                created_at = datetime.strptime(
                    payload["created_at"], "%Y-%m-%dT%H:%M:%SZ"
                ).replace(tzinfo=UTC)
            except (KeyError, TypeError, ValueError, RagEvalError):
                continue
            if type(generation) is not str or type(dataset_version) is not str:
                continue
            if generation != before.generation:
                continue
            candidate_evidence = SelectedReportEvidence(
                path=candidate,
                sha256=trusted.sha256,
                dataset_version=dataset_version,
                index_generation=generation,
                created_at=created_at,
            )
            if selected is None or (candidate_evidence.created_at, candidate.name) > (
                selected.created_at,
                selected.path.name,
            ):
                selected = candidate_evidence

        after = read_current(profile.root)
        if after.profile is not ProfileName.AI_RESEARCH:
            raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
        if after != before:
            raise ReportEvidenceError(ReportEvidenceErrorCode.CHANGED)
        if selected is None:
            raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
        return selected
    except ReportEvidenceError:
        raise
    except Exception:
        raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE) from None


def _ordinary_path(path: Path, expected_type: int) -> bool:
    metadata = path.lstat()
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_IFMT(metadata.st_mode) == expected_type and not bool(
        attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _ordinary_directory(path: Path) -> bool:
    return _ordinary_path(path, stat.S_IFDIR)


def _ordinary_file(path: Path) -> bool:
    return _ordinary_path(path, stat.S_IFREG)


def _validated_audit_root(data_dir: Path) -> Path:
    """Validate every existing segment before traversing the evidence directory."""
    configured_root = Path(os.path.abspath(data_dir))
    if not _ordinary_directory(configured_root):
        raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
    current = configured_root
    for part in ("audit", "rag-eval"):
        current = current / part
        if not _ordinary_directory(current):
            raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE)
    try:
        resolved_root = configured_root.resolve(strict=True)
        resolved_current = current.resolve(strict=True)
    except OSError:
        raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE) from None
    try:
        resolved_current.relative_to(resolved_root)
    except ValueError:
        raise ReportEvidenceError(ReportEvidenceErrorCode.UNAVAILABLE) from None
    return current
