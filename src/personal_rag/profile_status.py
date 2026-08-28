"""Read-only profile status helpers that never acquire READY runtime ownership."""

from __future__ import annotations

from pathlib import Path
from typing import TypedDict

from personal_rag.config import Settings
from personal_rag.generation import BuildAction, BuildReport
from personal_rag.profile_locks import KernelLockBusy, LockOrderError, ProfileLocks
from personal_rag.profile_manifest import (
    CurrentValidationError,
    ManifestV2,
    read_current,
    read_manifest,
)
from personal_rag.profile_types import ProfileName


class ProfileStatus(TypedDict):
    state: str
    documents: int
    chunks: int
    generation: str | None
    count_match: bool
    busy: bool
    cloud_allowed: bool


def profile_statuses(settings: Settings) -> dict[str, ProfileStatus]:
    """Return both profile states from hash-bound CURRENT + manifest only."""

    registry = settings.registry
    result: dict[str, ProfileStatus] = {}
    for name in registry.names:
        profile = registry.get(name)
        status: ProfileStatus = {
            "state": "empty",
            "documents": 0,
            "chunks": 0,
            "generation": None,
            "count_match": True,
            "busy": _is_profile_busy(registry.locks(name)),
            "cloud_allowed": profile.cloud_allowed,
        }
        try:
            pointer = read_current(profile.root)
            manifest = read_manifest(pointer.manifest_path(profile.root))
        except CurrentValidationError:
            result[name.value] = status
            continue
        status.update(
            {
                "state": "ready",
                "documents": manifest.summary.documents,
                "chunks": manifest.summary.chunks,
                "generation": pointer.generation,
                "count_match": _build_report_matches_manifest(
                    pointer.generation_path(profile.root),
                    pointer.generation,
                    manifest,
                ),
            }
        )
        result[name.value] = status
    return result


def select_profile_status(settings: Settings, profile: ProfileName | str) -> ProfileStatus:
    return profile_statuses(settings)[ProfileName(profile).value]


def _is_profile_busy(locks: ProfileLocks) -> bool:
    for factory_name in ("build", "activate"):
        try:
            factory = getattr(locks, factory_name)
            with factory(blocking=False):
                pass
        except (KernelLockBusy, LockOrderError, OSError):
            return True
    return False


def _build_report_matches_manifest(
    generation_path: Path,
    generation: str,
    manifest: ManifestV2,
) -> bool:
    try:
        report_path = generation_path / "build-report.json"
        report = BuildReport.model_validate_json(report_path.read_text(encoding="utf-8"))
        return (
            report.action is BuildAction.BUILD_READY
            and report.profile is manifest.profile
            and report.after_generation == generation
            and report.counts.documents == manifest.summary.documents
            and report.counts.chunks == manifest.summary.chunks
            and report.counts.denied == manifest.summary.denied
            and report.counts.foreign_points == 0
            and report.document_id_hashes == tuple(sorted(manifest.documents))
            and report.error_codes == ()
        )
    except Exception:
        return False
