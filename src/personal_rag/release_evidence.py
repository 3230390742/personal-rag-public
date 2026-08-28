from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

from personal_rag.profiles import DEFAULT_AI_PROFILE_ROOT, DEFAULT_PERSONAL_PROFILE_ROOT

_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_CREATED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
_BACKUP_CREATED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_PHASES = ("source", "database", "build", "lifecycle", "ui", "performance", "promote")
_CANDIDATE_PHASES = ("source", "database", "build", "lifecycle", "ui", "performance")
_PRODUCT_PREFIXES = (
    "src/",
    "web/",
    "scripts/",
    "installer/",
    "tests/",
    "docs/superpowers/specs/",
    "docs/superpowers/plans/",
)
_PRODUCT_FILES = {
    "06_Skills/RAG 使用说明.md",
    "README.md",
    "pyproject.toml",
    "uv.lock",
}
_UNINSTALLER_FILE = re.compile(r"^unins[0-9]{3}\.(?:exe|dat)$")
_PROFILE_ROOT_KEYS = {
    "RAG_AI_PROFILE_ROOT": DEFAULT_AI_PROFILE_ROOT,
    "RAG_PERSONAL_PROFILE_ROOT": DEFAULT_PERSONAL_PROFILE_ROOT,
}
_RELEASE_EVIDENCE_WINDOWS = os.name == "nt"
SafeMetric = int | float | bool | None


class ReleaseVerificationError(RuntimeError):
    def __init__(self, code: str) -> None:
        if not _SAFE_TOKEN.fullmatch(code):
            code = "unsafe_evidence"
        self.code = code
        super().__init__(code)


def _safe_token(value: str) -> str:
    if not isinstance(value, str) or not _SAFE_TOKEN.fullmatch(value):
        raise ReleaseVerificationError("unsafe_evidence")
    return value


@dataclass(frozen=True, slots=True)
class PhaseEvidence:
    status: Literal["passed", "failed", "skipped"]
    error_code: str | None = None
    metrics: Mapping[str, SafeMetric] = field(default_factory=dict)

    def validate(self) -> None:
        _safe_token(self.status)
        if self.error_code is not None:
            _safe_token(self.error_code)
        for key, value in self.metrics.items():
            _safe_token(key)
            if value is not None and type(value) not in {int, float, bool}:
                raise ReleaseVerificationError("unsafe_evidence")
            if type(value) is float and not math.isfinite(value):
                raise ReleaseVerificationError("unsafe_evidence")


@dataclass(frozen=True, slots=True)
class ArtifactEvidence:
    filename: str
    size: int
    sha256: str

    def validate(self) -> None:
        _safe_token(self.filename)
        if (
            Path(self.filename).name != self.filename
            or type(self.size) is not int
            or self.size < 1
        ):
            raise ReleaseVerificationError("unsafe_evidence")
        if not _SHA256.fullmatch(self.sha256):
            raise ReleaseVerificationError("unsafe_evidence")


@dataclass(frozen=True, slots=True)
class PayloadFileEvidence:
    relative_path: str
    size: int
    sha256: str

    def validate(self) -> None:
        if not isinstance(self.relative_path, str):
            raise ReleaseVerificationError("rollback_payload_unexpected_path")
        parts = self.relative_path.split("/")
        canonical = PurePosixPath(self.relative_path)
        if (
            self.relative_path != "PersonalKnowledgeBase.exe"
            and (len(parts) < 2 or parts[0] != "_internal")
        ):
            raise ReleaseVerificationError("rollback_payload_unexpected_path")
        if (
            "\\" in self.relative_path
            or ":" in self.relative_path
            or canonical.is_absolute()
            or canonical.as_posix() != self.relative_path
            or any(part in {"", ".", ".."} for part in parts)
        ):
            raise ReleaseVerificationError("rollback_payload_unexpected_path")
        if (
            type(self.size) is not int
            or self.size < 0
            or not isinstance(self.sha256, str)
            or not _SHA256.fullmatch(self.sha256)
        ):
            raise ReleaseVerificationError("unsafe_evidence")


@dataclass(frozen=True, slots=True)
class PayloadManifest:
    files: tuple[PayloadFileEvidence, ...]

    def validate(self) -> None:
        if not self.files:
            raise ReleaseVerificationError("rollback_payload_empty")
        for item in self.files:
            item.validate()
        paths = tuple(item.relative_path for item in self.files)
        if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
            raise ReleaseVerificationError("rollback_payload_manifest_invalid")
        if "PersonalKnowledgeBase.exe" not in paths:
            raise ReleaseVerificationError("rollback_exe_missing")


@dataclass(frozen=True, slots=True)
class ProtectedStateEvidence:
    chat_database_sha256: str
    ai_current_sha256: str
    personal_current_sha256: str
    protected_worktree_status_sha256: str
    daily_reports_sha256: str

    def validate(self) -> None:
        for value in (
            self.chat_database_sha256,
            self.ai_current_sha256,
            self.personal_current_sha256,
            self.protected_worktree_status_sha256,
            self.daily_reports_sha256,
        ):
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ReleaseVerificationError("unsafe_evidence")


@dataclass(frozen=True, slots=True)
class RollbackEvidence:
    version: str
    installed_exe_sha256: str
    payload_manifest: ArtifactEvidence
    installer: ArtifactEvidence

    def validate(self) -> None:
        _safe_token(self.version)
        if not _SHA256.fullmatch(self.installed_exe_sha256):
            raise ReleaseVerificationError("unsafe_evidence")
        self.payload_manifest.validate()
        self.installer.validate()
        expected_installer = f"PersonalKnowledgeBase-Setup-{self.version}.exe"
        if self.payload_manifest.filename != f"PersonalKnowledgeBase-Payload-{self.version}.json":
            raise ReleaseVerificationError("rollback_artifacts_invalid")
        if self.installer.filename != expected_installer:
            raise ReleaseVerificationError("rollback_artifacts_invalid")


@dataclass(frozen=True, slots=True)
class ReleaseReport:
    version: str
    git_commit: str
    artifacts: tuple[ArtifactEvidence, ...]
    rollback: RollbackEvidence
    tools: Mapping[str, str]
    phases: dict[str, PhaseEvidence]

    def validate(self) -> None:
        _safe_token(self.version)
        if not isinstance(self.git_commit, str) or not _COMMIT.fullmatch(
            self.git_commit
        ):
            raise ReleaseVerificationError("unsafe_evidence")
        expected = (
            "PersonalKnowledgeBase.exe",
            f"PersonalKnowledgeBase-Setup-{self.version}.exe",
        )
        if tuple(item.filename for item in self.artifacts) != expected:
            raise ReleaseVerificationError("candidate_artifacts_invalid")
        if len({item.filename for item in self.artifacts}) != len(self.artifacts):
            raise ReleaseVerificationError("candidate_artifacts_invalid")
        if set(self.phases) != set(_PHASES):
            raise ReleaseVerificationError("incomplete_release_phases")
        for artifact in self.artifacts:
            artifact.validate()
        for key, value in self.tools.items():
            _safe_token(key)
            _safe_token(value)
        for name, phase in self.phases.items():
            _safe_token(name)
            phase.validate()
        self.rollback.validate()
        if self.rollback.version == self.version:
            raise ReleaseVerificationError("rollback_version_mismatch")


@dataclass(frozen=True, slots=True)
class CandidateSnapshot:
    report: ReleaseReport
    sha256: str

    def validate(self) -> None:
        self.report.validate()
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise ReleaseVerificationError("unsafe_evidence")


@dataclass(frozen=True, slots=True)
class DailyTaskEvidence:
    enabled: bool
    state_ready: bool
    maintenance_window_clear: bool

    def validate(self) -> None:
        if any(
            type(value) is not bool
            for value in (
                self.enabled,
                self.state_ready,
                self.maintenance_window_clear,
            )
        ):
            raise ReleaseVerificationError("daily_task_maintenance_conflict")


@dataclass(frozen=True, slots=True)
class PromotionDailyTaskEvidence:
    before_backup: DailyTaskEvidence
    before_install: DailyTaskEvidence
    after_final_close: DailyTaskEvidence

    def validate(self) -> None:
        self.before_backup.validate()
        self.before_install.validate()
        self.after_final_close.validate()


@dataclass(frozen=True, slots=True)
class PromoteReceipt:
    version: str
    git_commit: str
    candidate_report_sha256: str
    candidate_exe: ArtifactEvidence
    candidate_installer: ArtifactEvidence
    rollback: RollbackEvidence
    backup_receipt: ArtifactEvidence
    installed_exe_sha256: str
    installed_config_version: str
    protected_before: ProtectedStateEvidence
    protected_after: ProtectedStateEvidence
    daily_task: PromotionDailyTaskEvidence
    phase: PhaseEvidence

    def validate(self) -> None:
        _safe_token(self.version)
        if not isinstance(self.git_commit, str) or not _COMMIT.fullmatch(
            self.git_commit
        ):
            raise ReleaseVerificationError("unsafe_evidence")
        for value in (
            self.candidate_report_sha256,
            self.installed_exe_sha256,
        ):
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ReleaseVerificationError("unsafe_evidence")
        self.candidate_exe.validate()
        self.candidate_installer.validate()
        self.rollback.validate()
        self.backup_receipt.validate()
        if self.backup_receipt.filename != "backup-receipt.json":
            raise ReleaseVerificationError("promotion_receipt_invalid")
        _safe_token(self.installed_config_version)
        self.protected_before.validate()
        self.protected_after.validate()
        self.daily_task.validate()
        self.phase.validate()


def _utf16_ordinal_key(value: str) -> bytes:
    return value.encode("utf-16-be", errors="surrogatepass")


@dataclass(frozen=True, slots=True)
class BackupTreeEntryEvidence:
    relative_path: str
    kind: Literal["file", "directory"]
    size: int
    sha256: str | None

    def validate(self) -> None:
        if not isinstance(self.relative_path, str):
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        parts = self.relative_path.split("/")
        canonical = PurePosixPath(self.relative_path)
        if (
            not parts
            or "\\" in self.relative_path
            or ":" in self.relative_path
            or canonical.is_absolute()
            or canonical.as_posix() != self.relative_path
            or any(part in {"", ".", ".."} for part in parts)
        ):
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        if self.kind == "directory":
            if type(self.size) is not int or self.size != 0 or self.sha256 is not None:
                raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        elif self.kind == "file":
            if (
                type(self.size) is not int
                or self.size < 0
                or not isinstance(self.sha256, str)
                or not _SHA256.fullmatch(self.sha256)
            ):
                raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        else:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")


@dataclass(frozen=True, slots=True)
class BackupTreeEvidence:
    present: bool
    entries: tuple[BackupTreeEntryEvidence, ...]

    def validate(self) -> None:
        if type(self.present) is not bool:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        for entry in self.entries:
            entry.validate()
        paths = tuple(entry.relative_path for entry in self.entries)
        if paths != tuple(sorted(paths, key=_utf16_ordinal_key)) or len(paths) != len(
            set(paths)
        ):
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        if not self.present and self.entries:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")


@dataclass(frozen=True, slots=True)
class BackupArtifactEvidence:
    present: bool
    artifact: ArtifactEvidence | None

    def validate(self, expected_filename: str, *, required: bool = False) -> None:
        if type(self.present) is not bool or (required and not self.present):
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        if self.present:
            if self.artifact is None:
                raise ReleaseVerificationError("promotion_backup_receipt_invalid")
            self.artifact.validate()
            if self.artifact.filename != expected_filename:
                raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        elif self.artifact is not None:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")


@dataclass(frozen=True, slots=True)
class PromotionBackupReceipt:
    schema_version: int
    release: str
    rollback_version: str
    created_at: str
    installed_payload: BackupTreeEvidence
    rollback_manifest: BackupArtifactEvidence
    rollback_installer: BackupArtifactEvidence
    install_config: BackupArtifactEvidence
    chat_database: BackupArtifactEvidence
    uninstall_registry: BackupArtifactEvidence
    start_menu: BackupTreeEvidence
    flclash_receipt: BackupArtifactEvidence

    def validate(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        _safe_token(self.release)
        _safe_token(self.rollback_version)
        if not isinstance(self.created_at, str) or not _BACKUP_CREATED_AT.fullmatch(
            self.created_at
        ):
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        self.installed_payload.validate()
        if not self.installed_payload.present or not self.installed_payload.entries:
            raise ReleaseVerificationError("promotion_backup_receipt_invalid")
        self.rollback_manifest.validate(
            f"PersonalKnowledgeBase-Payload-{self.rollback_version}.json",
            required=True,
        )
        self.rollback_installer.validate(
            f"PersonalKnowledgeBase-Setup-{self.rollback_version}.exe",
            required=True,
        )
        self.install_config.validate("install.ini", required=True)
        self.chat_database.validate("chat_sessions.sqlite")
        self.uninstall_registry.validate("uninstall.reg")
        self.start_menu.validate()
        self.flclash_receipt.validate("flclash-backup-receipt.json", required=True)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_evidence_from_path(path: Path) -> ArtifactEvidence:
    requested = Path(os.path.abspath(path))
    parent_input = requested.parent
    parent, parent_snapshot = _canonical_directory(
        parent_input,
        reparse_code="artifact_reparse_point",
        invalid_code="artifact_missing",
        identity_code="artifact_identity_changed",
    )
    candidate = parent / requested.name
    size, sha256 = _hash_stable_file(
        candidate,
        parent,
        reparse_code="artifact_reparse_point",
        invalid_code="artifact_missing",
        identity_code="artifact_identity_changed",
    )
    _revalidate_snapshot(
        parent_input,
        parent,
        parent_snapshot,
        kind="directory",
        reparse_code="artifact_reparse_point",
        invalid_code="artifact_missing",
        identity_code="artifact_identity_changed",
    )
    evidence = ArtifactEvidence(candidate.name, size, sha256)
    evidence.validate()
    return evidence


def _is_reparse_point(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except OSError:
        return False
    attributes = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


@dataclass(frozen=True, slots=True)
class _PathSnapshot:
    identity: object
    state: tuple[object, int, int, int]
    resolved: Path


def _stat_identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return (metadata.st_dev, metadata.st_ino, stat.S_IFMT(metadata.st_mode))


def _stat_state(metadata: os.stat_result) -> tuple[object, int, int, int]:
    return (
        _stat_identity(metadata),
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _handle_matches_snapshot(
    metadata: os.stat_result,
    snapshot: _PathSnapshot,
) -> bool:
    return (
        _stat_identity(metadata) == snapshot.identity
        and metadata.st_size == snapshot.state[1]
        and metadata.st_mtime_ns == snapshot.state[2]
    )


def _path_identity(path: Path) -> object:
    return _stat_identity(path.lstat())


def _path_exists(path: Path) -> bool:
    return os.path.lexists(path)


def _is_contained(path: Path, root: Path) -> bool:
    candidate = os.path.normcase(os.fspath(path))
    boundary = os.path.normcase(os.fspath(root))
    try:
        return os.path.commonpath((candidate, boundary)) == boundary
    except ValueError:
        return False


def _path_snapshot(
    path: Path,
    root: Path,
    *,
    kind: str,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> _PathSnapshot:
    if _is_reparse_point(path):
        raise ReleaseVerificationError(reparse_code)
    try:
        before = path.lstat()
    except OSError as error:
        raise ReleaseVerificationError(invalid_code) from error
    if (kind == "file" and not stat.S_ISREG(before.st_mode)) or (
        kind == "directory" and not stat.S_ISDIR(before.st_mode)
    ):
        raise ReleaseVerificationError(invalid_code)
    identity = _path_identity(path)
    if identity != _stat_identity(before):
        raise ReleaseVerificationError(identity_code)
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    if not _is_contained(resolved, root):
        raise ReleaseVerificationError(identity_code)
    if _is_reparse_point(path):
        raise ReleaseVerificationError(reparse_code)
    try:
        after = path.lstat()
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    state = _stat_state(before)
    if _stat_identity(after) != identity or _stat_state(after) != state:
        raise ReleaseVerificationError(identity_code)
    return _PathSnapshot(identity=identity, state=state, resolved=resolved)


def _revalidate_snapshot(
    path: Path,
    root: Path,
    snapshot: _PathSnapshot,
    *,
    kind: str,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
    state_may_change: bool = False,
) -> None:
    observed = _path_snapshot(
        path,
        root,
        kind=kind,
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    if observed.identity != snapshot.identity or observed.resolved != snapshot.resolved:
        raise ReleaseVerificationError(identity_code)
    if not state_may_change and observed.state != snapshot.state:
        raise ReleaseVerificationError(identity_code)


def _canonical_directory(
    path: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> tuple[Path, _PathSnapshot]:
    path = Path(path)
    if _is_reparse_point(path):
        raise ReleaseVerificationError(reparse_code)
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ReleaseVerificationError(invalid_code) from error
    snapshot = _path_snapshot(
        path,
        resolved,
        kind="directory",
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    return resolved, snapshot


def _canonical_candidate(
    path: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> Path:
    path = Path(os.path.abspath(path))
    if path.name in {"", ".", ".."}:
        raise ReleaseVerificationError(invalid_code)
    if _path_exists(path):
        if _is_reparse_point(path):
            raise ReleaseVerificationError(reparse_code)
        try:
            return path.resolve(strict=True)
        except OSError as error:
            raise ReleaseVerificationError(invalid_code) from error
    missing: list[str] = []
    ancestor = path.parent
    while not _path_exists(ancestor):
        if ancestor.parent == ancestor:
            raise ReleaseVerificationError(invalid_code)
        missing.append(ancestor.name)
        ancestor = ancestor.parent
    parent, _ = _canonical_directory(
        ancestor,
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    for part in reversed(missing):
        parent /= part
    return parent / path.name


def _directory_entries(
    directory: Path,
    root: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> tuple[tuple[Path, ...], _PathSnapshot]:
    snapshot = _path_snapshot(
        directory,
        root,
        kind="directory",
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    try:
        with os.scandir(directory) as iterator:
            entries = tuple(directory / entry.name for entry in iterator)
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    _revalidate_snapshot(
        directory,
        root,
        snapshot,
        kind="directory",
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    return tuple(sorted(entries, key=lambda item: item.name)), snapshot


def _path_kind(path: Path, *, reparse_code: str, invalid_code: str) -> str:
    if _is_reparse_point(path):
        raise ReleaseVerificationError(reparse_code)
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ReleaseVerificationError(invalid_code) from error
    if stat.S_ISREG(metadata.st_mode):
        return "file"
    if stat.S_ISDIR(metadata.st_mode):
        return "directory"
    raise ReleaseVerificationError(invalid_code)


def _open_stable_file(
    path: Path,
    root: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> tuple[int, _PathSnapshot]:
    snapshot = _path_snapshot(
        path,
        root,
        kind="file",
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not _handle_matches_snapshot(
            opened, snapshot
        ):
            raise ReleaseVerificationError(identity_code)
        _revalidate_snapshot(
            path,
            root,
            snapshot,
            kind="file",
            reparse_code=reparse_code,
            invalid_code=invalid_code,
            identity_code=identity_code,
        )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor, snapshot


def _finish_stable_file(
    descriptor: int,
    path: Path,
    root: Path,
    snapshot: _PathSnapshot,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> None:
    opened = os.fstat(descriptor)
    if not _handle_matches_snapshot(opened, snapshot):
        raise ReleaseVerificationError(identity_code)
    _revalidate_snapshot(
        path,
        root,
        snapshot,
        kind="file",
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )


def _hash_stable_file(
    path: Path,
    root: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> tuple[int, str]:
    descriptor, snapshot = _open_stable_file(
        path,
        root,
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    digest = hashlib.sha256()
    size = 0
    try:
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        _finish_stable_file(
            descriptor,
            path,
            root,
            snapshot,
            reparse_code=reparse_code,
            invalid_code=invalid_code,
            identity_code=identity_code,
        )
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    finally:
        os.close(descriptor)
    if size != snapshot.state[1]:
        raise ReleaseVerificationError(identity_code)
    return size, digest.hexdigest()


def _read_stable_file(
    path: Path,
    root: Path,
    *,
    reparse_code: str,
    invalid_code: str,
    identity_code: str,
) -> bytes:
    descriptor, snapshot = _open_stable_file(
        path,
        root,
        reparse_code=reparse_code,
        invalid_code=invalid_code,
        identity_code=identity_code,
    )
    chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        _finish_stable_file(
            descriptor,
            path,
            root,
            snapshot,
            reparse_code=reparse_code,
            invalid_code=invalid_code,
            identity_code=identity_code,
        )
    except OSError as error:
        raise ReleaseVerificationError(identity_code) from error
    finally:
        os.close(descriptor)
    raw = b"".join(chunks)
    if len(raw) != snapshot.state[1]:
        raise ReleaseVerificationError(identity_code)
    return raw


def _descriptor_digest(descriptor: int) -> tuple[int, str]:
    position = os.lseek(descriptor, 0, os.SEEK_CUR)
    digest = hashlib.sha256()
    size = 0
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    finally:
        os.lseek(descriptor, position, os.SEEK_SET)
    return size, digest.hexdigest()


def _payload_file(path: Path, root: Path) -> PayloadFileEvidence:
    size, sha256 = _hash_stable_file(
        path,
        root,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    return PayloadFileEvidence(
        relative_path=path.relative_to(root).as_posix(),
        size=size,
        sha256=sha256,
    )


def _internal_payload_files(root: Path, directory: Path) -> list[PayloadFileEvidence]:
    entries, snapshot = _directory_entries(
        directory,
        root,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    files: list[PayloadFileEvidence] = []
    for entry in entries:
        kind = _path_kind(
            entry,
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_unexpected_path",
        )
        if kind == "directory":
            files.extend(_internal_payload_files(root, entry))
        else:
            files.append(_payload_file(entry, root))
    _revalidate_snapshot(
        directory,
        root,
        snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    return files


def build_payload_manifest(root: Path) -> PayloadManifest:
    root, root_snapshot = _canonical_directory(
        Path(root),
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    entries, traversal_snapshot = _directory_entries(
        root,
        root,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    files: list[PayloadFileEvidence] = []
    for entry in entries:
        if entry.name == "PersonalKnowledgeBase.exe":
            files.append(_payload_file(entry, root))
        elif entry.name == "_internal":
            files.extend(_internal_payload_files(root, entry))
        elif _UNINSTALLER_FILE.fullmatch(entry.name):
            ignored = _path_snapshot(
                entry,
                root,
                kind="file",
                reparse_code="rollback_payload_reparse_point",
                invalid_code="rollback_payload_unexpected_path",
                identity_code="rollback_payload_identity_changed",
            )
            _revalidate_snapshot(
                entry,
                root,
                ignored,
                kind="file",
                reparse_code="rollback_payload_reparse_point",
                invalid_code="rollback_payload_unexpected_path",
                identity_code="rollback_payload_identity_changed",
            )
        else:
            raise ReleaseVerificationError("rollback_payload_unexpected_path")
    _revalidate_snapshot(
        root,
        root,
        traversal_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    _revalidate_snapshot(
        root,
        root,
        root_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    manifest = PayloadManifest(tuple(sorted(files, key=lambda item: item.relative_path)))
    manifest.validate()
    return manifest


def _payload_manifest_json(manifest: PayloadManifest) -> dict[str, object]:
    manifest.validate()
    return {
        "schema_version": 1,
        "files": [asdict(item) for item in manifest.files],
    }


def _payload_manifest_bytes(manifest: PayloadManifest) -> bytes:
    return (
        json.dumps(
            _payload_manifest_json(manifest),
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _unlink_if_identity(path: Path, root: Path, expected_identity: object) -> bool:
    if not _path_exists(path) or _is_reparse_point(path):
        return not _path_exists(path)
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    if (
        _stat_identity(before) != expected_identity
        or not _is_contained(resolved, root)
        or _is_reparse_point(path)
    ):
        return False
    try:
        after = path.lstat()
    except OSError:
        return False
    if _stat_identity(after) != expected_identity or _stat_state(after) != _stat_state(
        before
    ):
        return False
    if os.name == "nt":
        handle = _open_delete_handle(path)
        if handle is None:
            return False
        try:
            if not _handle_delete_matches_identity(handle, expected_identity):
                return False
            # Python's Windows st_ino/st_dev pair is not the native volume and
            # file-index pair returned by GetFileInformationByHandle.  Bind
            # this handle to the identity admitted above by rechecking the
            # pathname while the handle remains open; the native helper also
            # rejects directories and reparse points on that same handle.
            opened_path = path.lstat()
            if _stat_identity(opened_path) != expected_identity:
                return False
            _set_file_disposition_by_handle(handle)
            return True
        except (OSError, ctypes.Error):
            return False
        finally:
            _close_native_handle(handle)
    # Unsupported platforms do not have a handle-bound delete primitive.
    # Never fall back to a path-based unlink after identity checks.
    return False


def _cleanup_owned_destination(
    path: Path, root: Path, expected_identity: object
) -> bool:
    """Remove our destination only while it still names the admitted object."""
    if not _path_exists(path):
        return True
    try:
        if _path_identity(path) != expected_identity:
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return _unlink_if_identity(path, root, expected_identity)


_FILE_DISPOSITION_INFO_CLASS = 4
_FILE_DISPOSITION_INFO_EX_CLASS = 21
_FILE_DISPOSITION_DELETE = 0x00000001
_FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002
_DELETE_ACCESS = 0x00010000
_FILE_READ_ATTRIBUTES = 0x00000080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400


class _ByHandleFileInformation(ctypes.Structure):
    _fields_ = [
        ("file_attributes", wintypes.DWORD),
        ("creation_time", wintypes.FILETIME),
        ("last_access_time", wintypes.FILETIME),
        ("last_write_time", wintypes.FILETIME),
        ("volume_serial_number", wintypes.DWORD),
        ("file_size_high", wintypes.DWORD),
        ("file_size_low", wintypes.DWORD),
        ("number_of_links", wintypes.DWORD),
        ("file_index_high", wintypes.DWORD),
        ("file_index_low", wintypes.DWORD),
    ]


class _FileDispositionInformation(ctypes.Structure):
    _fields_ = [("delete_file", wintypes.BOOL)]


class _FileDispositionInformationEx(ctypes.Structure):
    _fields_ = [("flags", wintypes.DWORD)]


def _open_delete_handle(path: Path) -> int | None:
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        )
        create_file.restype = wintypes.HANDLE
        handle = create_file(
            os.fspath(path),
            _DELETE_ACCESS | _FILE_READ_ATTRIBUTES,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        invalid = ctypes.c_void_p(-1).value
        if handle in (None, invalid):
            return None
        return int(handle)
    except (OSError, ctypes.Error):
        return None


def _close_native_handle(handle: int) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL
    close_handle(handle)


def _handle_delete_matches_identity(
    handle: int,
    expected_identity: object | None = None,
) -> bool:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_information = kernel32.GetFileInformationByHandle
    get_information.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation))
    get_information.restype = wintypes.BOOL
    information = _ByHandleFileInformation()
    if not get_information(handle, ctypes.byref(information)):
        return False
    attrs = int(information.file_attributes)
    if attrs & (_FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT):
        return False
    file_index = (int(information.file_index_high) << 32) | int(
        information.file_index_low
    )
    if int(information.volume_serial_number) < 0 or file_index < 0:
        return False
    # On Windows the Python ``st_dev``/``st_ino`` pair is the portable identity
    # exposed to the rest of this module.  Where it maps directly to the native
    # volume/index pair, bind the delete handle to that expected object too;
    # the pathname recheck below remains mandatory for filesystems whose Python
    # device value is not the native volume serial.
    if isinstance(expected_identity, tuple) and len(expected_identity) >= 2:
        expected_dev, expected_ino = expected_identity[0], expected_identity[1]
        if isinstance(expected_ino, int) and file_index != expected_ino:
            return False
        if isinstance(expected_dev, int) and expected_dev >= 0:
            native_volume = int(information.volume_serial_number)
            if expected_dev == native_volume:
                return True
    return True


def _set_file_disposition_by_handle(handle: int) -> None:
    """Delete only the object represented by an identity-verified handle."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_information = kernel32.SetFileInformationByHandle
    set_information.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    set_information.restype = wintypes.BOOL
    disposition_ex = _FileDispositionInformationEx(
        _FILE_DISPOSITION_DELETE | _FILE_DISPOSITION_POSIX_SEMANTICS
    )
    if set_information(
        handle,
        _FILE_DISPOSITION_INFO_EX_CLASS,
        ctypes.byref(disposition_ex),
        ctypes.sizeof(disposition_ex),
    ):
        return
    error_code = ctypes.get_last_error()
    if error_code not in {87, 120, 1}:  # INVALID_PARAMETER / NOT_IMPLEMENTED / INVALID_FUNCTION
        raise ctypes.WinError(error_code)
    disposition = _FileDispositionInformation(True)
    if not set_information(
        handle,
        _FILE_DISPOSITION_INFO_CLASS,
        ctypes.byref(disposition),
        ctypes.sizeof(disposition),
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def _validate_published_manifest(
    descriptor: int,
    path: Path,
    parent: Path,
    *,
    expected_identity: object,
    expected_size: int,
    expected_sha256: str,
) -> _PathSnapshot:
    opened_before = os.fstat(descriptor)
    if (
        not stat.S_ISREG(opened_before.st_mode)
        or _stat_identity(opened_before) != expected_identity
        or opened_before.st_size != expected_size
    ):
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    observed_size, observed_sha256 = _descriptor_digest(descriptor)
    opened_after = os.fstat(descriptor)
    if (
        _stat_identity(opened_after) != expected_identity
        or opened_after.st_size != opened_before.st_size
        or opened_after.st_mtime_ns != opened_before.st_mtime_ns
        or observed_size != expected_size
        or observed_sha256 != expected_sha256
    ):
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    snapshot = _path_snapshot(
        path,
        parent,
        kind="file",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    if snapshot.identity != expected_identity or not _handle_matches_snapshot(
        opened_after, snapshot
    ):
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    _revalidate_snapshot(
        path,
        parent,
        snapshot,
        kind="file",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    opened_final = os.fstat(descriptor)
    if (
        _stat_identity(opened_final) != expected_identity
        or opened_final.st_size != opened_after.st_size
        or opened_final.st_mtime_ns != opened_after.st_mtime_ns
        or not _handle_matches_snapshot(opened_final, snapshot)
    ):
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    return snapshot


def _validate_published_manifest_path(
    path: Path,
    parent: Path,
    *,
    expected_identity: object,
    expected_size: int,
    expected_sha256: str,
) -> tuple[str, object]:
    descriptor, snapshot = _open_stable_file(
        path,
        parent,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    try:
        if snapshot.identity != expected_identity:
            raise ReleaseVerificationError("rollback_payload_identity_changed")
        observed_size, observed_sha256 = _descriptor_digest(descriptor)
        _finish_stable_file(
            descriptor,
            path,
            parent,
            snapshot,
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_manifest_invalid",
            identity_code="rollback_payload_identity_changed",
        )
    except OSError as error:
        raise ReleaseVerificationError("rollback_payload_identity_changed") from error
    finally:
        os.close(descriptor)
    if observed_size != expected_size or observed_sha256 != expected_sha256:
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    return observed_sha256, snapshot.identity


def _publish_payload_manifest(
    path: Path,
    manifest: PayloadManifest,
) -> tuple[Path, str, object]:
    if os.name != "nt":
        raise ReleaseVerificationError("rollback_payload_platform_unsupported")
    encoded = _payload_manifest_bytes(manifest)
    expected_sha256 = hashlib.sha256(encoded).hexdigest()
    canonical = _canonical_candidate(
        path,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    if _path_exists(canonical):
        raise ReleaseVerificationError("rollback_payload_manifest_exists")
    parent, parent_snapshot = _canonical_directory(
        canonical.parent,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    descriptor = -1
    temporary: Path | None = None
    temporary_identity: object | None = None
    published_by_call = False
    succeeded = False
    cleanup_failed = False
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{canonical.name}.",
            suffix=".tmp",
            dir=parent,
        )
        temporary = Path(temporary_name)
        temporary_identity = _stat_identity(os.fstat(descriptor))
        _write_all(descriptor, encoded)
        os.fsync(descriptor)
        flushed = os.fstat(descriptor)
        flushed_size, flushed_sha256 = _descriptor_digest(descriptor)
        if (
            _stat_identity(flushed) != temporary_identity
            or flushed.st_size != len(encoded)
            or flushed_size != len(encoded)
            or flushed_sha256 != expected_sha256
        ):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
        temporary_snapshot = _path_snapshot(
            temporary,
            parent,
            kind="file",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_manifest_invalid",
            identity_code="rollback_payload_identity_changed",
        )
        if temporary_snapshot.identity != temporary_identity or not _handle_matches_snapshot(
            flushed, temporary_snapshot
        ):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
        _revalidate_snapshot(
            parent,
            parent,
            parent_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_manifest_invalid",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        os.link(temporary, canonical)
        published_by_call = True
        _validate_published_manifest(
            descriptor,
            canonical,
            parent,
            expected_identity=temporary_identity,
            expected_size=len(encoded),
            expected_sha256=expected_sha256,
        )
        os.close(descriptor)
        descriptor = -1
        if not _unlink_if_identity(temporary, parent, temporary_identity):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
        published_sha256, published_identity = _validate_published_manifest_path(
            canonical,
            parent,
            expected_identity=temporary_identity,
            expected_size=len(encoded),
            expected_sha256=expected_sha256,
        )
        _revalidate_snapshot(
            parent,
            parent,
            parent_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_manifest_invalid",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        succeeded = True
    except FileExistsError as error:
        raise ReleaseVerificationError("rollback_payload_manifest_exists") from error
    except ReleaseVerificationError:
        raise
    except OSError as error:
        raise ReleaseVerificationError("rollback_payload_manifest_invalid") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None and temporary_identity is not None:
            try:
                if not _unlink_if_identity(temporary, parent, temporary_identity):
                    cleanup_failed = True
            except OSError:
                cleanup_failed = True
        if not succeeded and published_by_call and temporary_identity is not None:
            try:
                if not _cleanup_owned_destination(
                    canonical, parent, temporary_identity
                ):
                    cleanup_failed = True
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            raise ReleaseVerificationError("rollback_payload_manifest_invalid")
    return canonical, published_sha256, published_identity


def write_payload_manifest(path: Path, manifest: PayloadManifest) -> Path:
    if os.name != "nt":
        raise ReleaseVerificationError("rollback_payload_platform_unsupported")
    requested = Path(os.path.abspath(path))
    requested.parent.mkdir(parents=True, exist_ok=True)
    return _publish_payload_manifest(requested, manifest)[0]


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ReleaseVerificationError("rollback_payload_manifest_invalid")
        value[key] = item
    return value


def _parse_payload_manifest(raw_bytes: bytes) -> PayloadManifest:
    try:
        raw = json.loads(raw_bytes, object_pairs_hook=_reject_duplicate_keys)
        if not isinstance(raw, dict) or set(raw) != {"schema_version", "files"}:
            raise ReleaseVerificationError("rollback_payload_manifest_invalid")
        if (
            type(raw["schema_version"]) is not int
            or raw["schema_version"] != 1
            or not isinstance(raw["files"], list)
        ):
            raise ReleaseVerificationError("rollback_payload_manifest_invalid")
        files = []
        for item in raw["files"]:
            if not isinstance(item, dict) or set(item) != {
                "relative_path",
                "size",
                "sha256",
            }:
                raise ReleaseVerificationError("rollback_payload_manifest_invalid")
            files.append(PayloadFileEvidence(**item))
    except ReleaseVerificationError:
        raise
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise ReleaseVerificationError("rollback_payload_manifest_invalid") from error
    manifest = PayloadManifest(tuple(files))
    manifest.validate()
    return manifest


def _read_manifest_bytes(path: Path) -> bytes:
    parent, _ = _canonical_directory(
        Path(path).parent,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    return _read_stable_file(
        Path(path),
        parent,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )


def load_payload_manifest(path: Path) -> PayloadManifest:
    return _parse_payload_manifest(_read_manifest_bytes(Path(path)))


def _paths_overlap(first: Path, second: Path) -> bool:
    return _is_contained(first, second) or _is_contained(second, first)


def _payload_path(root: Path, relative_path: str) -> Path:
    parts = PurePosixPath(relative_path).parts
    return root.joinpath(*parts)


def _staging_parent(staging: Path, relative_path: str) -> Path:
    parts = PurePosixPath(relative_path).parts[:-1]
    current = staging
    for part in parts:
        candidate = current / part
        if not _path_exists(candidate):
            try:
                os.mkdir(candidate)
            except OSError as error:
                raise ReleaseVerificationError("rollback_payload_stage_mismatch") from error
        current, _ = _canonical_directory(
            candidate,
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_stage_mismatch",
            identity_code="rollback_payload_identity_changed",
        )
        if not _is_contained(current, staging):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
    return current


def _write_all(descriptor: int, raw: bytes) -> None:
    remaining = memoryview(raw)
    while remaining:
        written = os.write(descriptor, remaining)
        if written < 1:
            raise OSError("short write")
        remaining = remaining[written:]


def _copy_payload_file(
    source_path: Path,
    destination: Path,
    item: PayloadFileEvidence,
    *,
    source_root: Path,
    staging_root: Path,
) -> None:
    source_descriptor, source_snapshot = _open_stable_file(
        source_path,
        source_root,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    destination_descriptor = -1
    destination_snapshot: _PathSnapshot | None = None
    digest = hashlib.sha256()
    size = 0
    try:
        parent = _staging_parent(staging_root, item.relative_path)
        canonical_destination = parent / destination.name
        if canonical_destination != destination or _path_exists(destination):
            raise ReleaseVerificationError("rollback_payload_stage_mismatch")
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        destination_descriptor = os.open(destination, flags, 0o600)
        opened_destination = os.fstat(destination_descriptor)
        if not stat.S_ISREG(opened_destination.st_mode):
            raise ReleaseVerificationError("rollback_payload_stage_mismatch")
        while True:
            chunk = os.read(source_descriptor, 1024 * 1024)
            if not chunk:
                break
            _write_all(destination_descriptor, chunk)
            digest.update(chunk)
            size += len(chunk)
        os.fsync(destination_descriptor)
        _finish_stable_file(
            source_descriptor,
            source_path,
            source_root,
            source_snapshot,
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_unexpected_path",
            identity_code="rollback_payload_identity_changed",
        )
        if size != item.size or digest.hexdigest() != item.sha256:
            raise ReleaseVerificationError("rollback_payload_stage_mismatch")
        if os.fstat(destination_descriptor).st_size != item.size:
            raise ReleaseVerificationError("rollback_payload_stage_mismatch")
        destination_snapshot = _path_snapshot(
            destination,
            staging_root,
            kind="file",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_stage_mismatch",
            identity_code="rollback_payload_identity_changed",
        )
        if not _handle_matches_snapshot(
            os.fstat(destination_descriptor), destination_snapshot
        ):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
    except ReleaseVerificationError:
        raise
    except OSError as error:
        raise ReleaseVerificationError("rollback_payload_stage_mismatch") from error
    finally:
        if destination_descriptor >= 0:
            os.close(destination_descriptor)
        os.close(source_descriptor)
    observed_size, observed_sha256 = _hash_stable_file(
        destination,
        staging_root,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
    )
    if observed_size != item.size or observed_sha256 != item.sha256:
        raise ReleaseVerificationError("rollback_payload_stage_mismatch")
    if destination_snapshot is None:
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    _revalidate_snapshot(
        destination,
        staging_root,
        destination_snapshot,
        kind="file",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
    )


def stage_payload(
    source: Path,
    staging: Path,
    manifest_path: Path,
    *,
    expected_exe_sha256: str,
) -> PayloadManifest:
    return stage_payload_with_hash(
        source,
        staging,
        manifest_path,
        expected_exe_sha256=expected_exe_sha256,
    )[0]


def stage_payload_with_hash(
    source: Path,
    staging: Path,
    manifest_path: Path,
    *,
    expected_exe_sha256: str,
) -> tuple[PayloadManifest, str]:
    if not isinstance(expected_exe_sha256, str) or not _SHA256.fullmatch(
        expected_exe_sha256
    ):
        raise ReleaseVerificationError("unsafe_evidence")
    source, source_snapshot = _canonical_directory(
        source,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
    )
    staging = _canonical_candidate(
        staging,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
    )
    manifest_path = _canonical_candidate(
        manifest_path,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_manifest_invalid",
        identity_code="rollback_payload_identity_changed",
    )
    if _paths_overlap(source, staging) or _is_contained(manifest_path, source) or _is_contained(
        manifest_path, staging
    ):
        raise ReleaseVerificationError("rollback_payload_path_overlap")
    if _path_exists(staging):
        raise ReleaseVerificationError("rollback_payload_stage_exists")
    if _path_exists(manifest_path):
        raise ReleaseVerificationError("rollback_payload_manifest_exists")
    _revalidate_snapshot(
        source,
        source,
        source_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    source_manifest = build_payload_manifest(source)
    _revalidate_snapshot(
        source,
        source,
        source_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    executable = next(
        item
        for item in source_manifest.files
        if item.relative_path == "PersonalKnowledgeBase.exe"
    )
    if executable.sha256 != expected_exe_sha256:
        raise ReleaseVerificationError("rollback_exe_hash_mismatch")
    try:
        os.mkdir(staging)
    except OSError as error:
        raise ReleaseVerificationError("rollback_payload_stage_mismatch") from error
    resolved_staging, staging_snapshot = _canonical_directory(
        staging,
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
    )
    if resolved_staging != staging:
        raise ReleaseVerificationError("rollback_payload_identity_changed")
    for item in source_manifest.files:
        _revalidate_snapshot(
            source,
            source,
            source_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_unexpected_path",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        _revalidate_snapshot(
            staging,
            staging,
            staging_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_stage_mismatch",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        source_path = _payload_path(source, item.relative_path)
        destination = _payload_path(staging, item.relative_path)
        _copy_payload_file(
            source_path,
            destination,
            item,
            source_root=source,
            staging_root=staging,
        )
        _revalidate_snapshot(
            source,
            source,
            source_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_unexpected_path",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        _revalidate_snapshot(
            staging,
            staging,
            staging_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_stage_mismatch",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
    staged_manifest = build_payload_manifest(staging)
    _revalidate_snapshot(
        source,
        source,
        source_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    _revalidate_snapshot(
        staging,
        staging,
        staging_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    if staged_manifest != source_manifest:
        raise ReleaseVerificationError("rollback_payload_stage_mismatch")
    rebuilt_source = build_payload_manifest(source)
    _revalidate_snapshot(
        source,
        source,
        source_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_unexpected_path",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    _revalidate_snapshot(
        staging,
        staging,
        staging_snapshot,
        kind="directory",
        reparse_code="rollback_payload_reparse_point",
        invalid_code="rollback_payload_stage_mismatch",
        identity_code="rollback_payload_identity_changed",
        state_may_change=True,
    )
    if rebuilt_source != source_manifest:
        raise ReleaseVerificationError("rollback_payload_stage_mismatch")
    published_manifest: Path | None = None
    published_manifest_identity: object | None = None
    try:
        published_result = _publish_payload_manifest(
            manifest_path,
            staged_manifest,
        )
        try:
            published_manifest, manifest_sha256, published_manifest_identity = (
                published_result
            )
        except (TypeError, ValueError) as error:
            raise ReleaseVerificationError("rollback_payload_manifest_invalid") from error
        _revalidate_snapshot(
            source,
            source,
            source_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_unexpected_path",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        _revalidate_snapshot(
            staging,
            staging,
            staging_snapshot,
            kind="directory",
            reparse_code="rollback_payload_reparse_point",
            invalid_code="rollback_payload_stage_mismatch",
            identity_code="rollback_payload_identity_changed",
            state_may_change=True,
        )
        validated_sha256, validated_identity = _validate_published_manifest_path(
            published_manifest,
            published_manifest.parent,
            expected_identity=published_manifest_identity,
            expected_size=len(_payload_manifest_bytes(staged_manifest)),
            expected_sha256=manifest_sha256,
        )
        if (
            validated_sha256 != manifest_sha256
            or validated_identity != published_manifest_identity
        ):
            raise ReleaseVerificationError("rollback_payload_identity_changed")
    except ReleaseVerificationError:
        if published_manifest is not None and published_manifest_identity is not None:
            if not _cleanup_owned_destination(
                published_manifest,
                published_manifest.parent,
                published_manifest_identity,
            ):
                raise ReleaseVerificationError(
                    "rollback_payload_manifest_invalid"
                ) from None
        raise
    return staged_manifest, manifest_sha256


def verify_payload(root: Path, manifest_path: Path) -> PayloadManifest:
    return verify_payload_with_hash(root, manifest_path)[0]


def verify_payload_with_hash(
    root: Path,
    manifest_path: Path,
) -> tuple[PayloadManifest, str]:
    manifest_bytes = _read_manifest_bytes(Path(manifest_path))
    expected = _parse_payload_manifest(manifest_bytes)
    observed = build_payload_manifest(root)
    if observed != expected:
        raise ReleaseVerificationError("rollback_payload_manifest_mismatch")
    return observed, hashlib.sha256(manifest_bytes).hexdigest()


def _backup_strict_object(value: object, keys: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ReleaseVerificationError("promotion_backup_receipt_invalid")
    return value


def _parse_backup_artifact_state(value: object) -> BackupArtifactEvidence:
    raw = _backup_strict_object(value, {"present", "artifact"})
    artifact_raw = raw["artifact"]
    artifact = None
    if artifact_raw is not None:
        artifact = ArtifactEvidence(
            **_backup_strict_object(artifact_raw, {"filename", "size", "sha256"})
        )
    return BackupArtifactEvidence(present=raw["present"], artifact=artifact)


def _parse_backup_tree_state(value: object) -> BackupTreeEvidence:
    raw = _backup_strict_object(value, {"present", "entries"})
    if not isinstance(raw["entries"], list):
        raise ReleaseVerificationError("promotion_backup_receipt_invalid")
    entries = tuple(
        BackupTreeEntryEvidence(
            **_backup_strict_object(
                item,
                {"relative_path", "kind", "size", "sha256"},
            )
        )
        for item in raw["entries"]
    )
    return BackupTreeEvidence(present=raw["present"], entries=entries)


def _parse_promotion_backup_receipt(raw_bytes: bytes) -> PromotionBackupReceipt:
    try:
        raw = json.loads(
            raw_bytes.decode("utf-8-sig"),
            object_pairs_hook=_reject_duplicate_pairs,
        )
        receipt_raw = _backup_strict_object(
            raw,
            {
                "schema_version",
                "release",
                "rollback_version",
                "created_at",
                "installed_payload",
                "rollback_manifest",
                "rollback_installer",
                "install_config",
                "chat_database",
                "uninstall_registry",
                "start_menu",
                "flclash_receipt",
            },
        )
        receipt = PromotionBackupReceipt(
            schema_version=receipt_raw["schema_version"],
            release=receipt_raw["release"],
            rollback_version=receipt_raw["rollback_version"],
            created_at=receipt_raw["created_at"],
            installed_payload=_parse_backup_tree_state(
                receipt_raw["installed_payload"]
            ),
            rollback_manifest=_parse_backup_artifact_state(
                receipt_raw["rollback_manifest"]
            ),
            rollback_installer=_parse_backup_artifact_state(
                receipt_raw["rollback_installer"]
            ),
            install_config=_parse_backup_artifact_state(receipt_raw["install_config"]),
            chat_database=_parse_backup_artifact_state(receipt_raw["chat_database"]),
            uninstall_registry=_parse_backup_artifact_state(
                receipt_raw["uninstall_registry"]
            ),
            start_menu=_parse_backup_tree_state(receipt_raw["start_menu"]),
            flclash_receipt=_parse_backup_artifact_state(
                receipt_raw["flclash_receipt"]
            ),
        )
        receipt.validate()
        return receipt
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        ValueError,
        ReleaseVerificationError,
    ) as error:
        raise ReleaseVerificationError("promotion_backup_receipt_invalid") from error


def _collect_backup_tree(
    root: Path,
) -> tuple[tuple[BackupTreeEntryEvidence, ...], tuple[tuple[str, str, object], ...]]:
    root, root_snapshot = _canonical_directory(
        root,
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
    )
    observed: list[BackupTreeEntryEvidence] = []
    identities: list[tuple[str, str, object]] = []

    def visit(directory: Path) -> None:
        children, directory_snapshot = _directory_entries(
            directory,
            root,
            reparse_code="promotion_backup_source_invalid",
            invalid_code="promotion_backup_source_invalid",
            identity_code="promotion_backup_source_invalid",
        )
        for child in children:
            kind = _path_kind(
                child,
                reparse_code="promotion_backup_source_invalid",
                invalid_code="promotion_backup_source_invalid",
            )
            relative = child.relative_to(root).as_posix()
            snapshot = _path_snapshot(
                child,
                root,
                kind=kind,
                reparse_code="promotion_backup_source_invalid",
                invalid_code="promotion_backup_source_invalid",
                identity_code="promotion_backup_source_invalid",
            )
            identities.append((relative, kind, snapshot.identity))
            if kind == "directory":
                observed.append(BackupTreeEntryEvidence(relative, kind, 0, None))
                visit(child)
            else:
                size, sha256 = _hash_stable_file(
                    child,
                    root,
                    reparse_code="promotion_backup_source_invalid",
                    invalid_code="promotion_backup_source_invalid",
                    identity_code="promotion_backup_source_invalid",
                )
                observed.append(BackupTreeEntryEvidence(relative, kind, size, sha256))
            _revalidate_snapshot(
                child,
                root,
                snapshot,
                kind=kind,
                reparse_code="promotion_backup_source_invalid",
                invalid_code="promotion_backup_source_invalid",
                identity_code="promotion_backup_source_invalid",
            )
        _revalidate_snapshot(
            directory,
            root,
            directory_snapshot,
            kind="directory",
            reparse_code="promotion_backup_source_invalid",
            invalid_code="promotion_backup_source_invalid",
            identity_code="promotion_backup_source_invalid",
        )

    visit(root)
    _revalidate_snapshot(
        root,
        root,
        root_snapshot,
        kind="directory",
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
        state_may_change=True,
    )
    return (
        tuple(
            sorted(
                observed,
                key=lambda item: _utf16_ordinal_key(item.relative_path),
            )
        ),
        tuple(sorted(identities, key=lambda item: _utf16_ordinal_key(item[0]))),
    )


def _verify_backup_artifact(
    root: Path,
    filename: str,
    state: BackupArtifactEvidence,
) -> tuple[str, object] | None:
    path = root / filename
    if not state.present:
        if _path_exists(path):
            raise ReleaseVerificationError("promotion_backup_source_invalid")
        return None
    if state.artifact is None:
        raise ReleaseVerificationError("promotion_backup_receipt_invalid")
    snapshot = _path_snapshot(
        path,
        root,
        kind="file",
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
    )
    size, sha256 = _hash_stable_file(
        path,
        root,
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
    )
    _revalidate_snapshot(
        path,
        root,
        snapshot,
        kind="file",
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
    )
    if size != state.artifact.size or sha256 != state.artifact.sha256:
        raise ReleaseVerificationError("promotion_backup_source_invalid")
    return (filename, snapshot.identity)


def _verify_backup_tree(
    root: Path,
    dirname: str,
    state: BackupTreeEvidence,
) -> tuple[tuple[str, str, object], ...] | None:
    path = root / dirname
    if not state.present:
        if _path_exists(path):
            raise ReleaseVerificationError("promotion_backup_source_invalid")
        return None
    entries, identities = _collect_backup_tree(path)
    if entries != state.entries:
        raise ReleaseVerificationError("promotion_backup_source_invalid")
    return identities


def _verify_promotion_backup_sources(
    root: Path,
    receipt: PromotionBackupReceipt,
) -> tuple[object, ...]:
    installed = _verify_backup_tree(
        root, "installed-payload", receipt.installed_payload
    )
    manifest = _verify_backup_artifact(
        root,
        f"PersonalKnowledgeBase-Payload-{receipt.rollback_version}.json",
        receipt.rollback_manifest,
    )
    installer = _verify_backup_artifact(
        root,
        f"PersonalKnowledgeBase-Setup-{receipt.rollback_version}.exe",
        receipt.rollback_installer,
    )
    config = _verify_backup_artifact(root, "install.ini", receipt.install_config)
    database = _verify_backup_artifact(
        root, "chat_sessions.sqlite", receipt.chat_database
    )
    registry = _verify_backup_artifact(
        root, "uninstall.reg", receipt.uninstall_registry
    )
    start_menu = _verify_backup_tree(root, "start-menu", receipt.start_menu)
    flclash = _verify_backup_artifact(
        root, "flclash-backup-receipt.json", receipt.flclash_receipt
    )
    try:
        verify_payload_with_hash(
            root / "installed-payload",
            root / f"PersonalKnowledgeBase-Payload-{receipt.rollback_version}.json",
        )
    except ReleaseVerificationError as error:
        raise ReleaseVerificationError("promotion_backup_payload_invalid") from error
    return (installed, manifest, installer, config, database, registry, start_menu, flclash)


def verify_promotion_backup(
    backup_root: Path,
    *,
    release: str,
    rollback_version: str,
    on_validated: Callable[[], None] | None = None,
) -> PromotionBackupReceipt:
    root, root_snapshot = _canonical_directory(
        backup_root,
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
    )
    receipt_path = root / "backup-receipt.json"
    receipt_snapshot = _path_snapshot(
        receipt_path,
        root,
        kind="file",
        reparse_code="promotion_backup_receipt_invalid",
        invalid_code="promotion_backup_receipt_invalid",
        identity_code="promotion_backup_receipt_invalid",
    )
    receipt_bytes = _read_stable_file(
        receipt_path,
        root,
        reparse_code="promotion_backup_receipt_invalid",
        invalid_code="promotion_backup_receipt_invalid",
        identity_code="promotion_backup_receipt_invalid",
    )
    receipt = _parse_promotion_backup_receipt(receipt_bytes)
    if receipt.release != release or receipt.rollback_version != rollback_version:
        raise ReleaseVerificationError("promotion_backup_receipt_invalid")
    first_bindings = _verify_promotion_backup_sources(root, receipt)
    second_bindings = _verify_promotion_backup_sources(root, receipt)
    if first_bindings != second_bindings:
        raise ReleaseVerificationError("promotion_backup_source_invalid")
    if (
        _read_stable_file(
            receipt_path,
            root,
            reparse_code="promotion_backup_receipt_invalid",
            invalid_code="promotion_backup_receipt_invalid",
            identity_code="promotion_backup_receipt_invalid",
        )
        != receipt_bytes
    ):
        raise ReleaseVerificationError("promotion_backup_receipt_invalid")
    _revalidate_snapshot(
        receipt_path,
        root,
        receipt_snapshot,
        kind="file",
        reparse_code="promotion_backup_receipt_invalid",
        invalid_code="promotion_backup_receipt_invalid",
        identity_code="promotion_backup_receipt_invalid",
    )
    _revalidate_snapshot(
        backup_root,
        root,
        root_snapshot,
        kind="directory",
        reparse_code="promotion_backup_source_invalid",
        invalid_code="promotion_backup_source_invalid",
        identity_code="promotion_backup_source_invalid",
        state_may_change=True,
    )
    if on_validated is not None:
        on_validated()
    return receipt


def _closed_directory_manifest(root: Path) -> tuple[dict[str, object], ...]:
    root, root_snapshot = _canonical_directory(
        root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    files: list[dict[str, object]] = []

    def visit(directory: Path) -> None:
        entries, snapshot = _directory_entries(
            directory,
            root,
            reparse_code="protected_state_reparse_point",
            invalid_code="protected_state_invalid",
            identity_code="protected_state_identity_changed",
        )
        for entry in entries:
            kind = _path_kind(
                entry,
                reparse_code="protected_state_reparse_point",
                invalid_code="protected_state_invalid",
            )
            if kind == "directory":
                visit(entry)
            else:
                size, sha256 = _hash_stable_file(
                    entry,
                    root,
                    reparse_code="protected_state_reparse_point",
                    invalid_code="protected_state_invalid",
                    identity_code="protected_state_identity_changed",
                )
                files.append(
                    {
                        "relative_path": entry.relative_to(root).as_posix(),
                        "size": size,
                        "sha256": sha256,
                    }
                )
        _revalidate_snapshot(
            directory,
            root,
            snapshot,
            kind="directory",
            reparse_code="protected_state_reparse_point",
            invalid_code="protected_state_invalid",
            identity_code="protected_state_identity_changed",
        )

    visit(root)
    _revalidate_snapshot(
        root,
        root,
        root_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    return tuple(sorted(files, key=lambda item: str(item["relative_path"])))


def directory_digest(root: Path) -> str:
    manifest = _closed_directory_manifest(Path(root))
    encoded = json.dumps(
        manifest,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _decode_profile_root(value: str) -> Path:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
        stripped = stripped[1:-1]
    root = Path(stripped).expanduser()
    if not stripped or not root.is_absolute():
        raise ReleaseVerificationError("protected_state_env_invalid")
    return root


def _profile_roots(vault_root: Path) -> tuple[Path, Path]:
    selected: dict[str, Path] = {}
    env_path = vault_root / ".env"
    if _is_reparse_point(env_path):
        raise ReleaseVerificationError("protected_state_reparse_point")
    if _path_exists(env_path):
        try:
            raw = _read_stable_file(
                env_path,
                vault_root,
                reparse_code="protected_state_reparse_point",
                invalid_code="protected_state_env_invalid",
                identity_code="protected_state_identity_changed",
            )
            lines = raw.decode("utf-8-sig").splitlines()
        except UnicodeError as error:
            raise ReleaseVerificationError("protected_state_env_invalid") from error
        for line in lines:
            key, separator, value = line.partition("=")
            key = key.strip()
            if not separator or key not in _PROFILE_ROOT_KEYS:
                continue
            if key in selected:
                raise ReleaseVerificationError("protected_state_env_invalid")
            selected[key] = _decode_profile_root(value)
    return (
        selected.get("RAG_AI_PROFILE_ROOT", DEFAULT_AI_PROFILE_ROOT),
        selected.get("RAG_PERSONAL_PROFILE_ROOT", DEFAULT_PERSONAL_PROFILE_ROOT),
    )


def _protected_file_sha256(path: Path, root: Path) -> str:
    return _hash_stable_file(
        path,
        root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )[1]


def capture_protected_state(
    vault_root: Path,
    worktree_root: Path,
) -> ProtectedStateEvidence:
    vault_root, vault_snapshot = _canonical_directory(
        vault_root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    worktree_root, worktree_snapshot = _canonical_directory(
        worktree_root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        vault_root,
        vault_root,
        vault_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    ai_profile_root, personal_profile_root = _profile_roots(vault_root)
    _revalidate_snapshot(
        vault_root,
        vault_root,
        vault_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    ai_profile_root, ai_profile_snapshot = _canonical_directory(
        ai_profile_root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    personal_profile_root, personal_profile_snapshot = _canonical_directory(
        personal_profile_root,
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    daily_root, daily_snapshot = _canonical_directory(
        vault_root / "05_Review" / "\u6bcf\u65e5\u7b80\u62a5",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    if not _is_contained(daily_root, vault_root):
        raise ReleaseVerificationError("protected_state_identity_changed")
    _revalidate_snapshot(
        worktree_root,
        worktree_root,
        worktree_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    try:
        status = subprocess.run(
            ["git", "status", "--porcelain=v2", "-z", "--untracked-files=all"],
            cwd=worktree_root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise ReleaseVerificationError("protected_state_capture_failed") from error
    _revalidate_snapshot(
        worktree_root,
        worktree_root,
        worktree_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        vault_root,
        vault_root,
        vault_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    chat_database_sha256 = _protected_file_sha256(
        vault_root / "data" / "chat_sessions.sqlite",
        vault_root,
    )
    _revalidate_snapshot(
        vault_root,
        vault_root,
        vault_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        ai_profile_root,
        ai_profile_root,
        ai_profile_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    ai_current_sha256 = _protected_file_sha256(
        ai_profile_root / "CURRENT.json",
        ai_profile_root,
    )
    _revalidate_snapshot(
        ai_profile_root,
        ai_profile_root,
        ai_profile_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        personal_profile_root,
        personal_profile_root,
        personal_profile_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    personal_current_sha256 = _protected_file_sha256(
        personal_profile_root / "CURRENT.json",
        personal_profile_root,
    )
    _revalidate_snapshot(
        personal_profile_root,
        personal_profile_root,
        personal_profile_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        vault_root,
        vault_root,
        vault_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    _revalidate_snapshot(
        daily_root,
        daily_root,
        daily_snapshot,
        kind="directory",
        reparse_code="protected_state_reparse_point",
        invalid_code="protected_state_invalid",
        identity_code="protected_state_identity_changed",
    )
    daily_reports_sha256 = directory_digest(daily_root)
    for root, snapshot in (
        (vault_root, vault_snapshot),
        (worktree_root, worktree_snapshot),
        (ai_profile_root, ai_profile_snapshot),
        (personal_profile_root, personal_profile_snapshot),
        (daily_root, daily_snapshot),
    ):
        _revalidate_snapshot(
            root,
            root,
            snapshot,
            kind="directory",
            reparse_code="protected_state_reparse_point",
            invalid_code="protected_state_invalid",
            identity_code="protected_state_identity_changed",
        )
    return ProtectedStateEvidence(
        chat_database_sha256=chat_database_sha256,
        ai_current_sha256=ai_current_sha256,
        personal_current_sha256=personal_current_sha256,
        protected_worktree_status_sha256=hashlib.sha256(status).hexdigest(),
        daily_reports_sha256=daily_reports_sha256,
    )


def _git_paths(root: Path, args: Sequence[str]) -> tuple[str, ...]:
    result = subprocess.run(
        ["git", *args],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return tuple(
        item.decode("utf-8", errors="strict").replace("\\", "/")
        for item in result.stdout.split(b"\0")
        if item
    )


def dirty_product_paths(
    root: Path,
    *,
    changed_paths: Sequence[str] | None = None,
) -> tuple[str, ...]:
    paths = (
        tuple(changed_paths)
        if changed_paths is not None
        else tuple(
            set(
                _git_paths(root, ("diff", "--name-only", "-z"))
                + _git_paths(root, ("diff", "--cached", "--name-only", "-z"))
                + _git_paths(root, ("ls-files", "--others", "--exclude-standard", "-z"))
            )
        )
    )
    product = {
        path.replace("\\", "/")
        for path in paths
        if path.replace("\\", "/") in _PRODUCT_FILES
        or path.replace("\\", "/").startswith(_PRODUCT_PREFIXES)
    }
    return tuple(sorted(product))


def _unlink_release_evidence_if_identity(
    path: Path,
    root: Path,
    expected_identity: object,
) -> bool:
    if _RELEASE_EVIDENCE_WINDOWS:
        return _unlink_if_identity(path, root, expected_identity)
    if not _path_exists(path):
        return True
    if _is_reparse_point(path):
        return False
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
        if (
            _stat_identity(before) != expected_identity
            or not _is_contained(resolved, root)
            or _is_reparse_point(path)
        ):
            return False
        after = path.lstat()
        if (
            _stat_identity(after) != expected_identity
            or _stat_state(after) != _stat_state(before)
        ):
            return False
        path.unlink()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return not _path_exists(path)


def _cleanup_release_evidence_destination(
    path: Path,
    root: Path,
    expected_identity: object,
) -> bool:
    if not _path_exists(path):
        return True
    try:
        if _path_identity(path) != expected_identity:
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return _unlink_release_evidence_if_identity(path, root, expected_identity)


def _write_closed_json_new_bound(
    path: Path,
    payload: Mapping[str, object],
) -> tuple[Path, Path, object]:
    requested = Path(os.path.abspath(path))
    requested.parent.mkdir(parents=True, exist_ok=True)
    canonical = _canonical_candidate(
        requested,
        reparse_code="release_evidence_reparse_point",
        invalid_code="release_evidence_write_failed",
        identity_code="release_evidence_identity_changed",
    )
    if _path_exists(canonical):
        raise ReleaseVerificationError("release_evidence_exists")
    parent, parent_snapshot = _canonical_directory(
        canonical.parent,
        reparse_code="release_evidence_reparse_point",
        invalid_code="release_evidence_write_failed",
        identity_code="release_evidence_identity_changed",
    )
    raw = json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True).encode(
        "utf-8"
    )
    expected_sha256 = hashlib.sha256(raw).hexdigest()
    descriptor = -1
    temporary: Path | None = None
    temporary_identity: object | None = None
    published_by_call = False
    succeeded = False
    cleanup_failed = False
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{canonical.name}.",
            suffix=".tmp",
            dir=parent,
        )
        temporary = Path(temporary_name)
        temporary_identity = _stat_identity(os.fstat(descriptor))
        _write_all(descriptor, raw)
        os.fsync(descriptor)
        flushed = os.fstat(descriptor)
        flushed_size, flushed_sha256 = _descriptor_digest(descriptor)
        if (
            _stat_identity(flushed) != temporary_identity
            or flushed.st_size != len(raw)
            or flushed_size != len(raw)
            or flushed_sha256 != expected_sha256
        ):
            raise ReleaseVerificationError("release_evidence_write_failed")
        temporary_snapshot = _path_snapshot(
            temporary,
            parent,
            kind="file",
            reparse_code="release_evidence_reparse_point",
            invalid_code="release_evidence_write_failed",
            identity_code="release_evidence_identity_changed",
        )
        if temporary_snapshot.identity != temporary_identity or not _handle_matches_snapshot(
            flushed, temporary_snapshot
        ):
            raise ReleaseVerificationError("release_evidence_identity_changed")
        _revalidate_snapshot(
            parent,
            parent,
            parent_snapshot,
            kind="directory",
            reparse_code="release_evidence_reparse_point",
            invalid_code="release_evidence_write_failed",
            identity_code="release_evidence_identity_changed",
            state_may_change=True,
        )
        try:
            os.link(temporary, canonical)
        except FileExistsError as error:
            raise ReleaseVerificationError("release_evidence_exists") from error
        published_by_call = True
        _validate_published_manifest(
            descriptor,
            canonical,
            parent,
            expected_identity=temporary_identity,
            expected_size=len(raw),
            expected_sha256=expected_sha256,
        )
        os.close(descriptor)
        descriptor = -1
        if not _unlink_release_evidence_if_identity(
            temporary,
            parent,
            temporary_identity,
        ):
            raise ReleaseVerificationError("release_evidence_write_failed")
        _validate_published_manifest_path(
            canonical,
            parent,
            expected_identity=temporary_identity,
            expected_size=len(raw),
            expected_sha256=expected_sha256,
        )
        _revalidate_snapshot(
            parent,
            parent,
            parent_snapshot,
            kind="directory",
            reparse_code="release_evidence_reparse_point",
            invalid_code="release_evidence_write_failed",
            identity_code="release_evidence_identity_changed",
            state_may_change=True,
        )
        succeeded = True
    except ReleaseVerificationError as error:
        if error.code == "release_evidence_exists":
            raise
        raise ReleaseVerificationError("release_evidence_write_failed") from error
    except OSError as error:
        raise ReleaseVerificationError("release_evidence_write_failed") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None and temporary_identity is not None:
            try:
                if not _unlink_release_evidence_if_identity(
                    temporary,
                    parent,
                    temporary_identity,
                ):
                    cleanup_failed = True
            except OSError:
                cleanup_failed = True
        if not succeeded and published_by_call and temporary_identity is not None:
            try:
                if not _cleanup_release_evidence_destination(
                    canonical,
                    parent,
                    temporary_identity,
                ):
                    cleanup_failed = True
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            raise ReleaseVerificationError("release_evidence_write_failed")
    if temporary_identity is None:
        raise ReleaseVerificationError("release_evidence_write_failed")
    return requested, parent, temporary_identity


def _write_closed_json_new(path: Path, payload: Mapping[str, object]) -> Path:
    return _write_closed_json_new_bound(path, payload)[0]


def write_release_report(path: Path, report: ReleaseReport) -> Path:
    report.validate()
    payload = {
        "schema_version": 2,
        "version": report.version,
        "git_commit": report.git_commit,
        "created_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "artifacts": [asdict(item) for item in report.artifacts],
        "rollback": asdict(report.rollback),
        "tools": dict(report.tools),
        "phases": {name: asdict(phase) for name, phase in report.phases.items()},
    }
    return _write_closed_json_new(path, payload)


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseVerificationError("duplicate_json_key")
        result[key] = value
    return result


def _report_from_json(raw: dict[str, object]) -> ReleaseReport:
    expected = {
        "schema_version",
        "version",
        "git_commit",
        "created_at",
        "artifacts",
        "rollback",
        "tools",
        "phases",
    }
    if (
        not isinstance(raw, dict)
        or set(raw) != expected
        or type(raw.get("schema_version")) is not int
        or raw.get("schema_version") != 2
        or not isinstance(raw.get("version"), str)
        or not isinstance(raw.get("git_commit"), str)
        or not isinstance(raw.get("artifacts"), list)
        or not isinstance(raw.get("rollback"), dict)
        or not isinstance(raw.get("tools"), dict)
        or not isinstance(raw.get("phases"), dict)
        or not isinstance(raw.get("created_at"), str)
        or not _CREATED_AT.fullmatch(raw["created_at"])
    ):
        raise ReleaseVerificationError("invalid_candidate_report")
    try:
        artifacts = tuple(ArtifactEvidence(**item) for item in raw["artifacts"])  # type: ignore[arg-type]
        rollback_raw = raw["rollback"]
        rollback = RollbackEvidence(
            version=rollback_raw["version"],
            installed_exe_sha256=rollback_raw["installed_exe_sha256"],
            payload_manifest=ArtifactEvidence(**rollback_raw["payload_manifest"]),
            installer=ArtifactEvidence(**rollback_raw["installer"]),
        )
        phases = {
            name: PhaseEvidence(**value)  # type: ignore[arg-type]
            for name, value in raw["phases"].items()  # type: ignore[union-attr]
        }
        report = ReleaseReport(
            version=raw["version"],
            git_commit=raw["git_commit"],
            artifacts=artifacts,
            rollback=rollback,
            tools=dict(raw["tools"]),  # type: ignore[arg-type]
            phases=phases,
        )
        report.validate()
    except (KeyError, TypeError, ValueError, ReleaseVerificationError) as error:
        raise ReleaseVerificationError("invalid_candidate_report") from error
    return report


def load_bound_candidate(
    path: Path,
    *,
    version: str,
    git_commit: str,
    candidate_exe: ArtifactEvidence,
    candidate_installer: ArtifactEvidence,
    rollback_version: str,
    rollback_exe_sha256: str,
    rollback_payload_manifest: ArtifactEvidence,
    rollback_installer: ArtifactEvidence,
) -> CandidateSnapshot:
    requested = Path(os.path.abspath(path))
    parent_input = requested.parent
    parent, parent_snapshot = _canonical_directory(
        parent_input,
        reparse_code="candidate_report_reparse_point",
        invalid_code="invalid_candidate_report",
        identity_code="candidate_report_changed",
    )
    candidate = parent / requested.name
    try:
        raw_bytes = _read_stable_file(
            candidate,
            parent,
            reparse_code="candidate_report_reparse_point",
            invalid_code="invalid_candidate_report",
            identity_code="candidate_report_changed",
        )
        raw = json.loads(
            raw_bytes.decode("utf-8-sig"),
            object_pairs_hook=_reject_duplicate_pairs,
        )
    except ReleaseVerificationError as error:
        if error.code in {
            "candidate_report_reparse_point",
            "candidate_report_changed",
        }:
            raise
        raise ReleaseVerificationError("invalid_candidate_report") from error
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ReleaseVerificationError("invalid_candidate_report") from error
    _revalidate_snapshot(
        parent_input,
        parent,
        parent_snapshot,
        kind="directory",
        reparse_code="candidate_report_reparse_point",
        invalid_code="invalid_candidate_report",
        identity_code="candidate_report_changed",
    )
    report = _report_from_json(raw)
    if (
        report.version != version
        or report.git_commit != git_commit
        or report.artifacts != (candidate_exe, candidate_installer)
        or report.rollback
        != RollbackEvidence(
            rollback_version,
            rollback_exe_sha256,
            rollback_payload_manifest,
            rollback_installer,
        )
        or any(report.phases[name].status != "passed" for name in _CANDIDATE_PHASES)
        or report.phases["promote"].status != "skipped"
    ):
        raise ReleaseVerificationError("candidate_binding_mismatch")
    return CandidateSnapshot(report=report, sha256=hashlib.sha256(raw_bytes).hexdigest())


def _promote_receipt_payload(receipt: PromoteReceipt) -> dict[str, object]:
    return {"schema_version": 1, **asdict(receipt)}


def write_promote_receipt(
    path: Path,
    receipt: PromoteReceipt,
    *,
    candidate_path: Path,
    post_publish_check: Callable[[], None] | None = None,
) -> Path:
    receipt.validate()
    candidate = load_bound_candidate(
        candidate_path,
        version=receipt.version,
        git_commit=receipt.git_commit,
        candidate_exe=receipt.candidate_exe,
        candidate_installer=receipt.candidate_installer,
        rollback_version=receipt.rollback.version,
        rollback_exe_sha256=receipt.rollback.installed_exe_sha256,
        rollback_payload_manifest=receipt.rollback.payload_manifest,
        rollback_installer=receipt.rollback.installer,
    )
    if receipt.candidate_report_sha256 != candidate.sha256:
        raise ReleaseVerificationError("candidate_binding_mismatch")
    if (
        receipt.version != candidate.report.version
        or receipt.git_commit != candidate.report.git_commit
    ):
        raise ReleaseVerificationError("candidate_binding_mismatch")
    if receipt.rollback != candidate.report.rollback:
        raise ReleaseVerificationError("candidate_binding_mismatch")
    if (
        receipt.candidate_exe != candidate.report.artifacts[0]
        or receipt.candidate_installer != candidate.report.artifacts[1]
    ):
        raise ReleaseVerificationError("candidate_binding_mismatch")
    if receipt.installed_exe_sha256 != receipt.candidate_exe.sha256:
        raise ReleaseVerificationError("promotion_exe_hash_mismatch")
    if receipt.installed_config_version != receipt.version:
        raise ReleaseVerificationError("promotion_version_mismatch")
    if receipt.protected_before != receipt.protected_after:
        raise ReleaseVerificationError("promotion_protected_state_changed")
    safe_task = DailyTaskEvidence(True, True, True)
    if receipt.daily_task != PromotionDailyTaskEvidence(
        before_backup=safe_task,
        before_install=safe_task,
        after_final_close=safe_task,
    ):
        raise ReleaseVerificationError("daily_task_maintenance_conflict")
    if receipt.phase != PhaseEvidence("passed", None, {"checks": 1}):
        raise ReleaseVerificationError("promotion_receipt_invalid")
    published, parent, published_identity = _write_closed_json_new_bound(
        path,
        _promote_receipt_payload(receipt),
    )
    try:
        try:
            candidate_after = load_bound_candidate(
                candidate_path,
                version=receipt.version,
                git_commit=receipt.git_commit,
                candidate_exe=receipt.candidate_exe,
                candidate_installer=receipt.candidate_installer,
                rollback_version=receipt.rollback.version,
                rollback_exe_sha256=receipt.rollback.installed_exe_sha256,
                rollback_payload_manifest=receipt.rollback.payload_manifest,
                rollback_installer=receipt.rollback.installer,
            )
        except ReleaseVerificationError as error:
            raise ReleaseVerificationError("candidate_report_changed") from error
        if candidate_after != candidate:
            raise ReleaseVerificationError("candidate_report_changed")
        if post_publish_check is not None:
            post_publish_check()
    except BaseException:
        try:
            cleaned = _cleanup_release_evidence_destination(
                published,
                parent,
                published_identity,
            )
        except OSError as error:
            raise ReleaseVerificationError("release_evidence_write_failed") from error
        if not cleaned:
            raise ReleaseVerificationError("release_evidence_write_failed") from None
        raise
    return published
