"""Closed registry for physically isolated index profiles."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol

from personal_rag.profile_locks import ProfileLocks
from personal_rag.profile_types import ProfileName
from personal_rag.source_policy import (
    AiActivityPolicy,
    AiResearchPolicy,
    PersonalMemoryPolicy,
    PolicyDecision,
)

_DEFAULT_DATA_ROOT: Final = Path.home() / ".personal-rag"
REGISTERED_VAULT_ALIAS: Final = Path.home() / "Documents" / "PersonalKnowledgeBase"
REGISTERED_VAULT_FINAL: Final = REGISTERED_VAULT_ALIAS
DEFAULT_AI_PROFILE_ROOT: Final = _DEFAULT_DATA_ROOT / "profiles" / "ai_research"
DEFAULT_PERSONAL_PROFILE_ROOT: Final = _DEFAULT_DATA_ROOT / "profiles" / "personal_memory"
DEFAULT_AI_ACTIVITY_PROFILE_ROOT: Final = _DEFAULT_DATA_ROOT / "profiles" / "ai_activity"
GLOBAL_MIGRATION_LOCK: Final = _DEFAULT_DATA_ROOT / "locks" / "dual-index-migration.lock"


class SourcePolicy(Protocol):
    def pre_read(self, relative: str) -> PolicyDecision: ...


class CloudPolicy(StrEnum):
    """Closed cloud-egress policy attached to an index profile."""

    ALLOWED = "allowed"
    FORBIDDEN = "forbidden"

    @property
    def allowed(self) -> bool:
        return self is CloudPolicy.ALLOWED


@dataclass(frozen=True, slots=True)
class IndexProfile:
    """All storage, source-admission and cloud rules for one profile."""

    name: ProfileName
    root: Path
    collection: str
    cloud_allowed: bool
    source_policy: SourcePolicy
    source_root_id: str = "vault-main-v1"

    @property
    def cloud_policy(self) -> CloudPolicy:
        return CloudPolicy.ALLOWED if self.cloud_allowed else CloudPolicy.FORBIDDEN


class ProfileRegistry:
    """The exhaustive three-profile registry."""

    def __init__(
        self,
        vault_root: Path,
        vault_final_root: Path,
        ai_root: Path,
        personal_root: Path,
        activity_root: Path | None = None,
        *,
        global_migration_lock: Path = GLOBAL_MIGRATION_LOCK,
    ) -> None:
        vault_root = _absolute(vault_root)
        vault_final_root = _absolute(vault_final_root)
        ai_root = _absolute(ai_root)
        personal_root = _absolute(personal_root)
        if activity_root is None or (
            activity_root == DEFAULT_AI_ACTIVITY_PROFILE_ROOT
            and ai_root != DEFAULT_AI_PROFILE_ROOT
        ):
            activity_root = ai_root.parent / "ai_activity"
        else:
            activity_root = _absolute(activity_root)

        global_migration_lock = _absolute(global_migration_lock)
        _validate_plain_profile_root(ai_root, "AI profile root")
        _validate_plain_profile_root(personal_root, "personal profile root")
        _validate_plain_profile_root(activity_root, "activity profile root")
        _require_isolated(vault_final_root, ai_root, personal_root, activity_root)

        self._vault_root = vault_root
        self._vault_final_root = vault_final_root
        self._global_migration_lock = global_migration_lock
        self._profiles = MappingProxyType(
            {
                ProfileName.AI_RESEARCH: IndexProfile(
                    name=ProfileName.AI_RESEARCH,
                    root=ai_root,
                    collection="ai_research_v1",
                    cloud_allowed=True,
                    source_policy=AiResearchPolicy(),
                ),
                ProfileName.PERSONAL_MEMORY: IndexProfile(
                    name=ProfileName.PERSONAL_MEMORY,
                    root=personal_root,
                    collection="personal_memory_v1",
                    cloud_allowed=False,
                    source_policy=PersonalMemoryPolicy(),
                ),
                ProfileName.AI_ACTIVITY: IndexProfile(
                    name=ProfileName.AI_ACTIVITY,
                    root=activity_root,
                    collection="ai_activity_v1",
                    cloud_allowed=False,
                    source_policy=AiActivityPolicy(),
                ),
            }
        )

    @classmethod
    def for_test(
        cls,
        vault_root: Path,
        ai_root: Path,
        personal_root: Path,
        activity_root: Path | None = None,
    ) -> ProfileRegistry:
        vault = _absolute(vault_root)
        if not vault.is_dir() or _is_reparse(vault):
            raise ValueError("test vault root must be an existing plain directory")
        return cls(
            vault,
            vault.resolve(strict=True),
            ai_root,
            personal_root,
            activity_root,
            global_migration_lock=ai_root / "locks" / "dual-index-migration.lock",
        )

    @classmethod
    def for_production(
        cls,
        vault_root: Path,
        ai_root: Path = DEFAULT_AI_PROFILE_ROOT,
        personal_root: Path = DEFAULT_PERSONAL_PROFILE_ROOT,
        activity_root: Path = DEFAULT_AI_ACTIVITY_PROFILE_ROOT,
    ) -> ProfileRegistry:
        alias = _absolute(REGISTERED_VAULT_ALIAS)
        final = _absolute(REGISTERED_VAULT_FINAL)
        requested = _absolute(vault_root)
        if not any(_same_lexical(requested, registered) for registered in (alias, final)):
            raise ValueError("vault root is not a registered production alias")
        try:
            alias_exists = alias.is_dir()
        except OSError as error:
            if not _is_untrusted_mount_point(error):
                raise
            # Untrusted mount point: traversal is refused, so verify the
            # alias without crossing it (reparse target must be the final root).
            alias_exists = _alias_reparse_target_is_final(alias, final)
        if not alias_exists or not final.is_dir():
            raise ValueError("registered production vault aliases must exist")
        if not _is_reparse(alias) or _is_reparse(final):
            raise ValueError("registered vault alias/final reparse contract is invalid")
        try:
            same_identity = (
                _final_handle_identity(alias) == _final_handle_identity(final)
            )
        except OSError as error:
            if not _is_untrusted_mount_point(error):
                raise
            same_identity = _alias_reparse_target_is_final(alias, final)
        if not same_identity:
            raise ValueError("registered vault aliases have different final handle identity")
        return cls(requested, final, ai_root, personal_root, activity_root)

    @classmethod
    def from_legacy_root(cls, _legacy_root: Path) -> ProfileRegistry:
        raise ValueError("legacy fallback unsupported")

    @property
    def names(self) -> tuple[ProfileName, ...]:
        return (
            ProfileName.AI_RESEARCH,
            ProfileName.PERSONAL_MEMORY,
            ProfileName.AI_ACTIVITY,
        )

    @property
    def vault_root(self) -> Path:
        return self._vault_root

    @property
    def vault_final_root(self) -> Path:
        return self._vault_final_root

    @property
    def global_migration_lock(self) -> Path:
        return self._global_migration_lock

    def get(self, name: ProfileName | str) -> IndexProfile:
        try:
            profile_name = ProfileName(name)
            return self._profiles[profile_name]
        except (KeyError, ValueError) as error:
            raise ValueError(f"unknown profile: {name!r}") from error

    def locks(self, name: ProfileName | str) -> ProfileLocks:
        """Return the canonical kernel-lock namespace for one profile."""

        return ProfileLocks(
            self.get(name).root,
            migration_lock=self.global_migration_lock,
        )


def default_registry() -> ProfileRegistry:
    return ProfileRegistry.for_test(
        Path(os.environ.get("RAG_VAULT_ROOT", str(REGISTERED_VAULT_ALIAS))),
        Path(os.environ.get("RAG_AI_PROFILE_ROOT", str(DEFAULT_AI_PROFILE_ROOT))),
        Path(
            os.environ.get(
                "RAG_PERSONAL_PROFILE_ROOT", str(DEFAULT_PERSONAL_PROFILE_ROOT)
            )
        ),
        Path(
            os.environ.get(
                "RAG_AI_ACTIVITY_PROFILE_ROOT", str(DEFAULT_AI_ACTIVITY_PROFILE_ROOT)
            )
        ),
    )


def _absolute(path: Path) -> Path:
    value = os.fspath(path.expanduser())
    if os.name == "nt":
        if value.startswith("\\\\?\\UNC\\"):
            value = "\\\\" + value[8:]
        elif value.startswith("\\\\?\\"):
            value = value[4:]
    return Path(os.path.abspath(value))


def _same_lexical(first: Path, second: Path) -> bool:
    return os.path.normcase(os.fspath(first)) == os.path.normcase(os.fspath(second))


def _contains(parent: Path, child: Path) -> bool:
    try:
        child.relative_to(parent)
    except ValueError:
        return False
    return True


def _require_isolated(*roots: Path) -> None:
    for index, first in enumerate(roots):
        for second in roots[index + 1 :]:
            if _contains(first, second) or _contains(second, first):
                raise ValueError("vault and profile roots must be physically isolated")


def _validate_plain_profile_root(path: Path, label: str) -> None:
    if path.exists() and not path.is_dir():
        raise ValueError(f"{label} must be a directory")
    for candidate in (path, *path.parents):
        if _is_reparse(candidate):
            raise ValueError(f"{label} must not use a reparse root or ancestor")


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return path.is_symlink()


def _is_untrusted_mount_point(error: OSError) -> bool:
    """WinError 448: traversal refused because a mount point is untrusted."""
    return getattr(error, "winerror", None) == 448


def _alias_reparse_target_is_final(alias: Path, final: Path) -> bool:
    """Non-traversing WinError 448 fallback for the alias/final identity contract.

    ``os.readlink`` and ``lstat`` open the reparse point itself instead of
    crossing it, so an untrusted mount point cannot make them fail.  The
    contract holds only when the alias substitute name is exactly the
    registered final root; anything else stays a rejection.
    """
    try:
        target = os.readlink(alias)
    except OSError:
        return False
    for prefix in ("\\\\??\\", "\\\\?\\"):
        if target.startswith(prefix):
            target = target[len(prefix) :]
            break
    resolved_target = Path(target)
    if not resolved_target.is_absolute():
        resolved_target = alias.parent / resolved_target
    return _same_lexical(_absolute(resolved_target), final)


def _final_handle_identity(path: Path) -> tuple[int, int]:
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            information = os.fstat(descriptor)
            return information.st_dev, information.st_ino
        finally:
            os.close(descriptor)

    import ctypes
    from ctypes import wintypes

    class ByHandleFileInformation(ctypes.Structure):
        _fields_ = (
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
        )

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
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    get_information = kernel32.GetFileInformationByHandle
    get_information.argtypes = (wintypes.HANDLE, ctypes.POINTER(ByHandleFileInformation))
    get_information.restype = wintypes.BOOL
    handle = create_file(
        os.fspath(path),
        0,
        0x00000001 | 0x00000002 | 0x00000004,
        None,
        3,
        0x02000000,
        None,
    )
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        information = ByHandleFileInformation()
        if not get_information(handle, ctypes.byref(information)):
            raise ctypes.WinError(ctypes.get_last_error())
        file_index = (information.file_index_high << 32) | information.file_index_low
        return information.volume_serial_number, file_index
    finally:
        close_handle(handle)
