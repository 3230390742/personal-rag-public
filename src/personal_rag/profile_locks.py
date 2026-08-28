"""Cross-process kernel locks for isolated profile generations."""

from __future__ import annotations

import re
import shutil
import time
from contextvars import ContextVar, Token
from datetime import timedelta
from enum import IntEnum
from pathlib import Path
from types import TracebackType

import portalocker

LOCK_BUSY_EXIT = 75

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class KernelLockBusy(RuntimeError):
    """Raised when a nonblocking kernel lock is owned elsewhere."""


class LockOrderError(RuntimeError):
    """Raised before an attempted lock-order inversion."""


class _Rank(IntEnum):
    MIGRATION = 10
    BUILD = 20
    OPERATION = 25
    ACTIVATE = 30
    GENERATION_OWNER = 40
    AUDIT = 100


_HELD_RANKS: ContextVar[tuple[_Rank, ...]] = ContextVar(
    "personal_rag_held_kernel_lock_ranks", default=()
)


class KernelLock:
    """Exclusive portalocker lock with local rank-order enforcement."""

    def __init__(
        self,
        path: str | Path,
        *,
        blocking: bool = True,
        rank: _Rank | None = None,
    ) -> None:
        self.path = Path(path)
        self.blocking = blocking
        self._rank = rank
        self._lock: portalocker.Lock | None = None
        self._token: Token[tuple[_Rank, ...]] | None = None

    def __enter__(self) -> KernelLock:
        held = _HELD_RANKS.get()
        if self._rank is not None and held and (
            held[-1] is _Rank.AUDIT or self._rank <= held[-1]
        ):
            raise LockOrderError("kernel lock order inversion")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = portalocker.LockFlags.EXCLUSIVE
        timeout: float | None = None
        fail_when_locked = False
        if not self.blocking:
            flags |= portalocker.LockFlags.NON_BLOCKING
            timeout = 0
            fail_when_locked = True
        self._lock = portalocker.Lock(
            self.path,
            mode="a+b",
            timeout=timeout,
            fail_when_locked=fail_when_locked,
            flags=flags,
        )
        try:
            self._lock.acquire()
        except portalocker.exceptions.AlreadyLocked as error:
            self._lock = None
            raise KernelLockBusy("kernel lock is busy") from error
        except portalocker.exceptions.LockException:
            self._lock = None
            raise
        if self._rank is not None:
            self._token = _HELD_RANKS.set((*held, self._rank))
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        token, lock = self._token, self._lock
        self._token = None
        self._lock = None
        if token is not None:
            _HELD_RANKS.reset(token)
        if lock is not None:
            lock.release()


class ProfileLocks:
    """Canonical lock paths and acquisition helpers for one profile root."""

    def __init__(
        self,
        root: str | Path,
        *,
        migration_lock: str | Path | None = None,
    ) -> None:
        self.root = Path(root)
        self.migration_path = (
            Path(migration_lock)
            if migration_lock is not None
            else self.root / "locks" / "migration.lock"
        )
        self.build_path = self.root / "locks" / "build.lock"
        self.activate_path = self.root / "locks" / "activate.lock"
        self.audit_path = self.root / "audit" / "audit.lock"

    def operation_path(self, operation_id: str) -> Path:
        return self.root / ".building" / _safe_identifier(operation_id) / "operation.lock"

    def generation_owner_path(self, generation_id: str) -> Path:
        return (
            self.root
            / "locks"
            / "runtime"
            / f"{_safe_identifier(generation_id)}.lease"
        )

    def migration(self, *, blocking: bool = True) -> KernelLock:
        return KernelLock(
            self.migration_path, blocking=blocking, rank=_Rank.MIGRATION
        )

    def build(self, *, blocking: bool = True) -> KernelLock:
        return KernelLock(self.build_path, blocking=blocking, rank=_Rank.BUILD)

    def operation(
        self, operation_id: str, *, blocking: bool = True
    ) -> KernelLock:
        return KernelLock(
            self.operation_path(operation_id),
            blocking=blocking,
            rank=_Rank.OPERATION,
        )

    def activate(self, *, blocking: bool = True) -> KernelLock:
        return KernelLock(
            self.activate_path, blocking=blocking, rank=_Rank.ACTIVATE
        )

    def generation_owner(
        self, generation_id: str, *, blocking: bool = True
    ) -> KernelLock:
        return KernelLock(
            self.generation_owner_path(generation_id),
            blocking=blocking,
            rank=_Rank.GENERATION_OWNER,
        )

    def audit(self, *, blocking: bool = True) -> KernelLock:
        return terminal_audit_lock(self.audit_path, blocking=blocking)


def terminal_audit_lock(
    path: str | Path, *, blocking: bool = True
) -> KernelLock:
    """Return the terminal leaf lock shared by every audit writer."""

    return KernelLock(path, blocking=blocking, rank=_Rank.AUDIT)


def cleanup_stale_builds(
    profile_root: str | Path,
    *,
    older_than: timedelta,
) -> int:
    """Remove old build residues only after proving both locks are free."""

    if older_than.total_seconds() < 0:
        raise ValueError("older_than must be non-negative")
    root = Path(profile_root)
    locks = ProfileLocks(root)
    try:
        with locks.build(blocking=False):
            return _cleanup_stale_builds_under_build_lock(root, older_than)
    except (KernelLockBusy, LockOrderError, OSError):
        return 0


def _cleanup_stale_builds_under_build_lock(
    root: Path, older_than: timedelta
) -> int:
    building = root / ".building"
    try:
        candidates = sorted(building.iterdir(), key=lambda path: path.name)
    except OSError:
        return 0

    cutoff = time.time() - older_than.total_seconds()
    removed = 0
    for candidate in candidates:
        try:
            stat = candidate.lstat()
            if not candidate.is_dir() or candidate.is_symlink() or stat.st_mtime > cutoff:
                continue
            with KernelLock(
                candidate / "operation.lock",
                blocking=False,
                rank=_Rank.OPERATION,
            ):
                pass
            shutil.rmtree(candidate)
        except (KernelLockBusy, OSError):
            continue
        removed += 1
    return removed


def _safe_identifier(value: str) -> str:
    if type(value) is not str or not _IDENTIFIER.fullmatch(value) or value in {".", ".."}:
        raise ValueError("invalid lock identifier")
    return value
