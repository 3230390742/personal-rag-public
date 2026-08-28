"""Non-destructive filesystem stages for private chat-memory processing.

The functions in this module only orchestrate pure, injected review/name-detection
callables.  They never invoke a model or a remote service, and never write inside
their input directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import yaml

from personal_rag.audit_log import (
    OperationAction,
    OperationAuditEvent,
    OperationErrorCode,
    append_operation_event,
)
from personal_rag.chat_anonymize import apply_replacements, plan_replacements
from personal_rag.chat_review import (
    parse_transcript,
    render_quarantine,
    render_transcript,
    review_sessions,
)
from personal_rag.profile_types import ProfileName
from personal_rag.review_receipt import (
    PRODUCTION_REVIEWED_PREFIX,
    ReceiptIdentityContext,
    SampleReport,
    make_review_receipt,
)
from personal_rag.safety import (
    redact_sensitive_document,
    save_alias_map,
    scan_sensitive_document,
)

PIPELINE_VERSION = "private-memory-v1"
_INDEX_NAME = "聊天记录索引.md"
_DATE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_FRONTMATTER_ORDER = (
    "type",
    "status",
    "review_status",
    "created",
    "updated",
    "topic",
    "source",
    "source_url",
    "published",
    "relevance",
    "freshness",
    "credibility",
    "scope",
    "local_only",
    "source_platform",
    "source_hash",
    "provenance_source_sha256",
    "audit_id",
    "review_model",
    "review_pipeline",
)
YamlScalar = str | bool | int | float | None


@dataclass(slots=True)
class PipelineStats:
    """Aggregate counters shared by the local pipeline stages."""

    files: int = 0
    sessions: int = 0
    kept: int = 0
    quarantined: int = 0
    dropped: int = 0
    redactions: int = 0
    review_errors: int = 0
    aliases_planned: int = 0

    def merge(self, other: PipelineStats) -> PipelineStats:
        """Add ``other`` into this accumulator and return it."""

        for item in fields(self):
            setattr(self, item.name, getattr(self, item.name) + getattr(other, item.name))
        return self


@dataclass(slots=True)
class AuditReport:
    """Content-free metadata for a private pipeline run."""

    status: str
    run_at: str
    pipeline: str
    model: str
    source_tree_before: str
    source_tree_after: str
    review: PipelineStats
    anonymize: PipelineStats
    pii_findings: int
    errors: int
    published: bool
    audit_id: str = ""


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    """Filesystem and local-model settings for one private pipeline run."""

    source: Path
    reviewed: Path
    quarantine: Path
    staging: Path
    model: str
    audit: Path | None = None
    max_files: int = 0
    alias_map_path: Path | None = None
    receipt: Path | None = None
    operations_audit: Path | None = None
    sample_root: Path | None = None
    sample_report: Path | None = None
    receipt_identity: ReceiptIdentityContext | None = None
    formal_targets: tuple[Path, ...] = ()
    review_cache_path: Path | None = None
    name_cache_path: Path | None = None

    def __post_init__(self) -> None:
        context = self.receipt_identity
        alias_root: Path | None = context.vault_root if context is not None else None
        if alias_root is None and self.sample_root is not None:
            sample_root = Path(os.path.abspath(self.sample_root))
            for registered_root in _registered_production_vault_roots():
                registered = Path(os.path.abspath(registered_root))
                try:
                    sample_root.relative_to(registered)
                except ValueError:
                    continue
                alias_root = registered
                break
        if alias_root is None:
            return
        alias_root = Path(os.path.abspath(alias_root))
        final_root = alias_root.resolve(strict=True)
        if os.path.normcase(os.fspath(alias_root)) == os.path.normcase(
            os.fspath(final_root)
        ):
            return

        def normalize(path: Path | None) -> Path | None:
            if path is None:
                return None
            absolute = Path(os.path.abspath(path))
            try:
                relative = absolute.relative_to(alias_root)
            except ValueError:
                return path
            return final_root / relative

        for field_name in (
            "source",
            "reviewed",
            "quarantine",
            "staging",
            "audit",
            "alias_map_path",
            "receipt",
            "operations_audit",
            "sample_root",
            "sample_report",
            "review_cache_path",
            "name_cache_path",
        ):
            object.__setattr__(self, field_name, normalize(getattr(self, field_name)))
        object.__setattr__(
            self,
            "formal_targets",
            tuple(normalize(path) for path in self.formal_targets),
        )
        if context is not None:
            object.__setattr__(
                self,
                "receipt_identity",
                replace(context, vault_root=final_root),
            )


class SampleTargetError(ValueError):
    """Raised before source/model access when sample targets are not isolated."""


class ModernPipelineErrorCode(StrEnum):
    """Content-free reason codes for unavailable secure modern publication."""

    UNSUPPORTED_PLATFORM = "unsupported_platform"


class ModernPipelineUnavailable(RuntimeError):
    """Raised when the Windows ACL publication contract cannot be enforced."""

    def __init__(self, code: ModernPipelineErrorCode) -> None:
        self.code = code
        super().__init__(code.value)


def _platform_name() -> str:
    return os.name


def utc_now() -> str:
    """Return the current UTC timestamp as ISO 8601 with second precision."""

    return datetime.now(UTC).isoformat(timespec="seconds")


def write_audit_report(path: str | Path, report: AuditReport) -> None:
    """Atomically serialize content-free run metadata as JSON."""

    payload = json.dumps(asdict(report), ensure_ascii=False, indent=2) + "\n"
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor: int | None = None
    temporary: Path | None = None
    failure: BaseException | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
        )
        temporary = Path(temporary_name)
        handle = os.fdopen(descriptor, "w", encoding="utf-8", newline="\n")
        descriptor = None
        write_failure: BaseException | None = None
        try:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException as error:
            write_failure = error
        try:
            handle.close()
        except BaseException as error:
            if write_failure is None:
                write_failure = error
            else:
                write_failure.add_note(
                    f"audit cleanup failed: {type(error).__name__}: {error}"
                )
        if write_failure is not None:
            raise write_failure
        os.replace(temporary, destination)
    except BaseException as error:
        failure = error
        raise
    finally:
        cleanup_failures: list[BaseException] = []
        if descriptor is not None:
            try:
                os.close(descriptor)
            except BaseException as error:
                cleanup_failures.append(error)
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            except BaseException as error:
                cleanup_failures.append(error)
        if failure is not None:
            for cleanup_failure in cleanup_failures:
                failure.add_note(
                    "audit cleanup failed: "
                    f"{type(cleanup_failure).__name__}: {cleanup_failure}"
                )
        elif cleanup_failures:
            raise cleanup_failures[0]


def sha256_file(path: str | Path) -> str:
    """Return the lowercase SHA-256 digest of a file without changing it."""

    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_snapshot(root: str | Path) -> dict[str, str]:
    """Return a deterministic relative-path to SHA-256 snapshot of a tree."""

    directory = Path(root)
    return {
        path.relative_to(directory).as_posix(): sha256_file(path)
        for path in _safe_files(directory)
    }


def tree_digest(root_or_snapshot: str | Path | Mapping[str, str]) -> str:
    """Hash a tree snapshot, including both relative names and file digests."""

    snapshot = (
        dict(root_or_snapshot)
        if isinstance(root_or_snapshot, Mapping)
        else tree_snapshot(root_or_snapshot)
    )
    payload = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _resolved(path: str | Path) -> Path:
    return Path(path).resolve(strict=False)


def _same_identity(first: Path, second: Path) -> bool:
    if first.exists() and second.exists():
        try:
            return os.path.samefile(first, second)
        except OSError:
            pass
    return os.path.normcase(os.fspath(first)) == os.path.normcase(os.fspath(second))


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _paths_overlap(first: Path, second: Path) -> bool:
    return (
        _same_identity(first, second)
        or _is_within(first, second)
        or _is_within(second, first)
    )


def require_distinct_paths(input_dir: str | Path, *output_dirs: str | Path) -> None:
    """Reject output locations that overlap the input or another output tree."""

    source = _resolved(input_dir)
    outputs = [_resolved(path) for path in output_dirs]
    for output in outputs:
        if _same_identity(output, source):
            raise ValueError("输入与输出路径必须不同（overlap）")
        if _is_within(output, source):
            raise ValueError("输出路径不能位于输入目录内部（overlap）")
        if _is_within(source, output):
            raise ValueError("输入目录不能位于输出路径内部（overlap）")
    for index, output in enumerate(outputs):
        for other in outputs[index + 1 :]:
            if _same_identity(output, other):
                raise ValueError("输出路径必须不同（overlap）")
            if _is_within(output, other) or _is_within(other, output):
                raise ValueError("输出路径之间不能嵌套（overlap）")


def _is_linked_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = path.lstat().st_file_attributes
    except (AttributeError, OSError):
        return False
    reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_point)


def _remove_path(path: Path) -> None:
    if os.path.lexists(path):
        if path.is_symlink():
            path.unlink()
        elif _is_linked_path(path):
            os.rmdir(path)
        elif path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()


def _regular_path_kind(path: Path) -> str | None:
    if _is_linked_path(path):
        return None
    try:
        mode = path.lstat().st_mode
    except OSError:
        return None
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    return None


def _lexical_absolute(path: str | Path) -> Path:
    """Return an absolute path without following symlinks or reparse points."""

    return Path(os.path.abspath(os.fspath(path)))


def _require_target_path_type(
    path: str | Path, expected_kind: str, expected_name: str, label: str
) -> None:
    target = _lexical_absolute(path)
    if os.path.lexists(target):
        if _is_linked_path(target):
            raise ValueError(f"{label}只能是普通真实{expected_name}，不能是 reparse 路径")
        if _regular_path_kind(target) != expected_kind:
            raise ValueError(
                f"{label}只能是普通真实{expected_name}，不能是文件类型错误或特殊文件"
            )
        return

    parent = target.parent
    while not os.path.lexists(parent):
        if parent == parent.parent:
            raise ValueError(f"{label}的最近现有父路径必须是普通真实目录")
        parent = parent.parent
    if _is_linked_path(parent):
        raise ValueError(
            f"{label}的最近现有父路径必须是普通真实目录，不能是 reparse 路径"
        )
    if _regular_path_kind(parent) != "directory":
        raise ValueError(
            f"{label}的最近现有父路径必须是普通真实目录，不能是文件或特殊文件"
        )


def require_path_types(
    *,
    existing_directories: Iterable[str | Path] = (),
    directory_targets: Iterable[str | Path] = (),
    file_targets: Iterable[str | Path] = (),
) -> None:
    """Fail closed on wrong path types and unsafe reparse-point targets."""

    for path in existing_directories:
        source = _lexical_absolute(path)
        if not os.path.lexists(source) or _is_linked_path(source):
            raise ValueError("输入目录必须是现有普通真实目录，不能是 reparse 路径")
        if _regular_path_kind(source) != "directory":
            raise ValueError("输入目录必须是现有普通真实目录，不能是文件或特殊文件")
    for path in directory_targets:
        _require_target_path_type(path, "directory", "目录", "目录目标")
    for path in file_targets:
        _require_target_path_type(path, "file", "文件", "文件目标")


def _new_staging_directory(target: Path) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    private_root = _private_staging_root(target)
    return Path(tempfile.mkdtemp(prefix=f"{target.name}.staging-", dir=private_root))


def _new_backup_path(target: Path, *avoid: Path) -> Path:
    private_root = _private_staging_root(target, *avoid)
    backup = Path(tempfile.mkdtemp(prefix=f"{target.name}.backup-", dir=private_root))
    backup.rmdir()
    return backup


def _private_staging_root(target: Path, *avoid: Path) -> Path:
    target_parent = _nearest_existing_parent(target.parent)
    repository = _find_repository_root(target)
    candidates: list[Path] = []
    if repository is not None:
        candidates.append(repository / "data" / "staging" / "chat-pipeline")
    else:
        system_temp = Path(tempfile.gettempdir()).resolve()
        candidates.append(system_temp / "personal-rag-chat-pipeline")
    candidates.extend(_fallback_staging_roots(target))

    protected = [_resolved(target), *(_resolved(path) for path in avoid)]
    visited: set[str] = set()
    for candidate in candidates:
        resolved = _resolved(candidate)
        identity = os.path.normcase(os.fspath(resolved))
        if identity in visited:
            continue
        visited.add(identity)
        if any(_paths_overlap(resolved, path) for path in protected):
            continue
        if os.path.lexists(resolved) and (
            not resolved.is_dir() or _is_linked_path(resolved)
        ):
            continue
        volume_anchor = resolved if resolved.exists() else _nearest_existing_parent(resolved.parent)
        if not _same_volume(volume_anchor, target_parent):
            continue
        candidate_repository = _find_repository_root(resolved)
        if candidate_repository is not None and not _git_ignored_private_root(
            resolved, candidate_repository
        ):
            continue
        resolved.mkdir(parents=True, exist_ok=True)
        return resolved
    raise OSError("no non-overlapping private staging directory is available on target volume")


def _fallback_staging_root(target: Path) -> Path:
    return target.parent.resolve(strict=False) / ".private-memory-staging"


def _fallback_staging_roots(target: Path) -> list[Path]:
    parent = target.parent.resolve(strict=False)
    return [candidate / ".private-memory-staging" for candidate in (parent, *parent.parents)]


def _git_ignored_private_root(root: Path, repository: Path) -> bool:
    try:
        relative_probe = (root / "probe").relative_to(repository).as_posix()
    except ValueError:
        return True
    try:
        result = subprocess.run(
            ["git", "check-ignore", "--quiet", "--no-index", "--", relative_probe],
            cwd=repository,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return False
    return result.returncode == 0


def _same_volume(first: Path, second: Path) -> bool:
    return first.stat().st_dev == second.stat().st_dev


def _find_repository_root(path: Path) -> Path | None:
    resolved = path.resolve(strict=False)
    for candidate in (resolved, *resolved.parents):
        git_marker = candidate / ".git"
        if git_marker.is_dir() or git_marker.is_file():
            return candidate
    return None


def _nearest_existing_parent(path: Path) -> Path:
    candidate = path.resolve(strict=False)
    while not candidate.exists():
        if candidate == candidate.parent:
            raise FileNotFoundError(path)
        candidate = candidate.parent
    return candidate


def _git_metadata_directory(repository: Path) -> Path | None:
    marker = repository / ".git"
    if marker.is_dir():
        return marker.resolve()
    if not marker.is_file():
        return None
    try:
        declaration = marker.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    prefix = "gitdir:"
    if not declaration.lower().startswith(prefix):
        return None
    git_directory = Path(declaration[len(prefix) :].strip())
    if not git_directory.is_absolute():
        git_directory = repository / git_directory
    return git_directory.resolve(strict=False)


def _publication_target_path(target: Path) -> Path:
    return target.parent.resolve(strict=False) / target.name


def _publication_target_identity(target: Path) -> str:
    return os.path.normcase(os.fspath(_publication_target_path(target)))


def _publication_lock_candidates(target: Path) -> list[Path]:
    candidates = [Path(tempfile.gettempdir()) / "personal-rag-publish-locks"]
    cache_base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    if not cache_base:
        cache_base = os.environ.get("XDG_CACHE_HOME")
    cache_root = Path(cache_base) if cache_base else Path.home() / ".cache"
    candidates.append(cache_root / "personal-rag" / "publish-locks")
    repository = _find_repository_root(target.parent)
    if repository is not None:
        git_directory = _git_metadata_directory(repository)
        if git_directory is not None:
            candidates.append(git_directory / "personal-rag-publish-locks")
    return candidates


def _publication_lock_root(target: Path, *content_trees: Path) -> Path:
    canonical_target = _publication_target_path(target)
    visited: set[str] = set()
    selected: Path | None = None
    for candidate in _publication_lock_candidates(canonical_target):
        resolved_candidate = _resolved(candidate)
        identity = os.path.normcase(os.fspath(resolved_candidate))
        if identity in visited:
            continue
        visited.add(identity)
        if _paths_overlap(resolved_candidate, canonical_target):
            continue
        if os.path.lexists(resolved_candidate) and not resolved_candidate.is_dir():
            continue
        selected = resolved_candidate
        break
    if selected is None:
        raise OSError("no publication lock directory is available outside target tree")
    protected = [
        canonical_target,
        _resolved(target),
        *(_resolved(path) for path in content_trees),
    ]
    if any(_paths_overlap(selected, path) for path in protected):
        raise OSError("publication lock directory overlaps staged or target tree")
    selected.mkdir(parents=True, exist_ok=True)
    return selected


@contextmanager
def _publication_lock(target: Path, *content_trees: Path) -> Iterator[None]:
    canonical_target = _publication_target_path(target)
    lock_root = _publication_lock_root(canonical_target, *content_trees)
    target_identity = _publication_target_identity(canonical_target)
    lock_name = hashlib.sha256(os.fsencode(target_identity)).hexdigest() + ".lock"
    lock_path = lock_root / lock_name

    with lock_path.open("a+b", buffering=0) as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
        handle.seek(0)
        if os.name == "nt":
            import errno
            import msvcrt

            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as error:
                    if error.errno != errno.EACCES:
                        raise
                    time.sleep(0.05)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def _publication_locks(staged_targets: list[tuple[Path, Path]]) -> Iterator[None]:
    protected = [path for staged_target in staged_targets for path in staged_target]
    targets_by_identity: dict[str, Path] = {}
    for _, target in staged_targets:
        canonical_target = _publication_target_path(target)
        identity = _publication_target_identity(canonical_target)
        targets_by_identity.setdefault(identity, canonical_target)
    with ExitStack() as stack:
        for identity in sorted(targets_by_identity):
            stack.enter_context(
                _publication_lock(targets_by_identity[identity], *protected)
            )
        yield


def _directory_ancestors(path: Path) -> list[Path]:
    current = _lexical_absolute(path)
    result: list[Path] = []
    while True:
        if os.path.lexists(current):
            if _regular_path_kind(current) != "directory":
                raise OSError("publication ancestor must be a plain directory")
            result.append(current)
        if current.parent == current:
            break
        current = current.parent
    return list(reversed(result))


def _strip_windows_device_prefix(value: str) -> str:
    if value.startswith("\\\\?\\UNC\\"):
        return "\\\\" + value[8:]
    if value.startswith("\\\\?\\"):
        return value[4:]
    return value


def _pin_windows_directory(path: Path, stack: ExitStack) -> None:
    import ctypes
    from ctypes import wintypes

    class ByHandleFileInformation(ctypes.Structure):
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
    close_handle.restype = wintypes.BOOL
    get_information = kernel32.GetFileInformationByHandle
    get_information.argtypes = (wintypes.HANDLE, ctypes.POINTER(ByHandleFileInformation))
    get_information.restype = wintypes.BOOL
    get_final_path = kernel32.GetFinalPathNameByHandleW
    get_final_path.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    get_final_path.restype = wintypes.DWORD

    file_read_attributes = 0x0080
    file_list_directory = 0x0001
    share_read_write_without_delete = 0x00000001 | 0x00000002
    open_existing = 3
    backup_semantics = 0x02000000
    open_reparse_point = 0x00200000
    handle = create_file(
        os.fspath(path),
        file_read_attributes | file_list_directory,
        share_read_write_without_delete,
        None,
        open_existing,
        backup_semantics | open_reparse_point,
        None,
    )
    invalid_handle = ctypes.c_void_p(-1).value
    if handle == invalid_handle:
        raise ctypes.WinError(ctypes.get_last_error())
    stack.callback(close_handle, handle)

    information = ByHandleFileInformation()
    if not get_information(handle, ctypes.byref(information)):
        raise ctypes.WinError(ctypes.get_last_error())
    if information.file_attributes & 0x00000400:
        raise OSError("publication ancestor must not be a reparse point")
    if not information.file_attributes & 0x00000010:
        raise OSError("publication ancestor must remain a directory")

    required = get_final_path(handle, None, 0, 0)
    if required == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    final_buffer = ctypes.create_unicode_buffer(required + 1)
    if get_final_path(handle, final_buffer, len(final_buffer), 0) == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    handle_path = os.path.normcase(
        os.path.normpath(_strip_windows_device_prefix(final_buffer.value))
    )
    expected_path = os.path.normcase(os.path.normpath(os.fspath(path.resolve(strict=True))))
    if handle_path != expected_path:
        raise OSError("publication ancestor handle changed final identity")

    pathname_stat = path.stat(follow_symlinks=False)
    handle_file_index = (information.file_index_high << 32) | information.file_index_low
    if pathname_stat.st_ino and pathname_stat.st_ino != handle_file_index:
        raise OSError("publication ancestor handle identity mismatch")


def _pin_posix_directory(path: Path, stack: ExitStack) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    stack.callback(os.close, descriptor)
    handle_stat = os.fstat(descriptor)
    pathname_stat = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(handle_stat.st_mode) or (
        handle_stat.st_dev,
        handle_stat.st_ino,
    ) != (pathname_stat.st_dev, pathname_stat.st_ino):
        raise OSError("publication ancestor handle identity mismatch")


@contextmanager
def _pinned_publication_directories(paths: Iterable[Path]) -> Iterator[None]:
    ancestors: dict[str, Path] = {}
    for path in paths:
        for ancestor in _directory_ancestors(path):
            identity = os.path.normcase(os.fspath(ancestor))
            ancestors.setdefault(identity, ancestor)
    with ExitStack() as stack:
        for identity in sorted(ancestors):
            path = ancestors[identity]
            if os.name == "nt":
                _pin_windows_directory(path, stack)
            else:
                _pin_posix_directory(path, stack)
        yield


def _commit_staged_paths(
    staged_targets: list[tuple[Path, Path]],
    pre_commit_validate: Callable[[], None] | None = None,
) -> None:
    with _publication_locks(staged_targets):
        protected = [path for staged_target in staged_targets for path in staged_target]
        backups = [
            (
                target,
                _new_backup_path(target, *protected) if os.path.lexists(target) else None,
            )
            for _, target in staged_targets
        ]
        pinned_parents = [
            path.parent
            for staged, target in staged_targets
            for path in (staged, target)
        ]
        pinned_parents.extend(
            backup.parent for _, backup in backups if backup is not None
        )
        with _pinned_publication_directories(pinned_parents):
            if pre_commit_validate is not None:
                pre_commit_validate()
            moved_backups: list[tuple[Path, Path]] = []
            installed: list[Path] = []
            try:
                for target, backup in backups:
                    if backup is not None:
                        os.replace(target, backup)
                        moved_backups.append((target, backup))
                for staged, target in staged_targets:
                    os.replace(staged, target)
                    installed.append(target)
            except BaseException as primary_error:
                rollback_errors: list[BaseException] = []
                for target in reversed(installed):
                    for _ in range(2):
                        if not os.path.lexists(target):
                            break
                        try:
                            _remove_path(target)
                        except BaseException as rollback_error:
                            rollback_errors.append(rollback_error)
                for target, backup in reversed(moved_backups):
                    for _ in range(2):
                        if not os.path.lexists(backup):
                            break
                        if os.path.lexists(target):
                            try:
                                _remove_path(target)
                            except BaseException as rollback_error:
                                rollback_errors.append(rollback_error)
                                continue
                        try:
                            os.replace(backup, target)
                        except BaseException as rollback_error:
                            rollback_errors.append(rollback_error)
                for rollback_error in rollback_errors:
                    primary_error.add_note(
                        f"rollback failure: {type(rollback_error).__name__}"
                    )
                raise
            else:
                for _, backup in backups:
                    if backup is not None:
                        try:
                            _remove_path(backup)
                        except Exception:
                            pass


def publish_bundle(
    staged_targets: Iterable[tuple[str | Path, str | Path]],
    *,
    pre_commit_validate: Callable[[], None] | None = None,
) -> None:
    """Atomically publish staged files/directories as one rollback-safe bundle."""

    paths = [(Path(staged), Path(target)) for staged, target in staged_targets]
    if not paths:
        raise ValueError("publication bundle must not be empty")
    all_paths = [path for pair in paths for path in pair]
    for index, path in enumerate(all_paths):
        resolved = _resolved(path)
        for other in all_paths[index + 1 :]:
            if _paths_overlap(resolved, _resolved(other)):
                raise ValueError("publication paths must not overlap")

    for staged, target in paths:
        if not os.path.lexists(staged):
            raise FileNotFoundError(staged)
        staged_kind = _regular_path_kind(staged)
        if staged_kind is None:
            raise OSError("staged publication path must be a regular file or directory")
        if os.path.lexists(target):
            target_kind = _regular_path_kind(target)
            if target_kind is None:
                raise OSError("publication target must be a regular file or directory")
            if target_kind != staged_kind:
                raise ValueError("publication target type must match staged path type")
        target_volume = _nearest_existing_parent(target.parent)
        if not _same_volume(staged, target_volume):
            raise OSError("staged and target must be on the same volume")
    for _, target in paths:
        target.parent.mkdir(parents=True, exist_ok=True)
    _commit_staged_paths(paths, pre_commit_validate)


def publish_directory(staged: str | Path, target: str | Path) -> None:
    """Atomically install a complete staged directory, restoring the old target on failure."""

    staged_root = Path(staged)
    if not os.path.lexists(staged_root):
        raise FileNotFoundError(staged_root)
    if not staged_root.is_dir() or _is_linked_path(staged_root):
        raise NotADirectoryError(staged_root)
    publish_bundle([(staged_root, Path(target))])


def _publish_audit_report(path: Path, report: AuditReport) -> None:
    staging_root = _new_staging_directory(path)
    staged_audit = staging_root / path.name
    try:
        write_audit_report(staged_audit, report)
        publish_bundle([(staged_audit, path)])
    finally:
        _remove_path(staging_root)


def _safe_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        raise FileNotFoundError(directory)
    discovered: list[Path] = []
    for current, directories, filenames in os.walk(
        directory,
        topdown=True,
        onerror=_raise_walk_error,
        followlinks=False,
    ):
        current_path = Path(current)
        directories[:] = sorted(
            name
            for name in directories
            if not _is_linked_path(current_path / name)
        )
        for name in sorted(filenames):
            path = current_path / name
            if not _is_linked_path(path) and path.is_file():
                discovered.append(path)
    return sorted(discovered, key=lambda path: path.relative_to(directory).as_posix())


def _raise_walk_error(error: OSError) -> None:
    raise error


def _split_frontmatter(text: str) -> tuple[list[str], list[str]]:
    lines = text.splitlines()
    if not lines or lines[0] != "---":
        return [], lines
    try:
        end = lines.index("---", 1)
    except ValueError:
        return [], lines
    return lines[1:end], lines[end + 1 :]


def _scalar_metadata(frontmatter: Iterable[str]) -> dict[str, str]:
    loaded = yaml.safe_load("\n".join(frontmatter)) or {}
    if not isinstance(loaded, dict):
        return {}
    return {
        str(key): value if isinstance(value, str) else str(value)
        for key, value in loaded.items()
    }


def _serialize_yaml_scalar(value: YamlScalar) -> str:
    if value is not None and not isinstance(value, (str, bool, int, float)):
        raise TypeError("dynamic frontmatter values must be YAML scalars")
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _parsed_frontmatter_key(line: str) -> str:
    if ":" not in line:
        return ""
    raw_key = line.split(":", 1)[0].strip()
    try:
        parsed = yaml.safe_load(raw_key)
    except yaml.YAMLError:
        return raw_key
    return parsed if isinstance(parsed, str) else raw_key


def update_frontmatter(
    text: str,
    updates: Mapping[str, YamlScalar],
    *,
    remove: Iterable[str] = (),
) -> str:
    """Set scalar frontmatter keys in a stable order while preserving other YAML."""

    frontmatter, body = _split_frontmatter(text)
    replaced = set(updates) | set(remove)
    preserved: list[str] = []
    skip_nested = False
    for line in frontmatter:
        if line[:1].isspace():
            if not skip_nested:
                preserved.append(line)
            continue
        key = _parsed_frontmatter_key(line)
        skip_nested = key in replaced
        if not skip_nested:
            preserved.append(line)

    ordered_keys = [key for key in _FRONTMATTER_ORDER if key in updates]
    ordered_keys.extend(sorted(set(updates) - set(ordered_keys)))
    generated = [f"{key}: {_serialize_yaml_scalar(updates[key])}" for key in ordered_keys]
    lines = ["---", *generated, *preserved, "---", *body]
    return "\n".join(lines).rstrip() + "\n"


# A descriptive alias makes the deterministic contract discoverable without
# duplicating the implementation.
update_frontmatter_deterministic = update_frontmatter


def _review_markdown_files(directory: Path) -> list[Path]:
    return [
        path
        for path in _safe_files(directory)
        if path.suffix.casefold() == ".md" and path.name.casefold() != _INDEX_NAME.casefold()
    ]


def _publishable_markdown_files(directory: Path) -> list[Path]:
    return [path for path in _safe_files(directory) if path.suffix.casefold() == ".md"]


def _date_metadata(metadata: Mapping[str, str], sessions: Iterable[object]) -> tuple[str, str]:
    dates = _DATE.findall(metadata.get("date_range", ""))
    if not dates:
        dates = [
            match.group(1)
            for session in sessions
            if (match := _DATE.search(str(getattr(session, "header", ""))))
        ]
    created = metadata.get("created") or (dates[0] if dates else "1970-01-01")
    updated = metadata.get("updated") or (dates[-1] if dates else created)
    return created, updated


def _source_link(relative_path: Path) -> str:
    note_path = relative_path.with_suffix("").as_posix()
    return f"[[01_Sources/聊天记录/{note_path}]]"


def review_directory(
    source_dir: str | Path,
    reviewed_dir: str | Path,
    quarantine_dir: str | Path,
    classify: Callable[[str], dict],
    model_name: str,
    *,
    max_files: int = 0,
) -> PipelineStats:
    """Review transcripts into separate safe and quarantined output trees."""

    if max_files < 0:
        raise ValueError("max_files 必须大于或等于 0")
    source_root = Path(source_dir)
    reviewed_root = Path(reviewed_dir)
    quarantine_root = Path(quarantine_dir)
    require_distinct_paths(source_root, reviewed_root, quarantine_root)
    if not source_root.is_dir():
        raise FileNotFoundError(source_root)
    source_files = _review_markdown_files(source_root)
    if max_files > 0:
        source_files = source_files[:max_files]
    staged_reviewed = _new_staging_directory(reviewed_root)
    staged_quarantine = _new_staging_directory(quarantine_root)
    try:
        stats = PipelineStats()
        for source_file in source_files:
            relative = source_file.relative_to(source_root)
            source_bytes = source_file.read_bytes()
            original = source_bytes.decode("utf-8")
            source_digest = hashlib.sha256(source_bytes).hexdigest()
            preamble, sessions = parse_transcript(original)
            result = review_sessions(sessions, classify)
            stats.merge(
                PipelineStats(
                    files=1,
                    sessions=len(sessions),
                    kept=len(result.kept),
                    quarantined=len(result.quarantined),
                    dropped=result.dropped,
                    redactions=result.redactions,
                    review_errors=result.review_errors,
                )
            )

            reviewed = render_transcript(preamble, result.kept)
            original_frontmatter, _ = _split_frontmatter(original)
            metadata = _scalar_metadata(original_frontmatter)
            created, updated = _date_metadata(metadata, sessions)
            source_platform = metadata.get("source_platform") or metadata.get("source", "unknown")
            updates = {
                "type": "source",
                "status": "reviewed",
                "created": created,
                "updated": updated,
                "topic": "personal_memory",
                "source": _source_link(relative),
                "source_url": "",
                "published": created,
                "relevance": "high",
                "freshness": "historical",
                "credibility": "personal_archive",
                "scope": "personal_memory",
                "local_only": True,
                "source_platform": source_platform,
                "source_hash": f"sha256:{source_digest}",
                "review_model": model_name,
                "review_pipeline": PIPELINE_VERSION,
            }
            if result.kept:
                reviewed_path = staged_reviewed / relative
                reviewed_path.parent.mkdir(parents=True, exist_ok=True)
                reviewed_path.write_text(update_frontmatter(reviewed, updates), encoding="utf-8")

            if result.quarantined:
                quarantine_path = staged_quarantine / relative
                quarantine_path.parent.mkdir(parents=True, exist_ok=True)
                quarantine_path.write_text(
                    render_quarantine(source_file.stem, result.quarantined), encoding="utf-8"
                )
        publish_bundle(
            [(staged_reviewed, reviewed_root), (staged_quarantine, quarantine_root)]
        )
        return stats
    finally:
        _remove_path(staged_reviewed)
        _remove_path(staged_quarantine)


def anonymize_directory(
    reviewed_dir: str | Path,
    output_dir: str | Path,
    detect_names: Callable[[str], Iterable[str]],
    alias_map: dict[str, str],
    *,
    max_files: int = 0,
    alias_map_path: str | Path | None = None,
) -> PipelineStats:
    """Apply injected name detections to a separate anonymized output tree."""

    if max_files < 0:
        raise ValueError("max_files 必须大于或等于 0")
    reviewed_root = Path(reviewed_dir)
    output_root = Path(output_dir)
    alias_target = Path(alias_map_path) if alias_map_path is not None else None
    require_distinct_paths(
        reviewed_root,
        output_root,
        *((alias_target,) if alias_target is not None else ()),
    )
    if not reviewed_root.is_dir():
        raise FileNotFoundError(reviewed_root)
    reviewed_files = _review_markdown_files(reviewed_root)
    if max_files > 0:
        reviewed_files = reviewed_files[:max_files]
    staged_output = _new_staging_directory(output_root)
    alias_staging_root: Path | None = None
    working_alias_map = dict(alias_map)
    initial_aliases = len(working_alias_map)
    try:
        stats = PipelineStats()
        for reviewed_file in reviewed_files:
            relative = reviewed_file.relative_to(reviewed_root)
            original = reviewed_file.read_text(encoding="utf-8")
            preamble, sessions = parse_transcript(original)
            names = sorted(
                {
                    name.strip()
                    for session in sessions
                    for name in detect_names(session.text())
                    if isinstance(name, str) and name.strip()
                }
            )
            replacements = plan_replacements(names, working_alias_map)
            rewritten = [apply_replacements(session, replacements) for session in sessions]
            output_path = staged_output / relative
            output_path.parent.mkdir(parents=True, exist_ok=True)
            rendered = render_transcript(preamble, rewritten)
            output_path.write_text(redact_sensitive_document(rendered), encoding="utf-8")
            stats.merge(PipelineStats(files=1, sessions=len(sessions)))
        stats.aliases_planned = len(working_alias_map) - initial_aliases
        publication: list[tuple[Path, Path]] = [(staged_output, output_root)]
        if alias_target is not None:
            alias_staging_root = _new_staging_directory(alias_target)
            staged_alias = alias_staging_root / alias_target.name
            save_alias_map(staged_alias, working_alias_map)
            publication.append((staged_alias, alias_target))
        publish_bundle(publication)
        alias_map.clear()
        alias_map.update(working_alias_map)
        return stats
    finally:
        _remove_path(staged_output)
        if alias_staging_root is not None:
            _remove_path(alias_staging_root)


def scan_directory(directory: str | Path) -> dict[str, int]:
    """Return aggregate PII counts only, never finding values or previews."""

    files = _publishable_markdown_files(Path(directory))
    findings = sum(
        len(scan_sensitive_document(path.read_text(encoding="utf-8")))
        for path in files
    )
    return {"files": len(files), "findings": findings}


def _validate_pipeline_config(config: PipelineConfig) -> None:
    if config.max_files < 0:
        raise ValueError("max_files must be zero or positive")
    if config.audit is None:
        raise ValueError("legacy audit target is required")
    outputs = [config.reviewed, config.quarantine, config.staging, config.audit]
    if config.alias_map_path is not None:
        outputs.append(config.alias_map_path)
    require_distinct_paths(config.source, *outputs)


def _run_legacy_pipeline(
    config: PipelineConfig,
    classify: Callable[[str], dict],
    detect: Callable[[str], Iterable[str]],
    alias_map: dict[str, str],
) -> AuditReport:
    """Run the private review pipeline and publish only after every safety gate passes."""

    _validate_pipeline_config(config)
    assert config.audit is not None
    run_at = utc_now()
    source_before_snapshot: dict[str, str] = {}
    source_after_snapshot: dict[str, str] = {}
    review_stats = PipelineStats()
    anonymize_stats = PipelineStats()
    pii_findings = 0
    execution_errors = 0
    run_directory: Path | None = None
    working_alias_map = dict(alias_map)

    try:
        source_before_snapshot = tree_snapshot(config.source)
        config.staging.mkdir(parents=True, exist_ok=True)
        run_directory = Path(tempfile.mkdtemp(prefix="run-", dir=config.staging))
        reviewed_stage = run_directory / "review" / "reviewed"
        approved_stage = run_directory / "approved"
        quarantine_stage = run_directory / "quarantine"

        review_stats = review_directory(
            config.source,
            reviewed_stage,
            quarantine_stage,
            classify,
            config.model,
            max_files=config.max_files,
        )
        anonymize_stats = anonymize_directory(
            reviewed_stage,
            approved_stage,
            detect,
            working_alias_map,
        )
        pii_findings = scan_directory(approved_stage)["findings"]
    except Exception:
        execution_errors += 1

    try:
        source_after_snapshot = tree_snapshot(config.source)
    except Exception:
        execution_errors += 1

    valid = (
        execution_errors == 0
        and source_before_snapshot == source_after_snapshot
        and pii_findings == 0
        and review_stats.review_errors == 0
        and run_directory is not None
    )
    report: AuditReport | None = None
    if valid and run_directory is not None:
        success_report = AuditReport(
            status="success",
            run_at=run_at,
            pipeline=PIPELINE_VERSION,
            model=config.model,
            source_tree_before=tree_digest(source_before_snapshot),
            source_tree_after=tree_digest(source_after_snapshot),
            review=review_stats,
            anonymize=anonymize_stats,
            pii_findings=pii_findings,
            errors=0,
            published=True,
        )
        try:
            staged_audit = run_directory / "audit" / config.audit.name
            write_audit_report(staged_audit, success_report)
            publication = [
                (run_directory / "approved", config.reviewed),
                (run_directory / "quarantine", config.quarantine),
                (staged_audit, config.audit),
            ]
            if config.alias_map_path is not None:
                staged_alias_map = run_directory / "alias" / config.alias_map_path.name
                save_alias_map(staged_alias_map, working_alias_map)
                publication.append((staged_alias_map, config.alias_map_path))
            publish_bundle(publication)
            alias_map.clear()
            alias_map.update(working_alias_map)
            report = success_report
        except Exception:
            execution_errors += 1

    try:
        if report is None:
            report = AuditReport(
                status="failed",
                run_at=run_at,
                pipeline=PIPELINE_VERSION,
                model=config.model,
                source_tree_before=tree_digest(source_before_snapshot),
                source_tree_after=tree_digest(source_after_snapshot),
                review=review_stats,
                anonymize=anonymize_stats,
                pii_findings=pii_findings,
                errors=execution_errors + review_stats.review_errors,
                published=False,
            )
            try:
                _publish_audit_report(config.audit, report)
            except Exception:
                report.errors += 1
    finally:
        if run_directory is not None:
            try:
                _remove_path(run_directory)
            except Exception:
                pass
    assert report is not None
    return report


def _canonical_digest(payload: Mapping[str, object]) -> str:
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _write_json_bytes(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((payload + "\n").encode("utf-8"))


def _is_strictly_within(path: Path, root: Path) -> bool:
    try:
        return _lexical_absolute(path).relative_to(_lexical_absolute(root)) != Path()
    except ValueError:
        return False


def _final_path(path: Path) -> Path:
    current = _lexical_absolute(path)
    missing: list[str] = []
    while not os.path.lexists(current):
        if current.parent == current:
            raise FileNotFoundError(path)
        missing.append(current.name)
        current = current.parent
    resolved = current.resolve(strict=True)
    for name in reversed(missing):
        resolved /= name
    return resolved


def _same_final_path(first: Path, second: Path) -> bool:
    if os.path.lexists(first) and os.path.lexists(second):
        try:
            return os.path.samefile(first, second)
        except OSError:
            pass
    return os.path.normcase(os.fspath(_final_path(first))) == os.path.normcase(
        os.fspath(_final_path(second))
    )


def _final_path_within(path: Path, root: Path) -> bool:
    try:
        return _final_path(path).relative_to(_final_path(root)) != Path()
    except ValueError:
        return False


def _reject_reparse_ancestors(
    path: Path,
    *,
    error_type: type[ValueError] = ValueError,
    allowed_roots: tuple[Path, ...] = (),
) -> None:
    current = _lexical_absolute(path)
    while True:
        if os.path.lexists(current) and (current.is_symlink() or _is_linked_path(current)):
            allowed = False
            for root in allowed_roots:
                try:
                    if _same_final_path(current, root):
                        allowed = True
                        break
                except OSError:
                    continue
            if not allowed:
                raise error_type("publication target has a reparse ancestor")
        if current.parent == current:
            return
        current = current.parent


def validate_pipeline_config(config: PipelineConfig) -> None:
    """Fail before source/model access unless publication targets match the run mode."""

    if config.operations_audit is None:
        _validate_pipeline_config(config)
        return
    if _platform_name() != "nt":
        raise ModernPipelineUnavailable(ModernPipelineErrorCode.UNSUPPORTED_PLATFORM)
    if config.max_files < 0:
        raise ValueError("max_files must be zero or positive")
    outputs: list[Path] = [config.reviewed, config.quarantine, config.staging]
    if config.alias_map_path is None:
        raise ValueError("alias map target is required")
    outputs.append(config.alias_map_path)
    outputs.append(config.operations_audit)
    cache_targets = tuple(
        target
        for target in (config.review_cache_path, config.name_cache_path)
        if target is not None
    )
    outputs.extend(cache_targets)
    if config.max_files == 0:
        if (
            config.receipt is None
            or config.receipt_identity is None
            or config.sample_root is not None
            or config.sample_report is not None
        ):
            raise ValueError("full review requires only receipt publication targets")
        outputs.append(config.receipt)
        if (
            config.receipt_identity.source_root_id != "vault-main-v1"
            or config.receipt_identity.reviewed_prefix != PRODUCTION_REVIEWED_PREFIX
        ):
            raise ValueError("full review identity is not production canonical")
        config.receipt_identity.validate_publication_root(config.reviewed, production=True)
        allowed_roots = _registered_production_vault_roots()
        for target in (config.quarantine, config.alias_map_path, config.receipt):
            _reject_reparse_ancestors(target, allowed_roots=allowed_roots)
        require_path_types(
            existing_directories=(config.source,),
            directory_targets=(config.reviewed, config.quarantine, config.staging),
            file_targets=(
                config.alias_map_path,
                config.receipt,
                config.operations_audit,
                *cache_targets,
            ),
        )
    else:
        if (
            config.receipt is not None
            or config.receipt_identity is not None
            or config.sample_root is None
            or config.sample_report is None
            or not config.formal_targets
            or config.review_cache_path is None
            or config.name_cache_path is None
        ):
            raise SampleTargetError("sample mode requires isolated report targets and no receipt")
        sample_targets = (
            config.reviewed,
            config.quarantine,
            config.alias_map_path,
            config.sample_report,
            config.staging,
            config.operations_audit,
            config.review_cache_path,
            config.name_cache_path,
        )
        operation_id = config.sample_root.name
        if not _HEX32.fullmatch(operation_id):
            raise SampleTargetError(
                "sample operation id must be 32 lowercase hexadecimal characters"
            )
        allowed_roots = _registered_production_vault_roots()
        expected_roots = tuple(
            root / "data" / "clean" / "review-sample" / operation_id
            for root in allowed_roots
        )
        if not any(_same_final_path(config.sample_root, expected) for expected in expected_roots):
            raise SampleTargetError("sample root must be under a registered vault")
        _reject_reparse_ancestors(
            config.sample_root,
            error_type=SampleTargetError,
            allowed_roots=allowed_roots,
        )
        for target in sample_targets:
            _reject_reparse_ancestors(
                target,
                error_type=SampleTargetError,
                allowed_roots=allowed_roots,
            )
        if not all(_is_strictly_within(target, config.sample_root) for target in sample_targets):
            raise SampleTargetError("every sample publication target must remain under sample root")
        if not all(_final_path_within(target, config.sample_root) for target in sample_targets):
            raise SampleTargetError("sample target final identity escapes sample root")
        for target in (config.sample_root, *sample_targets):
            if any(
                _paths_overlap(_final_path(target), _final_path(formal))
                for formal in config.formal_targets
            ):
                raise SampleTargetError("sample target aliases a formal publication target")
        canonical_suffix = Path(*PRODUCTION_REVIEWED_PREFIX.parts)
        suffix_parts = config.sample_root.parts[-len(canonical_suffix.parts) :]
        normalized_suffix = tuple(part.casefold() for part in suffix_parts)
        canonical_parts = tuple(part.casefold() for part in canonical_suffix.parts)
        if normalized_suffix == canonical_parts:
            raise SampleTargetError("canonical reviewed root cannot be a sample root")
        outputs.append(config.sample_report)
        require_path_types(
            existing_directories=(config.source,),
            directory_targets=(
                config.sample_root,
                config.reviewed,
                config.quarantine,
                config.staging,
            ),
            file_targets=(
                config.alias_map_path,
                config.sample_report,
                config.operations_audit,
                config.review_cache_path,
                config.name_cache_path,
            ),
        )
    require_distinct_paths(config.source, *outputs)


def _review_inventory(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256_file(path)
        for path in _review_markdown_files(root)
    }


def _registered_production_vault_roots() -> tuple[Path, ...]:
    from personal_rag import review_receipt

    return tuple(review_receipt.registered_production_vault_roots())


def _capture_review_snapshot(source_root: Path, snapshot_root: Path) -> dict[str, str]:
    inventory: dict[str, str] = {}
    snapshot_root.mkdir(parents=True, exist_ok=False)
    for source_file in _review_markdown_files(source_root):
        relative = source_file.relative_to(source_root)
        source_bytes = source_file.read_bytes()
        inventory[relative.as_posix()] = hashlib.sha256(source_bytes).hexdigest()
        captured = snapshot_root / relative
        captured.parent.mkdir(parents=True, exist_ok=True)
        captured.write_bytes(source_bytes)
    return inventory


def _finalize_reviewed_tree(root: Path, audit_id: str) -> None:
    for path in _publishable_markdown_files(root):
        text = path.read_text(encoding="utf-8")
        frontmatter, _ = _split_frontmatter(text)
        metadata = _scalar_metadata(frontmatter)
        provenance = metadata.get("source_hash", "")
        finalized = update_frontmatter(
            text,
            {
                "status": "active",
                "review_status": "reviewed",
                "scope": "personal_memory",
                "local_only": True,
                "provenance_source_sha256": provenance,
                "audit_id": audit_id,
                "review_pipeline": PIPELINE_VERSION,
            },
            remove=("source_hash", "review_model"),
        )
        path.write_bytes(finalized.encode("utf-8"))


def _modern_pipeline(
    config: PipelineConfig,
    classify: Callable[[str], dict],
    detect: Callable[[str], Iterable[str]],
    alias_map: dict[str, str],
) -> AuditReport | SampleReport:
    validate_pipeline_config(config)
    assert config.operations_audit is not None
    run_at = utc_now()
    pipeline_digest = hashlib.sha256(PIPELINE_VERSION.encode("utf-8")).hexdigest()
    model_digest = hashlib.sha256(config.model.encode("utf-8")).hexdigest()
    operation_id = config.sample_root.name if config.max_files > 0 else uuid.uuid4().hex
    source_before: dict[str, str] = {}
    source_after: dict[str, str] = {}
    review_stats = PipelineStats()
    anonymize_stats = PipelineStats()
    pii_findings = 0
    errors = 0
    run_directory: Path | None = None
    audit_id = ""
    published = False
    action = OperationAction.PROCESSING_FAILED
    working_alias_map = dict(alias_map)
    input_inventory: dict[str, str] = {}

    append_operation_event(
        config.operations_audit,
        OperationAuditEvent(
            operation_id=operation_id,
            profile=ProfileName.PERSONAL_MEMORY,
            action=OperationAction.STARTED,
            timestamp=run_at,
            pipeline_digest=pipeline_digest,
            model_digest=model_digest,
        ),
    )

    try:
        config.staging.mkdir(parents=True, exist_ok=True)
        run_directory = Path(tempfile.mkdtemp(prefix="run-", dir=config.staging))
        captured_source = run_directory / "input"
        input_inventory = _capture_review_snapshot(config.source, captured_source)
        source_before = dict(input_inventory)
        reviewed_stage = run_directory / "review" / "reviewed"
        approved_stage = run_directory / "approved"
        quarantine_stage = run_directory / "quarantine"
        review_stats = review_directory(
            captured_source,
            reviewed_stage,
            quarantine_stage,
            classify,
            config.model,
            max_files=config.max_files,
        )
        anonymize_stats = anonymize_directory(
            reviewed_stage,
            approved_stage,
            detect,
            working_alias_map,
        )
        pii_findings = scan_directory(approved_stage)["findings"]
    except Exception:
        errors += 1

    try:
        source_after = _review_inventory(config.source)
    except Exception:
        errors += 1

    valid = (
        errors == 0
        and source_before == source_after
        and pii_findings == 0
        and review_stats.review_errors == 0
        and run_directory is not None
    )
    if valid and run_directory is not None:
        try:
            publication: list[tuple[Path, Path]] = []
            staged_alias = run_directory / "alias" / config.alias_map_path.name
            save_alias_map(staged_alias, working_alias_map)
            if config.max_files == 0:
                assert config.receipt is not None and config.receipt_identity is not None
                inventory_digest = tree_digest(input_inventory)
                pre_id_digest = tree_digest(run_directory / "approved")
                audit_id = _canonical_digest(
                    {
                        "input_tree_digest": inventory_digest,
                        "pre_id_approved_tree_digest": pre_id_digest,
                        "pipeline_digest": pipeline_digest,
                        "model_digest": model_digest,
                    }
                )
                _finalize_reviewed_tree(run_directory / "approved", audit_id)
                receipt = make_review_receipt(
                    context=config.receipt_identity,
                    reviewed_root=run_directory / "approved",
                    published_root=config.reviewed,
                    audit_id=audit_id,
                    pipeline_digest=pipeline_digest,
                    model_digest=model_digest,
                    input_files=len(input_inventory),
                    processed_files=review_stats.files,
                    input_inventory_sha256=inventory_digest,
                    coverage_sha256=inventory_digest,
                )
                staged_receipt = run_directory / "receipt" / config.receipt.name
                _write_json_bytes(staged_receipt, receipt.model_dump_json())
                publication.extend(
                    [
                        (run_directory / "approved", config.reviewed),
                        (run_directory / "quarantine", config.quarantine),
                        (staged_alias, config.alias_map_path),
                        (staged_receipt, config.receipt),
                    ]
                )
            else:
                assert config.sample_report is not None
                sample = SampleReport(
                    version=1,
                    run_mode="sample",
                    input_files=len(input_inventory),
                    processed_files=review_stats.files,
                    pii_findings=pii_findings,
                    errors=0,
                    published=True,
                )
                staged_report = run_directory / "sample" / config.sample_report.name
                _write_json_bytes(staged_report, sample.model_dump_json())
                publication.extend(
                    [
                        (run_directory / "approved", config.reviewed),
                        (run_directory / "quarantine", config.quarantine),
                        (staged_alias, config.alias_map_path),
                        (staged_report, config.sample_report),
                    ]
                )
            publish_bundle(
                publication,
                pre_commit_validate=lambda: validate_pipeline_config(config),
            )
            alias_map.clear()
            alias_map.update(working_alias_map)
            published = True
            action = OperationAction.PUBLICATION_SUCCEEDED
        except Exception:
            errors += 1
            action = OperationAction.PUBLICATION_FAILED

    if config.max_files > 0:
        result: AuditReport | SampleReport = SampleReport(
            version=1,
            run_mode="sample",
            input_files=len(input_inventory),
            processed_files=review_stats.files,
            pii_findings=pii_findings,
            errors=errors + review_stats.review_errors,
            published=published,
        )
    else:
        result = AuditReport(
            status="success" if published else "failed",
            run_at=run_at,
            pipeline=PIPELINE_VERSION,
            model=config.model,
            source_tree_before=tree_digest(source_before),
            source_tree_after=tree_digest(source_after),
            review=review_stats,
            anonymize=anonymize_stats,
            pii_findings=pii_findings,
            errors=errors + review_stats.review_errors,
            published=published,
            audit_id=audit_id,
        )
    try:
        append_operation_event(
            config.operations_audit,
            OperationAuditEvent(
                operation_id=operation_id,
                profile=ProfileName.PERSONAL_MEMORY,
                action=action,
                timestamp=run_at,
                pipeline_digest=pipeline_digest,
                model_digest=model_digest,
                input_files=len(input_inventory),
                processed_files=review_stats.files,
                sessions=review_stats.sessions,
                kept=review_stats.kept,
                quarantined=review_stats.quarantined,
                dropped=review_stats.dropped,
                redactions=review_stats.redactions,
                input_tree_digest=tree_digest(input_inventory),
                error_code=(
                    OperationErrorCode.NONE
                    if published
                    else OperationErrorCode(action.value)
                ),
            ),
        )
    finally:
        if run_directory is not None:
            try:
                _remove_path(run_directory)
            except Exception:
                pass
    return result


def run_pipeline(
    config: PipelineConfig,
    classify: Callable[[str], dict],
    detect: Callable[[str], Iterable[str]],
    alias_map: dict[str, str],
) -> AuditReport | SampleReport:
    """Run either the receipt-backed full review or an isolated sample review."""

    if config.operations_audit is None:
        return _run_legacy_pipeline(config, classify, detect, alias_map)
    return _modern_pipeline(config, classify, detect, alias_map)
