"""Handle-bound Windows filesystem transitions for completed reports."""

from __future__ import annotations

import ctypes
import hashlib
import os
from collections.abc import Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from uuid import uuid4

FILE_RENAME_INFO_CLASS = 10
FILE_DISPOSITION_INFO_CLASS = 4

_DELETE = 0x00010000
_FILE_LIST_DIRECTORY = 0x0001
_FILE_TRAVERSE = 0x0020
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_GENERIC_READ = 0x80000000
_OPEN_EXISTING = 3
_FILE_CREATE = 2
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_HIDDEN = 0x00000002
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_TEMPORARY = 0x00000100
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_NON_DIRECTORY_FILE = 0x00000040
_FILE_OPEN_REPARSE_POINT = 0x00200000
_FILE_BEGIN = 0
_OBJ_CASE_INSENSITIVE = 0x00000040
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183


class WindowsReportFsError(RuntimeError):
    """A native report transition failed closed."""


class WindowsReportFsChanged(WindowsReportFsError):
    """The admitted source identity or bytes no longer match."""


class WindowsReportFsNotAtomic(WindowsReportFsError):
    """The required native atomicity proof is unavailable."""


class WindowsDestinationConflict(WindowsReportFsError):
    """The native no-replace rename found an existing destination."""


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


class _FileRenameInformation(ctypes.Structure):
    _fields_ = [
        ("flags", wintypes.DWORD),
        ("root_directory", wintypes.HANDLE),
        ("file_name_length", wintypes.DWORD),
        ("file_name", wintypes.WCHAR * 1),
    ]


class _FileDispositionInformation(ctypes.Structure):
    _fields_ = [("delete_file", wintypes.BOOL)]


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_ushort),
        ("maximum_length", ctypes.c_ushort),
        ("buffer", wintypes.LPWSTR),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.ULONG),
        ("root_directory", wintypes.HANDLE),
        ("object_name", ctypes.POINTER(_UnicodeString)),
        ("attributes", wintypes.ULONG),
        ("security_descriptor", wintypes.LPVOID),
        ("security_quality_of_service", wintypes.LPVOID),
    ]


class _IoStatusValue(ctypes.Union):
    _fields_ = [
        ("status", wintypes.LONG),
        ("pointer", wintypes.LPVOID),
    ]


class _IoStatusBlock(ctypes.Structure):
    _anonymous_ = ("value",)
    _fields_ = [
        ("value", _IoStatusValue),
        ("information", ctypes.c_size_t),
    ]


@dataclass(frozen=True, slots=True)
class LockedFileCapture:
    raw: bytes
    sha256: str
    final_path: Path


def _kernel32() -> ctypes.WinDLL:
    if os.name != "nt":
        raise WindowsReportFsNotAtomic("Windows handle APIs are required")
    return ctypes.WinDLL("kernel32", use_last_error=True)


def _ntdll() -> ctypes.WinDLL:
    if os.name != "nt":
        raise WindowsReportFsNotAtomic("Windows NT APIs are required")
    return ctypes.WinDLL("ntdll", use_last_error=False)


def _create_file(
    path: Path,
    *,
    desired_access: int,
    share_mode: int,
    flags: int,
) -> int:
    create_file = _kernel32().CreateFileW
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
        desired_access,
        share_mode,
        None,
        _OPEN_EXISTING,
        flags,
        None,
    )
    invalid_handle = ctypes.c_void_p(-1).value
    if handle in (None, invalid_handle):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(handle)


def _close_handle(handle: int) -> None:
    close_handle = _kernel32().CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL
    close_handle(handle)


def _get_information(handle: int) -> _ByHandleFileInformation:
    get_information = _kernel32().GetFileInformationByHandle
    get_information.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(_ByHandleFileInformation),
    )
    get_information.restype = wintypes.BOOL
    information = _ByHandleFileInformation()
    if not get_information(handle, ctypes.byref(information)):
        raise ctypes.WinError(ctypes.get_last_error())
    return information


def _strip_device_prefix(value: str) -> str:
    if value.startswith("\\\\?\\UNC\\"):
        return "\\\\" + value[8:]
    if value.startswith("\\\\?\\"):
        return value[4:]
    return value


def _absolute(path: Path) -> Path:
    return Path(_strip_device_prefix(os.path.abspath(os.fspath(path))))


def _path_identity(path: Path) -> str:
    return os.path.normcase(os.path.normpath(os.fspath(_absolute(path))))


def _final_path(handle: int) -> Path:
    get_final_path = _kernel32().GetFinalPathNameByHandleW
    get_final_path.argtypes = (
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    )
    get_final_path.restype = wintypes.DWORD
    required = get_final_path(handle, None, 0, 0)
    if required == 0:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_unicode_buffer(required + 1)
    written = get_final_path(handle, buffer, len(buffer), 0)
    if written == 0 or written >= len(buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    return _absolute(Path(buffer.value))


def _information_identity(
    information: _ByHandleFileInformation,
) -> tuple[int, int, int, int]:
    file_index = (information.file_index_high << 32) | information.file_index_low
    size = (information.file_size_high << 32) | information.file_size_low
    last_write = (
        information.last_write_time.dwHighDateTime << 32
    ) | information.last_write_time.dwLowDateTime
    return information.volume_serial_number, file_index, size, last_write


def _read_handle(handle: int) -> bytes:
    set_pointer = _kernel32().SetFilePointerEx
    set_pointer.argtypes = (
        wintypes.HANDLE,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    )
    set_pointer.restype = wintypes.BOOL
    if not set_pointer(handle, 0, None, _FILE_BEGIN):
        raise ctypes.WinError(ctypes.get_last_error())

    read_file = _kernel32().ReadFile
    read_file.argtypes = (
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    )
    read_file.restype = wintypes.BOOL
    blocks: list[bytes] = []
    while True:
        buffer = ctypes.create_string_buffer(1024 * 1024)
        read = wintypes.DWORD()
        if not read_file(handle, buffer, len(buffer), ctypes.byref(read), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if read.value == 0:
            break
        blocks.append(buffer.raw[: read.value])
    return b"".join(blocks)


def _set_file_information_by_handle(
    handle: int,
    info_class: int,
    buffer: object,
    size: int,
) -> None:
    set_information = _kernel32().SetFileInformationByHandle
    set_information.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    set_information.restype = wintypes.BOOL
    if not set_information(handle, info_class, buffer, size):
        raise ctypes.WinError(ctypes.get_last_error())


def _raise_ntstatus(status: int) -> None:
    if status >= 0:
        return
    convert = _ntdll().RtlNtStatusToDosError
    convert.argtypes = (wintypes.LONG,)
    convert.restype = wintypes.ULONG
    raise ctypes.WinError(int(convert(status)))


def _nt_set_information_by_handle(
    handle: int,
    buffer: object,
    size: int,
    info_class: int = FILE_RENAME_INFO_CLASS,
) -> None:
    set_information = _ntdll().NtSetInformationFile
    set_information.argtypes = (
        wintypes.HANDLE,
        ctypes.POINTER(_IoStatusBlock),
        wintypes.LPVOID,
        wintypes.ULONG,
        wintypes.ULONG,
    )
    set_information.restype = wintypes.LONG
    io_status = _IoStatusBlock()
    status = set_information(
        handle,
        ctypes.byref(io_status),
        buffer,
        size,
        info_class,
    )
    _raise_ntstatus(status)


def _nt_create_guard(parent_handle: int, name: str) -> int:
    if not name or name in {".", ".."} or "\\" in name or "/" in name:
        raise ValueError("guard name must be relative")
    name_buffer = ctypes.create_unicode_buffer(name)
    encoded = name.encode("utf-16-le")
    unicode_name = _UnicodeString(
        length=len(encoded),
        maximum_length=len(encoded) + 2,
        buffer=ctypes.cast(name_buffer, wintypes.LPWSTR),
    )
    attributes = _ObjectAttributes(
        length=ctypes.sizeof(_ObjectAttributes),
        root_directory=parent_handle,
        object_name=ctypes.pointer(unicode_name),
        attributes=_OBJ_CASE_INSENSITIVE,
        security_descriptor=None,
        security_quality_of_service=None,
    )
    io_status = _IoStatusBlock()
    handle = wintypes.HANDLE()
    create_file = _ntdll().NtCreateFile
    create_file.argtypes = (
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.DWORD,
        ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatusBlock),
        wintypes.LPVOID,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.ULONG,
        wintypes.LPVOID,
        wintypes.ULONG,
    )
    create_file.restype = wintypes.LONG
    status = create_file(
        ctypes.byref(handle),
        _DELETE | _FILE_READ_ATTRIBUTES,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        _FILE_ATTRIBUTE_HIDDEN | _FILE_ATTRIBUTE_TEMPORARY,
        _FILE_SHARE_READ,
        _FILE_CREATE,
        _FILE_NON_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT,
        None,
        0,
    )
    _raise_ntstatus(status)
    if handle.value is None:
        raise WindowsReportFsNotAtomic("guard handle is unavailable")
    return int(handle.value)


def _replace_file(replaced: Path, replacement: Path, backup: Path) -> None:
    replace_file = _kernel32().ReplaceFileW
    replace_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPVOID,
    )
    replace_file.restype = wintypes.BOOL
    if not replace_file(
        os.fspath(replaced),
        os.fspath(replacement),
        os.fspath(backup),
        0,
        None,
        None,
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def _rename_buffer(
    flags: int,
    root_handle: int | None,
    name: str,
) -> ctypes.Array[ctypes.c_char]:
    encoded = name.encode("utf-16-le")
    offset = _FileRenameInformation.file_name.offset
    buffer = ctypes.create_string_buffer(offset + len(encoded) + 2)
    information = _FileRenameInformation.from_buffer(buffer)
    information.flags = flags
    information.root_directory = root_handle or 0
    information.file_name_length = len(encoded)
    ctypes.memmove(
        ctypes.addressof(buffer) + offset,
        encoded + b"\x00\x00",
        len(encoded) + 2,
    )
    return buffer


class LockedWindowsFile(AbstractContextManager["LockedWindowsFile"]):
    def __init__(self, handle: int, path: Path) -> None:
        self.handle = handle
        self.path = _absolute(path)
        self._closed = False
        try:
            self._information = _get_information(handle)
            if self._information.file_attributes & (
                _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise WindowsReportFsChanged("source is not an ordinary file")
            if _path_identity(_final_path(handle)) != _path_identity(self.path):
                raise WindowsReportFsChanged("source final path changed")
        except Exception:
            self.close()
            raise

    @property
    def volume_serial_number(self) -> int:
        return int(self._information.volume_serial_number)

    def capture(self) -> LockedFileCapture:
        before = _get_information(self.handle)
        if before.file_attributes & (
            _FILE_ATTRIBUTE_DIRECTORY | _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise WindowsReportFsChanged("source is no longer ordinary")
        raw = _read_handle(self.handle)
        after = _get_information(self.handle)
        final_path = _final_path(self.handle)
        if _information_identity(before) != _information_identity(after):
            raise WindowsReportFsChanged("source changed during capture")
        if len(raw) != ((after.file_size_high << 32) | after.file_size_low):
            raise WindowsReportFsChanged("source byte count changed")
        if _path_identity(final_path) != _path_identity(self.path):
            raise WindowsReportFsChanged("source final path changed")
        return LockedFileCapture(
            raw=raw,
            sha256=hashlib.sha256(raw).hexdigest(),
            final_path=final_path,
        )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            _close_handle(self.handle)

    def delete(self) -> None:
        disposition = _FileDispositionInformation(delete_file=True)
        try:
            _set_file_information_by_handle(
                self.handle,
                FILE_DISPOSITION_INFO_CLASS,
                ctypes.byref(disposition),
                ctypes.sizeof(disposition),
            )
        finally:
            self.close()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


@dataclass(slots=True)
class _PinnedDirectory:
    handle: int
    path: Path
    volume_serial_number: int


class PinnedReportTransition(AbstractContextManager["PinnedReportTransition"]):
    def __init__(self, boundary: Path, source: Path, target: Path) -> None:
        self._requested_boundary = _absolute(boundary)
        self._requested_source = _absolute(source)
        self._requested_target = _absolute(target)
        self._stack = ExitStack()
        self._directories: dict[str, _PinnedDirectory] = {}
        self._active_target_parent: _PinnedDirectory | None = None
        self.boundary = self._requested_boundary
        self.source = self._requested_source
        self.target = self._requested_target

    def __enter__(self) -> PinnedReportTransition:
        if os.name != "nt":
            raise WindowsReportFsNotAtomic("Windows handle APIs are required")
        try:
            self.boundary = _absolute(self._requested_boundary.resolve(strict=True))
            self.source = self._map_to_final_boundary(self._requested_source)
            self.target = self._map_to_final_boundary(self._requested_target)
            directories = {
                _path_identity(path): path
                for parent in (self.source.parent, self.target.parent)
                for path in self._directory_chain(parent)
            }
            for key, path in sorted(
                directories.items(),
                key=lambda item: (len(item[1].parts), item[0]),
            ):
                self._directories[key] = self._open_directory(path)
        except WindowsReportFsError:
            self._stack.close()
            raise
        except (OSError, ValueError):
            self._stack.close()
            raise WindowsReportFsNotAtomic("directories cannot be pinned") from None
        return self

    def _map_to_final_boundary(self, path: Path) -> Path:
        for boundary in (self._requested_boundary, self.boundary):
            try:
                relative = path.relative_to(boundary)
            except ValueError:
                continue
            return _absolute(self.boundary / relative)
        raise WindowsReportFsNotAtomic("transition path is outside the Vault")

    def _directory_chain(self, parent: Path) -> list[Path]:
        try:
            relative = parent.relative_to(self.boundary)
        except ValueError:
            raise WindowsReportFsNotAtomic(
                "transition parent is outside the Vault"
            ) from None
        paths = [self.boundary]
        current = self.boundary
        for part in relative.parts:
            current /= part
            paths.append(current)
        return paths

    def _open_directory(
        self,
        path: Path,
        *,
        share_mode: int = _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        stack: ExitStack | None = None,
    ) -> _PinnedDirectory:
        owner = self._stack if stack is None else stack
        try:
            handle = _create_file(
                path,
                desired_access=(
                    _FILE_READ_ATTRIBUTES | _FILE_LIST_DIRECTORY | _FILE_TRAVERSE
                ),
                share_mode=share_mode,
                flags=_FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            )
        except OSError:
            raise WindowsReportFsNotAtomic("directory cannot be opened") from None
        owner.callback(_close_handle, handle)
        try:
            information = _get_information(handle)
            if not information.file_attributes & _FILE_ATTRIBUTE_DIRECTORY:
                raise WindowsReportFsNotAtomic("pinned path is not a directory")
            if information.file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsReportFsNotAtomic("pinned directory is a reparse point")
            if _path_identity(_final_path(handle)) != _path_identity(path):
                raise WindowsReportFsNotAtomic("directory final path changed")
            pathname = path.stat(follow_symlinks=False)
            file_index = (information.file_index_high << 32) | information.file_index_low
            if pathname.st_ino and int(pathname.st_ino) != file_index:
                raise WindowsReportFsNotAtomic("directory identity changed")
        except OSError:
            raise WindowsReportFsNotAtomic("directory cannot be verified") from None
        return _PinnedDirectory(handle, path, int(information.volume_serial_number))

    def _directory(self, path: Path) -> _PinnedDirectory:
        try:
            return self._directories[_path_identity(path)]
        except KeyError:
            raise WindowsReportFsNotAtomic("directory is not pinned") from None

    def _open_locked(self, path: Path) -> LockedWindowsFile:
        try:
            handle = _create_file(
                path,
                desired_access=_GENERIC_READ | _DELETE,
                share_mode=_FILE_SHARE_READ,
                flags=_FILE_FLAG_OPEN_REPARSE_POINT,
            )
            return LockedWindowsFile(handle, path)
        except WindowsReportFsError:
            raise
        except OSError:
            raise WindowsReportFsChanged("source cannot be locked") from None

    def open_source(self) -> LockedWindowsFile:
        return self._open_locked(self.source)

    def open_target(self) -> LockedWindowsFile:
        return self._open_locked(self.target)

    def _create_guard(
        self,
        parent: _PinnedDirectory,
        stack: ExitStack,
    ) -> LockedWindowsFile:
        name = f".report-completion-{uuid4().hex}.guard"
        path = parent.path / name
        try:
            handle = _nt_create_guard(parent.handle, name)
            guard = LockedWindowsFile(handle, path)
        except WindowsReportFsError:
            raise
        except (OSError, ValueError):
            raise WindowsReportFsNotAtomic("directory guard cannot be created") from None
        stack.callback(guard.delete)
        return guard

    @contextmanager
    def protect_active_transition(self) -> Iterator[None]:
        if self._active_target_parent is not None:
            raise WindowsReportFsNotAtomic("directory protection is already active")
        with ExitStack() as active_stack:
            with ExitStack() as source_stack:
                source_parent = self._open_directory(
                    self.source.parent,
                    share_mode=_FILE_SHARE_READ,
                    stack=source_stack,
                )
                self._create_guard(source_parent, active_stack)
            target_parent = self._open_directory(
                self.target.parent,
                share_mode=_FILE_SHARE_READ | _FILE_SHARE_WRITE,
                stack=active_stack,
            )
            self._create_guard(target_parent, active_stack)
            self._active_target_parent = target_parent
            try:
                yield
            finally:
                self._active_target_parent = None

    def replace_source(
        self,
        original: LockedWindowsFile,
        temporary: Path,
        *,
        expected_original_sha256: str,
        expected_replacement_sha256: str,
    ) -> LockedWindowsFile:
        if _path_identity(original.path) != _path_identity(self.source):
            raise WindowsReportFsChanged("replacement source handle is unexpected")
        temporary = _absolute(temporary)
        backup = self.source.with_name(
            f".{self.source.name}.{uuid4().hex}.report-completion-backup"
        )
        recovery = self.source.with_name(
            f".{self.source.name}.{uuid4().hex}.report-completion-recovery"
        )
        api_started = False
        try:
            if original.capture().sha256 != expected_original_sha256:
                raise WindowsReportFsChanged("replacement source hash changed")
            with self._open_locked(temporary) as replacement:
                if replacement.capture().sha256 != expected_replacement_sha256:
                    raise WindowsReportFsChanged("replacement bytes changed")
                replacement_volume = replacement.volume_serial_number
            source_parent = self._directory(self.source.parent)
            if replacement_volume != source_parent.volume_serial_number:
                raise WindowsReportFsNotAtomic("replacement crossed a volume")
            original.close()
            api_started = True
            _replace_file(self.source, temporary, backup)
        except OSError:
            if api_started:
                self._clean_failed_replace(
                    temporary,
                    backup,
                    expected_original_sha256,
                    expected_replacement_sha256,
                )
                raise WindowsReportFsError("native replacement failed") from None
            self.discard_verified(temporary, expected_replacement_sha256)
            raise
        except Exception:
            if not api_started:
                self.discard_verified(temporary, expected_replacement_sha256)
            raise

        try:
            with self._open_locked(backup) as displaced:
                displaced_capture = displaced.capture()
        except Exception:
            raise WindowsReportFsChanged("replacement cannot be verified") from None

        if displaced_capture.sha256 != expected_original_sha256:
            self._restore_displaced(
                backup,
                recovery,
                displaced_capture.sha256,
                expected_replacement_sha256,
            )
            raise WindowsReportFsChanged("source changed at replacement")

        replacement: LockedWindowsFile | None = None
        try:
            replacement = self._open_locked(self.source)
            replacement_capture = replacement.capture()
        except Exception:
            if replacement is not None:
                replacement.close()
            self._restore_displaced(
                backup,
                recovery,
                displaced_capture.sha256,
                expected_replacement_sha256,
            )
            raise WindowsReportFsChanged("replacement cannot be verified") from None

        if replacement_capture.sha256 == expected_replacement_sha256:
            try:
                self.discard_verified(backup, expected_original_sha256)
            except Exception:
                replacement.close()
                raise
            return replacement

        replacement.close()
        self._restore_displaced(
            backup,
            recovery,
            displaced_capture.sha256,
            expected_replacement_sha256,
        )
        raise WindowsReportFsChanged("source changed at replacement")

    def discard_verified(self, path: Path, expected_sha256: str) -> bool:
        try:
            locked = self._open_locked(path)
        except WindowsReportFsChanged:
            return False
        try:
            if locked.capture().sha256 != expected_sha256:
                return False
            locked.delete()
            return True
        finally:
            locked.close()

    def _clean_failed_replace(
        self,
        temporary: Path,
        backup: Path,
        expected_original_sha256: str,
        expected_replacement_sha256: str,
    ) -> None:
        if os.path.lexists(backup):
            return
        try:
            with self._open_locked(self.source) as current:
                if current.capture().sha256 != expected_original_sha256:
                    return
            self.discard_verified(temporary, expected_replacement_sha256)
        except WindowsReportFsError:
            return

    def _restore_displaced(
        self,
        backup: Path,
        recovery: Path,
        displaced_sha256: str,
        expected_replacement_sha256: str,
    ) -> None:
        try:
            _replace_file(self.source, backup, recovery)
        except OSError:
            raise WindowsReportFsChanged("displaced source could not be restored") from None
        try:
            with self._open_locked(self.source) as restored:
                if restored.capture().sha256 != displaced_sha256:
                    raise WindowsReportFsChanged("restored source hash changed")
            self.discard_verified(recovery, expected_replacement_sha256)
        except WindowsReportFsChanged:
            raise
        except Exception:
            raise WindowsReportFsChanged("restored source cannot be verified") from None

    def move_source(
        self,
        source: LockedWindowsFile,
        *,
        expected_sha256: str,
    ) -> LockedFileCapture:
        if _path_identity(source.path) != _path_identity(self.source):
            raise WindowsReportFsChanged("move source handle is unexpected")
        if source.capture().sha256 != expected_sha256:
            raise WindowsReportFsChanged("move source hash changed")
        target_parent = self._active_target_parent
        if target_parent is None:
            raise WindowsReportFsNotAtomic("active directory protection is required")
        if source.volume_serial_number != target_parent.volume_serial_number:
            raise WindowsReportFsNotAtomic("move crossed a volume")
        buffer = _rename_buffer(0, target_parent.handle, self.target.name)
        try:
            _nt_set_information_by_handle(
                source.handle,
                buffer,
                len(buffer),
                FILE_RENAME_INFO_CLASS,
            )
        except OSError as error:
            if getattr(error, "winerror", None) in {
                _ERROR_ACCESS_DENIED,
                _ERROR_SHARING_VIOLATION,
                _ERROR_FILE_EXISTS,
                _ERROR_ALREADY_EXISTS,
            } and os.path.lexists(self.target):
                raise WindowsDestinationConflict("destination exists") from None
            raise WindowsReportFsError("native move failed") from None
        source.path = self.target
        try:
            captured = source.capture()
        except (OSError, WindowsReportFsError):
            raise WindowsReportFsChanged("moved source cannot be captured") from None
        if captured.sha256 != expected_sha256:
            raise WindowsReportFsChanged("moved source hash changed")
        return captured

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._stack.close()


def pinned_report_transition(
    boundary: Path,
    source: Path,
    target: Path,
) -> PinnedReportTransition:
    return PinnedReportTransition(boundary, source, target)
