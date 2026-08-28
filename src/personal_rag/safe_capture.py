"""Stable, handle-bound source capture without following mutable aliases."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class UnsafeSourceHandle(ValueError):
    """The opened handle does not identify the admitted ordinary file."""


class UnstableSource(ValueError):
    """The file identity or metadata changed while bytes were captured."""


@dataclass(frozen=True, slots=True)
class CapturedFile:
    raw: bytes
    size: int
    mtime_ns: int
    final_path: Path


class _StatLike(Protocol):
    st_dev: int
    st_ino: int
    st_size: int
    st_mtime_ns: int


def capture_file(path: str | Path, *, expected_root: str | Path) -> CapturedFile:
    """Read and stat one ordinary file through the same stable OS handle."""

    source = _absolute(Path(path))
    root = _absolute(Path(expected_root))
    try:
        relative = source.relative_to(root)
    except ValueError as error:
        raise UnsafeSourceHandle("source is outside the registered root") from error
    try:
        final_root = _absolute(root.resolve(strict=True))
    except OSError as error:
        raise UnsafeSourceHandle("registered root cannot be resolved") from error
    expected_final = _absolute(final_root / relative)

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as error:
        raise UnsafeSourceHandle("source cannot be opened safely") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise UnsafeSourceHandle("source handle is not an ordinary file")
        final_path = _absolute(_final_path_from_fd(descriptor))
        if os.path.normcase(os.fspath(final_path)) != os.path.normcase(
            os.fspath(expected_final)
        ):
            raise UnsafeSourceHandle("source handle crossed a link or reparse boundary")
        try:
            final_path.relative_to(final_root)
        except ValueError as error:
            raise UnsafeSourceHandle("source handle escaped the registered root") from error
        blocks: list[bytes] = []
        while block := os.read(descriptor, 1024 * 1024):
            blocks.append(block)
        after = os.fstat(descriptor)
        if _identity(before) != _identity(after):
            raise UnstableSource("source changed while it was being captured")
        raw = b"".join(blocks)
        if len(raw) != after.st_size:
            raise UnstableSource("captured byte count does not match stable file size")
        return CapturedFile(raw, after.st_size, after.st_mtime_ns, final_path)
    finally:
        os.close(descriptor)


def _identity(value: _StatLike) -> tuple[int, int, int, int]:
    return (
        int(value.st_dev),
        int(value.st_ino),
        int(value.st_size),
        int(value.st_mtime_ns),
    )


def _absolute(path: Path) -> Path:
    value = os.path.abspath(os.fspath(path))
    if value.startswith("\\\\?\\UNC\\"):
        value = "\\\\" + value[8:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]
    return Path(value)


def _final_path_from_fd(descriptor: int) -> Path:
    if os.name != "nt":
        proc_link = Path(f"/proc/self/fd/{descriptor}")
        if proc_link.exists():
            return Path(os.readlink(proc_link))
        raise UnsafeSourceHandle("platform cannot resolve an opened file handle")

    import ctypes
    import msvcrt
    from ctypes import wintypes

    handle = msvcrt.get_osfhandle(descriptor)
    get_final_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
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
    return Path(buffer.value)
