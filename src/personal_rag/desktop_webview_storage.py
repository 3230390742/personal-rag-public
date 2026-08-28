"""Application-owned single-session WebView2 storage."""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

_ROOT_NAME = "personal-knowledge-base-webview"
_ACTIVE_PREFIX = "active-"
_STALE_PREFIX = "stale-"
_CLEANUP_MARKER = ".cleanup-ready"


class WebviewStorageError(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _is_reparse_point(path: Path) -> bool:
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    return path.is_symlink() or bool(is_junction(path))


def _owned_root(temp_root: Path) -> tuple[Path, Path]:
    try:
        resolved_temp = temp_root.resolve(strict=True)
        root = resolved_temp / _ROOT_NAME
        root.mkdir(exist_ok=True)
        if _is_reparse_point(root):
            raise WebviewStorageError("unsafe_webview_storage_path")
        resolved_root = root.resolve(strict=True)
    except WebviewStorageError:
        raise
    except OSError as error:
        raise WebviewStorageError("webview_storage_unavailable") from error
    if resolved_root.parent != resolved_temp:
        raise WebviewStorageError("unsafe_webview_storage_path")
    return resolved_temp, resolved_root


def _direct_child(path: Path, root: Path, prefix: str) -> Path:
    try:
        if _is_reparse_point(path):
            raise WebviewStorageError("unsafe_webview_storage_path")
        resolved = path.resolve(strict=True)
    except WebviewStorageError:
        raise
    except OSError as error:
        raise WebviewStorageError("unsafe_webview_storage_path") from error
    if resolved.parent != root or not resolved.name.startswith(prefix):
        raise WebviewStorageError("unsafe_webview_storage_path")
    return resolved


def _remove_stale(path: Path, root: Path) -> bool:
    if not path.exists():
        return True
    try:
        target = _direct_child(path, root, _STALE_PREFIX)
    except WebviewStorageError:
        if not path.exists():
            return True
        raise
    if not target.is_dir():
        raise WebviewStorageError("unsafe_webview_storage_path")
    try:
        shutil.rmtree(target)
    except OSError:
        return False
    return True


def _cleanup_marker(active: Path) -> Path | None:
    marker = active / _CLEANUP_MARKER
    if not marker.exists():
        return None
    try:
        if _is_reparse_point(marker):
            raise WebviewStorageError("unsafe_webview_storage_path")
        resolved = marker.resolve(strict=True)
    except WebviewStorageError:
        raise
    except OSError as error:
        raise WebviewStorageError("unsafe_webview_storage_path") from error
    if resolved.parent != active or not resolved.is_file():
        raise WebviewStorageError("unsafe_webview_storage_path")
    return resolved


def _remove_cleanup_ready(path: Path, root: Path) -> bool:
    if not path.exists():
        return True
    try:
        active = _direct_child(path, root, _ACTIVE_PREFIX)
    except WebviewStorageError:
        if not path.exists():
            return True
        raise
    if _cleanup_marker(active) is None:
        raise WebviewStorageError("unsafe_webview_storage_path")
    try:
        shutil.rmtree(active)
    except OSError:
        return False
    return True


@dataclass(slots=True)
class WebviewSessionStorage:
    path: Path
    temp_root: Path
    startup_cleanup_deferred: bool = False

    @classmethod
    def create(cls, *, temp_root: Path | None = None) -> WebviewSessionStorage:
        selected_temp = Path(temp_root or tempfile.gettempdir())
        resolved_temp, root = _owned_root(selected_temp)
        deferred = False
        for candidate in root.iterdir():
            if candidate.name.startswith(_STALE_PREFIX):
                cleaned = _remove_stale(candidate, root)
            elif candidate.name.startswith(_ACTIVE_PREFIX):
                active = _direct_child(candidate, root, _ACTIVE_PREFIX)
                if _cleanup_marker(active) is None:
                    continue
                cleaned = _remove_cleanup_ready(active, root)
            else:
                continue
            if not cleaned:
                deferred = True
        path = root / f"{_ACTIVE_PREFIX}{uuid4().hex}"
        try:
            path.mkdir()
        except OSError as error:
            raise WebviewStorageError("webview_storage_unavailable") from error
        active = _direct_child(path, root, _ACTIVE_PREFIX)
        return cls(active, resolved_temp, deferred)

    def close(self) -> bool:
        if not self.path.exists():
            return True
        _, root = _owned_root(self.temp_root)
        if self.path.name.startswith(_STALE_PREFIX):
            return _remove_stale(self.path, root)
        active = _direct_child(self.path, root, _ACTIVE_PREFIX)
        marker = active / _CLEANUP_MARKER
        if not marker.exists():
            try:
                marker.touch(exist_ok=False)
            except OSError:
                return False
        if _cleanup_marker(active) is None:
            raise WebviewStorageError("unsafe_webview_storage_path")
        return _remove_cleanup_ready(active, root)
