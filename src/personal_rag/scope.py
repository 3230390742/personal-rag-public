"""Privacy scope checks for retrieved personal-memory sources."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

_PERSONAL_SEGMENTS = {"聊天记录", "聊天审核", "聊天知识", "个人记忆"}


class HasSourcePath(Protocol):
    source_path: Path


def is_personal_memory_path(path: Path) -> bool:
    """Return whether any path segment belongs to the personal-memory scope."""

    segments = str(path).replace("\\", "/").split("/")
    return any(segment in _PERSONAL_SEGMENTS for segment in segments)


def contains_personal_memory(hits: Iterable[HasSourcePath]) -> bool:
    """Return whether any retrieved hit comes from personal memory."""

    return any(is_personal_memory_path(hit.source_path) for hit in hits)
