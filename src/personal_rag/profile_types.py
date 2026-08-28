"""Closed profile and document identity contracts for isolated indexes."""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath


class ProfileName(StrEnum):
    AI_RESEARCH = "ai_research"
    PERSONAL_MEMORY = "personal_memory"
    AI_ACTIVITY = "ai_activity"


class PathIdentityCollision(ValueError):
    """Raised when distinct spellings collapse to one canonical identity."""


@dataclass(frozen=True, slots=True)
class PathIdentity:
    source_root_id: str
    relative_path: str
    document_id_hash: str


@dataclass(frozen=True, slots=True)
class ContentIdentity:
    path: PathIdentity
    content_sha256: str
    provenance_source_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class PolicySpec:
    profile: ProfileName
    version: int
    allowed_routes: tuple[str, ...]
    denied_routes: tuple[str, ...]


def _display_relative_path(value: str) -> str:
    candidate = unicodedata.normalize("NFC", value.replace("\\", "/"))
    raw_parts = candidate.split("/")
    if not candidate or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError("path must be a plain relative path")
    path = PurePosixPath(candidate)
    if path.is_absolute():
        raise ValueError("path must be a plain relative path")
    if ":" in path.parts[0] or "\x00" in candidate:
        raise ValueError("path must be a plain relative path")
    return path.as_posix()


def normalize_relative_path(value: str) -> str:
    """Return the invariant identity spelling for a vault-relative path."""

    return _display_relative_path(value).casefold()


def make_path_identity(source_root_id: str, relative_path: str) -> PathIdentity:
    if not source_root_id or "\x00" in source_root_id:
        raise ValueError("invalid source root identity")
    display = _display_relative_path(relative_path)
    normalized = normalize_relative_path(display)
    digest = hashlib.sha256(f"{source_root_id}\0{normalized}".encode()).hexdigest()
    return PathIdentity(source_root_id, display, digest)


def assert_unique_identities(
    paths: Iterable[str], source_root_id: str = "vault-main-v1"
) -> tuple[PathIdentity, ...]:
    identities: list[PathIdentity] = []
    spellings: dict[str, str] = {}
    for raw in paths:
        identity = make_path_identity(source_root_id, raw)
        normalized = normalize_relative_path(raw)
        previous = spellings.get(normalized)
        if previous is not None and previous != raw:
            raise PathIdentityCollision("normalized path identity collision")
        spellings[normalized] = raw
        identities.append(identity)
    return tuple(identities)
