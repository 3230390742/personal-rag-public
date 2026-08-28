"""Shared data models for ingestion, indexing, and retrieval."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from personal_rag.profile_types import ProfileName


@dataclass(slots=True)
class DocumentSegment:
    """A logical piece extracted from one source file before chunking."""

    source_path: Path
    text: str
    locator: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Chunk:
    """A retrieval-sized text unit."""

    chunk_id: str
    source_path: Path
    document_hash: str
    ordinal: int
    text: str
    locator: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    sensitive: bool = False


@dataclass(slots=True)
class ChatTurn:
    """One prior message in a multi-turn conversation.

    ``role`` is ``"user"`` or ``"assistant"``. Only the plain text is kept; no
    citation metadata, so nothing here widens the privacy boundary on its own.
    """

    role: str
    content: str
    profile: ProfileName | None = None


@dataclass(slots=True)
class SearchHit:
    """One retrieved source chunk."""

    chunk_id: str
    source_path: Path
    text: str
    score: float
    locator: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    sensitive: bool = False
    vector_score: float | None = None
    rerank_score: float | None = None
    relevance_score: float | None = None

    def __post_init__(self) -> None:
        if self.vector_score is None:
            self.vector_score = float(self.score)
        if self.relevance_score is None:
            self.relevance_score = float(self.score)

    def copy_with_scores(
        self,
        *,
        rerank_score: float | None,
        relevance_score: float,
    ) -> SearchHit:
        return replace(
            self,
            score=relevance_score,
            rerank_score=rerank_score,
            relevance_score=relevance_score,
            metadata=copy.deepcopy(self.metadata),
        )

    def isolated_copy(self) -> SearchHit:
        return replace(self, metadata=copy.deepcopy(self.metadata))

    @property
    def citation_label(self) -> str:
        suffix = f" · {self.locator}" if self.locator else ""
        return f"{self.source_path.name}{suffix}"


@dataclass(slots=True)
class IndexStats:
    """Summary of one incremental indexing run."""

    discovered: int = 0
    indexed: int = 0
    unchanged: int = 0
    skipped: int = 0
    failed: int = 0
    deleted: int = 0
    chunks: int = 0
    warnings: list[str] = field(default_factory=list)
