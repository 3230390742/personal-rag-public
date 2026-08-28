"""Cross-encoder reranking: reorder retrieved candidates by query relevance.

A first-stage vector search trades precision for recall, so we fetch a wide
candidate pool and let a cross-encoder score each (query, chunk) pair directly.
Keeping only the best few sharpens the evidence the LLM finally sees.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from .config import Settings
from .models import SearchHit


class RerankState(StrEnum):
    IDLE = "idle"
    LOADING = "loading"
    READY = "ready"
    FAILED = "failed"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class RerankOutcome:
    hits: tuple[SearchHit, ...]
    applied: bool
    fallback_code: str | None


@runtime_checkable
class Reranker(Protocol):
    """Minimal interface used by the server's retrieval step."""

    def prewarm(self) -> bool:
        """Load local model state without receiving query or Vault content."""
        ...

    def rerank(
        self,
        query: str,
        hits: Sequence[SearchHit],
        top_k: int,
    ) -> RerankOutcome:
        """Return the ``top_k`` most relevant hits for ``query``, best first."""
        ...


def _sigmoid(value: float) -> float:
    # Map a cross-encoder logit to a 0..1 score so the UI's 相似度 stays readable.
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    exp = math.exp(value)
    return exp / (1.0 + exp)


class CrossEncoderReranker:
    """Rerank with a sentence-transformers ``CrossEncoder``, loaded lazily.

    The model loads on first use so server startup never blocks on a download.
    If loading fails (offline, not cached, etc.) reranking degrades to the
    original vector-search order so answers still work.
    """

    def __init__(
        self,
        model_name: str = "BAAI/bge-reranker-base",
        *,
        revision: str | None = None,
        device: str | None = None,
        max_length: int = 512,
        model: Any | None = None,
        local_files_only: bool = False,
    ) -> None:
        self.model_name = model_name
        self.revision = revision
        self.device = device
        self.max_length = max_length
        self.local_files_only = local_files_only
        self._model = model
        self._state = RerankState.READY if model is not None else RerankState.IDLE
        self._load_condition = threading.Condition(threading.RLock())

    @property
    def state(self) -> RerankState:
        with self._load_condition:
            return self._state

    @property
    def ready(self) -> bool:
        return self.state is RerankState.READY

    def _ensure_model(self) -> Any | None:
        with self._load_condition:
            while self._state is RerankState.LOADING:
                self._load_condition.wait()
            if self._state is RerankState.CLOSED:
                raise RuntimeError("reranker is closed")
            if self._state is RerankState.READY:
                return self._model
            if self._state is RerankState.FAILED:
                return None
            self._state = RerankState.LOADING

        model: Any | None = None
        try:
            # Lazy imports keep torch/sentence-transformers off the import path for
            # lightweight commands and for runs with reranking disabled.
            import torch
            from sentence_transformers import CrossEncoder

            device = self.device or (
                "cuda" if torch.cuda.is_available() else "cpu"
            )
            kwargs: dict[str, Any] = {
                "device": device,
                "max_length": self.max_length,
                "local_files_only": self.local_files_only,
            }
            if self.revision:
                kwargs["revision"] = self.revision
            model = CrossEncoder(self.model_name, **kwargs)
        except Exception:  # noqa: BLE001 - load failures have a closed fallback
            model = None

        with self._load_condition:
            if self._state is RerankState.CLOSED:
                self._load_condition.notify_all()
                raise RuntimeError("reranker is closed")
            self._model = model
            self._state = (
                RerankState.READY if model is not None else RerankState.FAILED
            )
            self._load_condition.notify_all()
            return self._model

    def prewarm(self) -> bool:
        """Construct the local model without receiving query or Vault content."""
        try:
            return self._ensure_model() is not None
        except RuntimeError:
            return False

    @staticmethod
    def _vector_fallback(
        hits: Sequence[SearchHit],
        top_k: int,
        fallback_code: str | None,
    ) -> RerankOutcome:
        return RerankOutcome(
            tuple(hit.isolated_copy() for hit in hits[:top_k]),
            False,
            fallback_code,
        )

    def rerank(
        self,
        query: str,
        hits: Sequence[SearchHit],
        top_k: int,
    ) -> RerankOutcome:
        if top_k < 1:
            raise ValueError("top_k must be at least 1")
        if self.state is RerankState.CLOSED:
            raise RuntimeError("reranker is closed")
        items = list(hits)
        if len(items) <= 1:
            return self._vector_fallback(items, top_k, None)
        model = self._ensure_model()
        if model is None:
            return self._vector_fallback(
                items,
                top_k,
                "rerank_model_unavailable",
            )

        try:
            scores = model.predict([(query, hit.text) for hit in items])
            ranked = sorted(
                zip(items, scores, strict=True),
                key=lambda pair: float(pair[1]),
                reverse=True,
            )
        except Exception:  # noqa: BLE001 - prediction failures have a closed fallback
            return self._vector_fallback(items, top_k, "rerank_failed")
        reranked: list[SearchHit] = []
        for hit, score in ranked[:top_k]:
            relevance_score = _sigmoid(float(score))
            reranked.append(
                hit.copy_with_scores(
                    rerank_score=relevance_score,
                    relevance_score=relevance_score,
                )
            )
        return RerankOutcome(tuple(reranked), True, None)

    def close(self) -> None:
        with self._load_condition:
            if self._state is RerankState.CLOSED:
                return
            self._state = RerankState.CLOSED
            self._model = None
            self._load_condition.notify_all()


def load_reranker(
    settings: Settings,
    *,
    local_files_only: bool = False,
) -> Reranker | None:
    """Build a reranker from settings, or ``None`` when reranking is disabled."""

    if not settings.rerank_enabled:
        return None
    return CrossEncoderReranker(
        settings.rerank_model,
        revision=settings.rerank_revision,
        local_files_only=local_files_only,
    )
