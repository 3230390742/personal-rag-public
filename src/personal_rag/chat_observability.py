"""Closed chat progress and timing events."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import StrEnum

from personal_rag.query_router import _PROGRESS_STAGE_LABELS, EventKind, RouterEvent


class ProgressStage(StrEnum):
    RUNTIME = "runtime"
    RETRIEVAL = "retrieval"
    RERANK_MODEL = "rerank_model"
    GENERATION = "generation"


@dataclass(frozen=True, slots=True)
class ChatTiming:
    response_id: str
    runtime_wait_ms: int
    query_expansion_ms: int
    vector_search_ms: int
    rerank_ms: int
    retrieval_ms: int
    provider_setup_ms: int
    first_token_ms: int | None
    total_ms: int
    cache_hit: bool
    rerank_applied: bool
    observation_saved: bool
    observation_error_code: str | None
    generated: bool

    def to_event(self) -> RouterEvent:
        return RouterEvent(EventKind.TIMING, asdict(self))


class ChatTimer:
    def __init__(self, response_id: str, *, clock: Callable[[], float] = time.perf_counter):
        self.response_id = response_id
        self._clock = clock
        self._started = clock()
        self._runtime_ready: float | None = None
        self._vector_done: float | None = None
        self._first_token: float | None = None
        self._provider_setup_ms = 0
        self._retrieval_recorded = False
        self._query_expansion_ms = 0
        self._vector_search_ms = 0
        self._rerank_ms = 0
        self._cache_hit = False
        self._rerank_applied = False

    def mark_runtime_ready(self) -> None:
        self._runtime_ready = self._clock()

    def mark_vector_search_done(self) -> None:
        self._vector_done = self._clock()

    def mark_first_answer_token(self) -> None:
        if self._first_token is None:
            self._first_token = self._clock()

    def record_provider_setup(self, seconds: float) -> None:
        self._provider_setup_ms = max(0, round(seconds * 1000))

    def record_retrieval(
        self,
        *,
        query_expansion_ms: int,
        vector_search_ms: int,
        rerank_ms: int,
        cache_hit: bool,
        rerank_applied: bool,
    ) -> None:
        values = (query_expansion_ms, vector_search_ms, rerank_ms)
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("retrieval timings must be non-negative integers")
        self._query_expansion_ms = query_expansion_ms
        self._vector_search_ms = vector_search_ms
        self._rerank_ms = rerank_ms
        self._cache_hit = bool(cache_hit)
        self._rerank_applied = bool(rerank_applied)
        self._retrieval_recorded = True

    def finish(
        self,
        *,
        generated: bool,
        observation_saved: bool = False,
        observation_error_code: str | None = None,
    ) -> ChatTiming:
        ended = self._clock()
        runtime = self._runtime_ready or self._started
        vector = self._vector_done or runtime

        def ms(seconds: float) -> int:
            return max(0, round(seconds * 1000))

        vector_search_ms = (
            self._vector_search_ms
            if self._retrieval_recorded
            else ms(vector - runtime)
        )
        return ChatTiming(
            response_id=self.response_id,
            runtime_wait_ms=ms(runtime - self._started),
            query_expansion_ms=self._query_expansion_ms,
            vector_search_ms=vector_search_ms,
            rerank_ms=self._rerank_ms,
            retrieval_ms=(
                self._query_expansion_ms
                + vector_search_ms
                + self._rerank_ms
            ),
            provider_setup_ms=self._provider_setup_ms,
            first_token_ms=(
                ms(self._first_token - self._started)
                if self._first_token is not None
                else None
            ),
            total_ms=ms(ended - self._started),
            cache_hit=self._cache_hit,
            rerank_applied=self._rerank_applied,
            observation_saved=observation_saved,
            observation_error_code=observation_error_code,
            generated=generated,
        )


def progress_event(stage: ProgressStage, response_id: str) -> RouterEvent:
    return RouterEvent(
        EventKind.PROGRESS,
        {
            "stage": stage.value,
            "label": _PROGRESS_STAGE_LABELS[stage.value],
            "response_id": response_id,
        },
    )
