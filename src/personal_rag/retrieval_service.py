"""Generation-scoped retrieval, reranking, and bounded local caching."""

from __future__ import annotations

import threading
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType
from typing import Any

from personal_rag.models import SearchHit
from personal_rag.profile_types import ProfileName
from personal_rag.rerank import Reranker, RerankState
from personal_rag.response_modes import ResponseMode, ResponsePolicy


@dataclass(frozen=True, slots=True)
class RetrievalResult:
    hits: tuple[SearchHit, ...]
    cache_hit: bool
    rerank_applied: bool
    vector_search_ms: int
    rerank_ms: int
    fallback_code: str | None


@dataclass(frozen=True, slots=True)
class _CacheKey:
    profile: ProfileName
    runtime_generation: str
    normalized_query: str
    response_mode: ResponseMode | None
    is_legacy: bool
    top_k: int
    candidate_k: int
    use_reranker: bool


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    hits: tuple[SearchHit, ...]
    rerank_applied: bool
    fallback_code: str | None
    vector_search_ms: int
    rerank_ms: int
    stored_at: float


def _normalize_query(query: str) -> str:
    return " ".join(unicodedata.normalize("NFC", query).split())


def _elapsed_ms(started: float, ended: float) -> int:
    return max(0, round((ended - started) * 1000))


class RetrievalServiceLease:
    def __init__(self, service: RetrievalService) -> None:
        self._service = service
        self._entered = False
        self._released = False

    @property
    def reranker_state(self) -> RerankState | None:
        if self._released:
            raise RuntimeError("retrieval service lease is closed")
        return self._service.reranker_state

    def search(
        self,
        runtime_lease: Any,
        profile: ProfileName | str,
        query: str,
        policy: ResponsePolicy,
    ) -> RetrievalResult:
        if self._released:
            raise RuntimeError("retrieval service lease is closed")
        return self._service._search(
            runtime_lease,
            ProfileName(profile),
            query,
            policy,
        )

    def close(self) -> None:
        if self._released:
            return
        self._released = True
        self._service._release()

    def __enter__(self) -> RetrievalServiceLease:
        if self._entered or self._released:
            raise RuntimeError("retrieval service lease cannot be entered twice")
        self._entered = True
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.close()


class RetrievalService:
    def __init__(
        self,
        *,
        reranker: Reranker | None,
        clock: Callable[[], float] = time.perf_counter,
        cache_max: int = 128,
        cache_ttl: float = 600,
    ) -> None:
        if cache_max < 1:
            raise ValueError("cache_max must be at least 1")
        if cache_ttl <= 0:
            raise ValueError("cache_ttl must be positive")
        self._lock = threading.RLock()
        self._reranker = reranker
        self._clock = clock
        self._cache_max = cache_max
        self._cache_ttl = cache_ttl
        self._cache: OrderedDict[_CacheKey, _CacheEntry] = OrderedDict()
        self._profile_generations: dict[ProfileName, str] = {}
        self._active_leases = 0
        self._retired = False
        self._closed = False
        self._warmup_thread: threading.Thread | None = None

    @property
    def reranker_state(self) -> RerankState | None:
        with self._lock:
            reranker = self._reranker
        if reranker is None:
            return None
        state = getattr(reranker, "state", None)
        return state if isinstance(state, RerankState) else None

    @property
    def cache_size(self) -> int:
        with self._lock:
            return len(self._cache)

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def acquire(self) -> RetrievalServiceLease:
        with self._lock:
            if self._retired:
                raise RuntimeError("retrieval service is retired")
            if self._closed:
                raise RuntimeError("retrieval service is closed")
            self._active_leases += 1
        return RetrievalServiceLease(self)

    def start_warmup(self) -> bool:
        """Start one content-free reranker warmup daemon when eligible."""
        with self._lock:
            reranker = self._reranker
            thread = self._warmup_thread
            if self._retired or self._closed or reranker is None:
                return False
            if thread is not None and thread.is_alive():
                return False
            state = getattr(reranker, "state", None)
            if state in {
                RerankState.LOADING,
                RerankState.READY,
                RerankState.FAILED,
                RerankState.CLOSED,
            }:
                return False
            prewarm = getattr(reranker, "prewarm", None)
            if not callable(prewarm):
                return False
            thread = threading.Thread(
                target=self._run_warmup,
                args=(prewarm,),
                name="personal-rag-reranker-warmup",
                daemon=True,
            )
            self._warmup_thread = thread
            thread.start()
            return True

    def _run_warmup(self, prewarm: Callable[[], bool]) -> None:
        try:
            prewarm()
        except Exception:
            pass
        finally:
            current = threading.current_thread()
            with self._lock:
                if self._warmup_thread is current:
                    self._warmup_thread = None

    def _search(
        self,
        runtime_lease: Any,
        profile: ProfileName,
        query: str,
        policy: ResponsePolicy,
    ) -> RetrievalResult:
        normalized_query = _normalize_query(query)
        generation = str(runtime_lease.generation)
        key = _CacheKey(
            profile=profile,
            runtime_generation=generation,
            normalized_query=normalized_query,
            response_mode=policy.response_mode,
            is_legacy=policy.is_legacy,
            top_k=policy.top_k,
            candidate_k=policy.candidate_k,
            use_reranker=policy.use_reranker,
        )
        now = self._clock()
        with self._lock:
            self._invalidate_old_generation(profile, generation)
            entry = self._cache.get(key)
            if entry is not None and now - entry.stored_at <= self._cache_ttl:
                self._cache.move_to_end(key)
                return RetrievalResult(
                    hits=self._isolated_hits(entry.hits),
                    cache_hit=True,
                    rerank_applied=entry.rerank_applied,
                    vector_search_ms=0,
                    rerank_ms=0,
                    fallback_code=entry.fallback_code,
                )
            if entry is not None:
                self._cache.pop(key, None)

        vector_started = self._clock()
        query_k = policy.candidate_k if policy.use_reranker else policy.top_k
        vector_hits = list(runtime_lease.store.query(normalized_query, top_k=query_k))
        vector_search_ms = _elapsed_ms(vector_started, self._clock())

        rerank_ms = 0
        rerank_applied = False
        fallback_code: str | None = None
        if policy.use_reranker:
            rerank_started = self._clock()
            reranker = self._reranker
            if reranker is None:
                hits = tuple(
                    hit.isolated_copy() for hit in vector_hits[: policy.top_k]
                )
                fallback_code = "rerank_model_unavailable"
            else:
                outcome = reranker.rerank(
                    normalized_query,
                    vector_hits,
                    policy.top_k,
                )
                hits = self._isolated_hits(outcome.hits)
                rerank_applied = outcome.applied
                fallback_code = outcome.fallback_code
            rerank_ms = _elapsed_ms(rerank_started, self._clock())
        else:
            hits = tuple(
                hit.isolated_copy() for hit in vector_hits[: policy.top_k]
            )

        stored = _CacheEntry(
            hits=self._isolated_hits(hits),
            rerank_applied=rerank_applied,
            fallback_code=fallback_code,
            vector_search_ms=vector_search_ms,
            rerank_ms=rerank_ms,
            stored_at=self._clock(),
        )
        with self._lock:
            if not self._closed:
                self._cache[key] = stored
                self._cache.move_to_end(key)
                while len(self._cache) > self._cache_max:
                    self._cache.popitem(last=False)
        return RetrievalResult(
            hits=self._isolated_hits(hits),
            cache_hit=False,
            rerank_applied=rerank_applied,
            vector_search_ms=vector_search_ms,
            rerank_ms=rerank_ms,
            fallback_code=fallback_code,
        )

    def _invalidate_old_generation(
        self,
        profile: ProfileName,
        generation: str,
    ) -> None:
        previous = self._profile_generations.get(profile)
        if previous == generation:
            return
        self._profile_generations[profile] = generation
        for key in tuple(self._cache):
            if key.profile is profile and key.runtime_generation != generation:
                self._cache.pop(key, None)

    @staticmethod
    def _isolated_hits(hits: Any) -> tuple[SearchHit, ...]:
        return tuple(hit.isolated_copy() for hit in hits)

    def retire(self) -> None:
        reranker = None
        with self._lock:
            if self._retired:
                return
            self._retired = True
            if self._active_leases == 0:
                reranker = self._finalize_locked()
        self._close_reranker(reranker)

    def close(self) -> None:
        self.retire()

    def _release(self) -> None:
        reranker = None
        with self._lock:
            if self._active_leases <= 0:
                return
            self._active_leases -= 1
            if self._retired and self._active_leases == 0:
                reranker = self._finalize_locked()
        self._close_reranker(reranker)

    def _finalize_locked(self) -> Reranker | None:
        if self._closed:
            return None
        self._closed = True
        self._cache.clear()
        self._profile_generations.clear()
        reranker, self._reranker = self._reranker, None
        return reranker

    @staticmethod
    def _close_reranker(reranker: Reranker | None) -> None:
        close = getattr(reranker, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
