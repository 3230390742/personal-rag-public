"""Immutable request-visible application generations and atomic reloads."""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType

from personal_rag.chat_sessions import ChatSessionStore
from personal_rag.config import Settings
from personal_rag.context_pack import ContextPack, build_context_pack
from personal_rag.memory_store import MemoryStore
from personal_rag.profile_runtime import ProfileRuntime, RuntimeClosed
from personal_rag.profile_types import ProfileName
from personal_rag.provider_clients import CloudClientPool
from personal_rag.rerank import load_reranker
from personal_rag.retrieval_service import RetrievalService, RetrievalServiceLease
from personal_rag.runtime import create_profile_runtime
from personal_rag.runtime_manager import (
    ManagedProfileLease,
    RetrievalRuntimeManager,
    manifest_preflight,
    retrieval_fingerprint,
)


@dataclass(frozen=True, slots=True)
class AppGeneration:
    epoch: int
    settings: Settings
    chat_sessions: ChatSessionStore
    memory_store: MemoryStore
    context_pack: ContextPack
    runtime_manager: RetrievalRuntimeManager
    cloud_client_pool: CloudClientPool
    retrieval_service: RetrievalService


@dataclass(frozen=True, slots=True)
class ReloadResult:
    epoch: int
    runtime_reset: bool
    reload_pending: bool
    error_code: str | None = None


class AppRequestLease:
    """Pin one generation and an already-entered runtime lease together."""

    def __init__(self, store: AppGenerationStore, profile: ProfileName | str) -> None:
        self._store = store
        self._profile = ProfileName(profile)
        self.generation: AppGeneration | None = None
        self.runtime: ManagedProfileLease | None = None
        self.retrieval: RetrievalServiceLease | None = None

    def __enter__(self) -> AppRequestLease:
        if (
            self.generation is not None
            or self.runtime is not None
            or self.retrieval is not None
        ):
            raise RuntimeError("app request lease cannot be entered twice")
        while True:
            candidate = self._store.current()
            runtime = candidate.runtime_manager.acquire(self._profile)
            runtime.__enter__()
            try:
                retrieval = candidate.retrieval_service.acquire()
                retrieval.__enter__()
            except RuntimeError:
                runtime.__exit__(None, None, None)
                with self._store._lock:
                    if (
                        not self._store._closed
                        and candidate is self._store._current
                    ):
                        raise
                continue
            with self._store._lock:
                if not self._store._closed and candidate is self._store._current:
                    self.generation = candidate
                    self.runtime = runtime
                    self.retrieval = retrieval
                    return self
            retrieval.__exit__(None, None, None)
            runtime.__exit__(None, None, None)

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        retrieval, self.retrieval = self.retrieval, None
        runtime, self.runtime = self.runtime, None
        self.generation = None
        try:
            if retrieval is not None:
                retrieval.__exit__(exc_type, exc_value, traceback)
        finally:
            if runtime is not None:
                runtime.__exit__(exc_type, exc_value, traceback)


def retrieval_service_fingerprint(settings: Settings) -> tuple[object, ...]:
    return (
        settings.fast_top_k,
        settings.retrieval_top_k,
        settings.rerank_enabled,
        settings.rerank_model,
        settings.rerank_revision,
        settings.rerank_candidate_k,
    )


GenerationBuilder = Callable[..., AppGeneration]


class AppGenerationStore:
    """Publish complete application generations with monotonic token guards."""

    def __init__(
        self,
        initial: AppGeneration,
        *,
        builder: GenerationBuilder | None = None,
        prewarm_retrieval: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._current = initial
        self._builder = builder or build_app_generation
        self._closed = False
        self._next_epoch = initial.epoch + 1
        self._active_reload_token = 0
        self._next_reload_token = 1
        self._last_reload_error: str | None = None
        self._pending_retrieval_services: set[RetrievalService] = set()
        self._prewarm_retrieval = prewarm_retrieval
        self._start_retrieval_warmup(initial)

    def current(self) -> AppGeneration:
        with self._lock:
            if self._closed:
                raise RuntimeError("app generation store is closed")
            return self._current

    def install(self, generation: AppGeneration) -> None:
        retire_service: RetrievalService | None = None
        with self._lock:
            if self._closed:
                raise RuntimeError("app generation store is closed")
            self._validate_install(generation)
            self._active_reload_token = self._next_reload_token
            self._next_reload_token += 1
            previous = self._current
            self._current = generation
            self._next_epoch = max(self._next_epoch, generation.epoch + 1)
            if previous.retrieval_service is not generation.retrieval_service:
                retire_service = previous.retrieval_service
        if retire_service is not None:
            retire_service.retire()
        self._start_retrieval_warmup(generation)

    def acquire_chat(self, profile: ProfileName | str) -> AppRequestLease:
        return AppRequestLease(self, profile)

    def status(self) -> dict[str, object]:
        with self._lock:
            return {
                "epoch": self._current.epoch,
                "last_reload_error": self._last_reload_error,
            }

    def reload(self, next_settings: Settings) -> ReloadResult:
        with self._lock:
            if self._closed:
                return ReloadResult(0, False, False, "runtime_closed")
            previous = self._current
            if next_settings.data_dir != previous.settings.data_dir:
                return ReloadResult(
                    previous.epoch,
                    False,
                    False,
                    "immutable_setting_changed",
                )
            epoch = self._next_epoch
            self._next_epoch += 1
            token = self._next_reload_token
            self._next_reload_token += 1

        try:
            reuse_retrieval = (
                retrieval_fingerprint(next_settings)
                == retrieval_fingerprint(previous.settings)
                and retrieval_service_fingerprint(next_settings)
                == retrieval_service_fingerprint(previous.settings)
            )
            next_generation = self._builder(
                next_settings,
                epoch=epoch,
                runtime_manager=previous.runtime_manager,
                chat_sessions=previous.chat_sessions,
                cloud_client_pool=previous.cloud_client_pool,
                retrieval_service=(
                    previous.retrieval_service if reuse_retrieval else None
                ),
            )
        except Exception:
            return ReloadResult(
                epoch,
                False,
                False,
                "generation_build_failed",
            )

        early_error: str | None = None
        superseded_services: tuple[RetrievalService, ...] = ()
        with self._lock:
            if self._closed:
                early_error = "runtime_closed"
            elif token <= self._active_reload_token:
                early_error = "reload_superseded"
            else:
                superseded_services = tuple(
                    service
                    for service in self._pending_retrieval_services
                    if service is not next_generation.retrieval_service
                )
                self._pending_retrieval_services.difference_update(
                    superseded_services
                )
                previous_active_token = self._active_reload_token
                self._active_reload_token = token
                if (
                    next_generation.retrieval_service
                    is not previous.retrieval_service
                ):
                    self._pending_retrieval_services.add(
                        next_generation.retrieval_service
                    )
        if early_error is not None:
            self._discard_candidate(next_generation)
            return ReloadResult(epoch, False, False, early_error)
        for service in superseded_services:
            service.close()

        try:
            changed = previous.runtime_manager.reconfigure(
                next_settings,
                on_ready=lambda: self._install_if_token(token, next_generation),
                on_failure=lambda code: self._record_failure(
                    token,
                    code,
                    next_generation,
                ),
            )
        except RuntimeClosed:
            with self._lock:
                if self._active_reload_token == token:
                    self._active_reload_token = previous_active_token
            self._discard_candidate(next_generation)
            return ReloadResult(epoch, False, False, "runtime_closed")

        if not changed and not self._install_if_token(token, next_generation):
            with self._lock:
                error_code = (
                    "provider_generation_commit_failed"
                    if token == self._active_reload_token
                    and self._last_reload_error
                    == "provider_generation_commit_failed"
                    else "reload_superseded"
                )
            return ReloadResult(epoch, False, False, error_code)
        return ReloadResult(
            epoch=next_generation.epoch,
            runtime_reset=changed,
            reload_pending=changed,
        )

    def close(self, timeout: float = 2.0) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._active_reload_token = self._next_reload_token
            self._next_reload_token += 1
            manager = self._current.runtime_manager
            services = {
                self._current.retrieval_service,
                *self._pending_retrieval_services,
            }
            self._pending_retrieval_services.clear()
        manager.close(timeout=timeout)
        for service in services:
            service.close()

    def _install_if_token(
        self,
        token: int,
        generation: AppGeneration,
    ) -> bool:
        retire_service: RetrievalService | None = None
        discard_service: RetrievalService | None = None
        installed = False
        with self._lock:
            if self._closed or token != self._active_reload_token:
                discard_service = generation.retrieval_service
            elif generation.epoch <= self._current.epoch:
                discard_service = generation.retrieval_service
            elif generation.chat_sessions is not self._current.chat_sessions:
                discard_service = generation.retrieval_service
            else:
                try:
                    generation.cloud_client_pool.commit(generation.settings)
                except Exception:
                    self._last_reload_error = "provider_generation_commit_failed"
                    discard_service = generation.retrieval_service
                else:
                    previous = self._current
                    self._current = generation
                    self._next_epoch = max(
                        self._next_epoch,
                        generation.epoch + 1,
                    )
                    self._last_reload_error = None
                    installed = True
                    if (
                        previous.retrieval_service
                        is not generation.retrieval_service
                    ):
                        retire_service = previous.retrieval_service
            self._pending_retrieval_services.discard(
                generation.retrieval_service
            )
            if discard_service is self._current.retrieval_service:
                discard_service = None
        if discard_service is not None:
            discard_service.close()
        if retire_service is not None:
            retire_service.retire()
        if installed:
            self._start_retrieval_warmup(generation)
        return installed

    def _start_retrieval_warmup(self, generation: AppGeneration) -> None:
        if self._prewarm_retrieval:
            generation.retrieval_service.start_warmup()

    def _record_failure(
        self,
        token: int,
        code: str,
        generation: AppGeneration,
    ) -> None:
        with self._lock:
            if not self._closed and token == self._active_reload_token:
                self._last_reload_error = code
        self._discard_candidate(generation)

    def _discard_candidate(self, generation: AppGeneration) -> None:
        service = generation.retrieval_service
        with self._lock:
            self._pending_retrieval_services.discard(service)
            if service is self._current.retrieval_service:
                return
        service.close()

    def _validate_install(self, generation: AppGeneration) -> None:
        if generation.epoch <= self._current.epoch:
            raise ValueError("app generation epoch must increase")
        if generation.chat_sessions is not self._current.chat_sessions:
            raise ValueError("app generation must reuse the process chat store")


def build_app_generation(
    settings: Settings,
    *,
    epoch: int,
    runtime_manager: RetrievalRuntimeManager | None = None,
    chat_sessions: ChatSessionStore | None = None,
    cloud_client_pool: CloudClientPool | None = None,
    retrieval_service: RetrievalService | None = None,
    runtime_factory: Callable[[Settings], ProfileRuntime] = create_profile_runtime,
    runtime_preflight: Callable[[ProfileRuntime], None] = manifest_preflight,
) -> AppGeneration:
    """Build a complete generation outside the publication lock."""
    snapshot = copy.deepcopy(settings)
    sessions = (
        chat_sessions
        if chat_sessions is not None
        else ChatSessionStore(snapshot.data_dir / "chat_sessions.sqlite")
    )
    memory_store = MemoryStore(snapshot.data_dir / "user_memory.json")
    context_pack = build_context_pack(
        snapshot.vault_root,
        enabled=snapshot.context_pack_enabled,
        max_chars=snapshot.context_pack_max_chars,
    )
    manager = (
        runtime_manager
        if runtime_manager is not None
        else RetrievalRuntimeManager(
            snapshot,
            factory=runtime_factory,
            preflight=runtime_preflight,
        )
    )
    pool = (
        cloud_client_pool
        if cloud_client_pool is not None
        else CloudClientPool(snapshot)
    )
    retrieval = (
        retrieval_service
        if retrieval_service is not None
        else RetrievalService(reranker=load_reranker(snapshot))
    )
    return AppGeneration(
        epoch=epoch,
        settings=snapshot,
        chat_sessions=sessions,
        memory_store=memory_store,
        context_pack=context_pack,
        runtime_manager=manager,
        cloud_client_pool=pool,
        retrieval_service=retrieval,
    )
