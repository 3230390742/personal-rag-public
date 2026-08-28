"""Single-flight background construction and handoff for retrieval runtimes."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType

from personal_rag.config import Settings
from personal_rag.profile_manifest import (
    CurrentValidationError,
    index_signature,
    policy_digest,
    read_current,
)
from personal_rag.profile_runtime import (
    ProfileReadLease,
    ProfileRuntime,
    ProfileUnavailable,
    RuntimeClosed,
)
from personal_rag.profile_types import ProfileName
from personal_rag.runtime import create_profile_runtime


class RuntimeState(StrEnum):
    IDLE = "idle"
    WARMING = "warming"
    READY = "ready"
    FAILED = "failed"
    CLOSED = "closed"


_SAFE_ERROR_CODES = frozenset(
    {
        "model_load_failed",
        "index_incompatible",
        "owner_busy",
        "handoff_timeout",
        "reload_failed_previous_restored",
        "rollback_failed",
        "runtime_closed",
    }
)
_OWNER_BUSY_BACKOFF = 0.1
_OWNER_BUSY_TIMEOUT = 5.0


@dataclass(frozen=True, slots=True)
class _LoadRequest:
    epoch: int
    settings: Settings
    fingerprint: str
    on_ready: Callable[[], bool] | None
    on_failure: Callable[[str], None] | None


@dataclass(slots=True)
class _Slot:
    epoch: int
    settings: Settings
    fingerprint: str
    runtime: ProfileRuntime
    readers: int = 0
    retired: bool = False


def _normalized_path(value: Path | str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(os.fspath(value))))


def retrieval_fingerprint(settings: Settings) -> str:
    """Hash only inputs that affect retrieval runtime construction or storage."""
    registry = settings.registry
    profiles = tuple(
        (
            name.value,
            _normalized_path(registry.get(name).root),
            registry.get(name).collection,
            registry.get(name).source_root_id,
            registry.get(name).cloud_allowed,
            policy_digest(registry.get(name).source_policy.spec),
        )
        for name in registry.names
    )
    value = (
        settings.embedding_model,
        settings.embedding_revision,
        settings.embedding_batch_size,
        _normalized_path(settings.vault_root),
        _normalized_path(settings.ai_profile_root),
        _normalized_path(settings.personal_profile_root),
        profiles,
        settings.chunk_size,
        settings.chunk_overlap,
        (
            _normalized_path(settings.receipt_path)
            if settings.receipt_path is not None
            else None
        ),
        settings.hybrid_search,
    )
    raw = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def manifest_preflight(runtime: ProfileRuntime) -> None:
    """Validate CURRENT/signature identity without opening Qdrant storage."""
    for profile in runtime.registry.names:
        configured = runtime.registry.get(profile)
        try:
            pointer = read_current(configured.root)
        except CurrentValidationError as exc:
            raise ProfileUnavailable("READY manifest preflight failed") from exc
        expected = index_signature(runtime.signature_input(profile))
        if pointer.profile is not profile or pointer.index_signature != expected:
            raise ProfileUnavailable("READY manifest preflight failed")


class ManagedProfileLease:
    """Pin a manager slot and its underlying profile generation together."""

    def __init__(
        self, manager: RetrievalRuntimeManager, profile: ProfileName | str
    ) -> None:
        self._manager = manager
        self._profile = ProfileName(profile)
        self._slot: _Slot | None = None
        self._inner: ProfileReadLease | None = None

    @property
    def store(self):
        if self._inner is None:
            raise RuntimeError("managed profile lease is not active")
        return self._inner.store

    @property
    def generation(self) -> str:
        if self._inner is None:
            raise RuntimeError("managed profile lease is not active")
        return self._inner.generation

    def __enter__(self) -> ManagedProfileLease:
        if self._inner is not None or self._slot is not None:
            raise RuntimeError("managed profile lease cannot be entered twice")
        self._slot, self._inner = self._manager._begin_read(self._profile)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        inner, slot = self._inner, self._slot
        self._inner = self._slot = None
        try:
            if inner is not None:
                inner.__exit__(exc_type, exc_value, traceback)
        finally:
            if slot is not None:
                self._manager._end_read(slot)


class RetrievalRuntimeManager:
    """Own one serving runtime and serialize all candidate construction."""

    def __init__(
        self,
        settings: Settings,
        *,
        factory: Callable[[Settings], ProfileRuntime] = create_profile_runtime,
        preflight: Callable[[ProfileRuntime], None] = manifest_preflight,
        warmup_query: str | None = "知识库预热",
        handoff_timeout: float = 5.0,
    ) -> None:
        self._condition = threading.Condition(threading.RLock())
        self._settings = copy.deepcopy(settings)
        self._initial_fingerprint = retrieval_fingerprint(settings)
        self._factory = factory
        self._preflight = preflight
        self._warmup_query = warmup_query
        self._handoff_timeout = handoff_timeout
        self._epoch = 0
        self._state = RuntimeState.IDLE
        self._current: _Slot | None = None
        self._pending: _LoadRequest | None = None
        self._loader: threading.Thread | None = None
        self._handoff = False
        self._closed = False
        self._error_code: str | None = None
        self._started_at: str | None = None
        self._ready_at: str | None = None
        self._warmup_ms: int | None = None

        self._active: _LoadRequest | None = None
        self._outcomes: dict[int, bool] = {}
        self._started_monotonic: dict[int, float] = {}
        self._worker_accepting = False

    def start_warmup(self) -> bool:
        """Start initial construction in the background without blocking health."""
        return self._schedule(
            self._settings,
            fingerprint=self._initial_fingerprint,
            on_ready=None,
            on_failure=None,
            allow_published=False,
        )

    def reconfigure(
        self,
        settings: Settings,
        on_ready: Callable[[], bool] | None = None,
        on_failure: Callable[[str], None] | None = None,
    ) -> bool:
        """Queue the newest retrieval settings, or reuse an already-published match."""
        return self._schedule(
            settings,
            fingerprint=retrieval_fingerprint(settings),
            on_ready=on_ready,
            on_failure=on_failure,
            allow_published=True,
        )

    def acquire(self, profile: ProfileName | str) -> ManagedProfileLease:
        return ManagedProfileLease(self, profile)

    def wait_until_ready(self, timeout: float | None = None) -> bool:
        """Wait for the target epoch visible at call entry to finish."""
        deadline = None if timeout is None else time.monotonic() + max(timeout, 0.0)
        with self._condition:
            target = self._epoch
            if target == 0:
                return self._current is not None and self._state is RuntimeState.READY
            while target not in self._outcomes:
                if self._closed:
                    return False
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return False
                self._condition.wait(remaining)
            return bool(self._outcomes[target])

    def wait_for_loader(self, timeout: float | None = None) -> bool:
        """Boundedly wait for the single worker captured at call entry."""
        with self._condition:
            loader = self._loader
        if loader is None or loader is threading.current_thread():
            return loader is None
        loader.join(timeout=None if timeout is None else max(timeout, 0.0))
        return not loader.is_alive()

    def status(self) -> dict[str, str | int | bool | None]:
        with self._condition:
            error_code = self._error_code
            if error_code is not None and error_code not in _SAFE_ERROR_CODES:
                error_code = "model_load_failed"
            return {
                "state": self._state.value,
                "started_at": self._started_at,
                "ready_at": self._ready_at,
                "warmup_ms": self._warmup_ms,
                "error_code": error_code,
                "handoff": self._handoff,
            }

    def close(self, timeout: float = 2.0) -> None:
        """Revoke publication, retire serving state, and bounded-join the worker."""
        close_slot: _Slot | None = None
        with self._condition:
            if not self._closed:
                self._closed = True
                self._epoch += 1
                if self._pending is not None:
                    self._outcomes[self._pending.epoch] = False
                self._pending = None
                self._handoff = False
                self._state = RuntimeState.CLOSED
                self._error_code = "runtime_closed"
                slot, self._current = self._current, None
                if slot is not None:
                    slot.retired = True
                    if slot.readers == 0:
                        close_slot = slot
                self._condition.notify_all()
            loader = self._loader
        if close_slot is not None:
            self._safe_close(close_slot.runtime)
        if loader is not None and loader is not threading.current_thread():
            loader.join(max(timeout, 0.0))

    def _schedule(
        self,
        settings: Settings,
        *,
        fingerprint: str,
        on_ready: Callable[[], bool] | None,
        on_failure: Callable[[str], None] | None,
        allow_published: bool,
    ) -> bool:
        snapshot = copy.deepcopy(settings)
        join_before_start: threading.Thread | None = None
        with self._condition:
            if self._closed:
                if allow_published:
                    raise RuntimeClosed("runtime manager is closed")
                return False
            if allow_published and self._current is not None:
                if self._current.fingerprint == fingerprint:
                    self._epoch += 1
                    if self._pending is not None:
                        self._outcomes[self._pending.epoch] = False
                    self._pending = None
                    self._current.settings = snapshot
                    self._settings = snapshot
                    self._outcomes[self._epoch] = True
                    self._state = RuntimeState.READY
                    self._error_code = None
                    self._condition.notify_all()
                    return False
            if not allow_published and (
                self._state is not RuntimeState.IDLE or self._current is not None
            ):
                return self._current is None

            self._epoch += 1
            if self._pending is not None:
                self._outcomes[self._pending.epoch] = False
            request = _LoadRequest(
                epoch=self._epoch,
                settings=snapshot,
                fingerprint=fingerprint,
                on_ready=on_ready,
                on_failure=on_failure,
            )
            self._pending = request
            self._state = RuntimeState.WARMING
            self._error_code = None
            self._started_at = _utc_now()
            self._ready_at = None
            self._warmup_ms = None
            self._started_monotonic[request.epoch] = time.monotonic()
            loader = self._loader
            if loader is None or not loader.is_alive():
                self._start_loader_locked()
            elif not self._worker_accepting:
                join_before_start = loader
            self._condition.notify_all()

        if join_before_start is not None:
            join_before_start.join()
            with self._condition:
                if (
                    not self._closed
                    and self._pending is not None
                    and self._loader is join_before_start
                    and not join_before_start.is_alive()
                ):
                    self._start_loader_locked()
        return True

    def _start_loader_locked(self) -> None:
        loader = threading.Thread(
            target=self._loader_loop,
            name="retrieval-runtime-loader",
            daemon=True,
        )
        self._loader = loader
        self._worker_accepting = True
        loader.start()

    def _loader_loop(self) -> None:
        try:
            while True:
                with self._condition:
                    request = self._pending
                    if request is None or self._closed:
                        self._worker_accepting = False
                        self._condition.notify_all()
                        return
                    self._pending = None
                    self._active = request
                self._process_request(request)
                with self._condition:
                    if self._active is request:
                        self._active = None
                    self._condition.notify_all()
        finally:
            with self._condition:
                self._worker_accepting = False
                self._condition.notify_all()

    def _process_request(self, request: _LoadRequest) -> None:
        candidate: ProfileRuntime | None = None
        try:
            candidate = self._factory(request.settings)
        except BaseException:
            self._finish_before_handoff(request, "model_load_failed")
            return

        if self._is_stale(request):
            self._safe_close(candidate)
            self._finish_stale(request)
            return
        try:
            self._preflight(candidate)
        except BaseException:
            self._safe_close(candidate)
            self._finish_before_handoff(request, "index_incompatible")
            return
        if self._is_stale(request):
            self._safe_close(candidate)
            self._finish_stale(request)
            return

        previous, handoff_result = self._handoff_owner(request)
        if handoff_result != "ready":
            self._safe_close(candidate)
            if handoff_result == "timeout":
                self._notify_failure(request, "handoff_timeout")
            return

        if self._is_stale(request):
            self._safe_close(candidate)
            if previous is None:
                self._finish_stale(request)
            else:
                self._restore_previous(request, previous, notify=False)
            return

        try:
            self._warm_runtime(candidate, request.settings)
        except BaseException as error:
            code = "owner_busy" if _is_owner_busy(error) else "index_incompatible"
            self._safe_close(candidate)
            if previous is None:
                self._finish_after_handoff_without_previous(request, code)
            else:
                self._restore_previous(request, previous, notify=True)
            return

        accepted = False
        publish = False
        with self._condition:
            if not self._closed and request.epoch == self._epoch:
                try:
                    accepted = request.on_ready is None or bool(request.on_ready())
                except BaseException:
                    accepted = False
                # The callback may synchronously close the manager or install a
                # newer epoch while this re-entrant condition lock is held.  Its
                # return value is therefore necessary but not sufficient for
                # publication; re-check both guards after the callback returns.
                publish = (
                    accepted
                    and not self._closed
                    and request.epoch == self._epoch
                )
            if publish:
                self._current = _Slot(
                    epoch=request.epoch,
                    settings=request.settings,
                    fingerprint=request.fingerprint,
                    runtime=candidate,
                )
                self._settings = request.settings
                self._state = RuntimeState.READY
                self._error_code = None
                self._ready_at = _utc_now()
                self._warmup_ms = self._elapsed_ms(request.epoch)
                self._handoff = False
                self._outcomes[request.epoch] = True
                self._condition.notify_all()
        if publish:
            return

        self._safe_close(candidate)
        if self._closed:
            with self._condition:
                self._handoff = False
                self._outcomes[request.epoch] = False
                self._condition.notify_all()
            return
        if previous is not None:
            self._restore_previous(request, previous, notify=False)
        elif self._is_stale(request):
            self._finish_stale(request)
        else:
            # An accepted epoch with no serving predecessor cannot remain in
            # handoff after its publication callback rejects the candidate.
            self._finish_after_handoff_without_previous(
                request, "rollback_failed"
            )

    def _handoff_owner(self, request: _LoadRequest) -> tuple[_Slot | None, str]:
        with self._condition:
            if self._closed or request.epoch != self._epoch:
                self._outcomes[request.epoch] = False
                self._condition.notify_all()
                return None, "stale"
            previous = self._current
            self._handoff = True
            self._condition.notify_all()
            deadline = time.monotonic() + self._handoff_timeout
            while previous is not None and previous.readers:
                if self._closed or request.epoch != self._epoch:
                    self._handoff = False
                    self._outcomes[request.epoch] = False
                    self._condition.notify_all()
                    return previous, "stale"
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._handoff = False
                    self._state = RuntimeState.READY
                    self._error_code = "handoff_timeout"
                    self._outcomes[request.epoch] = False
                    self._condition.notify_all()
                    return previous, "timeout"
                self._condition.wait(remaining)
            if self._closed or request.epoch != self._epoch:
                self._handoff = False
                self._outcomes[request.epoch] = False
                self._condition.notify_all()
                return previous, "stale"
            if previous is not None:
                previous.retired = True
                self._current = None

        if previous is not None:
            self._safe_close(previous.runtime)
        return previous, "ready"

    def _warm_runtime(self, runtime: ProfileRuntime, settings: Settings) -> None:
        deadline = time.monotonic() + _OWNER_BUSY_TIMEOUT
        for profile in settings.registry.names:
            while True:
                try:
                    with runtime.acquire(profile) as lease:
                        if self._warmup_query is not None:
                            lease.store.query(self._warmup_query, top_k=1)
                    break
                except ProfileUnavailable as error:
                    if not _is_owner_busy(error) or time.monotonic() >= deadline:
                        raise
                    time.sleep(min(_OWNER_BUSY_BACKOFF, max(0.0, deadline - time.monotonic())))

    def _restore_previous(
        self, request: _LoadRequest, previous: _Slot, *, notify: bool
    ) -> None:
        restored: ProfileRuntime | None = None
        try:
            restored = self._factory(previous.settings)
            self._preflight(restored)
            self._warm_runtime(restored, previous.settings)
        except BaseException:
            if restored is not None:
                self._safe_close(restored)
            with self._condition:
                if self._closed:
                    self._state = RuntimeState.CLOSED
                    self._error_code = "runtime_closed"
                else:
                    self._state = RuntimeState.FAILED
                    self._error_code = "rollback_failed"
                self._handoff = False
                self._outcomes[request.epoch] = False
                self._condition.notify_all()
            if notify:
                self._notify_failure(request, "rollback_failed")
            return

        with self._condition:
            if self._closed:
                publish = False
                self._state = RuntimeState.CLOSED
                self._error_code = "runtime_closed"
            else:
                publish = True
                self._current = _Slot(
                    epoch=previous.epoch,
                    settings=previous.settings,
                    fingerprint=previous.fingerprint,
                    runtime=restored,
                )
                self._settings = previous.settings
                self._state = RuntimeState.READY
                self._error_code = "reload_failed_previous_restored"
                self._ready_at = _utc_now()
                self._warmup_ms = self._elapsed_ms(request.epoch)
            self._handoff = False
            self._outcomes[request.epoch] = False
            self._condition.notify_all()
        if not publish:
            self._safe_close(restored)
        elif notify:
            self._notify_failure(request, "reload_failed_previous_restored")

    def _finish_before_handoff(self, request: _LoadRequest, code: str) -> None:
        notify = False
        with self._condition:
            self._outcomes[request.epoch] = False
            if not self._closed and request.epoch == self._epoch:
                self._state = (
                    RuntimeState.READY if self._current is not None else RuntimeState.FAILED
                )
                self._error_code = code
                notify = True
            self._condition.notify_all()
        if notify:
            self._notify_failure(request, code)

    def _finish_after_handoff_without_previous(
        self, request: _LoadRequest, code: str
    ) -> None:
        notify = False
        with self._condition:
            self._handoff = False
            self._outcomes[request.epoch] = False
            if not self._closed and request.epoch == self._epoch:
                self._state = RuntimeState.FAILED
                self._error_code = code
                notify = True
            self._condition.notify_all()
        if notify:
            self._notify_failure(request, code)

    def _finish_stale(self, request: _LoadRequest) -> None:
        with self._condition:
            self._outcomes[request.epoch] = False
            if self._handoff and request.epoch != self._epoch:
                self._handoff = False
            self._condition.notify_all()

    def _notify_failure(self, request: _LoadRequest, code: str) -> None:
        if request.on_failure is None:
            return
        try:
            request.on_failure(code if code in _SAFE_ERROR_CODES else "model_load_failed")
        except BaseException:
            pass

    def _is_stale(self, request: _LoadRequest) -> bool:
        with self._condition:
            return self._closed or request.epoch != self._epoch

    def _elapsed_ms(self, epoch: int) -> int:
        started = self._started_monotonic.get(epoch, time.monotonic())
        return max(0, round((time.monotonic() - started) * 1000))

    def _begin_read(self, profile: ProfileName) -> tuple[_Slot, ProfileReadLease]:
        with self._condition:
            while True:
                if self._closed:
                    raise RuntimeClosed("runtime manager is closed")
                if self._handoff or self._current is None:
                    if self._state is RuntimeState.FAILED:
                        raise ProfileUnavailable("retrieval runtime unavailable")
                    self._condition.wait()
                    continue
                slot = self._current
                slot.readers += 1
                break
        try:
            inner = slot.runtime.acquire(profile)
            inner.__enter__()
            return slot, inner
        except BaseException:
            self._end_read(slot)
            raise

    def _end_read(self, slot: _Slot) -> None:
        close = False
        with self._condition:
            if slot.readers <= 0:
                raise RuntimeError("runtime manager reader count underflow")
            slot.readers -= 1
            close = slot.retired and slot.readers == 0
            self._condition.notify_all()
        if close:
            slot.runtime.close()

    @staticmethod
    def _safe_close(runtime: ProfileRuntime) -> None:
        try:
            runtime.close()
        except BaseException:
            pass


def _is_owner_busy(error: BaseException) -> bool:
    current: BaseException | None = error
    while current is not None:
        if isinstance(current, ProfileUnavailable) and current.args == (
            "generation owner is busy",
        ):
            return True
        current = current.__cause__
    return False


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
