"""Single-worker runtime ownership and reader draining for profile generations."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Protocol

import portalocker

from personal_rag.embedding import EmbeddingBackend
from personal_rag.generation import GenerationValidatorProtocol
from personal_rag.generation_validator import ReadyGenerationValidator
from personal_rag.profile_manifest import (
    CurrentPointer,
    CurrentValidationError,
    IndexSignatureInput,
    index_signature,
    policy_digest,
    read_current,
)
from personal_rag.profile_types import ProfileName
from personal_rag.profiles import IndexProfile, ProfileRegistry
from personal_rag.vector_store import VectorStore


class ProfileUnavailable(RuntimeError):
    """The selected profile has no currently valid, exclusively owned generation."""


class RuntimeClosed(RuntimeError):
    """The single-worker runtime is no longer accepting readers."""


class RuntimeStore(Protocol):
    def query(self, text: str, top_k: int = 5, **kwargs: object) -> list[object]: ...

    def close(self) -> None: ...


ValidatorFactory = Callable[
    [IndexProfile, IndexSignatureInput], GenerationValidatorProtocol
]
StoreFactory = Callable[[IndexProfile, Path, EmbeddingBackend], RuntimeStore]


class _OwnerLease:
    """A process-lifetime portalocker lease without a thread-local lock rank."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock: portalocker.Lock | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = portalocker.LockFlags.EXCLUSIVE | portalocker.LockFlags.NON_BLOCKING
        lock = portalocker.Lock(
            self.path,
            mode="a+b",
            timeout=0,
            fail_when_locked=True,
            flags=flags,
        )
        try:
            lock.acquire()
        except portalocker.exceptions.LockException as error:
            raise ProfileUnavailable("generation owner is busy") from error
        self._lock = lock

    def release(self) -> None:
        lock, self._lock = self._lock, None
        if lock is not None:
            lock.release()


@dataclass(slots=True)
class _OpenedGeneration:
    pointer: CurrentPointer
    store: RuntimeStore
    owner: _OwnerLease
    readers: int = 0
    retired: bool = False
    closed: bool = False
    close_lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass(slots=True)
class _ProfileState:
    lock: threading.RLock = field(default_factory=threading.RLock)
    reload_lock: threading.Lock = field(default_factory=threading.Lock)
    current: _OpenedGeneration | None = None


class ProfileReadLease:
    """One in-process reader reference to an immutable generation."""

    def __init__(self, runtime: ProfileRuntime, profile: ProfileName) -> None:
        self._runtime = runtime
        self._profile = profile
        self._slot: _OpenedGeneration | None = None

    @property
    def store(self) -> RuntimeStore:
        if self._slot is None:
            raise RuntimeError("profile read lease is not active")
        return self._slot.store

    @property
    def generation(self) -> str:
        if self._slot is None:
            raise RuntimeError("profile read lease is not active")
        return self._slot.pointer.generation

    def __enter__(self) -> ProfileReadLease:
        if self._slot is not None:
            raise RuntimeError("profile read lease cannot be entered twice")
        self._slot = self._runtime._begin_read(self._profile)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        slot, self._slot = self._slot, None
        if slot is not None:
            self._runtime._end_read(self._profile, slot)


class ProfileRuntime:
    """Own READY stores in one process and atomically swap per-profile readers."""

    _MAX_CURRENT_RETRIES = 4

    def __init__(
        self,
        registry: ProfileRegistry,
        *,
        embedding_backends: Mapping[ProfileName, EmbeddingBackend],
        signature_inputs: Mapping[ProfileName, IndexSignatureInput],
        validator_factory: ValidatorFactory | None = None,
        store_factory: StoreFactory | None = None,
        worker_count: int = 1,
        hybrid_search: bool = False,
    ) -> None:
        if type(worker_count) is not int or worker_count != 1:
            raise ValueError("embedded profile runtime requires exactly one worker")
        if set(embedding_backends) != set(registry.names):
            raise ValueError("embedding backends must cover the closed profile set")
        if set(signature_inputs) != set(registry.names):
            raise ValueError("signature inputs must cover the closed profile set")
        for name in registry.names:
            profile = registry.get(name)
            signature = signature_inputs[name]
            backend = embedding_backends[name]
            if (
                signature.profile is not name
                or signature.collection != profile.collection
                or signature.dimension != backend.dimension
                or signature.source_policy_digest
                != policy_digest(profile.source_policy.spec)
            ):
                raise ValueError("runtime signature does not match profile/backend/policy")

        self.registry = registry
        self._backends = dict(embedding_backends)
        self._signatures = dict(signature_inputs)
        self._validator_factory = validator_factory or ReadyGenerationValidator
        self._hybrid_search = bool(hybrid_search)
        self._store_factory = store_factory or self._open_vector_store
        self._states = {name: _ProfileState() for name in registry.names}
        self._closed = False
        self._lifecycle_lock = threading.Lock()

    def acquire(self, profile: ProfileName | str) -> ProfileReadLease:
        name = ProfileName(profile)
        self.reload_if_changed(name)
        return ProfileReadLease(self, name)

    def generation(self, profile: ProfileName | str) -> str | None:
        state = self._states[ProfileName(profile)]
        with state.lock:
            return state.current.pointer.generation if state.current is not None else None

    def signature_input(self, profile: ProfileName | str) -> IndexSignatureInput:
        """Return the immutable signature input without opening profile storage."""
        return self._signatures[ProfileName(profile)]

    def reload_if_changed(self, profile: ProfileName | str) -> bool:
        name = ProfileName(profile)
        state = self._states[name]
        with state.reload_lock:
            self._require_open()
            try:
                desired = read_current(self.registry.get(name).root)
            except CurrentValidationError as error:
                self._retire_current(state)
                raise ProfileUnavailable("profile CURRENT is unavailable or invalid") from error
            if desired.profile is not name:
                self._retire_current(state)
                raise ProfileUnavailable("profile CURRENT selects another profile")
            expected_signature = index_signature(self._signatures[name])
            if desired.index_signature != expected_signature:
                self._retire_current(state)
                raise ProfileUnavailable("profile CURRENT is runtime-incompatible")
            with state.lock:
                if (
                    state.current is not None
                    and not state.current.retired
                ):
                    if state.current.pointer == desired:
                        return False
                    if (
                        state.current.pointer.generation == desired.generation
                        and state.current.pointer.manifest_sha256
                        == desired.manifest_sha256
                        and state.current.pointer.index_signature
                        == desired.index_signature
                    ):
                        state.current.pointer = desired
                        return False

            for _attempt in range(self._MAX_CURRENT_RETRIES):
                try:
                    opened = self._open_generation(name, desired)
                except ProfileUnavailable:
                    self._retire_current(state)
                    raise
                try:
                    observed = read_current(self.registry.get(name).root)
                except CurrentValidationError as error:
                    self._close_slot(opened)
                    self._retire_current(state)
                    raise ProfileUnavailable("profile CURRENT changed to invalid") from error
                if observed != desired:
                    self._close_slot(opened)
                    desired = observed
                    if (
                        desired.profile is not name
                        or desired.index_signature != expected_signature
                    ):
                        self._retire_current(state)
                        raise ProfileUnavailable("profile CURRENT changed incompatibly")
                    continue

                old: _OpenedGeneration | None
                with state.lock:
                    old = state.current
                    state.current = opened
                    if old is not None:
                        old.retired = True
                if old is not None and old.readers == 0:
                    self._close_slot(old)
                return True

            self._retire_current(state)
            raise ProfileUnavailable("profile CURRENT did not stabilize")

    def close(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
        for state in self._states.values():
            # A reload may already have passed ``_require_open``. Serializing with
            # that profile's reload lock ensures it cannot publish a store after
            # shutdown has retired the current generation.
            with state.reload_lock:
                self._retire_current(state)

    def _open_generation(
        self, name: ProfileName, pointer: CurrentPointer
    ) -> _OpenedGeneration:
        profile = self.registry.get(name)
        candidate = pointer.generation_path(profile.root)
        owner = _OwnerLease(
            self.registry.locks(name).generation_owner_path(pointer.generation)
        )
        owner.acquire()
        store: RuntimeStore | None = None
        try:
            validator = self._validator_factory(profile, self._signatures[name])
            summary = validator.validate(profile, candidate)
            if (
                not summary.success
                or summary.profile is not name
                or summary.generation != pointer.generation
            ):
                raise ProfileUnavailable("READY validation failed")
            store = self._store_factory(profile, candidate, self._backends[name])
            return _OpenedGeneration(pointer=pointer, store=store, owner=owner)
        except Exception as error:
            try:
                if store is not None:
                    store.close()
            finally:
                owner.release()
            if isinstance(error, ProfileUnavailable):
                raise
            raise ProfileUnavailable("generation could not be opened safely") from error

    def _begin_read(self, name: ProfileName) -> _OpenedGeneration:
        self._require_open()
        state = self._states[name]
        with state.lock:
            slot = state.current
            if slot is None or slot.retired:
                raise ProfileUnavailable("profile has no READY generation")
            slot.readers += 1
            return slot

    def _end_read(self, name: ProfileName, slot: _OpenedGeneration) -> None:
        state = self._states[name]
        close = False
        with state.lock:
            if slot.readers <= 0:
                raise RuntimeError("profile reader count underflow")
            slot.readers -= 1
            close = slot.retired and slot.readers == 0
        if close:
            self._close_slot(slot)

    def _retire_current(self, state: _ProfileState) -> None:
        with state.lock:
            slot, state.current = state.current, None
            if slot is not None:
                slot.retired = True
                close = slot.readers == 0
            else:
                close = False
        if slot is not None and close:
            self._close_slot(slot)

    @staticmethod
    def _close_slot(slot: _OpenedGeneration) -> None:
        with slot.close_lock:
            if slot.closed:
                return
            slot.closed = True
            try:
                slot.store.close()
            except Exception:
                # Shutdown and retirement are best-effort across every profile.
                # The owner lease must never remain held because one backend's
                # close hook failed.
                pass
            finally:
                slot.owner.release()

    def _require_open(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeClosed("profile runtime is closed")

    def _open_vector_store(
        self,
        profile: IndexProfile,
        candidate: Path,
        backend: EmbeddingBackend,
    ) -> VectorStore:
        return VectorStore(
            backend,
            path=candidate / "qdrant",
            collection_name=profile.collection,
            profile=profile.name,
            hybrid_search=self._hybrid_search,
        )
