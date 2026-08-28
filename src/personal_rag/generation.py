"""Immutable profile generation lifecycle with injected candidate validation."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Protocol
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator

from personal_rag.profile_locks import ProfileLocks
from personal_rag.profile_manifest import (
    CurrentPointer,
    IndexSignatureInput,
    ManifestDocument,
    ManifestSummary,
    ManifestV2,
    ReceiptProof,
    canonical_json_bytes,
    generation_content_digest,
    generation_id,
    index_signature,
    manifest_sha256,
    policy_digest,
    read_current,
    read_generation_manifest,
    write_current,
    write_manifest,
)
from personal_rag.profile_manifest import (
    read_manifest as _read_manifest,
)
from personal_rag.profile_types import ProfileName, make_path_identity
from personal_rag.profiles import IndexProfile
from personal_rag.strict_json import strict_json_loads

_HEX32 = r"^[0-9a-f]{32}$"
_HEX64 = r"^[0-9a-f]{64}$"
_GENERATION = r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$"
_DEFAULT_EMBEDDING_MODEL: Final = "synthetic/test"


def read_manifest(path: str | Path) -> ManifestV2:
    """Read a generation manifest through the lifecycle module boundary."""

    return _read_manifest(path)


class ValidationErrorCode(StrEnum):
    MANIFEST_INVALID = "manifest_invalid"
    PROFILE_MISMATCH = "profile_mismatch"
    INDEX_SIGNATURE_MISMATCH = "index_signature_mismatch"
    COLLECTION_INVALID = "collection_invalid"
    POINT_COUNT_MISMATCH = "point_count_mismatch"
    FOREIGN_POINTS = "foreign_points"
    PAYLOAD_INVALID = "payload_invalid"
    SOURCE_POLICY_INVALID = "source_policy_invalid"
    RECEIPT_PROOF_INVALID = "receipt_proof_invalid"
    BUILD_FAILED = "build_failed"
    CURRENT_REPLACE_FAILED = "current_replace_failed"


class OperationState(StrEnum):
    EMPTY = "empty"
    BUILDING = "building"
    VALIDATING = "validating"
    READY = "ready"
    FAILED = "failed"


class BuildAction(StrEnum):
    BUILD_READY = "build_ready"
    BUILD_FAILED = "build_failed"
    ROLLBACK = "rollback"
    ROLLBACK_FAILED = "rollback_failed"


@dataclass(frozen=True, slots=True)
class ValidationSummary:
    profile: ProfileName
    generation: str
    documents: int
    chunks: int
    foreign_points: int
    error_codes: tuple[ValidationErrorCode, ...]

    def __post_init__(self) -> None:
        if type(self.profile) is not ProfileName:
            raise ValueError("validation profile must be closed")
        from personal_rag.profile_manifest import GENERATION_RE

        if type(self.generation) is not str or not GENERATION_RE.fullmatch(self.generation):
            raise ValueError("invalid validation generation")
        if any(
            type(value) is not int or value < 0
            for value in (
                self.documents,
                self.chunks,
                self.foreign_points,
            )
        ):
            raise ValueError("validation counts must be non-negative exact integers")
        if any(type(code) is not ValidationErrorCode for code in self.error_codes):
            raise ValueError("validation error codes must be closed enums")
        if len(set(self.error_codes)) != len(self.error_codes):
            raise ValueError("validation error codes must be unique")
        if self.foreign_points == 0 and not self.error_codes:
            return
        if self.foreign_points > 0 and ValidationErrorCode.FOREIGN_POINTS not in self.error_codes:
            raise ValueError("foreign points require an error code")
        if self.foreign_points == 0 and not self.error_codes:
            raise ValueError("invalid validation summary")

    @property
    def success(self) -> bool:
        return self.foreign_points == 0 and not self.error_codes


class GenerationValidatorProtocol(Protocol):
    def validate(self, profile: IndexProfile, candidate: Path) -> ValidationSummary: ...


class GenerationInvalid(ValueError):
    def __init__(self, error_codes: tuple[ValidationErrorCode, ...]) -> None:
        codes = tuple(error_codes)
        if not codes or any(type(code) is not ValidationErrorCode for code in codes):
            raise ValueError("GenerationInvalid requires closed validation codes")
        self.error_codes = codes
        super().__init__(",".join(code.value for code in codes))


class IncompatibleGeneration(ValueError):
    """The requested rollback generation cannot serve the runtime signature."""


class AggregateCounts(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    documents: Annotated[StrictInt, Field(ge=0)]
    chunks: Annotated[StrictInt, Field(ge=0)]
    denied: Annotated[StrictInt, Field(ge=0)]
    foreign_points: Annotated[StrictInt, Field(ge=0)]


class OperationAuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    schema_version: int = Field(default=1, frozen=True)
    operation_id: Annotated[StrictStr, Field(pattern=_HEX32)]
    profile: ProfileName
    action: BuildAction
    timestamp: datetime
    policy_digest: Annotated[StrictStr, Field(pattern=_HEX64)]
    before_generation: Annotated[StrictStr, Field(pattern=_GENERATION)] | None
    after_generation: Annotated[StrictStr, Field(pattern=_GENERATION)] | None
    counts: AggregateCounts
    document_id_hashes: tuple[Annotated[StrictStr, Field(pattern=_HEX64)], ...]
    error_codes: tuple[ValidationErrorCode, ...]

    @field_validator("schema_version")
    @classmethod
    def _exact_version(cls, value: int) -> int:
        if type(value) is not int or value != 1:
            raise ValueError("operation audit schema version must be 1")
        return value

    @field_validator("timestamp")
    @classmethod
    def _aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("audit timestamp must be timezone aware")
        return value.astimezone(UTC)

    @field_validator("document_id_hashes")
    @classmethod
    def _sorted_unique_hashes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if value != tuple(sorted(set(value))):
            raise ValueError("document hashes must be sorted and unique")
        return value

    @field_validator("error_codes")
    @classmethod
    def _unique_codes(
        cls, value: tuple[ValidationErrorCode, ...]
    ) -> tuple[ValidationErrorCode, ...]:
        if len(set(value)) != len(value):
            raise ValueError("error codes must be unique")
        return value


class BuildReport(OperationAuditEvent):
    """Generation-local, content-free terminal report."""


@dataclass(frozen=True, slots=True)
class GenerationResult:
    operation_id: str
    generation: str
    path: Path
    candidate_path: Path
    index_signature: str
    validation: ValidationSummary


@dataclass(frozen=True, slots=True)
class PreparedProfileBuild:
    """Profile material prepared while the manager owns the build lock."""

    documents: tuple[ManifestDocument, ...]
    populate_qdrant: Callable[[Path], None]
    denied: int = 0
    receipt_proof: ReceiptProof | None = None

    def __post_init__(self) -> None:
        if type(self.documents) is not tuple:
            raise ValueError("prepared documents must be a tuple")
        if type(self.denied) is not int or self.denied < 0:
            raise ValueError("denied count must be a non-negative exact integer")


class GenerationManager:
    """Build, validate and atomically activate one profile generation at a time."""

    def __init__(
        self,
        profile: IndexProfile,
        *,
        validator: GenerationValidatorProtocol,
        event_sink: Callable[[str], None] | None = None,
        clock: Callable[[], datetime] | None = None,
        signature_input: IndexSignatureInput | None = None,
    ) -> None:
        self.profile = profile
        self.validator = validator
        self._event_sink = event_sink or (lambda _event: None)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._policy_digest = policy_digest(profile.source_policy.spec)
        self._signature_input = signature_input or IndexSignatureInput(
            profile=profile.name,
            collection=profile.collection,
            embedding_model=_DEFAULT_EMBEDDING_MODEL,
            embedding_revision="synthetic-v1",
            dimension=64,
            chunk_size=1200,
            chunk_overlap=150,
            parser_version=2,
            payload_schema_version=1,
            source_policy_digest=self._policy_digest,
        )
        if (
            self._signature_input.profile is not profile.name
            or self._signature_input.collection != profile.collection
            or self._signature_input.source_policy_digest != self._policy_digest
        ):
            raise ValueError("index signature input does not match profile contract")
        self._index_signature = index_signature(self._signature_input)
        self.operation_states: list[OperationState] = []
        self.operation_state = self.serving_state

    @property
    def current_path(self) -> Path:
        return self.profile.root / "CURRENT.json"

    @property
    def serving_state(self) -> OperationState:
        try:
            read_current(self.profile.root)
        except (OSError, ValueError):
            return OperationState.EMPTY
        return OperationState.READY

    def activate_synthetic(
        self,
        documents: list[ManifestDocument] | tuple[ManifestDocument, ...],
        *,
        denied: int = 0,
        receipt_proof: ReceiptProof | None = None,
    ) -> GenerationResult:
        return self.activate_profile(
            documents,
            populate_qdrant=lambda path: path.mkdir(),
            denied=denied,
            receipt_proof=receipt_proof,
        )

    def activate_profile(
        self,
        documents: list[ManifestDocument] | tuple[ManifestDocument, ...],
        *,
        populate_qdrant: Callable[[Path], None],
        denied: int = 0,
        receipt_proof: ReceiptProof | None = None,
    ) -> GenerationResult:
        """Populate, validate and atomically activate a profile generation."""

        return self.activate_prepared(
            lambda: PreparedProfileBuild(
                documents=tuple(documents),
                populate_qdrant=populate_qdrant,
                denied=denied,
                receipt_proof=receipt_proof,
            )
        )

    def activate_prepared(
        self, prepare: Callable[[], PreparedProfileBuild]
    ) -> GenerationResult:
        """Prepare, populate, validate and activate under one build lock."""

        started = self._require_utc(self._clock())
        operation_id = uuid4().hex
        candidate = self.profile.root / ".building" / operation_id
        before: CurrentPointer | None = None
        manifest: ManifestV2 | None = None
        validation: ValidationSummary | None = None
        destination: Path | None = None
        generation: str | None = None
        phase = "prepare"
        locks = ProfileLocks(self.profile.root)
        try:
            with locks.build():
                before = self._current_or_none()
                self.operation_states = [
                    OperationState.READY if before is not None else OperationState.EMPTY
                ]
                self.operation_state = self.operation_states[-1]
                self._transition(OperationState.BUILDING)
                prepared = prepare()
                docs = prepared.documents
                document_map = {
                    make_path_identity(
                        item.source_root_id, item.relative_path
                    ).document_id_hash: item
                    for item in docs
                }
                if len(document_map) != len(docs):
                    raise ValueError("duplicate document identity")
                digest = generation_content_digest(
                    profile=self.profile.name,
                    index_signature=self._index_signature,
                    source_policy_digest=self._policy_digest,
                    documents=docs,
                )
                generation = generation_id(started, digest)
                destination = self.profile.root / "generations" / generation
                manifest = ManifestV2(
                    profile=self.profile.name,
                    generation=generation,
                    collection=self.profile.collection,
                    index_signature=self._index_signature,
                    source_policy_digest=self._policy_digest,
                    receipt_proof=prepared.receipt_proof,
                    documents=document_map,
                    summary=ManifestSummary(
                        documents=len(docs),
                        chunks=sum(item.chunk_count for item in docs),
                        denied=prepared.denied,
                    ),
                )
                phase = "build"
                candidate.mkdir(parents=True, exist_ok=False)
                with locks.operation(operation_id):
                    prepared.populate_qdrant(candidate / "qdrant")
                    provisional = self._event(
                        operation_id=operation_id,
                        action=BuildAction.BUILD_READY,
                        timestamp=started,
                        before=before.generation if before else None,
                        after=generation,
                        manifest=manifest,
                        foreign_points=0,
                        error_codes=(),
                    )
                    _write_atomic(candidate / "build-report.json", _json_line(provisional))
                    self._flush_tree(candidate)
                    self._emit("qdrant_closed")
                    write_manifest(candidate / "manifest.json", manifest)
                    self._emit("manifest_written")
                    phase = "validate"
                    self._transition(OperationState.VALIDATING)
                    validation = self.validator.validate(self.profile, candidate)
                    if not validation.success:
                        codes = validation.error_codes or (ValidationErrorCode.FOREIGN_POINTS,)
                        raise GenerationInvalid(codes)
                    if (
                        validation.profile is not self.profile.name
                        or validation.generation != generation
                        or validation.documents != manifest.summary.documents
                        or validation.chunks != manifest.summary.chunks
                    ):
                        raise GenerationInvalid((ValidationErrorCode.MANIFEST_INVALID,))
                    self._emit("validated")
                # Windows cannot rename a directory while its operation-lock file is
                # open. Validation remains protected by that lock; activation begins
                # only after the operation handle has been released.
                phase = "activate"
                with locks.activate():
                    self._assert_current_unchanged(before)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    if destination.exists():
                        raise FileExistsError("generation already exists")
                    os.rename(candidate, destination)
                    _flush_directory(destination.parent)
                    self._emit("generation_renamed")
                    _make_tree_immutable(destination)
                    raw = (destination / "manifest.json").read_bytes()
                    pointer = CurrentPointer(
                        profile=self.profile.name,
                        generation=generation,
                        manifest_sha256=manifest_sha256(raw),
                        index_signature=self._index_signature,
                        activated_at=started,
                    )
                    phase = "current"
                    write_current(self.profile.root, pointer)
                    self._emit("current_replaced")
        except Exception as error:
            self._transition(OperationState.FAILED)
            if isinstance(error, GenerationInvalid):
                codes = error.error_codes
            elif phase in {"activate", "current"}:
                codes = (ValidationErrorCode.CURRENT_REPLACE_FAILED,)
            else:
                codes = (ValidationErrorCode.BUILD_FAILED,)
            failure = self._event_for_manifest(
                operation_id=operation_id,
                action=BuildAction.BUILD_FAILED,
                timestamp=started,
                before=before.generation if before else None,
                after=None,
                manifest=manifest,
                foreign_points=(validation.foreign_points if validation else 0),
                error_codes=codes,
            )
            append_audit_event(self.profile.root / "audit" / "operations.jsonl", failure)
            raise
        self._transition(OperationState.READY)
        assert manifest is not None
        assert validation is not None
        assert destination is not None
        assert generation is not None
        event = self._event(
            operation_id=operation_id,
            action=BuildAction.BUILD_READY,
            timestamp=started,
            before=before.generation if before else None,
            after=generation,
            manifest=manifest,
            foreign_points=validation.foreign_points,
            error_codes=(),
        )
        append_audit_event(self.profile.root / "audit" / "operations.jsonl", event)
        return GenerationResult(
            operation_id=operation_id,
            generation=generation,
            path=destination,
            candidate_path=candidate,
            index_signature=self._index_signature,
            validation=validation,
        )

    def rollback(self, generation: str, *, expected_signature: str) -> CurrentPointer:
        operation_id = uuid4().hex
        timestamp = self._require_utc(self._clock())
        locks = ProfileLocks(self.profile.root)
        before: CurrentPointer | None = None
        manifest: ManifestV2 | None = None
        validation: ValidationSummary | None = None
        try:
            with locks.activate():
                before = read_current(self.profile.root)
                candidate, manifest = read_generation_manifest(self.profile.root, generation)
                validation = self.validator.validate(self.profile, candidate)
                if not validation.success:
                    raise GenerationInvalid(validation.error_codes)
                if (
                    manifest.profile is not self.profile.name
                    or manifest.generation != generation
                    or manifest.index_signature != expected_signature
                    or manifest.index_signature != self._index_signature
                ):
                    raise IncompatibleGeneration("generation index signature is incompatible")
                raw = (candidate / "manifest.json").read_bytes()
                pointer = CurrentPointer(
                    profile=self.profile.name,
                    generation=generation,
                    manifest_sha256=manifest_sha256(raw),
                    index_signature=manifest.index_signature,
                    activated_at=timestamp,
                )
                write_current(self.profile.root, pointer)
        except Exception as error:
            failure = self._event_for_manifest(
                operation_id=operation_id,
                action=BuildAction.ROLLBACK_FAILED,
                timestamp=timestamp,
                before=before.generation if before else None,
                after=None,
                manifest=manifest,
                foreign_points=(validation.foreign_points if validation else 0),
                error_codes=self._rollback_error_codes(error),
            )
            append_audit_event(self.profile.root / "audit" / "operations.jsonl", failure)
            raise
        assert before is not None
        assert manifest is not None
        assert validation is not None
        event = self._event(
            operation_id=operation_id,
            action=BuildAction.ROLLBACK,
            timestamp=timestamp,
            before=before.generation,
            after=generation,
            manifest=manifest,
            foreign_points=validation.foreign_points,
            error_codes=(),
        )
        append_audit_event(self.profile.root / "audit" / "operations.jsonl", event)
        return pointer

    def _transition(self, state: OperationState) -> None:
        self.operation_state = state
        self.operation_states.append(state)

    def _current_or_none(self) -> CurrentPointer | None:
        if not self.current_path.exists():
            return None
        return read_current(self.profile.root)

    def _assert_current_unchanged(self, before: CurrentPointer | None) -> None:
        current = self._current_or_none()
        if current != before:
            raise RuntimeError("CURRENT changed during generation build")

    def _emit(self, event: str) -> None:
        try:
            self._event_sink(event)
        except Exception:
            return

    def _event(
        self,
        *,
        operation_id: str,
        action: BuildAction,
        timestamp: datetime,
        before: str | None,
        after: str | None,
        manifest: ManifestV2,
        foreign_points: int,
        error_codes: tuple[ValidationErrorCode, ...],
    ) -> OperationAuditEvent:
        return self._event_for_manifest(
            operation_id=operation_id,
            action=action,
            timestamp=timestamp,
            before=before,
            after=after,
            manifest=manifest,
            foreign_points=foreign_points,
            error_codes=error_codes,
        )

    def _event_for_manifest(
        self,
        *,
        operation_id: str,
        action: BuildAction,
        timestamp: datetime,
        before: str | None,
        after: str | None,
        manifest: ManifestV2 | None,
        foreign_points: int,
        error_codes: tuple[ValidationErrorCode, ...],
    ) -> OperationAuditEvent:
        counts = (
            AggregateCounts(
                documents=manifest.summary.documents,
                chunks=manifest.summary.chunks,
                denied=manifest.summary.denied,
                foreign_points=foreign_points,
            )
            if manifest is not None
            else AggregateCounts(documents=0, chunks=0, denied=0, foreign_points=foreign_points)
        )
        document_id_hashes = tuple(sorted(manifest.documents)) if manifest is not None else ()
        return OperationAuditEvent(
            operation_id=operation_id,
            profile=self.profile.name,
            action=action,
            timestamp=timestamp,
            policy_digest=self._policy_digest,
            before_generation=before,
            after_generation=after,
            counts=counts,
            document_id_hashes=document_id_hashes,
            error_codes=error_codes,
        )

    @staticmethod
    def _rollback_error_codes(error: Exception) -> tuple[ValidationErrorCode, ...]:
        if isinstance(error, GenerationInvalid):
            return error.error_codes
        if isinstance(error, IncompatibleGeneration):
            return (ValidationErrorCode.INDEX_SIGNATURE_MISMATCH,)
        return (ValidationErrorCode.CURRENT_REPLACE_FAILED,)

    @staticmethod
    def _flush_tree(root: Path) -> None:
        for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
            if path.is_file():
                with path.open("rb+") as handle:
                    os.fsync(handle.fileno())
        _flush_directory(root)

    @staticmethod
    def _require_utc(value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("generation clock must return an aware timestamp")
        return value.astimezone(UTC)


def append_audit_event(path: str | Path, event: OperationAuditEvent) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = _json_line(event)
    with ProfileLocks(destination.parent.parent).audit():
        with destination.open("ab") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())


def read_audit_events(path: str | Path) -> list[OperationAuditEvent]:
    source = Path(path)
    if not source.exists():
        return []
    result: list[OperationAuditEvent] = []
    for line in source.read_text(encoding="utf-8").splitlines():
        strict_json_loads(line)
        result.append(OperationAuditEvent.model_validate_json(line))
    return result


def _json_line(model: BaseModel) -> bytes:
    return canonical_json_bytes(model) + b"\n"


def _write_atomic(destination: Path, raw: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        _flush_directory(destination.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _flush_directory(path: Path) -> None:
    if os.name == "nt":
        # Windows FlushFileBuffers returns ERROR_ACCESS_DENIED for directory
        # handles in this environment. Every file handle is fsynced before
        # rename/replace; directory metadata fsync is only available on POSIX.
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _make_tree_immutable(root: Path) -> None:
    for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        # Embedded Qdrant reopens this existing advisory-lock file in ``r+``
        # even for read-only query service. The indexed payload files remain
        # immutable; only the process-ownership lock retains owner write access.
        if path == root / "qdrant" / ".lock":
            continue
        mode = path.stat().st_mode
        if path.is_dir():
            path.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
        else:
            path.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    mode = root.stat().st_mode
    root.chmod(mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
