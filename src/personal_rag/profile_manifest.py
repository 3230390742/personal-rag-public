"""Hash-bound manifest and CURRENT contracts for immutable profile generations."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Final, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_serializer,
    field_validator,
    model_validator,
)

from personal_rag.profile_types import ProfileName
from personal_rag.strict_json import strict_json_loads

POINT_NAMESPACE: Final = UUID("4392f20c-f20f-5e0a-9923-b4cad32ef8c8")
GENERATION_RE: Final = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_GENERATION_FORMAT = "%Y%m%dT%H%M%SZ"

Sha256 = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
GenerationName = Annotated[StrictStr, Field(pattern=r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")]
NonNegativeInt = Annotated[StrictInt, Field(ge=0)]


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class IndexSignatureInput(_ClosedModel):
    profile: ProfileName
    collection: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    embedding_model: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    embedding_revision: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    dimension: Annotated[StrictInt, Field(gt=0)]
    chunk_size: Annotated[StrictInt, Field(gt=0)]
    chunk_overlap: NonNegativeInt
    parser_version: Annotated[StrictInt, Field(gt=0)]
    payload_schema_version: Annotated[StrictInt, Field(gt=0)]
    source_policy_digest: Sha256

    @model_validator(mode="after")
    def _overlap_is_smaller_than_chunk(self) -> IndexSignatureInput:
        if self.chunk_overlap >= self.chunk_size:
            raise ValueError("chunk overlap must be smaller than chunk size")
        return self


class ReceiptProof(_ClosedModel):
    receipt_sha256: Sha256
    audit_id: Sha256
    run_mode: Literal["full"] = "full"
    input_files: NonNegativeInt
    processed_files: NonNegativeInt
    input_inventory_sha256: Sha256
    coverage_sha256: Sha256
    published_tree_sha256: Sha256
    pipeline_digest: Sha256
    model_digest: Sha256
    document_bindings_sha256: Sha256

    @model_validator(mode="after")
    def _complete_coverage(self) -> ReceiptProof:
        if self.processed_files != self.input_files:
            raise ValueError("receipt proof must cover the complete input inventory")
        if self.coverage_sha256 != self.input_inventory_sha256:
            raise ValueError("receipt proof coverage digest must match inventory digest")
        return self


class ManifestDocument(_ClosedModel):
    source_root_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    relative_path: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    content_sha256: Sha256
    provenance_source_sha256: Sha256 | None = None
    size: NonNegativeInt
    mtime_ns: NonNegativeInt
    chunk_count: NonNegativeInt
    status: Literal["indexed"] = "indexed"
    warning_code: Annotated[StrictStr, Field(max_length=128)] = ""
    admission_evidence: dict[str, Any]
    admission_evidence_sha256: Sha256

    @field_validator("relative_path")
    @classmethod
    def _plain_relative_path(cls, value: str) -> str:
        normalized = value.replace("\\", "/")
        parts = normalized.split("/")
        path = PurePosixPath(normalized)
        if (
            not normalized
            or path.is_absolute()
            or any(part in {"", ".", ".."} for part in parts)
            or ":" in parts[0]
            or "\x00" in normalized
        ):
            raise ValueError("manifest path must be plain and relative")
        return path.as_posix()

    @field_validator("admission_evidence")
    @classmethod
    def _evidence_is_json_object(cls, value: dict[str, Any]) -> dict[str, Any]:
        if type(value) is not dict or not all(type(key) is str for key in value):
            raise ValueError("admission evidence must be a JSON object")
        canonical_json_bytes(value)
        return value

    @model_validator(mode="after")
    def _evidence_digest_matches(self) -> ManifestDocument:
        if canonical_json_sha256(self.admission_evidence) != self.admission_evidence_sha256:
            raise ValueError("admission evidence digest mismatch")
        return self


class ManifestSummary(_ClosedModel):
    documents: NonNegativeInt
    chunks: NonNegativeInt
    denied: NonNegativeInt


class ManifestV2(_ClosedModel):
    version: Literal[2] = 2
    profile: ProfileName
    generation: GenerationName
    state: Literal["ready"] = "ready"
    collection: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    index_signature: Sha256
    source_policy_digest: Sha256
    receipt_proof: ReceiptProof | None
    documents: dict[Sha256, ManifestDocument]
    summary: ManifestSummary

    @classmethod
    def ai_synthetic(cls, **overrides: Any) -> ManifestV2:
        """Construct a content-free AI manifest fixture without weakening schema checks."""

        values: dict[str, Any] = {
            "profile": ProfileName.AI_RESEARCH,
            "generation": "20260701T120000Z-0123456789ab",
            "collection": "ai_research_v1",
            "index_signature": "0" * 64,
            "source_policy_digest": "0" * 64,
            "receipt_proof": None,
            "documents": {},
            "summary": ManifestSummary(documents=0, chunks=0, denied=0),
        }
        values.update(overrides)
        return cls(**values)

    @classmethod
    def personal_synthetic(
        cls, *, receipt_proof: ReceiptProof | None, **overrides: Any
    ) -> ManifestV2:
        """Construct a content-free personal fixture while retaining proof closure."""

        values: dict[str, Any] = {
            "profile": ProfileName.PERSONAL_MEMORY,
            "generation": "20260701T120000Z-0123456789ab",
            "collection": "personal_memory_v1",
            "index_signature": "0" * 64,
            "source_policy_digest": "0" * 64,
            "receipt_proof": receipt_proof,
            "documents": {},
            "summary": ManifestSummary(documents=0, chunks=0, denied=0),
        }
        values.update(overrides)
        return cls(**values)

    @model_validator(mode="after")
    def _closed_profile_and_totals(self) -> ManifestV2:
        if self.profile is ProfileName.AI_RESEARCH and self.receipt_proof is not None:
            raise ValueError("AI manifest receipt proof must be null")
        if self.profile is ProfileName.PERSONAL_MEMORY and self.receipt_proof is None:
            raise ValueError("personal manifest requires receipt proof")
        if self.summary.documents != len(self.documents):
            raise ValueError("manifest document count mismatch")
        if self.summary.chunks != sum(item.chunk_count for item in self.documents.values()):
            raise ValueError("manifest chunk count mismatch")
        for document_id_hash, document in self.documents.items():
            if document_id_hash != _document_id_for_entry(document):
                raise ValueError("manifest document key does not match path identity")
        return self


class CurrentPointer(_ClosedModel):
    version: Literal[1] = 1
    profile: ProfileName
    generation: GenerationName
    manifest_sha256: Sha256
    index_signature: Sha256
    activated_at: datetime

    @field_validator("activated_at")
    @classmethod
    def _aware_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("activation timestamp must be timezone aware")
        return value.astimezone(UTC)

    @field_serializer("activated_at")
    def _serialize_timestamp(self, value: datetime) -> str:
        return _utc_iso(value)

    def generation_path(self, root: Path) -> Path:
        return Path(root) / "generations" / self.generation

    def manifest_path(self, root: Path) -> Path:
        return self.generation_path(root) / "manifest.json"


class CurrentValidationError(ValueError):
    """CURRENT is malformed, unsafe or no longer hash-bound to its manifest."""


def _json_value(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if is_dataclass(value) and not isinstance(value, type):
        return _json_value(asdict(value))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        if not all(type(key) is str for key in value):
            raise TypeError("canonical JSON object keys must be strings")
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    if value is None or type(value) in {str, int, bool, float}:
        if type(value) is float and not (float("-inf") < value < float("inf")):
            raise ValueError("canonical JSON forbids non-finite numbers")
        return value
    raise TypeError(f"value is not canonical JSON compatible: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        _json_value(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def policy_digest(spec: Any) -> str:
    return canonical_json_sha256(spec)


def index_signature(spec: IndexSignatureInput | Mapping[str, object]) -> str:
    validated = (
        spec if isinstance(spec, IndexSignatureInput) else IndexSignatureInput.model_validate(spec)
    )
    return canonical_json_sha256(validated)


def generation_content_digest(
    *,
    profile: ProfileName,
    index_signature: str,
    source_policy_digest: str,
    documents: list[ManifestDocument] | tuple[ManifestDocument, ...],
) -> str:
    _require_sha256(index_signature, "index signature")
    _require_sha256(source_policy_digest, "source policy digest")
    ordered = sorted(
        (
            {
                "document_id_hash": _document_id_for_entry(document),
                "content_sha256": document.content_sha256,
                "chunk_count": document.chunk_count,
            }
            for document in documents
        ),
        key=lambda item: (
            item["document_id_hash"],
            item["content_sha256"],
            item["chunk_count"],
        ),
    )
    return canonical_json_sha256(
        {
            "profile": ProfileName(profile).value,
            "index_signature": index_signature,
            "source_policy_digest": source_policy_digest,
            "documents": ordered,
        }
    )


def generation_id(timestamp: datetime, content_digest: str) -> str:
    _require_sha256(content_digest, "generation content digest")
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("generation timestamp must be timezone aware")
    return f"{timestamp.astimezone(UTC).strftime(_GENERATION_FORMAT)}-{content_digest[:12]}"


def manifest_bytes(manifest: ManifestV2) -> bytes:
    return canonical_json_bytes(manifest) + b"\n"


def manifest_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_manifest(path: str | Path) -> ManifestV2:
    source = Path(path)
    try:
        raw = source.read_bytes()
        text = raw.decode("utf-8")
        strict_json_loads(text)
        return ManifestV2.model_validate_json(text)
    except (OSError, UnicodeError, ValueError) as error:
        raise CurrentValidationError("manifest is invalid") from error


def read_generation_manifest(root: str | Path, generation: str) -> tuple[Path, ManifestV2]:
    """Open only a regex-valid direct ordinary child of ``generations``."""

    profile_root = Path(root)
    if type(generation) is not str or not GENERATION_RE.fullmatch(generation):
        raise CurrentValidationError("invalid generation name")
    generations = profile_root / "generations"
    candidate = generations / generation
    if candidate.parent != generations or not _ordinary_directory(candidate):
        raise CurrentValidationError("generation is not a direct ordinary child")
    manifest_path = candidate / "manifest.json"
    if manifest_path.parent != candidate or not _ordinary_file(manifest_path):
        raise CurrentValidationError("manifest is not an ordinary child")
    manifest = read_manifest(manifest_path)
    if manifest.generation != generation:
        raise CurrentValidationError("manifest generation does not match directory")
    return candidate, manifest


def write_manifest(path: str | Path, manifest: ManifestV2) -> bytes:
    raw = manifest_bytes(manifest)
    _atomic_write(Path(path), raw)
    return raw


def write_current(root: str | Path, pointer: CurrentPointer) -> None:
    destination = Path(root) / "CURRENT.json"
    _atomic_write(destination, canonical_json_bytes(pointer) + b"\n")


def read_current(root: str | Path) -> CurrentPointer:
    profile_root = Path(root)
    current = profile_root / "CURRENT.json"
    try:
        if _is_reparse(current) or not _ordinary_file(current):
            raise CurrentValidationError("CURRENT is not an ordinary file")
        current_text = current.read_text(encoding="utf-8")
        strict_json_loads(current_text)
        pointer = CurrentPointer.model_validate_json(current_text)
        generation_root = profile_root / "generations"
        generation = generation_root / pointer.generation
        if generation.parent != generation_root or _is_reparse(generation):
            raise CurrentValidationError("generation is not a direct ordinary child")
        if not _ordinary_directory(generation):
            raise CurrentValidationError("generation is not a direct ordinary child")
        manifest_path = generation / "manifest.json"
        if manifest_path.parent != generation or _is_reparse(manifest_path):
            raise CurrentValidationError("manifest is not an ordinary child")
        if not _ordinary_file(manifest_path):
            raise CurrentValidationError("manifest is not an ordinary child")
        raw = manifest_path.read_bytes()
        if manifest_sha256(raw) != pointer.manifest_sha256:
            raise CurrentValidationError("manifest hash mismatch")
        manifest_text = raw.decode("utf-8")
        strict_json_loads(manifest_text)
        manifest = ManifestV2.model_validate_json(manifest_text)
        if (
            manifest.profile is not pointer.profile
            or manifest.generation != pointer.generation
            or manifest.index_signature != pointer.index_signature
        ):
            raise CurrentValidationError("CURRENT does not match manifest identity")
        return pointer
    except CurrentValidationError:
        raise
    except (OSError, UnicodeError, ValueError) as error:
        raise CurrentValidationError("CURRENT is invalid") from error


def _document_id_for_entry(document: ManifestDocument) -> str:
    from personal_rag.profile_types import make_path_identity

    return make_path_identity(document.source_root_id, document.relative_path).document_id_hash


def _require_sha256(value: str, label: str) -> None:
    if type(value) is not str or not _HEX64_RE.fullmatch(value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _atomic_write(destination: Path, raw: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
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
        # handles in this environment. File contents are fsynced before the
        # atomic replace; directory metadata fsync is only available on POSIX.
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _ordinary_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode) and not _is_reparse(path)
    except OSError:
        return False


def _ordinary_directory(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.lstat().st_mode) and not _is_reparse(path)
    except OSError:
        return False


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return path.is_symlink()


def _utc_iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
