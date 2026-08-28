"""Joint manifest/Qdrant validation for immutable READY generations."""

from __future__ import annotations

import os
import stat
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid5

from pydantic import ValidationError
from qdrant_client import QdrantClient, models

from personal_rag.generation import (
    GenerationInvalid,
    ValidationErrorCode,
    ValidationSummary,
)
from personal_rag.profile_manifest import (
    POINT_NAMESPACE,
    IndexSignatureInput,
    ManifestDocument,
    ManifestV2,
    canonical_json_sha256,
    generation_content_digest,
    generation_id,
    index_signature,
    policy_digest,
    read_manifest,
)
from personal_rag.profile_types import ProfileName, make_path_identity
from personal_rag.profiles import IndexProfile
from personal_rag.safety import scan_sensitive
from personal_rag.vector_store import (
    ActivityAdmissionEvidence,
    AiAdmissionEvidence,
    PersonalAdmissionEvidence,
    locator_digest,
)

_PAYLOAD_FIELDS = {
    "profile",
    "document_id_hash",
    "source_root_id",
    "relative_path",
    "content_sha256",
    "provenance_source_sha256",
    "chunk_ordinal",
    "locator",
    "locator_digest",
    "sensitive",
    "admission_evidence_sha256",
    "text",
    "chunk_id",
}


class ReadyGenerationValidator:
    """Validate a candidate using only its immutable manifest and vector store."""

    def __init__(
        self,
        profile: IndexProfile,
        signature_input: IndexSignatureInput,
    ) -> None:
        if signature_input.profile is not profile.name:
            raise ValueError("validator signature profile mismatch")
        if signature_input.collection != profile.collection:
            raise ValueError("validator signature collection mismatch")
        self.profile = profile
        self.signature_input = signature_input

    def validate(
        self,
        profile_or_candidate: IndexProfile | str | Path,
        candidate: str | Path | None = None,
    ) -> ValidationSummary:
        if candidate is None:
            profile = self.profile
            path = Path(profile_or_candidate)
        else:
            if not isinstance(profile_or_candidate, IndexProfile):
                raise TypeError("two-argument validation requires an IndexProfile")
            profile = profile_or_candidate
            path = Path(candidate)
        if profile != self.profile:
            raise GenerationInvalid((ValidationErrorCode.PROFILE_MISMATCH,))

        self._validate_candidate_location(path)
        manifest = self._manifest(path)
        self._validate_manifest_identity(path, manifest)
        self._replay_admission(manifest)
        records = self._records(path, manifest)
        self._validate_records(manifest, records)
        self._validate_receipt_proof(manifest)
        return ValidationSummary(
            profile=manifest.profile,
            generation=manifest.generation,
            documents=manifest.summary.documents,
            chunks=manifest.summary.chunks,
            foreign_points=0,
            error_codes=(),
        )

    def _validate_candidate_location(self, candidate: Path) -> None:
        root = Path(os.path.abspath(self.profile.root))
        path = Path(os.path.abspath(candidate))
        building_parent = root / ".building"
        generation_parent = root / "generations"
        valid_build_name = len(path.name) == 32 and all(
            character in "0123456789abcdef" for character in path.name
        )
        if not (
            (path.parent == building_parent and valid_build_name)
            or path.parent == generation_parent
        ):
            raise GenerationInvalid((ValidationErrorCode.MANIFEST_INVALID,))

    @staticmethod
    def _manifest(candidate: Path) -> ManifestV2:
        try:
            if not _ordinary_directory(candidate):
                raise ValueError("candidate is not an ordinary directory")
            manifest_path = candidate / "manifest.json"
            if manifest_path.parent != candidate or not _ordinary_file(manifest_path):
                raise ValueError("manifest is not an ordinary direct child")
            return read_manifest(manifest_path)
        except (OSError, TypeError, ValueError, ValidationError) as error:
            raise GenerationInvalid((ValidationErrorCode.MANIFEST_INVALID,)) from error

    def _validate_manifest_identity(self, candidate: Path, manifest: ManifestV2) -> None:
        if manifest.profile is not self.profile.name:
            raise GenerationInvalid((ValidationErrorCode.PROFILE_MISMATCH,))
        expected_policy = policy_digest(self.profile.source_policy.spec)
        if manifest.source_policy_digest != expected_policy:
            raise GenerationInvalid((ValidationErrorCode.SOURCE_POLICY_INVALID,))
        expected_signature = index_signature(self.signature_input)
        if manifest.index_signature != expected_signature:
            raise GenerationInvalid((ValidationErrorCode.INDEX_SIGNATURE_MISMATCH,))
        if manifest.collection != self.profile.collection:
            raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,))
        try:
            timestamp = datetime.strptime(
                manifest.generation[:16], "%Y%m%dT%H%M%SZ"
            ).replace(tzinfo=UTC)
            digest = generation_content_digest(
                profile=manifest.profile,
                index_signature=manifest.index_signature,
                source_policy_digest=manifest.source_policy_digest,
                documents=tuple(manifest.documents.values()),
            )
            expected_generation = generation_id(timestamp, digest)
        except ValueError as error:
            raise GenerationInvalid((ValidationErrorCode.MANIFEST_INVALID,)) from error
        building_candidate = candidate.parent.name == ".building"
        if (
            (not building_candidate and candidate.name != manifest.generation)
            or manifest.generation != expected_generation
        ):
            raise GenerationInvalid((ValidationErrorCode.MANIFEST_INVALID,))

    def _replay_admission(self, manifest: ManifestV2) -> None:
        for document in manifest.documents.values():
            try:
                if document.source_root_id != self.profile.source_root_id:
                    raise ValueError("document source root mismatch")
                pre_read = self.profile.source_policy.pre_read(document.relative_path)
                if not pre_read.allowed:
                    raise ValueError("policy replay denied document route")
                if canonical_json_sha256(document.admission_evidence) != (
                    document.admission_evidence_sha256
                ):
                    raise ValueError("evidence digest mismatch")
                if manifest.profile is ProfileName.AI_RESEARCH:
                    evidence = AiAdmissionEvidence.model_validate(
                        document.admission_evidence
                    )
                    metadata = evidence.model_dump(mode="python", exclude_none=True)
                    if evidence.source is not None:
                        metadata["source"] = [
                            f"[[{source}]]" for source in evidence.source
                        ]
                    decision = self.profile.source_policy.post_parse(  # type: ignore[attr-defined]
                        document.relative_path, metadata
                    )
                    if not decision.allowed:
                        raise ValueError("policy replay denied document")
                    for source in evidence.source or ():
                        target_id = make_path_identity(
                            self.profile.source_root_id, source
                        ).document_id_hash
                        target = manifest.documents.get(target_id)
                        if target is None:
                            raise ValueError("evidence target is absent from manifest")
                        target_evidence = AiAdmissionEvidence.model_validate(
                            target.admission_evidence
                        )
                        if target_evidence.type != "source":
                            raise ValueError("evidence target is not an admitted source")
                elif manifest.profile is ProfileName.AI_ACTIVITY:
                    activity_evidence = ActivityAdmissionEvidence.model_validate(
                        document.admission_evidence
                    )
                    if (
                        activity_evidence.type != "task"
                        or activity_evidence.review_status != "reviewed"
                    ):
                        raise ValueError("activity evidence invalid")
                else:
                    evidence = PersonalAdmissionEvidence.model_validate(
                        document.admission_evidence
                    )
                    if document.provenance_source_sha256 != (
                        evidence.provenance_source_sha256
                    ):
                        raise ValueError("personal provenance mismatch")
            except (TypeError, ValueError, ValidationError) as error:
                raise GenerationInvalid(
                    (ValidationErrorCode.SOURCE_POLICY_INVALID,)
                ) from error

    def _records(self, candidate: Path, manifest: ManifestV2) -> list[object]:
        qdrant = candidate / "qdrant"
        meta = qdrant / "meta.json"
        if (
            not _ordinary_directory(qdrant)
            or meta.parent != qdrant
            or not _ordinary_file(meta)
            or any(_is_reparse(path) for path in qdrant.rglob("*"))
        ):
            raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,))
        client: QdrantClient | None = None
        try:
            client = QdrantClient(path=qdrant)
            if not client.collection_exists(manifest.collection):
                raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,))
            collections = {
                item.name for item in client.get_collections().collections
            }
            if collections != {manifest.collection}:
                raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,))
            collection = client.get_collection(manifest.collection)
            vectors = collection.config.params.vectors
            if (
                not isinstance(vectors, models.VectorParams)
                or vectors.size != self.signature_input.dimension
            ):
                raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,))
            result: list[object] = []
            offset: models.ExtendedPointId | None = None
            while True:
                page, offset = client.scroll(
                    collection_name=manifest.collection,
                    limit=256,
                    offset=offset,
                    with_payload=True,
                    with_vectors=False,
                )
                result.extend(page)
                if offset is None:
                    break
            return result
        except GenerationInvalid:
            raise
        except Exception as error:
            raise GenerationInvalid((ValidationErrorCode.COLLECTION_INVALID,)) from error
        finally:
            if client is not None:
                client.close()

    def _validate_records(self, manifest: ManifestV2, records: list[object]) -> None:
        if len(records) != manifest.summary.chunks:
            raise GenerationInvalid((ValidationErrorCode.POINT_COUNT_MISMATCH,))
        counts: Counter[str] = Counter()
        ordinals: dict[str, set[int]] = {key: set() for key in manifest.documents}
        for raw_record in records:
            record = raw_record
            payload = getattr(record, "payload", None)
            if type(payload) is not dict or set(payload) != _PAYLOAD_FIELDS:
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            if payload.get("profile") != manifest.profile.value:
                raise GenerationInvalid((ValidationErrorCode.FOREIGN_POINTS,))
            document_id = payload.get("document_id_hash")
            if type(document_id) is not str or document_id not in manifest.documents:
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            document = manifest.documents[document_id]
            self._validate_payload_document(payload, document)
            ordinal = payload.get("chunk_ordinal")
            locator = payload.get("locator")
            if type(ordinal) is not int or ordinal < 0 or type(locator) is not str:
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            if ordinal in ordinals[document_id]:
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            ordinals[document_id].add(ordinal)
            if payload.get("locator_digest") != locator_digest(locator):
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            text = payload.get("text")
            chunk_id = payload.get("chunk_id")
            if type(text) is not str or type(chunk_id) is not str or not chunk_id:
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            if scan_sensitive(text):
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            name = "\0".join(
                (
                    manifest.profile.value,
                    document_id,
                    str(ordinal),
                    locator_digest(locator),
                )
            )
            if str(getattr(record, "id", "")) != str(uuid5(POINT_NAMESPACE, name)):
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))
            counts[document_id] += 1
        for document_id, document in manifest.documents.items():
            if counts[document_id] != document.chunk_count:
                raise GenerationInvalid((ValidationErrorCode.POINT_COUNT_MISMATCH,))
            if ordinals[document_id] != set(range(document.chunk_count)):
                raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))

    @staticmethod
    def _validate_payload_document(
        payload: dict[str, object], document: ManifestDocument
    ) -> None:
        expected = {
            "source_root_id": document.source_root_id,
            "relative_path": document.relative_path,
            "content_sha256": document.content_sha256,
            "provenance_source_sha256": document.provenance_source_sha256,
            "admission_evidence_sha256": document.admission_evidence_sha256,
            "sensitive": False,
        }
        if any(payload.get(key) != value for key, value in expected.items()):
            raise GenerationInvalid((ValidationErrorCode.PAYLOAD_INVALID,))

    @staticmethod
    def _validate_receipt_proof(manifest: ManifestV2) -> None:
        proof = manifest.receipt_proof
        if manifest.profile in {ProfileName.AI_RESEARCH, ProfileName.AI_ACTIVITY}:
            if proof is not None:
                raise GenerationInvalid((ValidationErrorCode.RECEIPT_PROOF_INVALID,))
            return
        if proof is None:
            raise GenerationInvalid((ValidationErrorCode.RECEIPT_PROOF_INVALID,))
        bindings = [
            {
                "document_id_hash": document_id,
                "content_sha256": document.content_sha256,
            }
            for document_id, document in sorted(manifest.documents.items())
        ]
        if (
            proof.document_bindings_sha256 != canonical_json_sha256(bindings)
            or proof.published_tree_sha256 != canonical_json_sha256(bindings)
        ):
            raise GenerationInvalid((ValidationErrorCode.RECEIPT_PROOF_INVALID,))
        for document in manifest.documents.values():
            try:
                evidence = PersonalAdmissionEvidence.model_validate(
                    document.admission_evidence
                )
            except ValidationError as error:
                raise GenerationInvalid(
                    (ValidationErrorCode.RECEIPT_PROOF_INVALID,)
                ) from error
            if (
                evidence.audit_id != proof.audit_id
                or evidence.receipt_audit_id != proof.audit_id
                or evidence.receipt_sha256 != proof.receipt_sha256
                or evidence.receipt_proof_sha256 != canonical_json_sha256(proof)
                or evidence.receipt_full_coverage is not True
            ):
                raise GenerationInvalid((ValidationErrorCode.RECEIPT_PROOF_INVALID,))


def _ordinary_directory(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.lstat().st_mode) and not _is_reparse(path)
    except OSError:
        return False


def _ordinary_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode) and not _is_reparse(path)
    except OSError:
        return False


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return os.path.islink(path)
