"""Fail-closed builders for isolated profile generations."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from personal_rag.chunking import chunk_segments
from personal_rag.documents import iter_document_paths
from personal_rag.embedding import EmbeddingBackend
from personal_rag.generation import (
    GenerationManager,
    GenerationResult,
    GenerationValidatorProtocol,
    PreparedProfileBuild,
)
from personal_rag.models import Chunk, DocumentSegment
from personal_rag.profile_manifest import (
    IndexSignatureInput,
    ManifestDocument,
    ReceiptProof,
    canonical_json_sha256,
    policy_digest,
)
from personal_rag.profile_types import ContentIdentity, ProfileName, make_path_identity
from personal_rag.profiles import IndexProfile, ProfileRegistry
from personal_rag.review_receipt import (
    ReceiptIdentityContext,
    ReviewReceipt,
    VerifiedReviewedDocument,
    verify_reviewed_tree,
)
from personal_rag.safe_capture import CapturedFile, capture_file
from personal_rag.safety import mark_sensitive_chunks
from personal_rag.source_policy import AiResearchPolicy, load_bounded_frontmatter
from personal_rag.vector_store import (
    ActivityAdmissionEvidence,
    AiAdmissionEvidence,
    IndexedDocument,
    PersonalAdmissionEvidence,
    VectorStore,
)

_WIKILINK = re.compile(r"^\[\[([^]|#]+)(?:[|#][^]]*)?\]\]$")


class SourceOutsidePolicy(ValueError):
    """A requested source is not a narrowing of the registered vault."""


class InvalidReviewReceipt(ValueError):
    """Personal indexing lacks a complete, valid, full-coverage receipt."""


@dataclass(frozen=True, slots=True)
class ProfileBuildResult:
    profile: ProfileName
    generation: GenerationResult | None
    denied_by_code: dict[str, int]

    def model_dump(self) -> dict[str, object]:
        generation = self.generation
        return {
            "profile": self.profile.value,
            "generation": (
                None
                if generation is None
                else {
                    "operation_id": generation.operation_id,
                    "generation": generation.generation,
                    "documents": generation.validation.documents,
                    "chunks": generation.validation.chunks,
                }
            ),
            "denied_by_code": dict(sorted(self.denied_by_code.items())),
        }


@dataclass(frozen=True, slots=True)
class _PreparedDocument:
    indexed: IndexedDocument
    manifest: ManifestDocument
    chunks: tuple[Chunk, ...]


def read_document_body(path: Path, *, expected_root: Path) -> CapturedFile:
    """Single builder body-read seam used after route admission."""

    return capture_file(path, expected_root=expected_root)


class ProfileIndexer:
    """Build one immutable profile generation from policy-admitted sources."""

    def __init__(
        self,
        registry: ProfileRegistry,
        *,
        embedding_backend: EmbeddingBackend,
        validator: GenerationValidatorProtocol | None = None,
        receipt_path: Path | None = None,
        chunk_size: int = 1200,
        chunk_overlap: int = 150,
        hybrid_search: bool = False,
    ) -> None:
        if chunk_size < 2 or chunk_overlap < 0 or chunk_overlap >= chunk_size:
            raise ValueError("invalid chunk configuration")
        self.registry = registry
        self.embedding_backend = embedding_backend
        self.validator = validator
        self.receipt_path = Path(receipt_path) if receipt_path is not None else None
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.hybrid_search = bool(hybrid_search)

    def build(
        self,
        profile_name: ProfileName | str,
        *,
        sources: Sequence[Path] | None = None,
    ) -> ProfileBuildResult:
        profile = self.registry.get(profile_name)
        signature = self._signature(profile)
        if self.validator is None:
            from personal_rag.generation_validator import ReadyGenerationValidator

            validator: GenerationValidatorProtocol = ReadyGenerationValidator(
                profile, signature
            )
        else:
            validator = self.validator
        manager = GenerationManager(
            profile,
            validator=validator,
            signature_input=signature,
        )
        denied_result: dict[str, int] = {}

        def prepare_build() -> PreparedProfileBuild:
            roots = self._source_roots(profile, sources)
            receipt: ReviewReceipt | None = None
            receipt_raw: bytes | None = None
            verified_documents: tuple[VerifiedReviewedDocument, ...] = ()
            if profile.name is ProfileName.PERSONAL_MEMORY:
                receipt, receipt_raw, verified_documents = self._verified_personal_receipt(
                    profile
                )
            receipt_proof = (
                self._receipt_proof(receipt, receipt_raw)
                if receipt is not None and receipt_raw is not None
                else None
            )
            prepared, denied = self._prepare(
                profile, roots, receipt, receipt_proof, verified_documents
            )
            if profile.name is ProfileName.AI_RESEARCH:
                prepared = self._bind_ai_evidence_sources(profile, prepared, denied)
            if receipt is not None:
                expected = {item.document_id_hash for item in receipt.documents}
                actual = {
                    item.indexed.identity.path.document_id_hash for item in prepared
                }
                if actual != expected or len(prepared) != len(receipt.documents):
                    raise InvalidReviewReceipt("receipt document coverage mismatch")
            denied_result.update(denied)

            def populate(qdrant_path: Path) -> None:
                with VectorStore(
                    self.embedding_backend,
                    path=qdrant_path,
                    collection_name=profile.collection,
                    profile=profile.name,
                    hybrid_search=self.hybrid_search,
                ) as store:
                    for item in prepared:
                        store.upsert_profile_chunks(item.indexed, item.chunks)

            return PreparedProfileBuild(
                documents=tuple(item.manifest for item in prepared),
                populate_qdrant=populate,
                denied=sum(denied.values()),
                receipt_proof=receipt_proof,
            )

        generation = manager.activate_prepared(prepare_build)
        return ProfileBuildResult(profile.name, generation, denied_result)

    def _source_roots(
        self, profile: IndexProfile, sources: Sequence[Path] | None
    ) -> tuple[Path, ...]:
        if sources is None:
            return (self.registry.vault_final_root,)
        roots: list[Path] = []
        for raw in sources:
            requested = Path(raw).absolute()
            try:
                alias_relative = requested.relative_to(self.registry.vault_root)
            except ValueError:
                mapped = requested
            else:
                mapped = self.registry.vault_final_root / alias_relative
            try:
                validator = profile.source_policy.validate_requested_source  # type: ignore[attr-defined]
                validator(self.registry.vault_final_root, mapped)
            except (AttributeError, OSError, ValueError) as error:
                raise SourceOutsidePolicy("source is outside the registered policy root") from error
            roots.append(mapped)
        return tuple(roots)

    def _prepare(
        self,
        profile: IndexProfile,
        roots: Iterable[Path],
        receipt: ReviewReceipt | None,
        receipt_proof: ReceiptProof | None,
        verified_documents: tuple[VerifiedReviewedDocument, ...],
    ) -> tuple[tuple[_PreparedDocument, ...], Counter[str]]:
        denied: Counter[str] = Counter()
        result: list[_PreparedDocument] = []
        seen: set[str] = set()
        verified_by_id = {
            item.binding.document_id_hash: item for item in verified_documents
        }
        for path in iter_document_paths(tuple(roots)):
            relative = self._relative(path)
            pre_read = profile.source_policy.pre_read(relative)
            if not pre_read.allowed:
                denied[pre_read.code.value] += 1
                continue
            identity = make_path_identity(profile.source_root_id, relative)
            if identity.document_id_hash in seen:
                raise ValueError("duplicate normalized document identity")
            seen.add(identity.document_id_hash)
            captured = verified_by_id.get(identity.document_id_hash)
            if profile.name is ProfileName.PERSONAL_MEMORY:
                if captured is None:
                    raise InvalidReviewReceipt("reviewed document is absent from receipt capture")
                raw = captured.raw
                captured_size = captured.size
                captured_mtime_ns = captured.mtime_ns
                metadata = dict(captured.metadata)
                _, body = _frontmatter_and_body(captured.text)
            else:
                file_capture = read_document_body(
                    path, expected_root=self.registry.vault_final_root
                )
                raw = file_capture.raw
                captured_size = file_capture.size
                captured_mtime_ns = file_capture.mtime_ns
                text = raw.decode("utf-8")
                metadata, body = _frontmatter_and_body(text)
            try:
                evidence = self._admission_evidence(
                    profile, relative, metadata, receipt, receipt_proof
                )
            except _PostParseDenied as error:
                denied[error.code] += 1
                continue
            provenance = _provenance(metadata)
            content_sha256 = hashlib.sha256(raw).hexdigest()
            segments = [DocumentSegment(source_path=path, text=body)] if body.strip() else []
            chunks = tuple(
                mark_sensitive_chunks(
                    chunk_segments(
                        segments,
                        max_chars=self.chunk_size,
                        overlap_chars=self.chunk_overlap,
                    )
                )
            )
            if any(chunk.sensitive for chunk in chunks):
                raise ValueError("admitted document contains sensitive content")
            evidence_sha256 = canonical_json_sha256(evidence)
            evidence_payload = evidence.model_dump(mode="json")
            content_identity = ContentIdentity(identity, content_sha256, provenance)
            indexed = IndexedDocument(
                profile=profile.name,
                identity=content_identity,
                admission_evidence=evidence,
                admission_evidence_sha256=evidence_sha256,
            )
            manifest = ManifestDocument(
                source_root_id=identity.source_root_id,
                relative_path=identity.relative_path,
                content_sha256=content_sha256,
                provenance_source_sha256=provenance,
                size=captured_size,
                mtime_ns=captured_mtime_ns,
                chunk_count=len(chunks),
                admission_evidence=evidence_payload,
                admission_evidence_sha256=evidence_sha256,
            )
            result.append(_PreparedDocument(indexed, manifest, chunks))
        return tuple(result), denied

    @staticmethod
    def _bind_ai_evidence_sources(
        profile: IndexProfile,
        prepared: tuple[_PreparedDocument, ...],
        denied: Counter[str],
    ) -> tuple[_PreparedDocument, ...]:
        by_id = {
            item.indexed.identity.path.document_id_hash: item for item in prepared
        }
        admitted: list[_PreparedDocument] = []
        for item in prepared:
            evidence = item.indexed.admission_evidence
            if not isinstance(evidence, AiAdmissionEvidence) or evidence.source is None:
                admitted.append(item)
                continue
            targets: list[_PreparedDocument] = []
            for relative_path in evidence.source:
                target_id = make_path_identity(
                    profile.source_root_id, relative_path
                ).document_id_hash
                target = by_id.get(target_id)
                if target is None:
                    targets = []
                    break
                target_evidence = target.indexed.admission_evidence
                if (
                    not isinstance(target_evidence, AiAdmissionEvidence)
                    or target_evidence.type != "source"
                ):
                    targets = []
                    break
                targets.append(target)
            if len(targets) != len(evidence.source):
                denied["evidence_source_denied"] += 1
                continue
            admitted.append(item)
        return tuple(admitted)


    def _admission_evidence(
        self,
        profile: IndexProfile,
        relative: str,
        metadata: dict[str, object],
        receipt: ReviewReceipt | None,
        receipt_proof: ReceiptProof | None,
    ) -> AiAdmissionEvidence | PersonalAdmissionEvidence | ActivityAdmissionEvidence:
        if profile.name is ProfileName.AI_RESEARCH:
            policy = profile.source_policy
            if not isinstance(policy, AiResearchPolicy):
                raise ValueError("AI profile has incompatible source policy")
            decision = policy.post_parse(relative, metadata)
            if not decision.allowed:
                raise _PostParseDenied(decision.code.value)
            fields = (
                "type",
                "status",
                "scope",
                "local_only",
                "source",
                "source_url",
                "published",
                "retrieved",
            )
            projected = {key: metadata[key] for key in fields if key in metadata}
            raw_source = projected.pop("source", None)
            if (
                metadata.get("type") in {"knowledge", "topic", "report"}
                and raw_source is not None
                and raw_source != ""
            ):
                projected["source"] = _canonical_evidence_links(raw_source)
            return AiAdmissionEvidence.model_validate(projected)

        if profile.name is ProfileName.AI_ACTIVITY:
            task_id = metadata.get("task_id") or relative.split("/")[-1].removesuffix(".md")
            provenance = _provenance(metadata) or "0" * 64
            return ActivityAdmissionEvidence(
                type="task",
                status="active",
                review_status="reviewed",
                scope="ai_activity",
                local_only=True,
                cloud_allowed=False,
                git_allowed=False,
                task_id=str(task_id),
                provenance_source_sha256=provenance,
            )

        if receipt is None or receipt_proof is None:
            raise InvalidReviewReceipt("personal build requires a receipt")
        required = {
            "type": "source",
            "status": "active",
            "review_status": "reviewed",
            "scope": "personal_memory",
            "local_only": True,
            "audit_id": receipt.audit_id,
        }
        if any(metadata.get(key) != value for key, value in required.items()):
            raise InvalidReviewReceipt("reviewed document metadata mismatch")
        pipeline = metadata.get("review_pipeline")
        if not isinstance(pipeline, str) or not pipeline:
            raise InvalidReviewReceipt("review pipeline metadata missing")
        provenance = _provenance(metadata)
        if provenance is None:
            raise InvalidReviewReceipt("reviewed document provenance missing")
        return PersonalAdmissionEvidence(
            **required,
            review_pipeline=pipeline,
            provenance_source_sha256=provenance,
            receipt_sha256=receipt_proof.receipt_sha256,
            receipt_proof_sha256=canonical_json_sha256(receipt_proof),
            receipt_audit_id=receipt.audit_id,
            receipt_full_coverage=True,
        )

    def _verified_personal_receipt(
        self, profile: IndexProfile
    ) -> tuple[ReviewReceipt, bytes, tuple[VerifiedReviewedDocument, ...]]:
        if self.receipt_path is None:
            raise InvalidReviewReceipt("personal build requires a receipt")
        try:
            raw = capture_file(
                self.receipt_path, expected_root=self.receipt_path.parent
            ).raw
            receipt = ReviewReceipt.model_validate_json(raw.decode("utf-8"))
        except (OSError, UnicodeError, TypeError, ValueError) as error:
            raise InvalidReviewReceipt("review receipt is invalid") from error
        if not profile.source_policy.accepts_receipt(receipt):  # type: ignore[attr-defined]
            raise InvalidReviewReceipt("review receipt is incomplete")
        reviewed = self.registry.vault_final_root / "01_Sources" / "聊天审核"
        # Some historical Windows vaults carry the same mojibake spelling used by
        # their policy contract. Prefer the canonical spelling, then that exact route.
        if not reviewed.exists():
            reviewed = self.registry.vault_final_root / "01_Sources" / "鑱娓瀛瀹嬫¥牘"
        context = ReceiptIdentityContext(
            source_root_id=profile.source_root_id,
            vault_root=self.registry.vault_final_root,
            reviewed_prefix=PurePosixPath(
                reviewed.relative_to(self.registry.vault_final_root).as_posix()
            ),
        )
        verification = verify_reviewed_tree(context, reviewed, receipt)
        if not verification.valid:
            raise InvalidReviewReceipt("reviewed tree does not match receipt")
        return receipt, raw, verification.documents

    def _receipt_proof(self, receipt: ReviewReceipt, raw: bytes) -> ReceiptProof:
        bindings = [
            {
                "document_id_hash": item.document_id_hash,
                "content_sha256": item.content_sha256,
            }
            for item in receipt.documents
        ]
        return ReceiptProof(
            receipt_sha256=hashlib.sha256(raw).hexdigest(),
            audit_id=receipt.audit_id,
            input_files=receipt.input_files,
            processed_files=receipt.processed_files,
            input_inventory_sha256=receipt.input_inventory_sha256,
            coverage_sha256=receipt.coverage_sha256,
            published_tree_sha256=receipt.published_tree_sha256,
            pipeline_digest=receipt.pipeline_digest,
            model_digest=receipt.model_digest,
            document_bindings_sha256=canonical_json_sha256(bindings),
        )

    def _signature(self, profile: IndexProfile) -> IndexSignatureInput:
        model_name = getattr(
            self.embedding_backend,
            "model_name",
            type(self.embedding_backend).__name__,
        )
        revision = getattr(self.embedding_backend, "revision", None) or "local-v1"
        return IndexSignatureInput(
            profile=profile.name,
            collection=profile.collection,
            embedding_model=str(model_name),
            embedding_revision=str(revision),
            dimension=self.embedding_backend.dimension,
            chunk_size=self.chunk_size,
            chunk_overlap=self.chunk_overlap,
            parser_version=2,
            payload_schema_version=2 if self.hybrid_search else 1,
            source_policy_digest=policy_digest(profile.source_policy.spec),
        )

    def _relative(self, path: Path) -> str:
        try:
            return path.absolute().relative_to(
                self.registry.vault_final_root.absolute()
            ).as_posix()
        except ValueError as error:
            raise SourceOutsidePolicy("discovered source escaped registered vault") from error


class _PostParseDenied(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _frontmatter_and_body(text: str) -> tuple[dict[str, object], str]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n") or "\n---\n" not in normalized:
        raise ValueError("frontmatter missing or unterminated")
    raw, body = normalized.split("\n---\n", 1)
    metadata = load_bounded_frontmatter(raw.removeprefix("---\n"))
    return metadata, body


def _provenance(metadata: dict[str, object]) -> str | None:
    value = metadata.get("provenance_source_sha256")
    if value is None:
        return None
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise ValueError("invalid provenance digest")
    digest = value.removeprefix("sha256:")
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise ValueError("invalid provenance digest")
    return digest


def _canonical_evidence_links(value: object) -> list[str]:
    values = value if isinstance(value, list) else [value]
    canonical: set[str] = set()
    for raw in values:
        if not isinstance(raw, str) or not (match := _WIKILINK.fullmatch(raw.strip())):
            raise ValueError("evidence source must be a wikilink")
        target = match.group(1).strip().replace("\\", "/")
        if not target.casefold().endswith(".md"):
            target += ".md"
        canonical.add(make_path_identity("evidence-link", target).relative_path)
    return sorted(canonical, key=str.casefold)
