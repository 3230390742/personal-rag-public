"""Qdrant-backed local vector storage."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field
from qdrant_client import QdrantClient, models

from .embedding import EmbeddingBackend
from .models import Chunk, SearchHit
from .profile_manifest import POINT_NAMESPACE, canonical_json_sha256
from .profile_types import ContentIdentity, ProfileName
from .sparse_encoder import JiebaTfidfSparseEncoder

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
SPARSE_VECTOR_NAME = "sparse"


class ForeignProfilePayload(ValueError):
    """A profile collection contains a point from another or unknown profile."""


class _AdmissionEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class AiAdmissionEvidence(_AdmissionEvidence):
    type: str
    status: str
    scope: Literal["ai_research"]
    local_only: Literal[False]
    source: list[str] | None = None
    source_url: str | None = None
    published: date | str | None = None
    retrieved: date | str | None = None


class PersonalAdmissionEvidence(_AdmissionEvidence):
    type: Literal["source"]
    status: Literal["active"]
    review_status: Literal["reviewed"]
    scope: Literal["personal_memory"]
    local_only: Literal[True]
    audit_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    review_pipeline: str = Field(min_length=1, max_length=256)
    provenance_source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt_proof_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt_audit_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt_full_coverage: Literal[True]


class ActivityAdmissionEvidence(_AdmissionEvidence):
    type: Literal["task"]
    status: Literal["active", "done", "archived"]
    review_status: Literal["reviewed"]
    scope: Literal["ai_activity"]
    local_only: Literal[True]
    cloud_allowed: Literal[False]
    git_allowed: Literal[False]
    task_id: str
    provenance_source_sha256: str


@dataclass(frozen=True, slots=True)
class IndexedDocument:
    """Identity and immutable admission proof shared by all chunks of a document."""

    profile: ProfileName
    identity: ContentIdentity
    admission_evidence: (
        AiAdmissionEvidence | PersonalAdmissionEvidence | ActivityAdmissionEvidence
    )
    admission_evidence_sha256: str

    def __post_init__(self) -> None:
        if type(self.profile) is not ProfileName:
            raise ValueError("document profile must be a closed profile")
        if type(self.identity) is not ContentIdentity:
            raise ValueError("document content identity is required")
        if not _HEX64.fullmatch(self.identity.content_sha256):
            raise ValueError("document content digest must be lowercase SHA-256")
        provenance = self.identity.provenance_source_sha256
        if provenance is not None and not _HEX64.fullmatch(provenance):
            raise ValueError("document provenance digest must be lowercase SHA-256")
        evidence_map = {
            ProfileName.AI_RESEARCH: AiAdmissionEvidence,
            ProfileName.PERSONAL_MEMORY: PersonalAdmissionEvidence,
            ProfileName.AI_ACTIVITY: ActivityAdmissionEvidence,
        }
        expected_evidence = evidence_map[self.profile]
        if type(self.admission_evidence) is not expected_evidence:
            raise ValueError("admission evidence does not match document profile")
        if canonical_json_sha256(self.admission_evidence) != self.admission_evidence_sha256:
            raise ValueError("admission evidence digest mismatch")


def locator_digest(locator: str) -> str:
    """Return the fixed digest for a normalized chunk locator."""

    if type(locator) is not str:
        raise TypeError("locator must be text")
    normalized = unicodedata.normalize("NFC", locator.replace("\r\n", "\n").replace("\r", "\n"))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def profile_point(
    document: IndexedDocument,
    chunk: Chunk,
    vector: Sequence[float] | dict[str, Any] = (),
) -> models.PointStruct:
    """Create one deterministic, profile-bound Qdrant point."""

    if chunk.sensitive:
        raise ValueError("sensitive chunks cannot enter a profile index")
    digest = locator_digest(chunk.locator)
    identity = document.identity
    name = "\0".join(
        (
            document.profile.value,
            identity.path.document_id_hash,
            str(chunk.ordinal),
            digest,
        )
    )
    payload = {
        "profile": document.profile.value,
        "document_id_hash": identity.path.document_id_hash,
        "source_root_id": identity.path.source_root_id,
        "relative_path": identity.path.relative_path,
        "content_sha256": identity.content_sha256,
        "provenance_source_sha256": identity.provenance_source_sha256,
        "chunk_ordinal": chunk.ordinal,
        "locator": chunk.locator,
        "locator_digest": digest,
        "sensitive": chunk.sensitive,
        "admission_evidence_sha256": document.admission_evidence_sha256,
        "text": chunk.text,
        "chunk_id": chunk.chunk_id,
    }
    return models.PointStruct(
        id=str(uuid5(POINT_NAMESPACE, name)),
        vector=dict(vector) if isinstance(vector, dict) else list(vector),
        payload=payload,
    )


class VectorStore:
    """Persist and search chunks using embedded Qdrant or its in-memory mode."""

    def __init__(
        self,
        embedding_backend: EmbeddingBackend,
        path: str | Path = ":memory:",
        collection_name: str = "personal_rag",
        recreate_on_dimension_mismatch: bool = False,
        *,
        profile: ProfileName | str | None = None,
        legacy_mode: bool = False,
        hybrid_search: bool = False,
        sparse_encoder: JiebaTfidfSparseEncoder | None = None,
    ) -> None:
        if embedding_backend.dimension < 1:
            raise ValueError("embedding dimension must be at least 1")
        if not collection_name:
            raise ValueError("collection_name cannot be empty")
        if profile is None and legacy_mode is not True:
            raise ValueError("select a bound profile or explicit legacy_mode")
        if profile is not None and legacy_mode is not False:
            raise ValueError("bound profile and legacy_mode are mutually exclusive")

        self.embedding_backend = embedding_backend
        self.path = str(path)
        self.collection_name = collection_name
        self.recreate_on_dimension_mismatch = recreate_on_dimension_mismatch
        self.profile = ProfileName(profile) if profile is not None else None
        self.legacy_mode = legacy_mode
        self.hybrid_search = bool(hybrid_search)
        self.sparse_encoder = sparse_encoder or JiebaTfidfSparseEncoder()
        self._hybrid_search_available = False
        self._closed = False
        if self.path == ":memory:":
            self.client = QdrantClient(location=":memory:")
        else:
            self.client = QdrantClient(path=self.path)
        try:
            self.ensure_collection()
        except Exception:
            # In embedded mode an open client owns a filesystem lock. Do not leak that
            # lock when validation of an existing collection fails.
            self.client.close()
            self._closed = True
            raise

    def ensure_collection(self) -> None:
        """Create the collection, or verify that its vector size is compatible."""
        self._check_open()
        if not self.client.collection_exists(self.collection_name):
            self._create_collection()
            self._hybrid_search_available = self.hybrid_search
            return

        collection = self.client.get_collection(self.collection_name)
        vectors = collection.config.params.vectors
        sparse_vectors = collection.config.params.sparse_vectors or {}
        self._hybrid_search_available = (
            self.hybrid_search and SPARSE_VECTOR_NAME in sparse_vectors
        )
        if not isinstance(vectors, models.VectorParams):
            raise ValueError(
                f"collection {self.collection_name!r} uses named vectors; "
                "a single vector is required"
            )
        if vectors.size != self.embedding_backend.dimension:
            if self.recreate_on_dimension_mismatch:
                # Qdrant local can keep storage.sqlite open on Windows while deleting
                # a collection. Clear every point first so a failed directory removal
                # cannot resurrect vectors created with the old dimension.
                self.client.delete(
                    collection_name=self.collection_name,
                    points_selector=models.FilterSelector(filter=models.Filter()),
                    wait=True,
                )
                self.client.delete_collection(self.collection_name)
                if self.path != ":memory:":
                    # Embedded Qdrant flushes collection deletion on close. Reopen before
                    # creating the replacement so no points from the old dimension survive.
                    self.client.close()
                    self.client = QdrantClient(path=self.path)
                self._create_collection()
                self._hybrid_search_available = self.hybrid_search
                return
            raise ValueError(
                f"collection {self.collection_name!r} has dimension {vectors.size}, "
                f"but the embedding backend has dimension {self.embedding_backend.dimension}; "
                "run `personal-rag index --rebuild` to migrate explicitly"
            )

    def _create_collection(self) -> None:
        self.client.create_collection(
            collection_name=self.collection_name,
            vectors_config=models.VectorParams(
                size=self.embedding_backend.dimension,
                distance=models.Distance.COSINE,
            ),
            sparse_vectors_config=(
                {SPARSE_VECTOR_NAME: models.SparseVectorParams()}
                if self.hybrid_search
                else None
            ),
        )

    def upsert_chunks(self, chunks: Sequence[Chunk]) -> int:
        """Embed and insert or update chunks. Returns the number of supplied chunks."""
        self._check_open()
        if self.profile is not None:
            raise ValueError("legacy upsert is forbidden for a bound profile store")
        values = list(chunks)
        if not values:
            return 0

        vectors = self.embedding_backend.embed_documents([chunk.text for chunk in values])
        if len(vectors) != len(values):
            raise ValueError("embedding backend returned a different number of vectors than texts")

        points: list[models.PointStruct] = []
        for chunk, vector in zip(values, vectors, strict=True):
            if len(vector) != self.embedding_backend.dimension:
                raise ValueError(
                    f"embedding for chunk {chunk.chunk_id!r} has dimension {len(vector)}; "
                    f"expected {self.embedding_backend.dimension}"
                )
            points.append(
                models.PointStruct(
                    id=self._point_id(chunk.chunk_id),
                    vector=self._point_vector(vector, chunk.text),
                    payload=self._chunk_payload(chunk),
                )
            )

        self.client.upsert(
            collection_name=self.collection_name,
            points=points,
            wait=True,
        )
        return len(points)

    def upsert_profile_chunks(
        self, document: IndexedDocument, chunks: Sequence[Chunk]
    ) -> int:
        """Embed and upsert chunks using the fixed profile payload contract."""

        self._check_open()
        if self.legacy_mode:
            raise ValueError("legacy store cannot upsert profile payloads")
        if self.profile is not None and document.profile is not self.profile:
            raise ValueError("document profile does not match bound profile")
        values = list(chunks)
        if not values:
            return 0
        vectors = self.embedding_backend.embed_documents([chunk.text for chunk in values])
        if len(vectors) != len(values):
            raise ValueError("embedding backend returned a different number of vectors than texts")
        points: list[models.PointStruct] = []
        for chunk, vector in zip(values, vectors, strict=True):
            if len(vector) != self.embedding_backend.dimension:
                raise ValueError(
                    f"embedding for chunk {chunk.chunk_id!r} has dimension {len(vector)}; "
                    f"expected {self.embedding_backend.dimension}"
                )
            points.append(profile_point(document, chunk, self._point_vector(vector, chunk.text)))
        self.client.upsert(
            collection_name=self.collection_name,
            points=points,
            wait=True,
        )
        return len(points)

    def delete_by_source(self, source_path: str | Path) -> None:
        """Delete all chunks belonging to one source path."""
        self._check_open()
        if self.profile is not None:
            raise ValueError("legacy delete is forbidden for a bound profile store")
        source_key = self._source_key(source_path)
        self.client.delete(
            collection_name=self.collection_name,
            points_selector=models.FilterSelector(
                filter=models.Filter(
                    must=[
                        models.FieldCondition(
                            key="source_key",
                            match=models.MatchValue(value=source_key),
                        )
                    ]
                )
            ),
            wait=True,
        )

    def query(
        self,
        text: str,
        top_k: int = 5,
        include_sensitive: bool = False,
        *,
        profile: ProfileName | str | None = None,
    ) -> list[SearchHit]:
        """Return the nearest chunks, excluding sensitive content unless requested."""
        self._check_open()
        if top_k < 1:
            raise ValueError("top_k must be at least 1")

        vector = self.embedding_backend.embed_query(text)
        if len(vector) != self.embedding_backend.dimension:
            raise ValueError(
                f"query embedding has dimension {len(vector)}; "
                f"expected {self.embedding_backend.dimension}"
            )
        must: list[models.FieldCondition] = []
        if self.legacy_mode and profile is not None:
            raise ValueError("legacy store cannot impersonate a profile query")
        selected = ProfileName(profile) if profile is not None else self.profile
        if self.profile is not None and selected is not self.profile:
            raise ValueError("query profile does not match bound profile")
        if selected is not None:
            must.append(
                models.FieldCondition(
                    key="profile",
                    match=models.MatchValue(value=selected.value),
                )
            )
        if not include_sensitive:
            must.append(
                models.FieldCondition(
                    key="sensitive",
                    match=models.MatchValue(value=False),
                )
            )
        query_filter = models.Filter(must=must) if must else None

        result = self._query_points(
            vector=vector,
            text=text,
            query_filter=query_filter,
            top_k=top_k,
        )
        return [self._to_search_hit(point) for point in result.points]

    def _query_points(
        self,
        *,
        vector: Sequence[float],
        text: str,
        query_filter: models.Filter | None,
        top_k: int,
    ) -> models.QueryResponse:
        if self._hybrid_search_available:
            sparse = self._sparse_vector(text)
            if sparse.indices:
                prefetch_limit = max(top_k * 4, top_k)
                try:
                    return self.client.query_points(
                        collection_name=self.collection_name,
                        prefetch=[
                            models.Prefetch(
                                query=list(vector),
                                filter=query_filter,
                                limit=prefetch_limit,
                            ),
                            models.Prefetch(
                                query=sparse,
                                using=SPARSE_VECTOR_NAME,
                                filter=query_filter,
                                limit=prefetch_limit,
                            ),
                        ],
                        query=models.FusionQuery(fusion=models.Fusion.RRF),
                        limit=top_k,
                        with_payload=True,
                    )
                except Exception as error:
                    if not self._is_missing_sparse_vector_error(error):
                        raise
                    self._hybrid_search_available = False

        return self.client.query_points(
            collection_name=self.collection_name,
            query=list(vector),
            query_filter=query_filter,
            limit=top_k,
            with_payload=True,
        )

    def validate_profile_payloads(self, profile: ProfileName | str) -> None:
        """Fail if any point in this isolated collection is not from ``profile``."""

        self._check_open()
        expected = ProfileName(profile).value
        offset: models.ExtendedPointId | None = None
        while True:
            records, offset = self.client.scroll(
                collection_name=self.collection_name,
                limit=256,
                offset=offset,
                with_payload=True,
                with_vectors=False,
            )
            for record in records:
                payload = record.payload or {}
                if payload.get("profile") != expected:
                    raise ForeignProfilePayload("collection contains a foreign profile payload")
            if offset is None:
                return

    def count(self) -> int:
        self._check_open()
        return int(
            self.client.count(
                collection_name=self.collection_name,
                exact=True,
            ).count
        )

    def close(self) -> None:
        if not self._closed:
            self.client.close()
            self._closed = True

    def __enter__(self) -> VectorStore:
        self._check_open()
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _check_open(self) -> None:
        if self._closed:
            raise RuntimeError("vector store is closed")

    @staticmethod
    def _point_id(chunk_id: str) -> str:
        # Qdrant accepts UUIDs and unsigned integers as point IDs, while chunk IDs may be
        # arbitrary strings. UUID5 keeps the mapping deterministic across indexing runs.
        return str(uuid5(NAMESPACE_URL, f"personal-rag:{chunk_id}"))

    @staticmethod
    def _source_key(source_path: str | Path) -> str:
        return str(Path(source_path).resolve()).casefold()

    def _point_vector(
        self,
        dense_vector: Sequence[float],
        text: str,
    ) -> list[float] | dict[str, list[float] | models.SparseVector]:
        dense = list(dense_vector)
        if not self._hybrid_search_available:
            return dense
        return {
            "": dense,
            SPARSE_VECTOR_NAME: self._sparse_vector(text),
        }

    def _sparse_vector(self, text: str) -> models.SparseVector:
        encoded = self.sparse_encoder.encode(text)
        indices = sorted(encoded)
        return models.SparseVector(
            indices=indices,
            values=[float(encoded[index]) for index in indices],
        )

    @staticmethod
    def _is_missing_sparse_vector_error(error: Exception) -> bool:
        text = str(error).casefold()
        return "sparse" in text and (
            "not existing vector name" in text
            or "vector name" in text
            or "sparse vector" in text
        )

    @staticmethod
    def _chunk_payload(chunk: Chunk) -> dict[str, Any]:
        return {
            "chunk_id": chunk.chunk_id,
            "source_path": str(chunk.source_path),
            "source_key": VectorStore._source_key(chunk.source_path),
            "locator": chunk.locator,
            "text": chunk.text,
            "metadata": chunk.metadata,
            "document_hash": chunk.document_hash,
            "ordinal": chunk.ordinal,
            "sensitive": chunk.sensitive,
        }

    @staticmethod
    def _to_search_hit(point: models.ScoredPoint) -> SearchHit:
        payload = point.payload or {}
        metadata = payload.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        else:
            metadata = dict(metadata)
        # Profile payloads deliberately omit the legacy free-form metadata map.
        # Preserve only the two safe immutable citation identities needed by the
        # router; never copy absolute paths or arbitrary payload fields.
        for key in ("document_id_hash", "relative_path"):
            value = payload.get(key)
            if isinstance(value, str):
                metadata[key] = value
        return SearchHit(
            chunk_id=str(payload.get("chunk_id", point.id)),
            source_path=Path(str(payload.get("source_path", payload.get("relative_path", "")))),
            text=str(payload.get("text", "")),
            score=float(point.score),
            locator=str(payload.get("locator", "")),
            metadata=metadata,
            sensitive=bool(payload.get("sensitive", False)),
        )
