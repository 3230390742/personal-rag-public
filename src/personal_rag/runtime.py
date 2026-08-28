"""Factories shared by the CLI and FastAPI runtime."""

from __future__ import annotations

from .config import Settings
from .embedding import SentenceTransformerBackend
from .profile_indexer import ProfileIndexer
from .profile_runtime import ProfileRuntime


def create_embedding_backend(
    settings: Settings,
    *,
    local_files_only: bool = False,
) -> SentenceTransformerBackend:
    return SentenceTransformerBackend(
        settings.embedding_model,
        revision=settings.embedding_revision,
        batch_size=settings.embedding_batch_size,
        local_files_only=local_files_only,
    )


def create_profile_indexer(settings: Settings) -> ProfileIndexer:
    settings.validate()
    settings.ensure_directories()
    return ProfileIndexer(
        settings.registry,
        embedding_backend=create_embedding_backend(settings),
        receipt_path=settings.receipt_path,
        chunk_size=settings.chunk_size,
        chunk_overlap=settings.chunk_overlap,
        hybrid_search=settings.hybrid_search,
    )


def create_profile_runtime(
    settings: Settings,
    *,
    local_files_only: bool = False,
) -> ProfileRuntime:
    settings.validate()
    settings.ensure_directories()
    embedding = create_embedding_backend(
        settings,
        local_files_only=local_files_only,
    )
    registry = settings.registry
    indexer = ProfileIndexer(
        registry,
        embedding_backend=embedding,
        receipt_path=settings.receipt_path,
        chunk_size=settings.chunk_size,
        chunk_overlap=settings.chunk_overlap,
        hybrid_search=settings.hybrid_search,
    )
    signatures = {name: indexer._signature(registry.get(name)) for name in registry.names}
    return ProfileRuntime(
        registry,
        embedding_backends={name: embedding for name in registry.names},
        signature_inputs=signatures,
        hybrid_search=settings.hybrid_search,
    )
