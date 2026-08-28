"""Embedding backends used by the local vector index."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Protocol, runtime_checkable


@runtime_checkable
class EmbeddingBackend(Protocol):
    """Minimal interface required by :class:`VectorStore`."""

    @property
    def dimension(self) -> int:
        """Number of values in each generated embedding."""
        ...

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed document chunks in a batch."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed one retrieval query."""
        ...


class SentenceTransformerBackend:
    """Production embeddings backed by a locally cached SentenceTransformer model."""

    def __init__(
        self,
        model_name: str = "BAAI/bge-small-zh-v1.5",
        *,
        revision: str | None = None,
        batch_size: int = 32,
        device: str | None = None,
        local_files_only: bool = False,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")

        # Imports are intentionally lazy: indexing tests and other lightweight commands
        # can use HashingEmbeddingBackend without importing torch or downloading a model.
        import torch
        from sentence_transformers import SentenceTransformer

        self.model_name = model_name
        self.revision = revision
        self.batch_size = batch_size
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        model_kwargs: dict[str, str | bool] = {
            "device": self.device,
            "local_files_only": local_files_only,
        }
        if revision:
            model_kwargs["revision"] = revision
        self._model = SentenceTransformer(model_name, **model_kwargs)

        if hasattr(self._model, "get_embedding_dimension"):
            dimension = self._model.get_embedding_dimension()
        else:  # sentence-transformers < 5.6
            dimension = self._model.get_sentence_embedding_dimension()
        if dimension is None or dimension < 1:
            raise ValueError(f"model {model_name!r} did not report a valid embedding dimension")
        self._dimension = int(dimension)

    @property
    def dimension(self) -> int:
        return self._dimension

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        values = list(texts)
        if not values:
            return []
        embeddings = self._model.encode(
            values,
            batch_size=self.batch_size,
            show_progress_bar=False,
            convert_to_numpy=True,
            normalize_embeddings=True,
        )
        return embeddings.tolist()

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]


class HashingEmbeddingBackend:
    """Small deterministic embedder for tests and offline smoke checks.

    It is deliberately not a production semantic model. Token and character features make
    exact lexical overlap useful while avoiding model downloads and mutable vocabulary state.
    """

    _WORD_RE = re.compile(r"\w+", flags=re.UNICODE)

    def __init__(self, dimension: int = 384) -> None:
        if dimension < 1:
            raise ValueError("dimension must be at least 1")
        self._dimension = dimension

    @property
    def dimension(self) -> int:
        return self._dimension

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text)

    def _embed(self, text: str) -> list[float]:
        vector = [0.0] * self.dimension
        for feature in self._features(text):
            digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=16).digest()
            index = int.from_bytes(digest[:8], "little") % self.dimension
            sign = 1.0 if digest[8] & 1 else -1.0
            vector[index] += sign

        norm = math.sqrt(sum(value * value for value in vector))
        if norm:
            vector = [value / norm for value in vector]
        return vector

    @classmethod
    def _features(cls, text: str) -> list[str]:
        words = cls._WORD_RE.findall(text.casefold())
        features = [f"word:{word}" for word in words]
        for word in words:
            # Character features make unsegmented Chinese text retrievable without jieba.
            if len(word) > 1:
                features.extend(f"char:{character}" for character in word)
                features.extend(
                    f"bigram:{word[index:index + 2]}" for index in range(len(word) - 1)
                )
        return features
