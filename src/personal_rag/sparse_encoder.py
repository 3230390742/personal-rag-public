"""Lightweight sparse lexical encoder for Qdrant hybrid search."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

import jieba.analyse

_WORD_RE = re.compile(r"\w+", flags=re.UNICODE)
_MAX_SPARSE_INDEX = (2**31) - 1


class JiebaTfidfSparseEncoder:
    """Encode text into deterministic integer sparse weights.

    Jieba's built-in TF-IDF weights provide the lexical weighting; stable hashing
    maps tokens into Qdrant sparse-vector indices without persisting a vocabulary.
    """

    def encode(self, text: str) -> dict[int, float]:
        if type(text) is not str:
            raise TypeError("text must be a string")
        if not text.strip():
            return {}

        weights: Counter[int] = Counter()
        for token, weight in self._weighted_tokens(text):
            index = self._token_index(token)
            weights[index] += float(weight)
        norm = math.sqrt(sum(value * value for value in weights.values()))
        if not norm:
            return {}
        return {
            index: value / norm
            for index, value in sorted(weights.items())
            if value > 0
        }

    @staticmethod
    def _weighted_tokens(text: str) -> list[tuple[str, float]]:
        extracted = [
            (token.strip().casefold(), float(weight))
            for token, weight in jieba.analyse.extract_tags(
                text,
                topK=64,
                withWeight=True,
            )
            if token.strip() and weight > 0
        ]
        if extracted:
            return extracted

        tokens = [token.casefold() for token in _WORD_RE.findall(text) if token.strip()]
        counts = Counter(tokens)
        return [(token, 1.0 + math.log(count)) for token, count in counts.items()]

    @staticmethod
    def _token_index(token: str) -> int:
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        return int.from_bytes(digest, "little") & _MAX_SPARSE_INDEX
