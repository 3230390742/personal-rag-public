"""Paragraph-aware, deterministic chunking for Chinese and mixed-language text."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from personal_rag.models import Chunk, DocumentSegment

_PARAGRAPH_BREAK = re.compile(r"\n[\t \u3000]*\n+")
_SENTENCE_BOUNDARY = re.compile(r"(?<=[。！？；.!?;])")


def _normalise_text(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def _split_oversized_paragraph(paragraph: str, max_chars: int) -> list[str]:
    """Prefer Chinese/Latin sentence boundaries, then fall back to character slices."""

    sentences = [
        sentence.strip() for sentence in _SENTENCE_BOUNDARY.split(paragraph) if sentence.strip()
    ]
    if not sentences:
        return []

    pieces: list[str] = []
    current = ""
    for sentence in sentences:
        if len(sentence) > max_chars:
            if current:
                pieces.append(current)
                current = ""
            pieces.extend(
                sentence[offset : offset + max_chars]
                for offset in range(0, len(sentence), max_chars)
            )
            continue

        candidate = f"{current}{sentence}"
        if current and len(candidate) > max_chars:
            pieces.append(current)
            current = sentence
        else:
            current = candidate
    if current:
        pieces.append(current)
    return pieces


def _text_units(text: str, max_chars: int) -> list[str]:
    paragraphs = [part.strip() for part in _PARAGRAPH_BREAK.split(text) if part.strip()]
    units: list[str] = []
    for paragraph in paragraphs:
        if len(paragraph) <= max_chars:
            units.append(paragraph)
        else:
            units.extend(_split_oversized_paragraph(paragraph, max_chars))
    return units


def _overlap_tail(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    tail = text[-limit:]
    # Avoid starting with half of an ASCII word when a nearby boundary exists. For
    # Chinese text there may be no spaces, so the character suffix remains useful.
    if len(text) > limit and tail and tail[0].isascii() and tail[0].isalnum():
        boundary = re.search(r"[\s。！？；.!?;]", tail)
        if boundary and boundary.end() < len(tail):
            tail = tail[boundary.end() :].lstrip()
    return tail.strip()


def split_text(text: str, *, max_chars: int = 800, overlap_chars: int = 120) -> list[str]:
    """Split text under a character limit while carrying context into the next chunk."""

    if max_chars < 2:
        raise ValueError("max_chars 必须至少为 2")
    if overlap_chars < 0 or overlap_chars >= max_chars:
        raise ValueError("overlap_chars 必须在 0 到 max_chars-1 之间")

    normalised = _normalise_text(text)
    if not normalised:
        return []
    if len(normalised) <= max_chars:
        return [normalised]

    body_limit = max_chars if not overlap_chars else max(1, max_chars - overlap_chars - 2)
    units = _text_units(normalised, body_limit)
    chunks: list[str] = []
    current = ""
    for unit in units:
        separator = "\n\n" if current else ""
        if len(current) + len(separator) + len(unit) <= max_chars:
            current = f"{current}{separator}{unit}"
            continue

        if current:
            chunks.append(current)

        joiner = "\n\n" if len(unit) + overlap_chars + 2 <= max_chars else ""
        space_for_tail = max_chars - len(unit) - len(joiner)
        tail = _overlap_tail(current, min(overlap_chars, max(0, space_for_tail)))
        current = f"{tail}{joiner}{unit}" if tail else unit

    if current:
        chunks.append(current)
    return chunks


def _document_digest(segments: list[DocumentSegment]) -> str:
    digest = hashlib.sha256()
    for segment in segments:
        digest.update(segment.locator.encode("utf-8"))
        digest.update(b"\0")
        digest.update(_normalise_text(segment.text).encode("utf-8"))
        digest.update(b"\x1e")
    return digest.hexdigest()


def _source_identity(path: Path) -> str:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path.absolute()
    return resolved.as_posix().casefold()


def _chunk_id(
    source_path: Path,
    document_hash: str,
    ordinal: int,
    locator: str,
    text: str,
) -> str:
    payload = "\0".join(
        (_source_identity(source_path), document_hash, str(ordinal), locator, text)
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def chunk_segments(
    segments: Iterable[DocumentSegment],
    *,
    max_chars: int = 800,
    overlap_chars: int = 120,
) -> list[Chunk]:
    """Convert extracted segments into deterministic retrieval chunks.

    Ordinals are document-wide, while locators and metadata remain attached to the
    segment from which each chunk originated.
    """

    by_source: dict[Path, list[DocumentSegment]] = defaultdict(list)
    for segment in segments:
        by_source[segment.source_path].append(segment)

    chunks: list[Chunk] = []
    for source_path, document_segments in by_source.items():
        document_hash = _document_digest(document_segments)
        ordinal = 0
        for segment in document_segments:
            for text in split_text(
                segment.text,
                max_chars=max_chars,
                overlap_chars=overlap_chars,
            ):
                chunks.append(
                    Chunk(
                        chunk_id=_chunk_id(
                            source_path,
                            document_hash,
                            ordinal,
                            segment.locator,
                            text,
                        ),
                        source_path=source_path,
                        document_hash=document_hash,
                        ordinal=ordinal,
                        text=text,
                        locator=segment.locator,
                        metadata=dict(segment.metadata),
                    )
                )
                ordinal += 1
    return chunks
