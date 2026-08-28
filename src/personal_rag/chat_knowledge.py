"""Turn cleaned transcripts into compact knowledge notes.

Pure logic; the LLM extractor is injected as a callable for testability. Session
blocks are packed into windows, each window is mined for self-contained knowledge
statements, and the de-duplicated result is rendered as a note that links back to
the source transcript.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date


def windows(blocks: list[str], *, max_chars: int = 3000) -> list[str]:
    """Pack session blocks into windows no larger than ``max_chars`` (best effort)."""

    packed: list[str] = []
    current: list[str] = []
    size = 0
    for block in blocks:
        if current and size + len(block) > max_chars:
            packed.append("\n\n".join(current))
            current, size = [], 0
        current.append(block)
        size += len(block)
    if current:
        packed.append("\n\n".join(current))
    return packed


def extract_points(
    window_texts: list[str],
    extract: Callable[[str], list[str]],
    *,
    max_windows: int = 0,
) -> list[str]:
    """Mine knowledge points window by window, preserving order and de-duping."""

    seen: set[str] = set()
    points: list[str] = []
    for index, window in enumerate(window_texts):
        if max_windows and index >= max_windows:
            break
        for point in extract(window):
            cleaned = point.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                points.append(cleaned)
    return points


def render_note(
    stem: str,
    contact: str,
    source: str,
    points: list[str],
    *,
    source_sha256: str = "",
) -> str:
    """Render extracted points into a compact knowledge note linking the source."""

    today = date.today().isoformat()
    provenance = f"sha256:{source_sha256}" if source_sha256 else ""
    lines = [
        "---",
        "type: knowledge",
        "status: active",
        f"created: {today}",
        f"updated: {today}",
        "topic:",
        "scope: personal_memory",
        "local_only: true",
        f"source: {source}",
        "source_url:",
        "published:",
        "relevance: personal_chat_knowledge",
        "freshness: extracted_from_local_chat",
        "credibility: personal_record",
        "review_status: reviewed",
        f"provenance_source_sha256: {provenance}",
        f"contact: {contact}",
        "kind: 知识提炼",
        "tags: [资料/聊天知识]",
        "---",
        "",
        f"# {contact} · 聊天提炼",
        "",
        f"> 来源：[[{stem}]]（原始对话）",
        "",
    ]
    lines.extend(f"- {point}" for point in points)
    return "\n".join(lines).rstrip() + "\n"
