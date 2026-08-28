"""Apply a local-model review to cleaned transcripts.

Pure logic: the classifier is injected as a callable, so this is fully testable
without a running model. Given a transcript it keeps clean sessions (removing any
extra PII spans the model flagged), quarantines private sessions, and drops junk.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

_HEADER = "## "
_REDACTION = "[REDACTED]"
_INVALID_VERDICT = {
    "sensitive": True,
    "categories": ["模型响应无效"],
    "junk": False,
    "redact": [],
    "review_error": True,
}


def _is_string_list(value: object) -> bool:
    return type(value) is list and all(type(item) is str for item in value)


def _is_valid_verdict(verdict: object) -> bool:
    return (
        type(verdict) is dict
        and type(verdict.get("sensitive")) is bool
        and _is_string_list(verdict.get("categories"))
        and type(verdict.get("junk")) is bool
        and _is_string_list(verdict.get("redact"))
        and type(verdict.get("review_error")) is bool
    )


@dataclass(slots=True)
class Session:
    header: str
    body: list[str] = field(default_factory=list)

    def text(self) -> str:
        return "\n".join(self.body)


@dataclass(slots=True)
class ReviewResult:
    kept: list[Session]
    quarantined: list[Session]
    dropped: int
    redactions: int
    review_errors: int = 0


def parse_transcript(text: str) -> tuple[list[str], list[Session]]:
    """Split a transcript into its preamble (frontmatter + title) and sessions."""

    lines = text.splitlines()
    index = 0
    preamble: list[str] = []
    while index < len(lines) and not lines[index].startswith(_HEADER):
        preamble.append(lines[index])
        index += 1
    sessions: list[Session] = []
    while index < len(lines):
        session = Session(lines[index])
        index += 1
        while index < len(lines) and not lines[index].startswith(_HEADER):
            if lines[index].strip():
                session.body.append(lines[index])
            index += 1
        sessions.append(session)
    return preamble, sessions


def _redact_spans(body: list[str], spans: list[str]) -> list[str]:
    cleaned = []
    for line in body:
        for span in spans:
            if span:
                line = line.replace(span, _REDACTION)
        cleaned.append(line)
    return cleaned


def review_sessions(sessions: list[Session], classify: Callable[[str], dict]) -> ReviewResult:
    """Partition sessions with a classifier; redact flagged spans in kept ones.

    A session judged ``sensitive`` is quarantined whole (kept locally, out of the
    index); pure ``junk`` is dropped; anything else is kept with the model's
    ``redact`` spans removed in place.
    """

    kept: list[Session] = []
    quarantined: list[Session] = []
    dropped = redactions = review_errors = 0
    for session in sessions:
        try:
            verdict = classify(session.text())
        except Exception:
            verdict = dict(_INVALID_VERDICT)
        if not _is_valid_verdict(verdict):
            verdict = dict(_INVALID_VERDICT)
        if verdict.get("review_error"):
            review_errors += 1
        if verdict.get("sensitive"):
            quarantined.append(session)
            continue
        if verdict.get("junk"):
            dropped += 1
            continue
        spans = [s for s in (verdict.get("redact") or []) if isinstance(s, str) and s]
        if spans:
            session = Session(session.header, _redact_spans(session.body, spans))
            redactions += len(spans)
        kept.append(session)
    return ReviewResult(kept, quarantined, dropped, redactions, review_errors)


def _set_message_count(preamble: list[str], count: int) -> list[str]:
    return [re.sub(r"^messages: \d+", f"messages: {count}", line) for line in preamble]


def render_transcript(preamble: list[str], sessions: list[Session]) -> str:
    """Rebuild a transcript markdown from preamble + kept sessions."""

    count = sum(len(session.body) for session in sessions)
    lines = list(_set_message_count(preamble, count))
    for session in sessions:
        lines.append(session.header)
        lines.extend(session.body)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_quarantine(title: str, sessions: list[Session]) -> str:
    """Render quarantined sessions into a standalone (hidden, unindexed) note."""

    heading = f"# {title} · 敏感会话（已隔离，不进 RAG）"
    lines = ["---", "tags:", "  - 敏感隔离", "---", "", heading, ""]
    for session in sessions:
        lines.append(session.header)
        lines.extend(session.body)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
