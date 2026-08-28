from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime

import yaml

from .ai_activity_models import ConversationMessage, ConversationSnapshot

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SPACE = re.compile(r"\s+")


def _invalid() -> ValueError:
    return ValueError("activity_render_invalid")


def _utc_timestamp(value: object, *, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if type(value) is not str or not value:
        raise _invalid()
    try:
        suffix = "+00:00" if value.endswith("Z") else ""
        parsed = datetime.fromisoformat(value.removesuffix("Z") + suffix)
    except ValueError:
        raise _invalid() from None
    if parsed.tzinfo is None:
        raise _invalid()
    normalized = parsed.astimezone(UTC)
    return normalized.isoformat(timespec="seconds").replace("+00:00", "Z")


def _optional_timestamp(value: str | None) -> str | None:
    try:
        return _utc_timestamp(value)
    except ValueError:
        return None


def _inline(value: object, *, fallback: str = "") -> str:
    if type(value) is not str:
        return fallback
    sanitized = "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in value
    )
    return _SPACE.sub(" ", sanitized).strip() or fallback


def _code(value: str) -> str:
    return _inline(value).replace("`", "'")


def _frontmatter(
    snapshot: ConversationSnapshot,
    provenance_sha256: str,
    imported_at: str,
) -> dict[str, object]:
    imported = _utc_timestamp(imported_at, required=True)
    assert imported is not None
    created = _optional_timestamp(snapshot.created_at) or imported
    updated = _optional_timestamp(snapshot.updated_at) or created
    return {
        "type": "source",
        "status": "active",
        "created": created[:10],
        "updated": updated[:10],
        "topic": "AI",
        "scope": "ai_activity",
        "local_only": True,
        "source": "Codex" if snapshot.provider.value == "codex" else "ChatGPT",
        "source_url": "",
        "published": imported[:10],
        "relevance": "work_history",
        "freshness": "imported_snapshot",
        "credibility": "primary_conversation_record",
        "review_status": "imported",
        "provenance_source_sha256": f"sha256:{provenance_sha256}",
        "platform": snapshot.provider.value,
        "provider": "openai",
        "conversation_id": snapshot.source_conversation_id,
        "conversation_version_sha256": f"sha256:{snapshot.content_sha256}",
        "imported_at": imported,
        "rag_excluded": True,
    }


def _message_lines(message: ConversationMessage) -> list[str]:
    role = "User" if message.role.casefold() == "user" else "Assistant"
    lines = [f"## {role}", "", f"- Message ID: `{_code(message.message_id)}`"]
    timestamp = _optional_timestamp(message.timestamp)
    if timestamp is not None:
        lines.append(f"- Timestamp: `{timestamp}`")
    if message.model:
        lines.append(f"- Model: `{_code(message.model)}`")
    if message.branch_id:
        lines.append(f"- Branch: `{_code(message.branch_id)}`")
    if message.parent_id:
        lines.append(f"- Parent: `{_code(message.parent_id)}`")
    if message.content_kind != "text":
        lines.append(f"- Content kind: `{_code(message.content_kind)}`")
    if message.attachment_refs:
        lines.append("- Attachments:")
        for item in message.attachment_refs:
            lines.append(f"  - `{_code(item)}`")
    lines.extend(("", message.text, ""))
    return lines


def render_transcript(
    snapshot: ConversationSnapshot,
    *,
    provenance_sha256: str,
    imported_at: str,
) -> str:
    """Render visible normalized messages without copying private raw fields."""

    if (
        not isinstance(snapshot, ConversationSnapshot)
        or type(provenance_sha256) is not str
        or not _SHA256.fullmatch(provenance_sha256)
    ):
        raise _invalid()
    metadata = _frontmatter(snapshot, provenance_sha256, imported_at)
    raw_frontmatter = yaml.safe_dump(
        metadata,
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
        width=4096,
    ).rstrip()
    title = _inline(snapshot.title, fallback="Untitled conversation")
    lines = ["---", raw_frontmatter, "---", "", f"# {title}", ""]
    for message in snapshot.messages:
        if message.visible:
            lines.extend(_message_lines(message))
    return "\n".join(lines).rstrip() + "\n"


def render_transcript_index(records: Sequence[object]) -> str:
    """Render deterministic Obsidian index Markdown for all imported conversations."""
    today = datetime.now(UTC).date().isoformat()
    frontmatter = {
        "type": "review",
        "status": "active",
        "created": today,
        "updated": today,
        "topic": "AI对话索引",
        "scope": "ai_activity",
        "local_only": True,
        "rag_excluded": True,
    }
    raw_frontmatter = yaml.safe_dump(
        frontmatter,
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
        width=4096,
    ).rstrip()
    lines = [
        "---",
        raw_frontmatter,
        "---",
        "",
        "# AI对话索引",
        "",
        "| 平台 | 标题 | 会话 ID | 更新时间 | 相对路径 |",
        "|---|---|---|---|---|",
    ]
    for record in records:
        provider_obj = getattr(record, "provider", None)
        provider_val = getattr(provider_obj, "value", str(provider_obj or ""))
        platform = "ChatGPT" if provider_val == "chatgpt" else "Codex"
        title = _inline(getattr(record, "title", ""), fallback="Untitled conversation")
        source_id = _code(getattr(record, "source_conversation_id", ""))
        updated = (getattr(record, "updated_at", "") or "")[:10]
        markdown_path = getattr(record, "markdown_path", "")
        link = f"[[{markdown_path}]]"
        lines.append(f"| {platform} | {title} | `{source_id}` | {updated} | {link} |")
    return "\n".join(lines).rstrip() + "\n"
