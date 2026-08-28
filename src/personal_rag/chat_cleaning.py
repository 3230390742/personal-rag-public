"""Parse and clean WeChat (WeFlow) and QQ (QCE) JSON chat exports.

Runs entirely locally: parsing, noise filtering and anonymisation happen on the
machine with no model calls. Each conversation yields two views — an anonymised
per-contact transcript that is safe to index, and a style corpus containing only
the owner's own lines for personal-style extraction.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from personal_rag.safety import anonymize, assign_alias

ME = "我"
_SOURCE_LABEL = {"wechat": "微信", "qq": "QQ"}

# WeChat stores proprietary emoji in the Unicode Private Use Area; strip those
# plus zero-width marks so transcripts stay clean text. Built from integer code
# points to keep this source file free of invisible characters.
_NOISE_RANGES = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x200B, 0x200F), (0x2060, 0x2064))
_NOISE_CLASS = "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _NOISE_RANGES)
_NOISE_CHARS = re.compile(f"[{_NOISE_CLASS}]")
_WHITESPACE = re.compile("[ \t" + chr(0xA0) + "]+")


@dataclass(slots=True)
class Message:
    ts: int  # epoch seconds
    sender: str  # "me" or a stable id of the other party
    sender_name: str  # raw display name, before anonymisation
    text: str


@dataclass(slots=True)
class Chat:
    source: str  # "wechat" | "qq"
    kind: str  # 私聊/群聊/private/group
    contact_id: str  # stable id of the conversation (other party or room)
    contact_name: str
    messages: dict[str, Message] = field(default_factory=dict)  # msg_id -> Message


def _clean_text(text: str) -> str:
    return _WHITESPACE.sub(" ", _NOISE_CHARS.sub("", text)).strip()


def parse_weflow(data: dict) -> Chat | None:
    """Parse a WeChat WeFlow export (``isSend`` marks the owner)."""

    messages = data.get("messages")
    if not isinstance(messages, list):
        return None
    session = data.get("session") or {}
    contact_id = str(session.get("wxid") or session.get("displayName") or "未知联系人")
    contact_name = str(
        session.get("remark") or session.get("nickname") or session.get("displayName") or contact_id
    )
    chat = Chat("wechat", str(session.get("type") or "私聊"), contact_id, contact_name)
    for raw in messages:
        if not isinstance(raw, dict) or raw.get("localType") != 1:  # 1 = 文本消息
            continue
        text = _clean_text(str(raw.get("content") or ""))
        if not text:
            continue
        if raw.get("isSend") == 1:
            sender, name = "me", ME
        else:
            sender = str(raw.get("senderUsername") or contact_id)
            name = str(raw.get("senderDisplayName") or sender)
        msg_id = str(raw.get("platformMessageId") or raw.get("localId"))
        chat.messages[msg_id] = Message(int(raw.get("createTime") or 0), sender, name, text)
    return chat


def parse_qce(data: dict) -> Chat | None:
    """Parse a QQ qq-chat-exporter export (``chatInfo.selfUid`` marks the owner)."""

    messages = data.get("messages")
    if not isinstance(messages, list):
        return None
    info = data.get("chatInfo") or {}
    self_uid, self_uin = str(info.get("selfUid") or ""), str(info.get("selfUin") or "")
    contact_id = str(info.get("name") or "未知联系人")
    chat = Chat("qq", str(info.get("type") or "private"), contact_id, contact_id)
    for raw in messages:
        if not isinstance(raw, dict):
            continue
        if raw.get("system") or raw.get("recalled") or raw.get("type") != "type_1":
            continue
        content = raw.get("content")
        text = _clean_text(str(content.get("text") or "")) if isinstance(content, dict) else ""
        if not text:
            continue
        snd = raw.get("sender") or {}
        uid, uin = str(snd.get("uid") or ""), str(snd.get("uin") or "")
        if (self_uid and uid == self_uid) or (self_uin and uin == self_uin):
            sender, name = "me", ME
        else:
            sender = uid or uin or str(snd.get("name") or "未知")
            name = str(snd.get("remark") or snd.get("nickname") or snd.get("name") or sender)
        msg_id = str(raw.get("id") or raw.get("seq"))
        chat.messages[msg_id] = Message(int(raw.get("timestamp") or 0) // 1000, sender, name, text)
    return chat


def detect_and_parse(path: Path) -> Chat | None:
    """Sniff the export format from its top-level keys and parse accordingly."""

    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return None
    if "weflow" in data or ("session" in data and "messages" in data):
        return parse_weflow(data)
    if "chatInfo" in data:
        return parse_qce(data)
    return None


def load_chats(paths: Iterable[Path], *, warnings: list[str] | None = None) -> list[Chat]:
    """Parse every export, merging re-exports of one conversation and de-duping by id."""

    merged: dict[tuple[str, str], Chat] = {}
    for path in paths:
        try:
            chat = detect_and_parse(path)
        except (OSError, ValueError) as exc:
            if warnings is not None:
                warnings.append(f"解析失败 {path.name}: {exc}")
            continue
        if chat is None:
            if warnings is not None:
                warnings.append(f"无法识别格式，跳过: {path.name}")
            continue
        key = (chat.source, chat.contact_id)
        if key in merged:
            merged[key].messages.update(chat.messages)
        else:
            merged[key] = chat
    return list(merged.values())


def _ordered(chat: Chat) -> list[Message]:
    return sorted(chat.messages.values(), key=lambda message: message.ts)


def sessions(messages: list[Message], *, gap_seconds: int = 3600) -> list[list[Message]]:
    """Split a time-ordered message list into sessions on gaps over the threshold."""

    grouped: list[list[Message]] = []
    for message in messages:
        if not grouped or message.ts - grouped[-1][-1].ts > gap_seconds:
            grouped.append([message])
        else:
            grouped[-1].append(message)
    return grouped


def _safe_text_name(name: str) -> bool:
    """Whether a display name is distinctive enough to replace inside free text.

    A two-character Chinese name is indistinguishable from an ordinary word, so
    substituting it as a substring corrupts unrelated text (a contact nicknamed
    "哈哈" would rewrite every laugh). Names under three characters are therefore
    kept out of in-text replacement; their speaker label is still aliased via the
    stable id. Distinctive names (3+ chars) are safe to rewrite.
    """

    name = name.strip()
    return len(name) >= 3 and not name.isdigit() and name != ME


def register(chat: Chat, alias_map: dict[str, str], text_keys: dict[str, str]) -> str:
    """Populate aliases for one chat; return the contact's alias.

    ``alias_map`` maps every stable id (and contact id) to an alias, and drives
    speaker labels and file names. ``text_keys`` maps only *distinctive display
    names* to the same alias and is the only table applied inside message bodies,
    so opaque ids and ambiguous short names are never substring-matched in text.
    Run over all chats before rendering so cross-chat mentions stay consistent.
    """

    for message in chat.messages.values():
        if message.sender != "me":
            alias = assign_alias(message.sender, alias_map)
            if _safe_text_name(message.sender_name):
                text_keys.setdefault(message.sender_name, alias)
    return assign_alias(chat.contact_id, alias_map)


def _date(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts else "未知"


def _stamp(ts: int) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "未知时间"


def render_markdown(
    chat: Chat,
    alias_map: dict[str, str],
    text_keys: dict[str, str],
    *,
    gap_seconds: int = 3600,
) -> str:
    """Render an anonymised, session-grouped transcript with YAML frontmatter."""

    contact_alias = register(chat, alias_map, text_keys)
    ordered = _ordered(chat)
    label = _SOURCE_LABEL.get(chat.source, chat.source)
    span = f"{_date(ordered[0].ts)} ~ {_date(ordered[-1].ts)}" if ordered else "未知"
    lines = [
        "---",
        f"source: {chat.source}",
        f"contact: {contact_alias}",
        f"kind: {chat.kind}",
        f"messages: {len(ordered)}",
        f"date_range: {span}",
        "tags: [资料/聊天记录]",
        "---",
        "",
        f"# 与 {contact_alias} 的聊天（{label}·{chat.kind}）",
        "",
    ]
    for group in sessions(ordered, gap_seconds=gap_seconds):
        lines.append(f"## {_stamp(group[0].ts)}")
        for message in group:
            who = ME if message.sender == "me" else alias_map.get(message.sender, "联系人")
            lines.append(f"**{who}**：{anonymize(message.text, text_keys)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def style_lines(chat: Chat, alias_map: dict[str, str], text_keys: dict[str, str]) -> list[str]:
    """Return only the owner's own lines, anonymised, for style extraction."""

    register(chat, alias_map, text_keys)
    return [anonymize(m.text, text_keys) for m in _ordered(chat) if m.sender == "me"]
