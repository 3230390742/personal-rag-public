"""Conservative detection and marking of secrets and personal identifiers."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from personal_rag.models import Chunk


@dataclass(frozen=True, slots=True)
class SensitiveFinding:
    """A sensitive-looking span; ``preview`` is safe to log or display."""

    kind: str
    start: int
    end: int
    preview: str


_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    ),
    (
        "database_url",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^\s:/@]+:[^\s@]+@[^\s]+"
        ),
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|"
            r"client[_-]?secret|token|password|passwd|pwd)\b\s*[:=]\s*"
            r"[\"']?[^\s\"',;]{6,}"
        ),
    ),
    (
        "credential_assignment",
        re.compile(r"(?:密码|口令|密钥|令牌)\s*[:：=]\s*[\"']?[^\s\"',，；;]{4,}"),
    ),
    (
        "credential_statement",
        re.compile(
            r"(?i)\b(?:password|passphrase|secret|token)\s+(?:is|was)\s+"
            r"[\"']?[^\s\"',;]{4,}"
        ),
    ),
    (
        "email",
        re.compile(r"(?i)(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])"),
    ),
    ("mainland_china_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "mainland_china_id",
        re.compile(
            r"(?<!\d)(?:\d{6}(?:19|20)\d{2}(?:0[1-9]|1[0-2])"
            r"(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]|\d{15})(?!\d)"
        ),
    ),
    # Anchored on a 'QQ'/'微信' label so ordinary mentions ("发微信给你") are not
    # flagged; recall is intentionally traded for precision on these noisy IDs.
    (
        "qq_number",
        re.compile(r"(?i)(?:扣扣|qq)\s*(?:号码?)?\s*[:：是]\s*[1-9]\d{4,10}(?!\d)"),
    ),
    (
        "wechat_id",
        re.compile(
            r"(?i)(?:微信|weixin|wechat|wx|vx)\s*(?:号码?|id)?\s*[:：是为]"
            r"\s*[a-zA-Z][a-zA-Z0-9_-]{5,19}"
        ),
    ),
)

_BANK_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def _masked(value: str) -> str:
    if "PRIVATE KEY" in value:
        return "-----BEGIN *** PRIVATE KEY-----"
    compact = value.strip()
    if len(compact) <= 6:
        return "*" * len(compact)
    return f"{compact[:2]}{'*' * min(12, len(compact) - 4)}{compact[-2:]}"


def scan_sensitive(text: str) -> list[SensitiveFinding]:
    """Return sensitive-looking spans without exposing their full values."""

    findings: list[SensitiveFinding] = [
        SensitiveFinding(kind, match.start(), match.end(), _masked(match.group(0)))
        for kind, pattern in _PATTERNS
        for match in pattern.finditer(text)
    ]
    for match in _BANK_CARD_CANDIDATE.finditer(text):
        digits = "".join(character for character in match.group(0) if character.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            findings.append(
                SensitiveFinding(
                    "bank_card",
                    match.start(),
                    match.end(),
                    _masked(match.group(0)),
                )
            )
    return sorted(findings, key=lambda finding: (finding.start, finding.end, finding.kind))


def _passes_luhn(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        value = int(character)
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


detect_sensitive = scan_sensitive


def contains_sensitive(text: str) -> bool:
    return bool(scan_sensitive(text))


def mark_sensitive(chunk: Chunk) -> Chunk:
    """Return a chunk with its sensitive flag and finding types populated."""

    # Filenames and spreadsheet/page locators are sent as citation metadata, so they
    # receive the same protection as the chunk body.
    inspectable = f"{chunk.source_path.name}\n{chunk.locator}\n{chunk.text}"
    findings = scan_sensitive(inspectable)
    if not findings:
        return chunk

    metadata = dict(chunk.metadata)
    metadata["sensitive_types"] = sorted({finding.kind for finding in findings})
    return replace(chunk, metadata=metadata, sensitive=True)


def mark_sensitive_chunks(chunks: Iterable[Chunk]) -> list[Chunk]:
    return [mark_sensitive(chunk) for chunk in chunks]


def redact_sensitive(text: str, *, replacement: str = "[REDACTED]") -> str:
    """Redact detected spans, merging overlaps from multiple detectors."""

    intervals = sorted((finding.start, finding.end) for finding in scan_sensitive(text))
    if not intervals:
        return text

    merged: list[tuple[int, int]] = []
    for start, end in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    output = text
    for start, end in reversed(merged):
        output = f"{output[:start]}{replacement}{output[end:]}"
    return output


_TRUSTED_SHA256_FIELDS = frozenset({"source_hash", "provenance_source_sha256"})
_TRUSTED_HEX_FIELDS = frozenset({"audit_id"})
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _trusted_frontmatter_digest(line: str) -> str | None:
    content = line.rstrip("\r\n")
    if ":" not in content:
        return None
    raw_key, raw_value = content.split(":", 1)
    key = raw_key.strip().strip("\"'")
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if key in _TRUSTED_SHA256_FIELDS:
        prefix = "sha256:"
        digest = value.removeprefix(prefix)
        return value if value.startswith(prefix) and _HEX64.fullmatch(digest) else None
    if key in _TRUSTED_HEX_FIELDS and _HEX64.fullmatch(value):
        return value
    return None


def _protect_trusted_document_digests(text: str) -> tuple[str, dict[str, str]]:
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != "---":
        return text, {}
    replacements: dict[str, str] = {}
    for index in range(1, len(lines)):
        if lines[index].rstrip("\r\n") == "---":
            break
        value = _trusted_frontmatter_digest(lines[index])
        if value is None:
            continue
        marker = f"__PROTECTED_DIGEST_{'X' * (len(replacements) + 1)}__"
        while marker in text:
            marker += "X"
        lines[index] = lines[index].replace(value, marker, 1)
        replacements[marker] = value
    return "".join(lines), replacements


def scan_sensitive_document(text: str) -> list[SensitiveFinding]:
    """Scan a Markdown document while ignoring strict generated digest fields."""

    protected, _replacements = _protect_trusted_document_digests(text)
    return scan_sensitive(protected)


def redact_sensitive_document(text: str, *, replacement: str = "[REDACTED]") -> str:
    """Redact document PII without corrupting strict generated digest fields."""

    protected, replacements = _protect_trusted_document_digests(text)
    redacted = redact_sensitive(protected, replacement=replacement)
    for marker, value in replacements.items():
        redacted = redacted.replace(marker, value)
    return redacted


# --- Reversible pseudonymisation of names and chat handles ----------------------
#
# ``redact_sensitive`` strips secrets irreversibly. Conversation logs also need
# *reversible* handling of names, nicknames and handles: each real identifier maps
# to one stable alias so the dialogue stays readable, while the real-name map is
# kept out of version control. Discovering identifiers (from export metadata or NER)
# is the caller's job; these helpers only assign, apply and persist the mapping.

_ALIAS_PREFIX = "联系人"


def _column_label(index: int) -> str:
    """Map 0->'A', 25->'Z', 26->'AA' for an unbounded, readable alias series."""

    label = ""
    position = index + 1
    while position > 0:
        position, remainder = divmod(position - 1, 26)
        label = chr(ord("A") + remainder) + label
    return label


def assign_alias(identifier: str, mapping: dict[str, str], *, prefix: str = _ALIAS_PREFIX) -> str:
    """Return a stable alias for ``identifier``, creating one when first seen.

    ``mapping`` (real identifier -> alias) is mutated in place so repeated calls
    across a corpus stay consistent. New aliases continue the ``prefix`` series
    (联系人A, 联系人B, ...) and never collide with aliases already in the map.
    """

    identifier = identifier.strip()
    if not identifier:
        return identifier
    if identifier in mapping:
        return mapping[identifier]

    used = {alias for alias in mapping.values() if alias.startswith(prefix)}
    position = len(used)
    alias = f"{prefix}{_column_label(position)}"
    while alias in used:
        position += 1
        alias = f"{prefix}{_column_label(position)}"
    mapping[identifier] = alias
    return alias


def pseudonymize(text: str, mapping: dict[str, str]) -> str:
    """Replace every known identifier in ``text`` with its alias.

    Longer identifiers are substituted first so a '张三' entry never partially
    rewrites '张三丰'. Only keys already present in ``mapping`` are replaced; use
    :func:`assign_alias` to register identifiers discovered from export metadata.
    """

    for identifier in sorted((key for key in mapping if key), key=len, reverse=True):
        text = text.replace(identifier, mapping[identifier])
    return text


def anonymize(text: str, mapping: dict[str, str], *, replacement: str = "[REDACTED]") -> str:
    """Pseudonymise known names first, then redact structural secrets and PII.

    Names become stable aliases so the result stays readable; phones, IDs, keys
    and other detected spans are then removed irreversibly.
    """

    return redact_sensitive(pseudonymize(text, mapping), replacement=replacement)


def load_alias_map(path: str | Path) -> dict[str, str]:
    """Load a real-identifier -> alias map, returning an empty map when absent."""

    file = Path(path)
    if not file.exists():
        return {}
    data = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"化名映射文件应为 JSON 对象: {file}")
    return {str(key): str(value) for key, value in data.items()}


def save_alias_map(path: str | Path, mapping: dict[str, str]) -> None:
    """Persist the alias map as UTF-8 JSON, creating parent directories.

    The file lists real names and must never be committed; keep it under the
    gitignored data directory (e.g. ``<data_dir>/anonymize/alias_map.json``).
    """

    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(mapping, ensure_ascii=False, indent=2, sort_keys=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=file.parent,
            prefix=file.name + ".",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(payload + "\n")
        os.replace(temporary_path, file)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
