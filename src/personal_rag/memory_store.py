"""Persistent user memory store for ai_research profile."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from personal_rag.safety import contains_sensitive

_MAX_ENTRIES = 50
_MAX_CONTEXT_CHARS = 800


@dataclass(slots=True)
class UserMemory:
    key: str
    value: str
    updated_at: str


class MemoryStore:
    """JSON-backed store for stable user facts (preferences, identity, goals)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    # ------------------------------------------------------------------ load

    def load(self) -> list[UserMemory]:
        if not self.path.exists():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        entries: list[UserMemory] = []
        for item in raw if isinstance(raw, list) else []:
            if (
                isinstance(item, dict)
                and isinstance(item.get("key"), str)
                and isinstance(item.get("value"), str)
                and isinstance(item.get("updated_at"), str)
            ):
                entries.append(UserMemory(**{k: item[k] for k in ("key", "value", "updated_at")}))
        return entries

    # ---------------------------------------------------------------- write

    def upsert(self, key: str, value: str) -> None:
        key = key.strip()
        value = value.strip()
        if not key or not value:
            raise ValueError("key and value must not be empty")
        entries = self.load()
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        for entry in entries:
            if entry.key == key:
                entry.value = value
                entry.updated_at = now
                break
        else:
            entries.append(UserMemory(key=key, value=value, updated_at=now))
        # Enforce cap: drop oldest entries first
        if len(entries) > _MAX_ENTRIES:
            entries.sort(key=lambda e: e.updated_at)
            entries = entries[-_MAX_ENTRIES:]
        self._write(entries)

    def delete(self, key: str) -> bool:
        entries = self.load()
        original_count = len(entries)
        entries = [e for e in entries if e.key != key]
        if len(entries) < original_count:
            self._write(entries)
            return True
        return False

    def clear(self) -> None:
        self._write([])

    # ------------------------------------------------------------ serialise

    def to_context_string(self) -> str:
        """Return a short human-readable summary for injection into prompts.

        Entries whose value looks like a secret or personal identifier are
        dropped: this text can be sent to the cloud model, so it must never
        carry a key/token/credential that a user manually stored.
        """
        entries = self.load()
        lines = [f"- {e.value}" for e in entries if not contains_sensitive(e.value)]
        if not lines:
            return ""
        result = "\n".join(lines)
        if len(result) > _MAX_CONTEXT_CHARS:
            result = result[:_MAX_CONTEXT_CHARS].rsplit("\n", 1)[0]
        return result

    # ---------------------------------------------------------------- utils

    def keys(self) -> list[str]:
        return [e.key for e in self.load()]

    def _write(self, entries: list[UserMemory]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps([asdict(e) for e in entries], ensure_ascii=False, indent=2)
        tmp: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=self.path.name + ".",
                suffix=".tmp",
                delete=False,
            ) as f:
                tmp = Path(f.name)
                f.write(payload)
            os.replace(tmp, self.path)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
