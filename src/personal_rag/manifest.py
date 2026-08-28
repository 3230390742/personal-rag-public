"""Atomic manifest for incremental document indexing."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(slots=True)
class ManifestEntry:
    path: str
    size: int
    mtime_ns: int
    sha256: str
    chunk_count: int
    status: str = "indexed"
    warning: str = ""


class Manifest:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.signature: str = ""
        self.entries: dict[str, ManifestEntry] = {}
        self.load()

    def load(self) -> None:
        if not self.path.exists():
            return
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        self.signature = str(payload.get("signature", ""))
        self.entries = {
            key: ManifestEntry(**value) for key, value in payload.get("documents", {}).items()
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "signature": self.signature,
            "documents": {key: asdict(value) for key, value in sorted(self.entries.items())},
        }
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.replace(temporary, self.path)

    @staticmethod
    def key(path: Path) -> str:
        return str(path.resolve()).casefold()

    def get(self, path: Path) -> ManifestEntry | None:
        return self.entries.get(self.key(path))

    def set(self, path: Path, entry: ManifestEntry) -> None:
        self.entries[self.key(path)] = entry

    def remove(self, path: Path) -> None:
        self.entries.pop(self.key(path), None)
