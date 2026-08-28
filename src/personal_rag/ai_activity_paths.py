from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

_ERROR_MESSAGES = {
    "outside_trusted_root": "outside trusted root",
    "reparse_path_forbidden": "reparse path forbidden",
    "trusted_path_unavailable": "trusted path unavailable",
}


class ActivityPathError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code if code in _ERROR_MESSAGES else "trusted_path_unavailable"
        super().__init__(_ERROR_MESSAGES[self.code])


def _is_reparse_point(path: Path) -> bool:
    try:
        path_stat = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise ActivityPathError("trusted_path_unavailable") from None
    attributes = getattr(path_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag or stat.S_ISLNK(path_stat.st_mode))


def _absolute_lexical(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _reject_dot_dot(path: Path) -> None:
    if ".." in path.parts:
        raise ActivityPathError("outside_trusted_root")


def _require_lexical_containment(root: Path, candidate: Path) -> Path:
    _reject_dot_dot(candidate)
    absolute = _absolute_lexical(candidate)
    try:
        absolute.relative_to(root)
    except ValueError:
        raise ActivityPathError("outside_trusted_root") from None
    return absolute


def _reject_reparse_chain(root: Path, candidate: Path) -> None:
    current = candidate
    while True:
        if _is_reparse_point(current):
            raise ActivityPathError("reparse_path_forbidden")
        if current == root:
            return
        parent = current.parent
        if parent == current:
            raise ActivityPathError("outside_trusted_root")
        current = parent


def _require_resolved_containment(root: Path, candidate: Path) -> None:
    try:
        resolved_root = root.resolve(strict=False)
        resolved_candidate = candidate.resolve(strict=False)
        resolved_candidate.relative_to(resolved_root)
    except ValueError:
        raise ActivityPathError("outside_trusted_root") from None
    except OSError:
        raise ActivityPathError("trusted_path_unavailable") from None


@dataclass(frozen=True, slots=True)
class ActivityPaths:
    vault_root: Path
    data_root: Path
    manifest: Path
    chatgpt_inbox: Path
    transcript_root: Path
    candidate_root: Path
    knowledge_candidate_root: Path
    local_task_root: Path
    published_task_root: Path

    @classmethod
    def for_vault(cls, vault_root: str | Path) -> ActivityPaths:
        root = _absolute_lexical(Path(vault_root))
        data_root = root / "data" / "ai_activity"
        return cls(
            vault_root=root,
            data_root=data_root,
            manifest=data_root / "manifest.sqlite",
            chatgpt_inbox=data_root / "inbox" / "chatgpt",
            transcript_root=root / "01_Sources" / "AI对话",
            candidate_root=root / "00_Inbox" / "AI任务候选",
            knowledge_candidate_root=root / "00_Inbox" / "AI知识候选",
            local_task_root=root / "03_Topics" / "项目" / "AI任务" / "本地",
            published_task_root=root / "03_Topics" / "项目" / "AI任务" / "可提交",
        )

    def relative_to_vault(self, path: str | Path) -> str:
        return self._relative_to(self.vault_root, Path(path), self.vault_root)

    def relative_to_data(self, path: str | Path) -> str:
        return self._relative_to(self.data_root, Path(path), self.vault_root)

    @staticmethod
    def _relative_to(root: Path, path: Path, trust_root: Path) -> str:
        try:
            candidate = _require_lexical_containment(root, path)
            _reject_reparse_chain(trust_root, candidate)
            _require_resolved_containment(root, candidate)
            return candidate.relative_to(root).as_posix()
        except ActivityPathError as error:
            code = error.code
        except OSError:
            code = "trusted_path_unavailable"
        raise ActivityPathError(code) from None
