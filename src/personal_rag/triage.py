"""Automated triage for notes in 00_Inbox/ based on the vault's scoring rubric."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .safety import scan_sensitive

_TRIAGE_RULES_PATH = Path("06_Skills/自动归档规则.md")
_INBOX_PATH = Path("00_Inbox")
_SKIP_NAMES = frozenset({"收件箱说明.md"})
_EXCLUDED_NAMES = frozenset({
    ".obsidian", ".git", "__pycache__", "node_modules", ".venv",
})

_TRIAGE_SYSTEM = """\
你是知识库自动归档助手。根据以下评分规则，对笔记进行评分和分级。

评分规则：每项 0-2 分
- 相关性：0=与AI学习无关, 1=间接相关, 2=直接支持AI研究或报告
- 新鲜度：0=已失效, 1=日期不明或需复核, 2=日期/版本明确且有效
- 价值度：0=重复空泛, 1=有启发但证据弱, 2=权威独特可验证
- 可输出性：0=无法转成输出, 1=可作背景, 2=可形成论点/证据/案例
- 关联性：0=无连接, 1=可连一个主题, 2=可连多个来源/知识/报告

等级：S(9-10)→03_Topics/AI  A(7-8)→01_Sources+02_Knowledge  B(5-6)→01_Sources
      C(3-4)→05_Review/归档  D(0-2)→留原位标忽略

返回严格JSON（只返回JSON，不要其他内容）：
{
  "score": <int 0-10>,
  "grade": "<S|A|B|C|D>",
  "reason": "<50字以内中文说明>",
  "target_dir": "<目标目录相对路径或空字符串表示留原位>"
}"""

_GRADE_TARGET: dict[str, str] = {
    "S": "03_Topics/AI",
    "A": "01_Sources",
    "B": "01_Sources",
    "C": "05_Review/归档",
    "D": "",
}


@dataclass(frozen=True, slots=True)
class TriageResult:
    path: Path
    score: int
    grade: str
    reason: str
    target_dir: str
    error: str = ""

    @property
    def has_error(self) -> bool:
        return bool(self.error)


def _read_rules(vault_root: Path) -> str:
    rules_path = vault_root / _TRIAGE_RULES_PATH
    try:
        return rules_path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _extract_summary(text: str, max_chars: int = 600) -> str:
    """Return the first meaningful content of a note, stripping frontmatter."""
    stripped = text.strip()
    if stripped.startswith("---"):
        end = stripped.find("\n---", 3)
        if end != -1:
            stripped = stripped[end + 4:].strip()
    return stripped[:max_chars]


def _call_llm(messages: list[dict[str, str]], complete_text) -> str:
    """Make a non-streaming provider call and return the text."""
    return complete_text(messages, max_tokens=256, temperature=0)


def _parse_llm_result(raw: str) -> tuple[int, str, str, str]:
    """Return (score, grade, reason, target_dir); raise ValueError on bad output."""
    # Strip markdown code fences if present
    cleaned = raw
    if "```" in cleaned:
        cleaned = cleaned[cleaned.find("{"):cleaned.rfind("}") + 1]
    data: Any = json.loads(cleaned)
    score = int(data["score"])
    grade = str(data["grade"]).upper()
    reason = str(data.get("reason", ""))[:100]
    target_dir = _GRADE_TARGET.get(grade, "")
    return score, grade, reason, target_dir


def triage_note(
    path: Path,
    vault_root: Path,
    *,
    complete_text,
) -> TriageResult:
    """Score and grade one Inbox note via LLM. Returns a TriageResult."""
    try:
        raw_text = path.read_bytes().decode("utf-8", errors="replace")
    except OSError as exc:
        return TriageResult(path, 0, "D", "", "", error=str(exc))

    # Block notes that contain sensitive content from going to the cloud LLM
    summary = _extract_summary(raw_text)
    if scan_sensitive(summary):
        return TriageResult(path, 0, "D", "包含敏感内容，跳过云端分类", "", error="sensitive")

    rules = _read_rules(vault_root)
    user_content = (
        f"请对以下笔记进行评分和分级。\n\n文件名：{path.name}\n\n内容摘要：\n{summary}"
    )
    if rules:
        user_content = f"归档规则参考：\n{rules[:800]}\n\n{user_content}"

    messages = [
        {"role": "system", "content": _TRIAGE_SYSTEM},
        {"role": "user", "content": user_content},
    ]
    try:
        raw = _call_llm(messages, complete_text)
        score, grade, reason, target_dir = _parse_llm_result(raw)
        return TriageResult(path, score, grade, reason, target_dir)
    except Exception as exc:
        return TriageResult(path, 0, "D", "", "", error=f"LLM error: {exc}")


def _write_triage_frontmatter(path: Path, result: TriageResult) -> None:
    """Patch frontmatter of a note in-place with triage metadata."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return

    today = datetime.now(UTC).date().isoformat()
    triage_fields = {
        "triage_score": result.score,
        "triage_grade": result.grade,
        "triaged_at": today,
        "triage_reason": result.reason,
    }

    if text.strip().startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            fm_block = text[3:end]
            try:
                fm: dict = yaml.safe_load(fm_block) or {}
            except yaml.YAMLError:
                fm = {}
            fm.update(triage_fields)
            new_fm = yaml.dump(fm, allow_unicode=True, default_flow_style=False, sort_keys=False)
            new_text = f"---\n{new_fm}---{text[end + 4:]}"
            path.write_text(new_text, encoding="utf-8")
            return

    # No frontmatter — prepend one
    fm_yaml = yaml.dump(triage_fields, allow_unicode=True, default_flow_style=False)
    path.write_text(f"---\n{fm_yaml}---\n\n{text}", encoding="utf-8")


def _safe_move(src: Path, dest_dir: Path) -> Path:
    """Move src into dest_dir, creating it if needed. Returns the new path."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    counter = 0
    while dest.exists():
        counter += 1
        dest = dest_dir / f"{src.stem}_{counter}{src.suffix}"
    shutil.move(str(src), str(dest))
    return dest


def iter_inbox_files(vault_root: Path) -> list[Path]:
    """Return all non-hidden .md files under 00_Inbox/, excluding known skip names."""
    inbox = vault_root / _INBOX_PATH
    if not inbox.is_dir():
        return []
    results: list[Path] = []
    for child in sorted(inbox.rglob("*.md")):
        parts = child.relative_to(inbox).parts
        if any(part in _EXCLUDED_NAMES or part.startswith(".") for part in parts):
            continue
        if child.name in _SKIP_NAMES:
            continue
        results.append(child)
    return results


def apply_triage(
    vault_root: Path,
    results: list[TriageResult],
    *,
    dry_run: bool = True,
    audit_path: Path | None = None,
) -> list[tuple[Path, Path | None, str]]:
    """Apply triage decisions to files.

    Returns a list of (original_path, new_path_or_None, status) tuples.
    When dry_run=True, no files are moved or modified.
    """
    outcome: list[tuple[Path, Path | None, str]] = []
    for result in results:
        if result.has_error:
            outcome.append((result.path, None, f"skip: {result.error}"))
            continue
        if not dry_run:
            _write_triage_frontmatter(result.path, result)
        if result.grade == "D" or not result.target_dir:
            outcome.append((result.path, None, f"留原位 (grade={result.grade})"))
            continue
        dest_dir = vault_root / result.target_dir
        if dry_run:
            outcome.append((result.path, dest_dir / result.path.name, "preview"))
        else:
            new_path = _safe_move(result.path, dest_dir)
            outcome.append((result.path, new_path, "moved"))
            if audit_path is not None:
                import json as _json
                audit_path.parent.mkdir(parents=True, exist_ok=True)
                entry = {
                    "ts": datetime.now(UTC).isoformat(),
                    "src": str(result.path),
                    "dest": str(new_path),
                    "grade": result.grade,
                    "score": result.score,
                    "reason": result.reason,
                }
                with audit_path.open("a", encoding="utf-8") as f:
                    f.write(_json.dumps(entry, ensure_ascii=False) + "\n")
    return outcome
