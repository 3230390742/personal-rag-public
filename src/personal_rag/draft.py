"""Auto-draft weekly review notes from daily reports and recent knowledge cards."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

_DAILY_REPORT_DIR = Path("05_Review/每日简报")
_KNOWLEDGE_DIR = Path("02_Knowledge/AI")
_WEEKLY_REVIEW_DIR = Path("05_Review/每周复盘")
_FRONTMATTER_RE = re.compile(r"^---\n.*?\n---\n", re.DOTALL)
_MAX_REPORT_CHARS = 1200
_MAX_KNOWLEDGE_CHARS = 800

_DRAFT_SYSTEM = """\
你是一个帮助 AI 学生整理周复盘笔记的助手。
根据提供的本周日报摘要和新增知识卡片，生成一份简洁的周复盘草稿。

输出格式：
## 本周进展
（2-3条最重要的进展，用要点列表）

## 新增知识卡片
（本周新增的关键概念或方法，1-2条）

## 待解决问题
（还没弄清楚的、下周需要继续的，1-2条）

## 下一步
（具体的下一步行动，1-2条）

要求：
- 内容必须基于提供的日报和知识卡片
- 简洁、可操作；不要泛泛而谈
- 用中文，专业术语可保留英文
- 不超过400字"""


@dataclass(frozen=True, slots=True)
class DraftResult:
    path: str
    week_label: str
    daily_reports_count: int
    knowledge_cards_count: int


def _strip_frontmatter(text: str) -> str:
    return _FRONTMATTER_RE.sub("", text, count=1).strip()


def _get_week_label(today: date) -> str:
    """Return a label like '2026-W27'."""
    iso = today.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def _collect_daily_reports(vault_root: Path, days: int = 7) -> list[tuple[str, str]]:
    """Return (date_str, content) pairs for the last N days."""
    report_dir = vault_root / _DAILY_REPORT_DIR
    if not report_dir.is_dir():
        return []
    today = date.today()
    cutoff = today - timedelta(days=days)
    results: list[tuple[str, str]] = []
    for md_file in sorted(report_dir.glob("*.md")):
        # Try to extract the date from the filename (e.g. "2026-06-29 AI 日报.md")
        date_match = re.match(r"(\d{4}-\d{2}-\d{2})", md_file.name)
        if not date_match:
            continue
        try:
            file_date = date.fromisoformat(date_match.group(1))
        except ValueError:
            continue
        if file_date < cutoff or file_date > today:
            continue
        try:
            text = md_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        body = _strip_frontmatter(text)[:_MAX_REPORT_CHARS]
        results.append((file_date.isoformat(), body))
    return results


def _collect_recent_knowledge(vault_root: Path, days: int = 7) -> list[tuple[str, str]]:
    """Return (filename, content) for knowledge cards updated in the last N days."""
    knowledge_dir = vault_root / _KNOWLEDGE_DIR
    if not knowledge_dir.is_dir():
        return []
    today = date.today()
    cutoff = today - timedelta(days=days)
    results: list[tuple[str, str]] = []
    for md_file in sorted(knowledge_dir.rglob("*.md")):
        try:
            mtime = datetime.fromtimestamp(md_file.stat().st_mtime, UTC).date()
        except OSError:
            continue
        if mtime < cutoff:
            continue
        try:
            text = md_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Check frontmatter updated field as well
        fm_match = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
        if fm_match:
            updated_match = re.search(r"updated:\s*(\d{4}-\d{2}-\d{2})", fm_match.group(1))
            if updated_match:
                try:
                    updated_date = date.fromisoformat(updated_match.group(1))
                    if updated_date < cutoff:
                        continue
                except ValueError:
                    pass
        body = _strip_frontmatter(text)[:_MAX_KNOWLEDGE_CHARS]
        results.append((md_file.stem, body))
    return results


def _call_llm(
    user_content: str,
    *,
    complete_text,
) -> str:
    return complete_text(
        [
            {"role": "system", "content": _DRAFT_SYSTEM},
            {"role": "user", "content": user_content},
        ],
        max_tokens=700,
        temperature=0.3,
    )


def draft_weekly_review(
    vault_root: Path,
    *,
    complete_text=None,
    days: int = 7,
    dry_run: bool = False,
    today: date | None = None,
) -> DraftResult:
    """Generate a weekly review draft and optionally write it to the vault."""
    current_date = today or date.today()
    week_label = _get_week_label(current_date)

    daily_reports = _collect_daily_reports(vault_root, days)
    knowledge_cards = _collect_recent_knowledge(vault_root, days)

    if not daily_reports and not knowledge_cards:
        raise ValueError(f"最近 {days} 天没有找到日报或知识卡片，无法生成草稿。")

    # Build user prompt
    parts: list[str] = [f"本周（{week_label}）草稿生成请求：\n"]
    if daily_reports:
        parts.append("## 本周日报摘要\n")
        for date_str, content in daily_reports:
            parts.append(f"### {date_str}\n{content}\n")
    if knowledge_cards:
        parts.append("## 本周新增知识卡片\n")
        for name, content in knowledge_cards:
            parts.append(f"### {name}\n{content}\n")

    user_content = "\n".join(parts)

    if dry_run:
        draft_text = "(干运行模式：LLM未调用，草稿未生成)"
    else:
        if complete_text is None:
            raise ValueError("complete_text is required when dry_run is false")
        draft_text = _call_llm(user_content, complete_text=complete_text)

    # Build output markdown
    frontmatter = (
        "---\n"
        "type: review\n"
        "status: draft\n"
        f"created: {current_date.isoformat()}\n"
        f"updated: {current_date.isoformat()}\n"
        "topic: AI\n"
        "scope: ai_research\n"
        "local_only: false\n"
        "source: personal-rag draft\n"
        "tags:\n"
        "  - AI/周复盘\n"
        "---\n\n"
    )
    body = (
        f"# {week_label} AI 学习周复盘\n\n"
        f"> 草稿由 personal-rag draft 自动生成于 {current_date.isoformat()}，"
        f"来源：{len(daily_reports)} 份日报，{len(knowledge_cards)} 张知识卡片。"
        "内容需人工复核和补充。\n\n"
        f"{draft_text}\n"
    )
    markdown = frontmatter + body

    output_dir = vault_root / _WEEKLY_REVIEW_DIR
    output_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{week_label} AI 学习复盘草稿.md"
    output_path = output_dir / filename
    if not dry_run:
        output_path.write_text(markdown, encoding="utf-8")
    relative = (output_dir / filename).relative_to(vault_root).as_posix()
    return DraftResult(
        path=relative,
        week_label=week_label,
        daily_reports_count=len(daily_reports),
        knowledge_cards_count=len(knowledge_cards),
    )
