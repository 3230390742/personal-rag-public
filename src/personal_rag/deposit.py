"""Write AI answer drafts into the Obsidian Inbox."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from personal_rag.answer_modes import AnswerMode, coerce_answer_mode
from personal_rag.profile_types import ProfileName

_MAX_TITLE_CHARS = 40
_FALLBACK_TITLE = "未命名沉淀"
_DEPOSIT_DIR = Path("00_Inbox") / "AI沉淀"


class DepositError(ValueError):
    """Raised when a deposit draft cannot be written safely."""


@dataclass(frozen=True, slots=True)
class DepositSource:
    chunk_id: str
    document_id_hash: str
    locator: str
    score: float | None = None


@dataclass(frozen=True, slots=True)
class DepositInput:
    profile: ProfileName
    question: str
    answer: str
    reasoning: str = ""
    sources: tuple[DepositSource, ...] = ()
    answer_mode: AnswerMode = AnswerMode.HYBRID
    session_id: str | None = None


@dataclass(frozen=True, slots=True)
class DepositResult:
    path: str
    title: str
    created: bool
    near_duplicate: dict[str, object] | None = None


def slugify_deposit_title(question: str) -> str:
    """Return a readable title safe for an Obsidian filename stem."""

    normalized = re.sub(r"\s+", " ", question).strip()
    allowed = "".join(
        char
        for char in normalized
        if "\u4e00" <= char <= "\u9fff"
        or (char.isascii() and char.isalnum())
        or char in {" ", "-"}
    )
    title = re.sub(r"\s+", " ", allowed).strip(" -")
    if not title:
        return _FALLBACK_TITLE
    return title[:_MAX_TITLE_CHARS].strip(" -") or _FALLBACK_TITLE


def render_deposit_markdown(payload: DepositInput, today: date) -> tuple[str, str]:
    """Render a Markdown Inbox draft and return the rendered title."""

    title = slugify_deposit_title(payload.question)
    answer_mode = coerce_answer_mode(payload.answer_mode)
    frontmatter = "\n".join(
        [
            "---",
            "type: source",
            "status: inbox",
            f"created: {today.isoformat()}",
            f"updated: {today.isoformat()}",
            "topic: AI",
            "source: AI 研究问答",
            "source_url:",
            "published:",
            "relevance: 待判断",
            "freshness: 待判断",
            "credibility: mixed",
            f"scope: {payload.profile.value}",
            f"answer_mode: {answer_mode.value}",
            f"session_id: {_yaml_scalar(payload.session_id)}",
            "tags:",
            "  - AI/沉淀候选",
            "---",
        ]
    )
    body = "\n\n".join(
        [
            f"# {title}",
            f"## 原问题\n\n{payload.question.strip()}",
            f"## 回答草稿\n\n{payload.answer.strip()}",
            f"## 本地来源卡片\n\n{_render_sources(payload.sources)}",
            (
                "## 模型补充风险\n\n"
                "- 如果回答包含“模型补充（未被本地知识库验证）”，进入正式知识卡片前"
                "必须补来源，或改写为待验证假设。"
            ),
            (
                "## Inbox 五项检查\n\n"
                "- 相关性：待判断\n"
                "- 新鲜度：待判断\n"
                "- 价值度：待判断\n"
                "- 可输出性：待判断\n"
                "- 关联性：待判断"
            ),
            (
                "## 建议下一步\n\n"
                "- [ ] 拆成一张或多张 `02_Knowledge` 知识卡片\n"
                "- [ ] 如需作为事实引用，补入 `01_Sources` 原始来源\n"
                "- [ ] 链接到相关 `03_Topics/AI` 主题或报告草稿"
            ),
        ]
    )
    return f"{frontmatter}\n\n{body}\n", title


def write_deposit(
    vault_root: Path,
    payload: DepositInput,
    today: date | None = None,
) -> DepositResult:
    """Write a deposit draft under the vault Inbox and return its relative path."""

    if payload.profile is not ProfileName.AI_RESEARCH:
        raise DepositError("deposit only supports ai_research")
    if not payload.answer.strip():
        raise DepositError("answer is empty")
    current_date = today or date.today()
    markdown, title = render_deposit_markdown(payload, current_date)
    target, relative_path = _unique_path(vault_root, current_date, title)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(markdown, encoding="utf-8")
    return DepositResult(path=relative_path, title=title, created=True)


def _filename_slug(title: str) -> str:
    slug = re.sub(r"\s+", "-", title).strip("-")
    return re.sub(r"-{2,}", "-", slug) or _FALLBACK_TITLE


def _render_sources(sources: tuple[DepositSource, ...]) -> str:
    if not sources:
        return "- 暂无本地来源卡片。"
    lines: list[str] = []
    for index, source in enumerate(sources, start=1):
        lines.append(f"{index}. chunk: {source.chunk_id}")
        lines.append(f"   - document_id_hash: {source.document_id_hash}")
        lines.append(f"   - locator: {source.locator}")
        if source.score is not None:
            lines.append(f"   - score: {source.score}")
    return "\n".join(lines)


def _resolve_under_vault(vault_root: Path, relative_path: Path) -> Path:
    root = vault_root.resolve()
    target = (root / relative_path).resolve()
    try:
        target.relative_to(root)
    except ValueError as error:
        raise DepositError("deposit path escapes vault root") from error
    return target


def _unique_path(vault_root: Path, today: date, title: str) -> tuple[Path, str]:
    stem = f"{today.isoformat()}-{_filename_slug(title)}"
    for suffix in range(1, 1000):
        filename = f"{stem}.md" if suffix == 1 else f"{stem}-{suffix}.md"
        relative = _DEPOSIT_DIR / filename
        target = _resolve_under_vault(vault_root, relative)
        if not target.exists():
            return target, relative.as_posix()
    raise DepositError("could not create unique deposit filename")


def _yaml_scalar(value: str | None) -> str:
    if value is None or value == "":
        return ""
    if re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
