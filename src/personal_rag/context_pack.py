"""Bounded local context pack for ai_research chats."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from personal_rag.source_policy import AiResearchPolicy, UnsafeFrontmatter, load_bounded_frontmatter

# Explicitly trusted anchor files always loaded when present, regardless of
# frontmatter.  These include files outside the ai_research policy routes
# (e.g. AGENTS.md, 06_Skills/) that carry system-level context.
_ANCHOR_RELATIVE_PATHS: tuple[Path, ...] = (
    Path("AGENTS.md"),
    Path("03_Topics/AI/AI 学习地图.md"),
    Path("02_Knowledge/知识索引.md"),
    Path("06_Skills/知识库使用说明.md"),
)

_DYNAMIC_CONTEXT_RELATIVE_ROOTS: tuple[Path, ...] = (
    Path("01_Sources/论文报告"),
    Path("01_Sources/网页剪藏"),
    Path("01_Sources/会议纪要"),
    Path("01_Sources/项目资料"),
    Path("02_Knowledge/AI"),
    Path("03_Topics/AI"),
    Path("04_Outputs/报告"),
)

_AI_POLICY = AiResearchPolicy()


def _is_untrusted_mount_point(error: OSError) -> bool:
    """WinError 448: traversal refused because a mount point is untrusted."""
    return getattr(error, "winerror", None) == 448


def _context_identity(path: Path) -> Path:
    """Resolve a path, falling back to its lexical absolute form on WinError 448.

    Junction traversal can be refused with ``ERROR_UNTRUSTED_MOUNT_POINT`` in
    some process contexts; the context pack is best-effort, so degrade to the
    non-traversing lexical identity instead of killing app startup.
    """
    try:
        return path.resolve()
    except OSError as error:
        if not _is_untrusted_mount_point(error):
            raise
        return Path(os.path.abspath(path))


def _is_accessible_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError as error:
        if not _is_untrusted_mount_point(error):
            raise
        return False


def _is_accessible_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError as error:
        if not _is_untrusted_mount_point(error):
            raise
        return False


def _find_dynamic_context_files(vault_root: Path) -> list[Path]:
    """Return .md files within the ai_research policy routes that carry ``context_pack: true``.

    Files already covered by ``_ANCHOR_RELATIVE_PATHS`` are excluded here to avoid
    double-counting; the caller is expected to union both lists.
    """
    anchor_resolved = {_context_identity(vault_root / p) for p in _ANCHOR_RELATIVE_PATHS}
    results: list[Path] = []
    candidates: list[Path] = []
    for relative_root in _DYNAMIC_CONTEXT_RELATIVE_ROOTS:
        route_root = vault_root / relative_root
        if not _is_accessible_dir(route_root):
            continue
        try:
            candidates.extend(route_root.rglob("*.md"))
        except OSError:
            continue
    candidates.sort()
    for md_file in candidates:
        # Skip hidden directories (.obsidian, .git, etc.)
        try:
            parts = md_file.relative_to(vault_root).parts
        except ValueError:
            continue
        if any(part.startswith(".") for part in parts):
            continue
        # Skip anchor files — they are handled separately
        if _context_identity(md_file) in anchor_resolved:
            continue
        # Apply the ai_research source policy route check
        relative = "/".join(parts)
        if not _AI_POLICY.pre_read(relative).allowed:
            continue
        # Parse frontmatter and check for the opt-in flag
        try:
            text = md_file.read_text(encoding="utf-8")
        except OSError:
            continue
        if not text.startswith("---"):
            continue
        end = text.find("\n---", 3)
        if end == -1:
            continue
        try:
            fm = load_bounded_frontmatter(text[3:end])
        except UnsafeFrontmatter:
            continue
        if fm.get("context_pack") is True:
            results.append(md_file)
    return results


@dataclass(frozen=True, slots=True)
class ContextPack:
    text: str
    source_count: int
    updated_at: str | None
    enabled: bool


def _normalise(value: str) -> str:
    return "\n".join(line.rstrip() for line in value.replace("\x00", "").splitlines()).strip()


def _utc_from_mtime(path: Path) -> str:
    return (
        datetime.fromtimestamp(path.stat().st_mtime, UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def build_context_pack(
    vault_root: Path,
    *,
    enabled: bool = True,
    max_chars: int = 3000,
) -> ContextPack:
    if not enabled or max_chars <= 0:
        return ContextPack("", 0, None, False)

    root = _context_identity(vault_root)
    sections = [
        "知识库上下文包：这是任务偏好和检索提示，不是事实证据。",
        "用户画像：AI 学生，主要输出报告；默认中文回答，专业术语可保留英文。",
        "回答目标：服务 AI 学习、选题、证据链和报告写作；需要结论、局限性和参考资料意识。",
        "目录语义：01_Sources 是事实来源；02_Knowledge 是观点和概念卡片；"
        "03_Topics 是研究问题；04_Outputs 是报告输出。",
    ]
    source_count = 0
    latest: str | None = None

    # Build the ordered file list: anchors first, then dynamically discovered files.
    anchor_paths = [(root / p, p) for p in _ANCHOR_RELATIVE_PATHS]
    dynamic_paths = [
        (p, p.relative_to(root)) for p in _find_dynamic_context_files(root)
    ]
    # Deduplicate: dynamic files that are also anchors are already covered.
    anchor_resolved = {_context_identity(ap) for ap, _ in anchor_paths}
    all_paths = anchor_paths + [
        (p, rel) for p, rel in dynamic_paths if _context_identity(p) not in anchor_resolved
    ]

    for path, relative_path in all_paths:
        if not _is_accessible_file(path):
            continue
        try:
            text = _normalise(path.read_text(encoding="utf-8"))
        except OSError:
            continue
        if not text:
            continue
        source_count += 1
        latest = max(latest or "", _utc_from_mtime(path))
        sections.append(f"\n## {Path(relative_path).as_posix()}\n{text}")

    rendered = _normalise("\n\n".join(sections))[:max_chars]
    return ContextPack(
        rendered if source_count else "",
        source_count,
        latest,
        source_count > 0,
    )


def context_pack_status(pack: ContextPack) -> dict[str, object]:
    return {
        "enabled": pack.enabled,
        "sources": pack.source_count,
        "updated_at": pack.updated_at,
    }
