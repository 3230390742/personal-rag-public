"""Local, privacy-first AI task extraction, review, and publication workflow."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .ai_activity_models import ConversationSnapshot
from .ai_activity_paths import ActivityPaths
from .safety import scan_sensitive
from .strict_json import strict_json_loads


class TaskWorkflowError(ValueError):
    """Closed failure for task workflow operations."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class TaskCandidate:
    candidate_id: str
    title: str
    objective: str
    task_state: str
    summary: str
    completed_work: tuple[str, ...]
    artifacts: tuple[str, ...]
    verification: tuple[str, ...]
    decisions: tuple[str, ...]
    blockers: tuple[str, ...]
    next_actions: tuple[str, ...]
    knowledge_candidates: tuple[str, ...]
    evidence_message_ids: tuple[str, ...]
    conversation_refs: tuple[str, ...]
    confidence: float
    review_status: str = "unreviewed"


@dataclass(frozen=True, slots=True)
class TaskReviewResult:
    candidate_path: Path
    action: str
    task_path: Path | None
    updated_lines: int


@dataclass(frozen=True, slots=True)
class PublishTaskResult:
    source_task_path: Path
    published_task_path: Path
    sanitized_links_count: int


@dataclass(frozen=True, slots=True)
class KnowledgeCandidateResult:
    emitted_notes_count: int
    emitted_paths: tuple[Path, ...]


def _now_date() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def _sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "", name).strip()
    return cleaned or "task-candidate"


def extract_task_candidates(
    snapshot: ConversationSnapshot,
    *,
    complete_json: Callable[[str], str],
    paths: ActivityPaths,
    apply: bool = False,
) -> tuple[TaskCandidate, ...]:
    prompt = (
        "Extract actionable task candidate from conversation messages. "
        "Return strict JSON matching expected fields."
    )
    raw_response = complete_json(prompt)
    try:
        data = strict_json_loads(raw_response)
    except Exception as exc:
        raise TaskWorkflowError("task_extraction_invalid_json") from exc

    if not isinstance(data, dict):
        raise TaskWorkflowError("task_extraction_invalid_json")

    title = str(data.get("title", "")).strip() or "Untitled Task"
    objective = str(data.get("objective", "")).strip()
    task_state = str(data.get("task_state", "active")).strip()
    summary = str(data.get("summary", "")).strip()

    completed_work = tuple(str(x) for x in data.get("completed_work", []) if isinstance(x, str))
    artifacts = tuple(str(x) for x in data.get("artifacts", []) if isinstance(x, str))
    verification = tuple(str(x) for x in data.get("verification", []) if isinstance(x, str))
    decisions = tuple(str(x) for x in data.get("decisions", []) if isinstance(x, str))
    blockers = tuple(str(x) for x in data.get("blockers", []) if isinstance(x, str))
    next_actions = tuple(str(x) for x in data.get("next_actions", []) if isinstance(x, str))
    knowledge_candidates = tuple(
        str(x) for x in data.get("knowledge_candidates", []) if isinstance(x, str)
    )
    evidence_message_ids = tuple(
        str(x) for x in data.get("evidence_message_ids", []) if isinstance(x, str)
    )

    try:
        confidence = float(data.get("confidence", 0.8))
    except (TypeError, ValueError):
        confidence = 0.8

    fingerprint_raw = f"{objective}:{','.join(evidence_message_ids)}"
    candidate_hash = hashlib.sha256(fingerprint_raw.encode("utf-8")).hexdigest()[:12]
    candidate_id = f"{_now_date()}-{_sanitize_filename(title)}-{candidate_hash}"

    cand = TaskCandidate(
        candidate_id=candidate_id,
        title=title,
        objective=objective,
        task_state=task_state,
        summary=summary,
        completed_work=completed_work,
        artifacts=artifacts,
        verification=verification,
        decisions=decisions,
        blockers=blockers,
        next_actions=next_actions,
        knowledge_candidates=knowledge_candidates,
        evidence_message_ids=evidence_message_ids,
        conversation_refs=(snapshot.source_conversation_id,),
        confidence=confidence,
        review_status="unreviewed",
    )

    if apply:
        inbox_dir = paths.candidate_root
        inbox_dir.mkdir(parents=True, exist_ok=True)
        note_path = inbox_dir / f"{candidate_id}.md"

        frontmatter = (
            "---\n"
            "type: topic\n"
            "status: seed\n"
            "created: " + _now_date() + "\n"
            "updated: " + _now_date() + "\n"
            "topic: ai_research\n"
            "scope: ai_research\n"
            "local_only: true\n"
            "review_status: unreviewed\n"
            f"conversation_refs: [{snapshot.source_conversation_id}]\n"
            "---\n\n"
            f"# {title}\n\n"
            f"## 目标\n{objective}\n\n"
            f"## 概要\n{summary}\n\n"
            "## 已完成工作\n"
            + "".join(f"- {w}\n" for w in completed_work)
            + "\n## 衍生知识候选\n"
            + "".join(f"- [ ] {k}\n" for k in knowledge_candidates)
        )
        note_path.write_text(frontmatter, encoding="utf-8")

    return (cand,)


def review_task(
    candidate_path: Path,
    *,
    action: str,
    merge_task_id: str | None = None,
    paths: ActivityPaths,
    apply: bool = False,
) -> TaskReviewResult:
    if not candidate_path.exists():
        raise TaskWorkflowError("candidate_not_found")

    content = candidate_path.read_text(encoding="utf-8")
    target_path: Path | None = None
    updated_lines = len(content.splitlines())

    if action == "accept":
        topics_dir = paths.local_task_root
        topics_dir.mkdir(parents=True, exist_ok=True)
        target_path = topics_dir / candidate_path.name
        updated_content = (
            content.replace("review_status: unreviewed", "review_status: reviewed")
            .replace("status: seed", "status: active")
        )
        if apply:
            target_path.write_text(updated_content, encoding="utf-8")
            candidate_path.unlink()
    elif action == "ignore":
        archive_dir = paths.vault_root / "05_Review" / "归档" / "候选"
        archive_dir.mkdir(parents=True, exist_ok=True)
        target_path = archive_dir / candidate_path.name
        updated_content = content.replace("review_status: unreviewed", "review_status: ignored")
        if apply:
            target_path.write_text(updated_content, encoding="utf-8")
            candidate_path.unlink()
    elif action == "merge":
        if not merge_task_id:
            raise TaskWorkflowError("merge_target_missing")
        target_path = paths.local_task_root / f"{merge_task_id}.md"
        if not target_path.exists():
            raise TaskWorkflowError("merge_target_not_found")
        if apply:
            existing = target_path.read_text(encoding="utf-8")
            merged = existing + "\n\n## 追加进度 (" + _now_date() + ")\n" + content
            target_path.write_text(merged, encoding="utf-8")
            candidate_path.unlink()
    else:
        raise TaskWorkflowError("invalid_review_action")

    return TaskReviewResult(
        candidate_path=candidate_path,
        action=action,
        task_path=target_path,
        updated_lines=updated_lines,
    )


def publish_task(
    task_path: Path,
    *,
    paths: ActivityPaths,
    apply: bool = False,
) -> PublishTaskResult:
    if not task_path.exists():
        raise TaskWorkflowError("task_not_found")

    content = task_path.read_text(encoding="utf-8")
    sanitized, links_count = re.subn(r"\[\[.*?\]\]", "", content)
    sanitized, _ = re.subn(r"\[.*?\]\(file:///\S+\)", "", sanitized)

    has_abs_path = bool(re.search(r"([A-Za-z]:[\\/]|/(?:Users|home|root)/)", sanitized))
    violations = scan_sensitive(sanitized)
    if violations or has_abs_path:
        raise TaskWorkflowError("task_publish_sensitive")

    sanitized = sanitized.replace("local_only: true", "local_only: false\ngit_allowed: true")
    sanitized = sanitized.replace("scope: personal_memory", "scope: ai_research")

    published_dir = paths.published_task_root
    published_dir.mkdir(parents=True, exist_ok=True)
    published_path = published_dir / task_path.name

    if apply:
        published_path.write_text(sanitized, encoding="utf-8")

    return PublishTaskResult(
        source_task_path=task_path,
        published_task_path=published_path,
        sanitized_links_count=links_count,
    )


def emit_knowledge_candidates(
    task_path: Path,
    *,
    paths: ActivityPaths,
    apply: bool = False,
) -> KnowledgeCandidateResult:
    if not task_path.exists():
        raise TaskWorkflowError("task_not_found")

    content = task_path.read_text(encoding="utf-8")
    knowledge_section = False
    items: list[str] = []
    for line in content.splitlines():
        if line.startswith("## 衍生知识候选"):
            knowledge_section = True
            continue
        elif line.startswith("## "):
            knowledge_section = False
        if knowledge_section and line.strip().startswith("- [ ]"):
            item_text = line.strip().removeprefix("- [ ]").strip()
            if item_text:
                items.append(item_text)

    emitted_paths: list[Path] = []
    inbox_dir = paths.knowledge_candidate_root

    for item in items:
        note_name = f"{_now_date()}-{_sanitize_filename(item)}.md"
        note_path = inbox_dir / note_name
        emitted_paths.append(note_path)
        if apply:
            inbox_dir.mkdir(parents=True, exist_ok=True)
            note_content = (
                "---\n"
                "type: knowledge\n"
                "status: seed\n"
                "created: " + _now_date() + "\n"
                "updated: " + _now_date() + "\n"
                "topic: ai_research\n"
                "scope: personal_memory\n"
                "local_only: true\n"
                "review_status: unreviewed\n"
                "---\n\n"
                f"# {item}\n"
            )
            note_path.write_text(note_content, encoding="utf-8")

    return KnowledgeCandidateResult(
        emitted_notes_count=len(emitted_paths),
        emitted_paths=tuple(emitted_paths),
    )
