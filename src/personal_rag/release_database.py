from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from personal_rag.chat_sessions import ChatSessionStore, SourcePreview
from personal_rag.profile_types import ProfileName
from personal_rag.release_evidence import ReleaseVerificationError, file_sha256

_TABLES = ("chat_sessions", "chat_messages", "response_sources", "response_feedback")


@dataclass(frozen=True, slots=True)
class DatabaseEvidence:
    sessions: int
    messages: int
    previews: int
    feedback: int
    source_unchanged: bool
    foreign_keys_enabled: bool
    repeat_migration_stable: bool
    cascade_verified: bool


def _counts(connection: sqlite3.Connection) -> tuple[int, int, int, int]:
    existing = {
        str(row[0])
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    return tuple(
        int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        if table in existing
        else 0
        for table in _TABLES
    )  # type: ignore[return-value]


def _backup_read_only(source: Path, target: Path) -> None:
    uri = source.resolve().as_uri() + "?mode=ro"
    source_connection: sqlite3.Connection | None = None
    target_connection: sqlite3.Connection | None = None
    try:
        source_connection = sqlite3.connect(uri, uri=True)
        target_connection = sqlite3.connect(target)
        source_connection.backup(target_connection)
    except sqlite3.Error as error:
        raise ReleaseVerificationError("chat_database_backup_failed") from error
    finally:
        if target_connection is not None:
            target_connection.close()
        if source_connection is not None:
            source_connection.close()


def verify_database_copy(source_path: Path, temp_root: Path) -> DatabaseEvidence:
    source = source_path.resolve()
    if not source.is_file():
        raise ReleaseVerificationError("chat_database_missing")
    temp_root.mkdir(parents=True, exist_ok=True)
    copy_path = temp_root / "chat-migration.sqlite"
    if copy_path.exists():
        raise ReleaseVerificationError("chat_database_copy_exists")
    before_hash = file_sha256(source)
    before_stat = source.stat()
    _backup_read_only(source, copy_path)

    ChatSessionStore(copy_path)
    with sqlite3.connect(copy_path) as connection:
        first_counts = _counts(connection)
    store = ChatSessionStore(copy_path)
    with store._connect() as connection:
        second_counts = _counts(connection)
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1

    session = store.create_session(ProfileName.AI_RESEARCH)
    response_id = "release-" + uuid4().hex
    previews = [
        SourcePreview(
            ordinal=index,
            profile=ProfileName.AI_RESEARCH,
            chunk_id=f"release-{index}",
            document_id_hash=str(index) * 64,
            locator=f"section-{index}",
            vector_score=0.8,
            rerank_score=None,
            relevance_score=0.8,
            excerpt=f"synthetic evidence {index}",
        )
        for index in range(2)
    ]
    store.append_completed_assistant(
        session.id,
        profile=ProfileName.AI_RESEARCH,
        content="synthetic answer",
        response_id=response_id,
        timing={"total_ms": 1, "observation_saved": True},
        sources=[],
        previews=previews,
    )
    store.upsert_feedback(response_id, helpful=True, citation_inaccurate=False)
    with store._connect() as connection:
        synthetic_before = _counts(connection)
    store.delete_session(session.id)
    with store._connect() as connection:
        synthetic_after = _counts(connection)

    after_stat = source.stat()
    source_unchanged = (
        file_sha256(source) == before_hash
        and after_stat.st_mtime_ns == before_stat.st_mtime_ns
        and after_stat.st_size == before_stat.st_size
    )
    cascade_verified = (
        synthetic_before[1:]
        == (
            second_counts[1] + 1,
            second_counts[2] + 2,
            second_counts[3] + 1,
        )
        and synthetic_after == second_counts
    )
    if not source_unchanged:
        raise ReleaseVerificationError("source_database_changed")
    if first_counts != second_counts:
        raise ReleaseVerificationError("repeat_migration_changed_counts")
    if not foreign_keys or not cascade_verified:
        raise ReleaseVerificationError("database_invariant_failed")
    return DatabaseEvidence(
        *second_counts,
        source_unchanged=True,
        foreign_keys_enabled=True,
        repeat_migration_stable=True,
        cascade_verified=True,
    )
