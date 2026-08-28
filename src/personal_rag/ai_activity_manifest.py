"""Body-free SQLite manifest for local AI activity archives."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from .ai_activity_models import (
    ActivityErrorCode,
    ActivityProvider,
    ConversationSnapshot,
)

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_VERSION = 1
_SNAPSHOT_ATTEMPTS = 3
_TABLE_ORDER = (
    "imports",
    "conversations",
    "conversation_versions",
    "task_candidates",
    "tasks",
    "task_versions",
    "task_conversations",
)
_ORDER_BY = {
    "imports": "id",
    "conversations": "provider, source_conversation_id",
    "conversation_versions": "provider, source_conversation_id, content_sha256",
    "task_candidates": "candidate_id",
    "tasks": "task_id",
    "task_versions": "task_id, content_sha256",
    "task_conversations": (
        "task_id, provider, source_conversation_id, conversation_content_sha256"
    ),
}
_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        provider TEXT NOT NULL CHECK(provider IN ('codex', 'chatgpt')),
        source_sha256 TEXT NOT NULL,
        stored_path TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT NULL,
        status TEXT NOT NULL,
        error_code TEXT NOT NULL,
        UNIQUE(provider, source_sha256)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS conversations (
        provider TEXT NOT NULL CHECK(provider IN ('codex', 'chatgpt')),
        source_conversation_id TEXT NOT NULL,
        title TEXT NOT NULL,
        created_at TEXT NULL,
        updated_at TEXT NULL,
        latest_content_sha256 TEXT NOT NULL,
        latest_raw_path TEXT NOT NULL,
        markdown_path TEXT NOT NULL,
        last_import_id INTEGER NOT NULL REFERENCES imports(id),
        PRIMARY KEY(provider, source_conversation_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS conversation_versions (
        provider TEXT NOT NULL,
        source_conversation_id TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        raw_path TEXT NOT NULL,
        import_id INTEGER NOT NULL REFERENCES imports(id),
        observed_at TEXT NOT NULL,
        PRIMARY KEY(provider, source_conversation_id, content_sha256),
        FOREIGN KEY(provider, source_conversation_id)
            REFERENCES conversations(provider, source_conversation_id)
            ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        markdown_path TEXT NULL,
        task_state TEXT NOT NULL,
        latest_content_sha256 TEXT NULL,
        reviewed_at TEXT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS task_candidates (
        candidate_id TEXT PRIMARY KEY,
        candidate_fingerprint TEXT NOT NULL UNIQUE,
        markdown_path TEXT NOT NULL,
        review_state TEXT NOT NULL,
        suggested_task_id TEXT NULL REFERENCES tasks(task_id) ON DELETE SET NULL,
        extractor_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS task_versions (
        task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
        content_sha256 TEXT NOT NULL,
        review_action TEXT NOT NULL,
        source_candidate_id TEXT NULL
            REFERENCES task_candidates(candidate_id) ON DELETE SET NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY(task_id, content_sha256)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS task_conversations (
        task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
        provider TEXT NOT NULL CHECK(provider IN ('codex', 'chatgpt')),
        source_conversation_id TEXT NOT NULL,
        conversation_content_sha256 TEXT NOT NULL,
        relation TEXT NOT NULL,
        PRIMARY KEY(
            task_id,
            provider,
            source_conversation_id,
            conversation_content_sha256
        ),
        FOREIGN KEY(provider, source_conversation_id, conversation_content_sha256)
            REFERENCES conversation_versions(
                provider,
                source_conversation_id,
                content_sha256
            )
    )
    """,
)


@dataclass(frozen=True, slots=True)
class ImportRecord:
    import_id: int
    provider: ActivityProvider
    source_sha256: str
    stored_path: str
    started_at: str
    completed_at: str | None
    status: str
    error_code: ActivityErrorCode


@dataclass(frozen=True, slots=True)
class ConversationRecord:
    provider: ActivityProvider
    source_conversation_id: str
    title: str
    created_at: str | None
    updated_at: str | None
    latest_content_sha256: str
    latest_raw_path: str
    markdown_path: str
    last_import_id: int


@dataclass(frozen=True, slots=True)
class TaskRecord:
    task_id: str
    markdown_path: str | None
    task_state: str
    latest_content_sha256: str | None
    reviewed_at: str | None
    updated_at: str


@dataclass(frozen=True, slots=True)
class TaskConversationSource:
    provider: ActivityProvider
    source_conversation_id: str
    conversation_content_sha256: str
    relation: str = "source"

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider", _provider(self.provider))
        _identifier(self.source_conversation_id)
        _sha256(self.conversation_content_sha256)
        _identifier(self.relation)


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _file_state(path: Path) -> tuple[int, int, int, int, int] | None:
    try:
        state = path.stat()
    except FileNotFoundError:
        return None
    return (
        state.st_dev,
        state.st_ino,
        state.st_size,
        state.st_mtime_ns,
        state.st_ctime_ns,
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_stable_snapshot(source: Path, destination: Path) -> bool:
    source_wal = source.with_name(source.name + "-wal")
    destination_wal = destination.with_name(destination.name + "-wal")
    for _ in range(_SNAPSHOT_ATTEMPTS):
        destination.unlink(missing_ok=True)
        destination_wal.unlink(missing_ok=True)
        try:
            before = (_file_state(source), _file_state(source_wal))
            if before[0] is None:
                return False
            shutil.copyfile(source, destination)
            if before[1] is not None:
                shutil.copyfile(source_wal, destination_wal)
            middle = (_file_state(source), _file_state(source_wal))
            source_hashes = (
                _file_sha256(source),
                _file_sha256(source_wal) if before[1] is not None else None,
            )
            after = (_file_state(source), _file_state(source_wal))
            snapshot_hashes = (
                _file_sha256(destination),
                _file_sha256(destination_wal) if before[1] is not None else None,
            )
        except OSError:
            continue
        if before == middle == after and source_hashes == snapshot_hashes:
            return True
    destination.unlink(missing_ok=True)
    destination_wal.unlink(missing_ok=True)
    return False


def _provider(value: object) -> ActivityProvider:
    try:
        return ActivityProvider(value)
    except (TypeError, ValueError) as error:
        raise ValueError("activity_provider_invalid") from error


def _sha256(value: object) -> str:
    if type(value) is not str or not _SHA256.fullmatch(value):
        raise ValueError("activity_sha256_invalid")
    return value


def _identifier(value: object) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 4096
        or any(ord(character) < 32 for character in value)
    ):
        raise ValueError("activity_identifier_invalid")
    return value


def _timestamp(value: object) -> str:
    if type(value) is not str or not value or any(ord(character) < 32 for character in value):
        raise ValueError("activity_timestamp_invalid")
    return value


def _relative_path(value: object) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 4096
        or "\\" in value
        or ":" in value
        or any(ord(character) < 32 for character in value)
    ):
        raise ValueError("activity_relative_path_invalid")
    parts = value.split("/")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("activity_relative_path_invalid")
    return path.as_posix()


def _task_source(value: object) -> TaskConversationSource:
    if isinstance(value, TaskConversationSource):
        return value
    if isinstance(value, (tuple, list)) and len(value) in {3, 4}:
        return TaskConversationSource(*value)
    raise ValueError("activity_task_source_invalid")


def _import_record(row: sqlite3.Row) -> ImportRecord:
    return ImportRecord(
        import_id=int(row["id"]),
        provider=ActivityProvider(row["provider"]),
        source_sha256=str(row["source_sha256"]),
        stored_path=str(row["stored_path"]),
        started_at=str(row["started_at"]),
        completed_at=(str(row["completed_at"]) if row["completed_at"] is not None else None),
        status=str(row["status"]),
        error_code=ActivityErrorCode(row["error_code"]),
    )


def _conversation_record(row: sqlite3.Row) -> ConversationRecord:
    return ConversationRecord(
        provider=ActivityProvider(row["provider"]),
        source_conversation_id=str(row["source_conversation_id"]),
        title=str(row["title"]),
        created_at=str(row["created_at"]) if row["created_at"] is not None else None,
        updated_at=str(row["updated_at"]) if row["updated_at"] is not None else None,
        latest_content_sha256=str(row["latest_content_sha256"]),
        latest_raw_path=str(row["latest_raw_path"]),
        markdown_path=str(row["markdown_path"]),
        last_import_id=int(row["last_import_id"]),
    )


class ActivityManifest:
    """Version ledger containing IDs, hashes, statuses, and relative paths only."""

    def __init__(
        self,
        path: Path,
        *,
        read_only: bool,
        database_path: Path | None = None,
        temporary_snapshot: tempfile.TemporaryDirectory[str] | None = None,
    ) -> None:
        self.path = Path(path)
        self._read_only = read_only
        self._database_path = Path(database_path) if database_path is not None else self.path
        self._temporary_snapshot = temporary_snapshot
        self._active_import: tuple[int, sqlite3.Connection] | None = None

    @classmethod
    def open_existing(cls, path: Path) -> ActivityManifest | None:
        candidate = Path(path)
        if not candidate.is_file():
            return None
        temporary = tempfile.TemporaryDirectory(prefix="personal-rag-activity-manifest-")
        snapshot = Path(temporary.name) / "manifest.sqlite"
        try:
            copied = _copy_stable_snapshot(candidate.resolve(strict=True), snapshot)
        except OSError:
            copied = False
        if not copied:
            temporary.cleanup()
            raise RuntimeError("activity_manifest_unavailable") from None
        return cls(
            candidate,
            read_only=True,
            database_path=snapshot,
            temporary_snapshot=temporary,
        )

    @classmethod
    def initialize(cls, path: Path) -> ActivityManifest:
        candidate = Path(path)
        candidate.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(candidate, isolation_level=None, timeout=30.0)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            journal_mode = str(connection.execute("PRAGMA journal_mode=WAL").fetchone()[0])
            if journal_mode.casefold() != "wal":
                raise RuntimeError("activity_manifest_wal_unavailable")
            connection.execute("BEGIN IMMEDIATE")
            for statement in _SCHEMA:
                connection.execute(statement)
            connection.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return cls(candidate, read_only=False)

    def _connect(self) -> sqlite3.Connection:
        uri = f"{self._database_path.resolve(strict=False).as_uri()}?mode=rw"
        connection = sqlite3.connect(
            uri,
            uri=True,
            isolation_level=None,
            timeout=30.0,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def close(self) -> None:
        if self._active_import is not None:
            _, connection = self._active_import
            connection.rollback()
            connection.close()
            self._active_import = None
        if self._temporary_snapshot is not None:
            self._temporary_snapshot.cleanup()
            self._temporary_snapshot = None

    def __enter__(self) -> ActivityManifest:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        if self._read_only:
            raise RuntimeError("activity_manifest_read_only")
        if self._active_import is not None:
            raise RuntimeError("activity_import_in_progress")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def begin_import(
        self,
        provider: ActivityProvider,
        source_sha256: str,
        stored_path: str,
    ) -> ImportRecord:
        normalized_provider = _provider(provider)
        normalized_sha256 = _sha256(source_sha256)
        normalized_path = _relative_path(stored_path)
        if self._read_only:
            raise RuntimeError("activity_manifest_read_only")
        if self._active_import is not None:
            active_import_id, connection = self._active_import
            row = connection.execute(
                """
                SELECT * FROM imports
                WHERE provider = ? AND source_sha256 = ?
                """,
                (normalized_provider.value, normalized_sha256),
            ).fetchone()
            if row is None or int(row["id"]) != active_import_id:
                raise RuntimeError("activity_import_in_progress")
            return _import_record(row)

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM imports
                WHERE provider = ? AND source_sha256 = ?
                """,
                (normalized_provider.value, normalized_sha256),
            ).fetchone()
            if row is not None and row["status"] == "completed":
                connection.commit()
                connection.close()
                return _import_record(row)
            if row is None:
                connection.execute(
                    """
                    INSERT INTO imports (
                        provider, source_sha256, stored_path, started_at,
                        completed_at, status, error_code
                    ) VALUES (?, ?, ?, ?, NULL, 'planned', ?)
                    """,
                    (
                        normalized_provider.value,
                        normalized_sha256,
                        normalized_path,
                        _now(),
                        ActivityErrorCode.NONE.value,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE imports
                    SET stored_path = ?, started_at = ?, completed_at = NULL,
                        status = 'planned', error_code = ?
                    WHERE id = ?
                    """,
                    (
                        normalized_path,
                        _now(),
                        ActivityErrorCode.NONE.value,
                        int(row["id"]),
                    ),
                )
            row = connection.execute(
                """
                SELECT * FROM imports
                WHERE provider = ? AND source_sha256 = ?
                """,
                (normalized_provider.value, normalized_sha256),
            ).fetchone()
            if row is None:
                raise RuntimeError("activity_manifest_write_failed")
            record = _import_record(row)
            connection.execute("SAVEPOINT activity_import_payload")
            self._active_import = (record.import_id, connection)
            return record
        except Exception:
            connection.rollback()
            connection.close()
            raise

    def _active_connection(self, import_id: int) -> sqlite3.Connection:
        if self._active_import is None or self._active_import[0] != import_id:
            raise ValueError("activity_import_not_active")
        return self._active_import[1]

    def latest_conversation(
        self,
        provider: ActivityProvider,
        source_id: str,
    ) -> ConversationRecord | None:
        normalized_provider = _provider(provider)
        normalized_source_id = _identifier(source_id)
        connection = self._connect()
        try:
            row = connection.execute(
                """
                SELECT * FROM conversations
                WHERE provider = ? AND source_conversation_id = ?
                """,
                (normalized_provider.value, normalized_source_id),
            ).fetchone()
        finally:
            connection.close()
        return _conversation_record(row) if row is not None else None

    def list_conversations(self) -> list[ConversationRecord]:
        if self._active_import is not None:
            connection = self._active_import[1]
            rows = connection.execute(
                """
                SELECT * FROM conversations
                ORDER BY updated_at DESC, provider, source_conversation_id
                """
            ).fetchall()
        else:
            connection = self._connect()
            try:
                rows = connection.execute(
                    """
                    SELECT * FROM conversations
                    ORDER BY updated_at DESC, provider, source_conversation_id
                    """
                ).fetchall()
            finally:
                connection.close()
        return [_conversation_record(row) for row in rows]

    def record_conversation_version(
        self,
        import_id: int,
        snapshot: ConversationSnapshot,
        raw_path: str,
        markdown_path: str,
    ) -> bool:
        if type(import_id) is not int or import_id < 1:
            raise ValueError("activity_import_id_invalid")
        if not isinstance(snapshot, ConversationSnapshot):
            raise ValueError("activity_snapshot_invalid")
        source_id = _identifier(snapshot.source_conversation_id)
        normalized_raw_path = _relative_path(raw_path)
        normalized_markdown_path = _relative_path(markdown_path)
        connection = self._active_connection(import_id)
        try:
            imported = connection.execute(
                "SELECT provider FROM imports WHERE id = ?",
                (import_id,),
            ).fetchone()
            if imported is None:
                raise ValueError("activity_import_missing")
            if imported["provider"] != snapshot.provider.value:
                raise ValueError("activity_import_provider_mismatch")
            existing = connection.execute(
                """
                SELECT 1 FROM conversation_versions
                WHERE provider = ?
                  AND source_conversation_id = ?
                  AND content_sha256 = ?
                """,
                (snapshot.provider.value, source_id, snapshot.content_sha256),
            ).fetchone()
            if existing is not None:
                current = connection.execute(
                    """
                    SELECT latest_content_sha256 FROM conversations
                    WHERE provider = ? AND source_conversation_id = ?
                    """,
                    (snapshot.provider.value, source_id),
                ).fetchone()
                if current is None:
                    raise RuntimeError("activity_manifest_inconsistent")
                if current["latest_content_sha256"] == snapshot.content_sha256:
                    return False
            connection.execute(
                """
                INSERT INTO conversations (
                    provider, source_conversation_id, title, created_at, updated_at,
                    latest_content_sha256, latest_raw_path, markdown_path, last_import_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider, source_conversation_id) DO UPDATE SET
                    title = excluded.title,
                    created_at = excluded.created_at,
                    updated_at = excluded.updated_at,
                    latest_content_sha256 = excluded.latest_content_sha256,
                    latest_raw_path = excluded.latest_raw_path,
                    markdown_path = excluded.markdown_path,
                    last_import_id = excluded.last_import_id
                """,
                (
                    snapshot.provider.value,
                    source_id,
                    snapshot.title,
                    snapshot.created_at,
                    snapshot.updated_at,
                    snapshot.content_sha256,
                    normalized_raw_path,
                    normalized_markdown_path,
                    import_id,
                ),
            )
            if existing is not None:
                return True
            connection.execute(
                """
                INSERT INTO conversation_versions (
                    provider, source_conversation_id, content_sha256,
                    raw_path, import_id, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.provider.value,
                    source_id,
                    snapshot.content_sha256,
                    normalized_raw_path,
                    import_id,
                    _now(),
                ),
            )
            return True
        except Exception:
            raise

    def complete_import(self, import_id: int, *, completed_at: str) -> None:
        if type(import_id) is not int or import_id < 1:
            raise ValueError("activity_import_id_invalid")
        normalized_timestamp = _timestamp(completed_at)
        connection = self._active_connection(import_id)
        try:
            connection.execute("RELEASE SAVEPOINT activity_import_payload")
            cursor = connection.execute(
                """
                UPDATE imports
                SET completed_at = ?, status = 'completed', error_code = ?
                WHERE id = ?
                """,
                (normalized_timestamp, ActivityErrorCode.NONE.value, import_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("activity_import_missing")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
            self._active_import = None

    def fail_import(self, import_id: int, error_code: ActivityErrorCode) -> None:
        if type(import_id) is not int or import_id < 1:
            raise ValueError("activity_import_id_invalid")
        try:
            normalized_error = ActivityErrorCode(error_code)
        except (TypeError, ValueError) as error:
            raise ValueError("activity_error_code_invalid") from error
        if normalized_error is ActivityErrorCode.NONE:
            raise ValueError("activity_error_code_invalid")
        connection = self._active_connection(import_id)
        try:
            connection.execute("ROLLBACK TO SAVEPOINT activity_import_payload")
            connection.execute("RELEASE SAVEPOINT activity_import_payload")
            cursor = connection.execute(
                """
                UPDATE imports
                SET completed_at = ?, status = 'failed', error_code = ?
                WHERE id = ?
                """,
                (_now(), normalized_error.value, import_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("activity_import_missing")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
            self._active_import = None

    def record_task_version(
        self,
        task_id: str,
        content_sha256: str,
        sources: Sequence[TaskConversationSource],
    ) -> bool:
        normalized_task_id = _identifier(task_id)
        normalized_sha256 = _sha256(content_sha256)
        if isinstance(sources, (str, bytes)):
            raise ValueError("activity_task_source_invalid")
        normalized_sources = tuple(_task_source(source) for source in sources)
        source_keys = {
            (
                source.provider,
                source.source_conversation_id,
                source.conversation_content_sha256,
            )
            for source in normalized_sources
        }
        if not normalized_sources or len(source_keys) != len(normalized_sources):
            raise ValueError("activity_task_source_invalid")
        with self._write_transaction() as connection:
            for source in normalized_sources:
                existing_relation = connection.execute(
                    """
                    SELECT relation FROM task_conversations
                    WHERE task_id = ?
                      AND provider = ?
                      AND source_conversation_id = ?
                      AND conversation_content_sha256 = ?
                    """,
                    (
                        normalized_task_id,
                        source.provider.value,
                        source.source_conversation_id,
                        source.conversation_content_sha256,
                    ),
                ).fetchone()
                if (
                    existing_relation is not None
                    and existing_relation["relation"] != source.relation
                ):
                    raise ValueError("activity_task_source_invalid")
            existing = connection.execute(
                """
                SELECT 1 FROM task_versions
                WHERE task_id = ? AND content_sha256 = ?
                """,
                (normalized_task_id, normalized_sha256),
            ).fetchone()
            if existing is not None:
                return False
            for source in normalized_sources:
                available = connection.execute(
                    """
                    SELECT 1 FROM conversation_versions
                    WHERE provider = ?
                      AND source_conversation_id = ?
                      AND content_sha256 = ?
                    """,
                    (
                        source.provider.value,
                        source.source_conversation_id,
                        source.conversation_content_sha256,
                    ),
                ).fetchone()
                if available is None:
                    raise ValueError("activity_task_source_missing")
            timestamp = _now()
            connection.execute(
                """
                INSERT INTO tasks (
                    task_id, markdown_path, task_state,
                    latest_content_sha256, reviewed_at, updated_at
                ) VALUES (?, NULL, 'active', ?, NULL, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    latest_content_sha256 = excluded.latest_content_sha256,
                    updated_at = excluded.updated_at
                """,
                (normalized_task_id, normalized_sha256, timestamp),
            )
            connection.execute(
                """
                INSERT INTO task_versions (
                    task_id, content_sha256, review_action,
                    source_candidate_id, created_at
                ) VALUES (?, ?, 'record', NULL, ?)
                """,
                (normalized_task_id, normalized_sha256, timestamp),
            )
            for source in normalized_sources:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO task_conversations (
                        task_id, provider, source_conversation_id,
                        conversation_content_sha256, relation
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        normalized_task_id,
                        source.provider.value,
                        source.source_conversation_id,
                        source.conversation_content_sha256,
                        source.relation,
                    ),
                )
        return True

    def task_sources(self, task_id: str) -> list[TaskConversationSource]:
        normalized_task_id = _identifier(task_id)
        connection = self._connect()
        try:
            rows = connection.execute(
                """
                SELECT provider, source_conversation_id,
                       conversation_content_sha256, relation
                FROM task_conversations
                WHERE task_id = ?
                ORDER BY provider, source_conversation_id,
                         conversation_content_sha256, relation
                """,
                (normalized_task_id,),
            ).fetchall()
        finally:
            connection.close()
        return [
            TaskConversationSource(
                provider=ActivityProvider(row["provider"]),
                source_conversation_id=str(row["source_conversation_id"]),
                conversation_content_sha256=str(row["conversation_content_sha256"]),
                relation=str(row["relation"]),
            )
            for row in rows
        ]

    def schema_columns(self) -> set[str]:
        connection = self._connect()
        try:
            return {
                str(row["name"])
                for table in _TABLE_ORDER
                for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
            }
        finally:
            connection.close()

    def metadata_snapshot_json(self) -> str:
        connection = self._connect()
        try:
            snapshot = {
                table: [
                    dict(row)
                    for row in connection.execute(
                        f"SELECT * FROM {table} ORDER BY {_ORDER_BY[table]}"
                    ).fetchall()
                ]
                for table in _TABLE_ORDER
            }
        finally:
            connection.close()
        return json.dumps(
            snapshot,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
