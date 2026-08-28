"""Local SQLite chat session persistence for the web UI."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from personal_rag.models import ChatTurn, SearchHit
from personal_rag.profile_types import ProfileName

_DEFAULT_TITLE = "新对话"
_PATH_FRAGMENT = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|//|file:)", re.IGNORECASE)
_WEB_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_ABSOLUTE_LOCAL_PATH = re.compile(
    r"(?<![\w+.-])file:"
    r"|(?<!\w)[A-Za-z]:[\\/]"
    r"|(?<![\\/])(?:\\\\|//)[^\\/\s]+[\\/][^\s]+"
    r"|(?<![\w:/\\])/(?!/)[^\s]+",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ResponseFeedback:
    helpful: bool | None = None
    citation_inaccurate: bool | None = None


@dataclass(frozen=True, slots=True)
class SourcePreview:
    ordinal: int
    profile: ProfileName
    chunk_id: str
    document_id_hash: str
    locator: str
    vector_score: float
    rerank_score: float | None
    relevance_score: float
    excerpt: str


@dataclass(frozen=True, slots=True)
class ResponseSourcePreview:
    response_id: str
    ordinal: int
    profile: ProfileName
    chunk_id: str
    document_id_hash: str
    locator: str
    vector_score: float
    rerank_score: float | None
    relevance_score: float
    excerpt: str


def safe_locator(value: str) -> str:
    clean = " ".join(str(value).replace("\x00", " ").split())
    if not clean or clean.startswith(("/", "\\")) or _PATH_FRAGMENT.search(clean):
        return ""
    return clean[:240]


def _contains_absolute_local_path(value: str) -> bool:
    without_web_urls = _WEB_URL.sub("", value)
    return _ABSOLUTE_LOCAL_PATH.search(without_web_urls) is not None


def bounded_source_previews(
    profile: ProfileName,
    hits: Sequence[SearchHit],
    *,
    limit: int = 600,
) -> list[SourcePreview]:
    if type(profile) is not ProfileName:
        raise TypeError("profile must be a ProfileName")
    if type(limit) is not int or limit < 1 or limit > 600:
        raise ValueError("preview limit must be between 1 and 600")
    previews: list[SourcePreview] = []
    for index, hit in enumerate(hits):
        normalized = (
            str(hit.text)
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .replace("\x00", " ")
            .strip()
        )
        previews.append(
            SourcePreview(
                ordinal=index,
                profile=profile,
                chunk_id=hit.chunk_id,
                document_id_hash=str(hit.metadata.get("document_id_hash", "")),
                locator=safe_locator(hit.locator),
                vector_score=float(
                    hit.vector_score if hit.vector_score is not None else hit.score
                ),
                rerank_score=(
                    float(hit.rerank_score)
                    if hit.rerank_score is not None
                    else None
                ),
                relevance_score=float(
                    hit.relevance_score
                    if hit.relevance_score is not None
                    else hit.score
                ),
                excerpt="" if _contains_absolute_local_path(normalized) else normalized[:limit],
            )
        )
    return previews


@dataclass(frozen=True, slots=True)
class ChatMessageRecord:
    id: int
    session_id: str
    role: str
    profile: ProfileName
    content: str
    reasoning: str = ""
    sources: list[dict[str, object]] = field(default_factory=list)
    error: str = ""
    created_at: str = ""
    response_id: str | None = None
    timing: dict[str, object] = field(default_factory=dict)
    feedback: ResponseFeedback = field(default_factory=ResponseFeedback)


@dataclass(frozen=True, slots=True)
class ChatSession:
    id: str
    profile: ProfileName
    title: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class ChatSessionDetail:
    id: str
    profile: ProfileName
    title: str
    created_at: str
    updated_at: str
    messages: list[ChatMessageRecord]


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _title_from(content: str) -> str:
    clean = " ".join(content.split())
    if not clean:
        return _DEFAULT_TITLE
    return clean[:40]


def _decode_sources(raw: str) -> list[dict[str, object]]:
    try:
        value = json.loads(raw or "[]")
    except json.JSONDecodeError:
        return []
    return value if isinstance(value, list) else []


def _decode_timing(raw: str) -> dict[str, object]:
    try:
        value = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


class ChatSessionStore:
    """Small local session store; one connection per operation."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN")
            try:
                self._migrate_schema(connection)
            except Exception:
                connection.rollback()
                raise
            else:
                connection.commit()

    def _migrate_schema(self, connection: sqlite3.Connection) -> None:
        """Create and extend the local observation schema without rewriting messages."""
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_sessions (
                id TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                title TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                profile TEXT NOT NULL,
                content TEXT NOT NULL,
                reasoning TEXT NOT NULL DEFAULT '',
                sources_json TEXT NOT NULL DEFAULT '[]',
                error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        existing_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(chat_messages)").fetchall()
        }
        if "response_id" not in existing_columns:
            connection.execute("ALTER TABLE chat_messages ADD COLUMN response_id TEXT NULL")
        if "timing_json" not in existing_columns:
            connection.execute(
                "ALTER TABLE chat_messages ADD COLUMN timing_json TEXT NOT NULL DEFAULT '{}'"
            )
        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS ux_chat_messages_response_id
            ON chat_messages(response_id) WHERE response_id IS NOT NULL
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS response_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id INTEGER NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
                ordinal INTEGER NOT NULL,
                profile TEXT NOT NULL,
                chunk_id TEXT NOT NULL,
                document_id_hash TEXT NOT NULL,
                locator TEXT NOT NULL DEFAULT '',
                vector_score REAL NOT NULL,
                rerank_score REAL NULL,
                relevance_score REAL NOT NULL,
                excerpt TEXT NOT NULL,
                UNIQUE(message_id, ordinal)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS response_feedback (
                message_id INTEGER PRIMARY KEY REFERENCES chat_messages(id) ON DELETE CASCADE,
                helpful INTEGER NULL CHECK(helpful IS NULL OR helpful IN (0,1)),
                citation_inaccurate INTEGER NULL
                    CHECK(citation_inaccurate IS NULL OR citation_inaccurate IN (0,1)),
                updated_at TEXT NOT NULL
            )
            """
        )

    def create_session(
        self, profile: ProfileName, title: str | None = None
    ) -> ChatSession:
        if type(profile) is not ProfileName:
            raise TypeError("profile must be a ProfileName")
        session_id = uuid4().hex
        timestamp = _now()
        clean_title = title.strip() if isinstance(title, str) and title.strip() else _DEFAULT_TITLE
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO chat_sessions (id, profile, title, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, profile.value, clean_title, timestamp, timestamp),
            )
        return ChatSession(session_id, profile, clean_title, timestamp, timestamp)

    def list_sessions(self) -> list[ChatSession]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, profile, title, created_at, updated_at
                FROM chat_sessions
                ORDER BY updated_at DESC, created_at DESC
                """
            ).fetchall()
        return [self._session_from_row(row) for row in rows]

    def get_session(self, session_id: str) -> ChatSessionDetail | None:
        with self._connect() as connection:
            session = connection.execute(
                """
                SELECT id, profile, title, created_at, updated_at
                FROM chat_sessions
                WHERE id = ?
                """,
                (session_id,),
            ).fetchone()
            if session is None:
                return None
            messages = connection.execute(
                """
                SELECT
                    chat_messages.id, chat_messages.session_id,
                    chat_messages.role, chat_messages.profile, chat_messages.content,
                    chat_messages.reasoning, chat_messages.sources_json,
                    chat_messages.error, chat_messages.created_at,
                    chat_messages.response_id, chat_messages.timing_json,
                    response_feedback.helpful AS feedback_helpful,
                    response_feedback.citation_inaccurate AS feedback_citation_inaccurate
                FROM chat_messages
                LEFT JOIN response_feedback ON response_feedback.message_id = chat_messages.id
                WHERE chat_messages.session_id = ?
                ORDER BY chat_messages.id ASC
                """,
                (session_id,),
            ).fetchall()
        base = self._session_from_row(session)
        return ChatSessionDetail(
            base.id,
            base.profile,
            base.title,
            base.created_at,
            base.updated_at,
            [self._message_from_row(row) for row in messages],
        )

    def delete_session(self, session_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM chat_sessions WHERE id = ?", (session_id,))
        return cursor.rowcount > 0

    def append_message(
        self,
        session_id: str,
        *,
        role: str,
        profile: ProfileName,
        content: str,
        reasoning: str = "",
        sources: list[dict[str, object]] | None = None,
        error: str = "",
    ) -> ChatMessageRecord:
        if role not in {"user", "assistant"}:
            raise ValueError("role must be user or assistant")
        if type(profile) is not ProfileName:
            raise TypeError("profile must be a ProfileName")
        timestamp = _now()
        source_payload = json.dumps(sources or [], ensure_ascii=False)
        with self._connect() as connection:
            session = connection.execute(
                "SELECT title FROM chat_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if session is None:
                raise KeyError("unknown chat session")
            cursor = connection.execute(
                """
                INSERT INTO chat_messages
                    (session_id, role, profile, content, reasoning, sources_json, error, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    role,
                    profile.value,
                    content,
                    reasoning,
                    source_payload,
                    error,
                    timestamp,
                ),
            )
            title = session["title"]
            if role == "user" and title == _DEFAULT_TITLE:
                title = _title_from(content)
                connection.execute(
                    "UPDATE chat_sessions SET title = ?, updated_at = ? WHERE id = ?",
                    (title, timestamp, session_id),
                )
            else:
                connection.execute(
                    "UPDATE chat_sessions SET updated_at = ? WHERE id = ?",
                    (timestamp, session_id),
                )
            message_id = int(cursor.lastrowid)
        return ChatMessageRecord(
            message_id,
            session_id,
            role,
            profile,
            content,
            reasoning,
            sources or [],
            error,
            timestamp,
        )

    def append_completed_assistant(
        self,
        session_id: str,
        *,
        profile: ProfileName,
        content: str,
        response_id: str,
        timing: dict[str, object],
        sources: list[dict[str, object]] | None,
        previews: Sequence[SourcePreview],
        reasoning: str = "",
        error: str = "",
    ) -> ChatMessageRecord:
        if type(profile) is not ProfileName:
            raise TypeError("profile must be a ProfileName")
        if not isinstance(response_id, str) or not response_id:
            raise ValueError("response_id is required")
        if any(preview.profile is not profile for preview in previews):
            raise ValueError("preview profile must match assistant profile")
        timestamp = _now()
        source_rows = sources or []
        source_payload = json.dumps(source_rows, ensure_ascii=False)
        timing_payload = json.dumps(timing, ensure_ascii=False)
        with self._connect() as connection:
            connection.execute("BEGIN")
            try:
                session = connection.execute(
                    "SELECT profile FROM chat_sessions WHERE id = ?", (session_id,)
                ).fetchone()
                if session is None:
                    raise KeyError("unknown chat session")
                if ProfileName(session["profile"]) is not profile:
                    raise ValueError("assistant profile must match session profile")
                cursor = connection.execute(
                    """
                    INSERT INTO chat_messages (
                        session_id, role, profile, content, reasoning,
                        sources_json, error, created_at, response_id, timing_json
                    )
                    VALUES (?, 'assistant', ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        profile.value,
                        content,
                        reasoning,
                        source_payload,
                        error,
                        timestamp,
                        response_id,
                        timing_payload,
                    ),
                )
                message_id = int(cursor.lastrowid)
                self._insert_previews(connection, message_id, previews)
                connection.execute(
                    "UPDATE chat_sessions SET updated_at = ? WHERE id = ?",
                    (timestamp, session_id),
                )
            except Exception:
                connection.rollback()
                raise
            else:
                connection.commit()
        return ChatMessageRecord(
            message_id,
            session_id,
            "assistant",
            profile,
            content,
            reasoning,
            source_rows,
            error,
            timestamp,
            response_id,
            dict(timing),
            ResponseFeedback(),
        )

    def _insert_previews(
        self,
        connection: sqlite3.Connection,
        message_id: int,
        previews: Sequence[SourcePreview],
    ) -> None:
        connection.executemany(
            """
            INSERT INTO response_sources (
                message_id, ordinal, profile, chunk_id, document_id_hash,
                locator, vector_score, rerank_score, relevance_score, excerpt
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    message_id,
                    preview.ordinal,
                    preview.profile.value,
                    preview.chunk_id,
                    preview.document_id_hash,
                    preview.locator,
                    preview.vector_score,
                    preview.rerank_score,
                    preview.relevance_score,
                    preview.excerpt,
                )
                for preview in previews
            ],
        )

    def source_previews(self, response_id: str) -> list[ResponseSourcePreview] | None:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT
                    chat_messages.profile AS message_profile,
                    response_sources.ordinal, response_sources.chunk_id,
                    response_sources.document_id_hash, response_sources.locator,
                    response_sources.vector_score, response_sources.rerank_score,
                    response_sources.relevance_score, response_sources.excerpt
                FROM chat_messages
                LEFT JOIN response_sources
                  ON response_sources.message_id = chat_messages.id
                 AND response_sources.profile = chat_messages.profile
                WHERE chat_messages.response_id = ?
                  AND chat_messages.role = 'assistant'
                  AND NOT EXISTS (
                      SELECT 1
                      FROM response_sources
                      WHERE response_sources.message_id = chat_messages.id
                        AND response_sources.profile <> chat_messages.profile
                  )
                ORDER BY response_sources.ordinal ASC
                """,
                (response_id,),
            ).fetchall()
        if not rows:
            return None
        profile = ProfileName(rows[0]["message_profile"])
        return [
            ResponseSourcePreview(
                response_id=response_id,
                ordinal=int(row["ordinal"]),
                profile=profile,
                chunk_id=str(row["chunk_id"]),
                document_id_hash=str(row["document_id_hash"]),
                locator=str(row["locator"]),
                vector_score=float(row["vector_score"]),
                rerank_score=(
                    float(row["rerank_score"])
                    if row["rerank_score"] is not None
                    else None
                ),
                relevance_score=float(row["relevance_score"]),
                excerpt=str(row["excerpt"]),
            )
            for row in rows
            if row["ordinal"] is not None
        ]

    def upsert_feedback(
        self,
        response_id: str,
        *,
        helpful: bool | None = None,
        citation_inaccurate: bool | None = None,
    ) -> ResponseFeedback | None:
        if helpful is not None and type(helpful) is not bool:
            raise TypeError("helpful must be a boolean or None")
        if citation_inaccurate is not None and type(citation_inaccurate) is not bool:
            raise TypeError("citation_inaccurate must be a boolean or None")
        timestamp = _now()
        with self._connect() as connection:
            message = connection.execute(
                """
                SELECT id
                FROM chat_messages
                WHERE response_id = ? AND role = 'assistant'
                """,
                (response_id,),
            ).fetchone()
            if message is None:
                return None
            connection.execute(
                """
                INSERT INTO response_feedback (
                    message_id, helpful, citation_inaccurate, updated_at
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(message_id) DO UPDATE SET
                    helpful = excluded.helpful,
                    citation_inaccurate = excluded.citation_inaccurate,
                    updated_at = excluded.updated_at
                """,
                (message["id"], helpful, citation_inaccurate, timestamp),
            )
            row = connection.execute(
                """
                SELECT helpful, citation_inaccurate
                FROM response_feedback
                WHERE message_id = ?
                """,
                (message["id"],),
            ).fetchone()
        return ResponseFeedback(
            None if row["helpful"] is None else bool(row["helpful"]),
            (
                None
                if row["citation_inaccurate"] is None
                else bool(row["citation_inaccurate"])
            ),
        )

    def history_for(self, session_id: str, *, limit: int) -> tuple[ChatTurn, ...]:
        if limit <= 0:
            return ()
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT role, profile, content, error
                FROM chat_messages
                WHERE session_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (session_id, limit),
            ).fetchall()
        turns: list[ChatTurn] = []
        for row in reversed(rows):
            content = str(row["content"]).strip()
            if not content or row["error"]:
                continue
            turns.append(ChatTurn(row["role"], content, ProfileName(row["profile"])))
        return tuple(turns)

    def _session_from_row(self, row: sqlite3.Row) -> ChatSession:
        return ChatSession(
            str(row["id"]),
            ProfileName(row["profile"]),
            str(row["title"]),
            str(row["created_at"]),
            str(row["updated_at"]),
        )

    def _message_from_row(self, row: sqlite3.Row) -> ChatMessageRecord:
        return ChatMessageRecord(
            int(row["id"]),
            str(row["session_id"]),
            str(row["role"]),
            ProfileName(row["profile"]),
            str(row["content"]),
            str(row["reasoning"]),
            _decode_sources(str(row["sources_json"])),
            str(row["error"]),
            str(row["created_at"]),
            str(row["response_id"]) if row["response_id"] is not None else None,
            _decode_timing(str(row["timing_json"])),
            ResponseFeedback(
                bool(row["feedback_helpful"])
                if row["feedback_helpful"] is not None
                else None,
                bool(row["feedback_citation_inaccurate"])
                if row["feedback_citation_inaccurate"] is not None
                else None,
            ),
        )
