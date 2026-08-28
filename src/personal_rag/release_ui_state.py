from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from personal_rag.chat_sessions import ChatSessionStore
from personal_rag.profile_types import ProfileName


@dataclass(frozen=True, slots=True)
class UiEvidence:
    ui_verified: bool
    performance_verified: bool
    cascade_verified: bool
    assistant_responses: int
    previews: int
    feedback_rows: int
    first_fast_runtime_wait_ms: int
    first_fast_retrieval_ms: int
    first_fast_provider_setup_ms: int
    first_fast_first_output_ms: int
    first_fast_total_ms: int
    first_fast_cache_hit: bool
    second_fast_runtime_wait_ms: int
    hot_retrieval_ms: int
    second_provider_setup_ms: int
    second_fast_first_output_ms: int
    second_fast_total_ms: int
    second_fast_cache_hit: bool
    deep_query_expansion_ms: int
    deep_vector_search_ms: int
    deep_retrieval_ms: int
    deep_rerank_ms: int
    deep_first_output_ms: int
    deep_total_ms: int
    deep_cache_hit: bool
    error_code: str | None = None


def _failed(code: str) -> UiEvidence:
    return UiEvidence(
        ui_verified=False,
        performance_verified=False,
        cascade_verified=False,
        assistant_responses=0,
        previews=0,
        feedback_rows=0,
        first_fast_runtime_wait_ms=0,
        first_fast_retrieval_ms=0,
        first_fast_provider_setup_ms=0,
        first_fast_first_output_ms=0,
        first_fast_total_ms=0,
        first_fast_cache_hit=False,
        second_fast_runtime_wait_ms=0,
        hot_retrieval_ms=0,
        second_provider_setup_ms=0,
        second_fast_first_output_ms=0,
        second_fast_total_ms=0,
        second_fast_cache_hit=False,
        deep_query_expansion_ms=0,
        deep_vector_search_ms=0,
        deep_retrieval_ms=0,
        deep_rerank_ms=0,
        deep_first_output_ms=0,
        deep_total_ms=0,
        deep_cache_hit=False,
        error_code=code,
    )


def _required_timing_int(timing: dict[str, object], key: str) -> int:
    value = timing.get(key)
    if type(value) is not int or value < 0:
        raise ValueError("invalid timing")
    return value


def _required_timing_bool(timing: dict[str, object], key: str) -> bool:
    value = timing.get(key)
    if type(value) is not bool:
        raise ValueError("invalid timing")
    return value


def verify_candidate_ui_state(
    database_path: Path,
    *,
    progress_visible: bool,
    preview_plain_text: bool,
    feedback_restored: bool,
    cleanup: bool,
) -> UiEvidence:
    if not progress_visible:
        return _failed("ui_progress_not_verified")
    if not preview_plain_text:
        return _failed("ui_preview_not_verified")
    if not feedback_restored:
        return _failed("ui_feedback_not_verified")
    store = ChatSessionStore(database_path)
    sessions = store.list_sessions()
    if len(sessions) != 1 or sessions[0].profile is not ProfileName.AI_RESEARCH:
        return _failed("ui_session_shape_invalid")
    detail = store.get_session(sessions[0].id)
    if detail is None:
        return _failed("ui_session_missing")
    assistants = [message for message in detail.messages if message.role == "assistant"]
    if len(assistants) != 3:
        return _failed("ui_response_count_invalid")
    if any(
        message.timing.get("observation_saved") is not True
        for message in assistants
    ):
        return _failed("ui_observation_missing")
    if any(
        message.timing.get("rerank_applied") is not False
        for message in assistants[:2]
    ):
        return _failed("fast_rerank_unexpected")
    try:
        first_fast_runtime_wait_ms = _required_timing_int(
            assistants[0].timing, "runtime_wait_ms"
        )
        first_fast_retrieval_ms = _required_timing_int(
            assistants[0].timing, "retrieval_ms"
        )
        first_fast_provider_setup_ms = _required_timing_int(
            assistants[0].timing, "provider_setup_ms"
        )
        first_fast_first_output_ms = _required_timing_int(
            assistants[0].timing, "first_token_ms"
        )
        first_fast_total_ms = _required_timing_int(
            assistants[0].timing, "total_ms"
        )
        first_fast_cache_hit = _required_timing_bool(
            assistants[0].timing, "cache_hit"
        )
        second_fast_runtime_wait_ms = _required_timing_int(
            assistants[1].timing, "runtime_wait_ms"
        )
        hot_retrieval_ms = _required_timing_int(
            assistants[1].timing, "retrieval_ms"
        )
        provider_setup_ms = _required_timing_int(
            assistants[1].timing, "provider_setup_ms"
        )
        second_fast_first_output_ms = _required_timing_int(
            assistants[1].timing, "first_token_ms"
        )
        second_fast_total_ms = _required_timing_int(
            assistants[1].timing, "total_ms"
        )
        second_fast_cache_hit = _required_timing_bool(
            assistants[1].timing, "cache_hit"
        )
        deep_query_expansion_ms = _required_timing_int(
            assistants[2].timing, "query_expansion_ms"
        )
        deep_vector_search_ms = _required_timing_int(
            assistants[2].timing, "vector_search_ms"
        )
        deep_retrieval_ms = _required_timing_int(
            assistants[2].timing, "retrieval_ms"
        )
        deep_rerank_ms = _required_timing_int(
            assistants[2].timing, "rerank_ms"
        )
        deep_first_output_ms = _required_timing_int(
            assistants[2].timing, "first_token_ms"
        )
        deep_total_ms = _required_timing_int(assistants[2].timing, "total_ms")
        deep_cache_hit = _required_timing_bool(assistants[2].timing, "cache_hit")
    except ValueError:
        return _failed("ui_timing_invalid")
    if hot_retrieval_ms > 2000:
        return _failed("hot_retrieval_too_slow")
    if provider_setup_ms > 500:
        return _failed("provider_pool_not_reused")
    if assistants[2].timing.get("rerank_applied") is not True:
        return _failed("deep_rerank_not_applied")
    with sqlite3.connect(database_path) as connection:
        previews = int(
            connection.execute("SELECT COUNT(*) FROM response_sources").fetchone()[0]
        )
        feedback_rows = connection.execute(
            """
            SELECT chat_messages.response_id, response_feedback.helpful,
                   response_feedback.citation_inaccurate
            FROM response_feedback
            JOIN chat_messages ON chat_messages.id = response_feedback.message_id
            """
        ).fetchall()
        feedback = len(feedback_rows)
    if previews < 3 or feedback != 1:
        return _failed("ui_observation_rows_invalid")
    feedback_response_id, helpful, citation_inaccurate = feedback_rows[0]
    if (
        feedback_response_id != assistants[0].response_id
        or helpful != 1
        or citation_inaccurate == 1
    ):
        return _failed("ui_feedback_target_invalid")
    cascade_verified = False
    if cleanup:
        store.delete_session(sessions[0].id)
        with store._connect() as connection:
            remaining = tuple(
                int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in ("chat_messages", "response_sources", "response_feedback")
            )
        cascade_verified = remaining == (0, 0, 0)
    return UiEvidence(
        ui_verified=True,
        performance_verified=True,
        cascade_verified=cascade_verified,
        assistant_responses=3,
        previews=previews,
        feedback_rows=feedback,
        first_fast_runtime_wait_ms=first_fast_runtime_wait_ms,
        first_fast_retrieval_ms=first_fast_retrieval_ms,
        first_fast_provider_setup_ms=first_fast_provider_setup_ms,
        first_fast_first_output_ms=first_fast_first_output_ms,
        first_fast_total_ms=first_fast_total_ms,
        first_fast_cache_hit=first_fast_cache_hit,
        second_fast_runtime_wait_ms=second_fast_runtime_wait_ms,
        hot_retrieval_ms=hot_retrieval_ms,
        second_provider_setup_ms=provider_setup_ms,
        second_fast_first_output_ms=second_fast_first_output_ms,
        second_fast_total_ms=second_fast_total_ms,
        second_fast_cache_hit=second_fast_cache_hit,
        deep_query_expansion_ms=deep_query_expansion_ms,
        deep_vector_search_ms=deep_vector_search_ms,
        deep_retrieval_ms=deep_retrieval_ms,
        deep_rerank_ms=deep_rerank_ms,
        deep_first_output_ms=deep_first_output_ms,
        deep_total_ms=deep_total_ms,
        deep_cache_hit=deep_cache_hit,
    )
