"""Provider-neutral retrieval query expansion."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from personal_rag.prompts import build_query_expansion_messages
from personal_rag.provider_clients import TextCompleter


@dataclass(frozen=True, slots=True)
class ExpansionResult:
    query: str
    applied: bool
    fallback_code: str | None = None
    duration_ms: int = 0


def _elapsed_ms(started: float, ended: float) -> int:
    return max(0, round((ended - started) * 1000))


class QueryExpander:
    def __init__(self, *, clock: Callable[[], float] = time.perf_counter) -> None:
        self._clock = clock

    def expand(
        self,
        query: str,
        complete_text: TextCompleter | None,
    ) -> ExpansionResult:
        if complete_text is None:
            return ExpansionResult(
                query,
                False,
                "query_expansion_unsupported",
                0,
            )
        started = self._clock()
        try:
            text = complete_text(
                build_query_expansion_messages(query),
                max_tokens=160,
                temperature=0,
            ).strip()
        except Exception:
            return ExpansionResult(
                query,
                False,
                "query_expansion_failed",
                _elapsed_ms(started, self._clock()),
            )
        return ExpansionResult(
            text or query,
            bool(text),
            None if text else "query_expansion_empty",
            _elapsed_ms(started, self._clock()),
        )
