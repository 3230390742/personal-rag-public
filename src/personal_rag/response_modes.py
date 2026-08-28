"""Closed response-mode policy resolution with legacy compatibility."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from personal_rag.profile_types import ProfileName


class ResponseMode(StrEnum):
    FAST = "fast"
    DEEP = "deep"


class ModeUnsupported(ValueError):
    """Raised when a closed response mode violates a local-only boundary."""


@dataclass(frozen=True, slots=True)
class ResponsePolicy:
    response_mode: ResponseMode | None
    is_legacy: bool
    use_reasoner: bool
    expand_query: bool
    use_reranker: bool
    top_k: int
    candidate_k: int
    max_output_tokens: int


def resolve_response_policy(
    *,
    profile: ProfileName,
    response_mode: ResponseMode | None,
    legacy_deep: bool,
    legacy_expand_query: bool,
    auto_reasoner: bool,
    looks_hard: bool,
    use_local: bool,
    fast_top_k: int,
    top_k: int,
    rerank_enabled: bool,
    candidate_k: int,
) -> ResponsePolicy:
    if response_mode is ResponseMode.DEEP and (
        profile in (ProfileName.PERSONAL_MEMORY, ProfileName.AI_ACTIVITY) or use_local
    ):
        raise ModeUnsupported("deep mode is unavailable for this local-only request")

    if response_mode is ResponseMode.FAST:
        return ResponsePolicy(
            response_mode=response_mode,
            is_legacy=False,
            use_reasoner=False,
            expand_query=False,
            use_reranker=False,
            top_k=fast_top_k,
            candidate_k=fast_top_k,
            max_output_tokens=8192,
        )

    if response_mode is ResponseMode.DEEP:
        effective_candidates = (
            min(200, max(top_k, candidate_k)) if rerank_enabled else top_k
        )
        return ResponsePolicy(
            response_mode=response_mode,
            is_legacy=False,
            use_reasoner=True,
            expand_query=True,
            use_reranker=rerank_enabled,
            top_k=top_k,
            candidate_k=effective_candidates,
            max_output_tokens=8192,
        )

    if profile in (ProfileName.PERSONAL_MEMORY, ProfileName.AI_ACTIVITY) and legacy_deep:
        raise ModeUnsupported("legacy deep mode is unavailable for local-only profiles")

    use_reasoner = profile is ProfileName.AI_RESEARCH and not use_local and (
        legacy_deep or (auto_reasoner and looks_hard)
    )
    return ResponsePolicy(
        response_mode=None,
        is_legacy=True,
        use_reasoner=use_reasoner,
        expand_query=(
            legacy_expand_query and profile is ProfileName.AI_RESEARCH
        ),
        use_reranker=False,
        top_k=top_k,
        candidate_k=top_k,
        max_output_tokens=8192,
    )
