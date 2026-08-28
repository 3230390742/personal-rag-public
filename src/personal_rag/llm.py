"""DeepSeek compatibility exports for cloud-backed grounded answer generation."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from personal_rag.cloud_llm import (
    DEFAULT_MAX_CONTEXT_CHARS,
    Answer,
    MissingAPIKeyError,
    OpenAIChatCompatibleLLM,
    SensitiveQuestionError,
    validate_deepseek_base_url,
)
from personal_rag.models import SearchHit

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-v4-flash"

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MAX_CONTEXT_CHARS",
    "DEFAULT_MODEL",
    "Answer",
    "DeepSeekLLM",
    "MissingAPIKeyError",
    "OpenAIChatCompatibleLLM",
    "SensitiveQuestionError",
    "generate_answer",
    "looks_hard",
]

# Cue words that suggest a question needs reasoning rather than simple lookup.
_HARD_HINTS = (
    "为什么",
    "为何",
    "原因",
    "凭什么",
    "如何",
    "怎么",
    "怎样",
    "比较",
    "对比",
    "区别",
    "差异",
    "差别",
    "分析",
    "评价",
    "评估",
    "总结",
    "归纳",
    "概括",
    "推断",
    "推理",
    "推测",
    "利弊",
    "优缺点",
    "优劣",
    "权衡",
    "取舍",
    "影响",
    "哪个更",
    "哪个好",
    "哪个比较",
)


def looks_hard(question: str) -> bool:
    """Heuristic: does the question call for reasoning rather than lookup?"""

    text = question.strip()
    if not text:
        return False
    if any(hint in text for hint in _HARD_HINTS):
        return True
    if len(text) >= 40:
        return True
    return text.count("？") + text.count("?") >= 2


class DeepSeekLLM(OpenAIChatCompatibleLLM):
    """Backward-compatible DeepSeek answerer."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        client: Any | None = None,
    ) -> None:
        if not api_key or not api_key.strip():
            raise MissingAPIKeyError(
                "DeepSeek API key is required; pass it explicitly as api_key."
            )
        base_url = validate_deepseek_base_url(base_url)
        super().__init__(
            api_key,
            base_url=base_url,
            model=model,
            max_context_chars=max_context_chars,
            client=client,
        )


def generate_answer(
    question: str,
    hits: Iterable[SearchHit],
    *,
    api_key: str,
    base_url: str = DEFAULT_BASE_URL,
    model: str = DEFAULT_MODEL,
    max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
    allow_sensitive: bool = False,
    client: Any | None = None,
) -> Answer:
    """One-shot convenience wrapper around :class:`DeepSeekLLM`."""

    llm = DeepSeekLLM(
        api_key,
        base_url=base_url,
        model=model,
        max_context_chars=max_context_chars,
        client=client,
    )
    return llm.answer(
        question,
        hits,
        allow_sensitive=allow_sensitive,
        max_output_tokens=1200,
    )
