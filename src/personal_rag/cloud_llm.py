"""Provider-neutral cloud answerers for grounded RAG generation."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx
from openai import OpenAI

from personal_rag.answer_modes import AnswerMode
from personal_rag.models import ChatTurn, SearchHit
from personal_rag.prompts import build_grounded_messages, build_numbered_context
from personal_rag.safety import contains_sensitive

DEFAULT_MAX_CONTEXT_CHARS = 12_000
SAFE_NO_EVIDENCE_ANSWER = "我不知道：没有可安全发送的检索证据。"
SENSITIVE_QUESTION_MESSAGE = (
    "问题疑似包含密钥或个人信息，已阻止发送；请改写问题或只使用本地检索。"
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class MissingAPIKeyError(ValueError):
    """Raised when a cloud provider API key is missing."""


class SensitiveQuestionError(ValueError):
    """Raised before a sensitive question is sent to a cloud provider."""


@dataclass(slots=True)
class Answer:
    """A generated answer and the exact sources available for its citations."""

    answer: str
    sources: list[SearchHit]
    model: str


class CloudAnswerer(Protocol):
    model: str

    def answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        max_output_tokens: int,
    ) -> Answer: ...

    def stream_answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        deep: bool = False,
        max_output_tokens: int,
    ) -> Iterator[tuple[str, Any]]: ...


def _validate_key(api_key: str, *, message: str = "cloud provider API key is required") -> str:
    if not api_key or not api_key.strip():
        raise MissingAPIKeyError(message)
    return api_key.strip()


def _validate_model(model: str) -> str:
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must not be empty")
    return model.strip()


def _validate_max_context_chars(max_context_chars: int) -> int:
    if max_context_chars <= 0:
        raise ValueError("max_context_chars must be greater than zero")
    return max_context_chars


def _is_loopback_url(base_url: str) -> bool:
    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    return parsed.scheme in {"http", "https"} and host in _LOOPBACK_HOSTS


def _validate_base_url(base_url: str, *, official_hosts: set[str] | None = None) -> str:
    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    official = (
        official_hosts is not None and parsed.scheme == "https" and host in official_hosts
    )
    custom_https = official_hosts is None and parsed.scheme == "https" and bool(host)
    loopback = _is_loopback_url(base_url)
    if not (official or custom_https or loopback):
        raise ValueError("cloud provider base_url must be HTTPS or loopback")
    return base_url.rstrip("/")


def validate_deepseek_base_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    official = parsed.scheme == "https" and parsed.hostname == "api.deepseek.com"
    if not (official or _is_loopback_url(base_url)):
        raise ValueError(
            "DeepSeek base_url must use the official https://api.deepseek.com host "
            "or a loopback OpenAI-compatible test server"
        )
    return base_url.rstrip("/")


def _messages_and_sources(
    question: str,
    hits: Iterable[SearchHit],
    *,
    max_context_chars: int,
    allow_sensitive: bool,
    style: str | None,
    history: Sequence[ChatTurn] | None,
    context_pack: str | None,
    answer_mode: AnswerMode | str,
) -> tuple[list[dict[str, str]], list[SearchHit]]:
    if contains_sensitive(question):
        raise SensitiveQuestionError(SENSITIVE_QUESTION_MESSAGE)
    context, sources = build_numbered_context(
        hits,
        max_chars=max_context_chars,
        allow_sensitive=allow_sensitive,
    )
    messages = build_grounded_messages(
        question,
        context,
        style=style,
        history=history,
        context_pack=context_pack,
        answer_mode=answer_mode,
    )
    return messages, sources


class OpenAIChatCompatibleLLM:
    """Grounded answerer for OpenAI-compatible chat completions APIs."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str,
        model: str,
        thinking_enabled: bool | None = None,
        reasoning_effort: str | None = None,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        client: Any | None = None,
    ) -> None:
        api_key = _validate_key(api_key)
        self.base_url = _validate_base_url(base_url)
        self.model = _validate_model(model)
        if thinking_enabled is not None and type(thinking_enabled) is not bool:
            raise TypeError("thinking_enabled must be a boolean or None")
        if reasoning_effort not in {None, "high", "max"}:
            raise ValueError("reasoning_effort must be one of: high, max, or None")
        self.thinking_enabled = thinking_enabled
        self.reasoning_effort = reasoning_effort
        self.max_context_chars = _validate_max_context_chars(max_context_chars)
        self._client = (
            client if client is not None else OpenAI(api_key=api_key, base_url=self.base_url)
        )

    @property
    def is_legacy_reasoner(self) -> bool:
        """Whether an unconfigured compatible model uses the legacy name contract."""

        return self.thinking_enabled is None and "reasoner" in self.model.lower()

    def _create_kwargs(
        self,
        messages: list[dict[str, str]],
        *,
        stream: bool,
        max_output_tokens: int,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": stream,
            "max_tokens": max_output_tokens,
        }
        if self.thinking_enabled is not None:
            kwargs["extra_body"] = {
                "thinking": {"type": "enabled" if self.thinking_enabled else "disabled"}
            }
        if self.reasoning_effort is not None:
            kwargs["reasoning_effort"] = self.reasoning_effort
        if self.thinking_enabled is None and not self.is_legacy_reasoner:
            kwargs["temperature"] = 0
        return kwargs

    def complete_messages(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> str:
        kwargs = self._create_kwargs(
            messages,
            stream=False,
            max_output_tokens=max_tokens,
        )
        if self.thinking_enabled is None and not self.is_legacy_reasoner:
            kwargs["temperature"] = temperature
        response = self._client.chat.completions.create(**kwargs)
        try:
            content = response.choices[0].message.content
        except (AttributeError, IndexError, TypeError) as exc:
            raise RuntimeError("cloud provider returned an invalid chat response") from exc
        return (content or "").strip()

    def answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        max_output_tokens: int,
    ) -> Answer:
        messages, sources = _messages_and_sources(
            question,
            hits,
            max_context_chars=self.max_context_chars,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
        if not sources:
            return Answer(answer=SAFE_NO_EVIDENCE_ANSWER, sources=[], model=self.model)

        response = self._client.chat.completions.create(
            **self._create_kwargs(
                messages,
                stream=False,
                max_output_tokens=max_output_tokens,
            )
        )
        try:
            content = response.choices[0].message.content
        except (AttributeError, IndexError, TypeError) as exc:
            raise RuntimeError("cloud provider returned an invalid chat response") from exc
        answer_text = content.strip() if isinstance(content, str) else ""
        if not answer_text:
            raise RuntimeError("cloud provider returned an empty answer")
        return Answer(answer=answer_text, sources=sources, model=self.model)

    def stream_answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        deep: bool = False,
        max_output_tokens: int,
    ) -> Iterator[tuple[str, Any]]:
        messages, sources = _messages_and_sources(
            question,
            hits,
            max_context_chars=self.max_context_chars,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
        yield "sources", sources
        if not sources:
            yield "token", SAFE_NO_EVIDENCE_ANSWER
            return

        stream = self._client.chat.completions.create(
            **self._create_kwargs(
                messages,
                stream=True,
                max_output_tokens=max_output_tokens,
            )
        )
        for chunk in stream:
            choices = getattr(chunk, "choices", None)
            if not choices:
                continue
            delta = choices[0].delta
            reasoning = getattr(delta, "reasoning_content", None)
            if reasoning:
                yield "reasoning", reasoning
            content = getattr(delta, "content", None)
            if content:
                yield "token", content

    def generate_answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
    ) -> Answer:
        """Alias for callers that prefer an explicit verb."""

        return self.answer(
            question,
            hits,
            allow_sensitive=allow_sensitive,
            style=style,
            max_output_tokens=1200,
        )


class OpenAIResponsesLLM:
    """Grounded answerer for the OpenAI Responses API."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str,
        model: str,
        reasoning_effort: str | None = None,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        client: Any | None = None,
    ) -> None:
        api_key = _validate_key(api_key)
        self.base_url = _validate_base_url(base_url, official_hosts={"api.openai.com"})
        self.model = _validate_model(model)
        self.reasoning_effort = reasoning_effort.strip() if reasoning_effort else None
        self.max_context_chars = _validate_max_context_chars(max_context_chars)
        self._client = (
            client if client is not None else OpenAI(api_key=api_key, base_url=self.base_url)
        )

    def answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        max_output_tokens: int,
    ) -> Answer:
        messages, sources = _messages_and_sources(
            question,
            hits,
            max_context_chars=self.max_context_chars,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
        if not sources:
            return Answer(answer=SAFE_NO_EVIDENCE_ANSWER, sources=[], model=self.model)

        kwargs: dict[str, Any] = {
            "model": self.model,
            "input": messages,
            "max_output_tokens": max_output_tokens,
        }
        if self.reasoning_effort:
            kwargs["reasoning"] = {"effort": self.reasoning_effort}
        response = self._client.responses.create(**kwargs)
        answer_text = getattr(response, "output_text", "")
        if not isinstance(answer_text, str) or not answer_text.strip():
            raise RuntimeError("cloud provider returned an empty responses answer")
        return Answer(answer=answer_text.strip(), sources=sources, model=self.model)

    def complete_messages(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> str:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "input": messages,
            "max_output_tokens": max_tokens,
            "temperature": temperature,
        }
        if self.reasoning_effort:
            kwargs["reasoning"] = {"effort": self.reasoning_effort}
        response = self._client.responses.create(**kwargs)
        answer_text = getattr(response, "output_text", "")
        if not isinstance(answer_text, str):
            raise RuntimeError("cloud provider returned an invalid responses answer")
        return answer_text.strip()

    def stream_answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        deep: bool = False,
        max_output_tokens: int,
    ) -> Iterator[tuple[str, Any]]:
        answer = self.answer(
            question,
            hits,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
            max_output_tokens=max_output_tokens,
        )
        yield "sources", answer.sources
        yield "token", answer.answer


class AnthropicMessagesLLM:
    """Grounded answerer for Anthropic Messages API."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str,
        model: str,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        timeout: float = 60.0,
        client: Any | None = None,
    ) -> None:
        validated_key = _validate_key(api_key)
        self.base_url = _validate_base_url(base_url, official_hosts={"api.anthropic.com"})
        self.model = _validate_model(model)
        self.max_context_chars = _validate_max_context_chars(max_context_chars)
        self.timeout = timeout
        self._client = (
            client
            if client is not None
            else httpx.Client(
                base_url=self.base_url,
                headers={
                    "x-api-key": validated_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                timeout=timeout,
            )
        )

    def _create_payload(
        self,
        messages: list[dict[str, str]],
        max_output_tokens: int,
    ) -> dict[str, object]:
        system_text = ""
        anthropic_messages: list[dict[str, str]] = []
        for message in messages:
            role = message.get("role")
            content = message.get("content", "")
            if role == "system" and not system_text:
                system_text = content
                continue
            if role in {"user", "assistant"}:
                anthropic_messages.append({"role": role, "content": content})
        return {
            "model": self.model,
            "max_tokens": max_output_tokens,
            "system": system_text,
            "messages": anthropic_messages,
        }

    def _post_messages(self, payload: dict[str, object]) -> str:
        try:
            response = self._client.post("/v1/messages", json=payload)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise RuntimeError("Anthropic returned an invalid messages response") from exc
        content = data.get("content") if isinstance(data, dict) else None
        if not isinstance(content, list):
            raise RuntimeError("Anthropic returned an invalid messages response")
        text = "".join(
            block.get("text", "")
            for block in content
            if isinstance(block, dict)
            and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        ).strip()
        if not text:
            raise RuntimeError("Anthropic returned an empty answer")
        return text

    def complete_messages(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> str:
        payload = self._create_payload(messages, max_tokens)
        payload["temperature"] = temperature
        return self._post_messages(payload)

    def answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        max_output_tokens: int,
    ) -> Answer:
        messages, sources = _messages_and_sources(
            question,
            hits,
            max_context_chars=self.max_context_chars,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
        if not sources:
            return Answer(answer=SAFE_NO_EVIDENCE_ANSWER, sources=[], model=self.model)
        return Answer(
            answer=self._post_messages(
                self._create_payload(messages, max_output_tokens)
            ),
            sources=sources,
            model=self.model,
        )

    def stream_answer(
        self,
        question: str,
        hits: Iterable[SearchHit],
        *,
        allow_sensitive: bool = False,
        style: str | None = None,
        history: Sequence[ChatTurn] | None = None,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
        deep: bool = False,
        max_output_tokens: int,
    ) -> Iterator[tuple[str, Any]]:
        answer = self.answer(
            question,
            hits,
            allow_sensitive=allow_sensitive,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
            max_output_tokens=max_output_tokens,
        )
        yield "sources", answer.sources
        yield "token", answer.answer
