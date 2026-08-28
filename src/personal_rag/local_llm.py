"""Client for a local llama.cpp ``llama-server`` used for on-device data cleaning.

Cleans what regex cannot: judging whether a conversation is private, spotting
junk, and catching semantic PII such as 学号 or credentials mentioned in passing.
Nothing leaves the machine — the base URL is a loopback address.

Two quirks of the local Qwythos (Qwen-based, reasoning) model are handled here:
- llama-server's /v1/chat/completions returns empty output for this merge model
  (its embedded chat template confuses the server), so we call the lower-level
  /completion endpoint and format ChatML ourselves.
- it is a reasoning model that always emits a <think> block; we prefill an empty
  one so it answers directly instead of spending the token budget thinking.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from openai import OpenAI

from personal_rag.answer_modes import AnswerMode
from personal_rag.llm import DEFAULT_MAX_CONTEXT_CHARS, Answer
from personal_rag.models import ChatTurn, SearchHit
from personal_rag.prompts import build_grounded_messages, build_numbered_context

DEFAULT_BASE_URL = "http://127.0.0.1:8080"
DEFAULT_MODEL = "local"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_STOP = ["<|im_end|>", "<|im_start|>"]

_CLASSIFY_SYSTEM = (
    "你是严谨的中文聊天记录清理助手。判断给定对话片段是否含隐私信息或垃圾信息，"
    "并列出需要抹除的敏感原文。只输出一个 JSON 对象，不要解释、不要多余文字。"
)
_CLASSIFY_USER = (
    "对话片段：\n<<<\n{block}\n>>>\n\n"
    "严格输出如下 JSON：\n"
    '{{"sensitive": 布尔, "categories": [字符串], "junk": 布尔, "redact": [字符串]}}\n'
    "- sensitive：是否含隐私（账号、密码、银行卡、学号、身份证、家庭住址、"
    "电话、健康、财务、感情隐私、他人秘密等）\n"
    "- categories：命中的隐私类型（如 学号、密码、银行卡、健康）\n"
    "- junk：是否为纯广告/刷屏/无意义内容\n"
    "- redact：需要逐字抹除的敏感原文子串（没有则空数组）"
)

_KNOWLEDGE_SYSTEM = (
    '你从聊天对话中提炼有长期价值的知识点。只输出 JSON：{"points": [字符串]}。'
    "每条是一句自包含的陈述（事实、结论、观点、偏好、计划、学到的东西），用「我」指代本人；"
    '闲聊、寒暄、情绪、无信息量的话不要。没有可提炼的就输出 {"points": []}。'
)
_KNOWLEDGE_USER = "对话：\n<<<\n{block}\n>>>"

_NAMES_SYSTEM = (
    "你从中文聊天里找出文中提到的具体人名（真实姓名、昵称、带称呼的人名如 王老师、张哥、李姐）。"
    "不要地名、机构名，也不要泛称（老师、同学、大家、对方、我、你）。"
    '只输出 JSON：{"names": [字符串]}；没有就 {"names": []}。'
)
_NAMES_USER = "聊天：\n<<<\n{block}\n>>>"

_COGNITION_SYSTEM = (
    "你从一个人的聊天发言里提炼能反映其「思维方式」的信号：观点立场、价值取向、决策倾向、"
    "性格特点、在意或反感什么。每条用「我」开头的短陈述。"
    '只输出 JSON：{"signals": [字符串]}；纯客观事实、日常琐事、无信息量的都不要；'
    '没有就 {"signals": []}。'
)
_COGNITION_USER = "发言：\n<<<\n{block}\n>>>"

_PERSONA_SYSTEM = (
    "你是人物画像分析师。下面是从某人聊天里提炼的认知信号。请归纳成简洁中文 Markdown，"
    "严格只含这三个小节、不要任何前后缀或寒暄：\n"
    "## 心智模型\n3-5 条，他看问题的核心框架，每条一句加简短说明。\n"
    "## 决策启发\n5-8 条，他做选择时的倾向或原则，用祈使句。\n"
    "## 价值观与反模式\n他看重什么、反感什么。\n"
    "只依据所给信号归纳，不要编造；信号稀薄时如实少写。"
)

_NAMES_CACHE_NAMESPACE = "local-names-v2"
CLASSIFICATION_WINDOW_CHARS = 750
_CLASSIFICATION_OVERLAP_CHARS = 50
_MIN_CLASSIFICATION_WINDOW_CHARS = 50
_MIN_NAME_WINDOW_CHARS = 10


def _invalid_classification() -> dict[str, Any]:
    return {
        "sensitive": True,
        "categories": ["模型响应无效"],
        "junk": False,
        "redact": [],
        "review_error": True,
    }


def _is_string_list(value: object) -> bool:
    return type(value) is list and all(type(item) is str for item in value)


def _overlapping_windows(
    text: str, *, max_chars: int, overlap_chars: int
) -> Iterator[str]:
    if max_chars <= 0:
        raise ValueError("max_chars must be greater than zero")
    if overlap_chars < 0 or overlap_chars >= max_chars:
        raise ValueError("overlap_chars must be between zero and max_chars")
    start = 0
    while True:
        yield text[start : start + max_chars]
        if start + max_chars >= len(text):
            return
        start += max_chars - overlap_chars


def _is_valid_classification(data: dict[str, Any]) -> bool:
    return (
        type(data.get("sensitive")) is bool
        and _is_string_list(data.get("categories"))
        and type(data.get("junk")) is bool
        and _is_string_list(data.get("redact"))
    )


def _parse_json_object(text: str) -> dict[str, Any]:
    """Best-effort extraction of one JSON object from a model reply."""

    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned[:4].lower() == "json":
            cleaned = cleaned[4:]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        return {}
    try:
        parsed = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _chatml(system: str, user: str) -> str:
    """ChatML prompt with an empty think block prefilled to skip reasoning."""

    return (
        "<|im_start|>system\n" + system + "<|im_end|>\n"
        "<|im_start|>user\n" + user + "<|im_end|>\n"
        "<|im_start|>assistant\n<think>\n\n</think>\n\n"
    )


class LocalLLM:
    """Talks to a loopback llama-server for cleaning and grounded answers."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 180.0,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        client: Any | None = None,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in _LOOPBACK_HOSTS:
            raise ValueError("LocalLLM base_url must be a loopback OpenAI-compatible endpoint")
        if not model.strip():
            raise ValueError("model must not be empty")
        if max_context_chars <= 0:
            raise ValueError("max_context_chars must be greater than zero")

        # Accept a URL with or without a trailing /v1; /completion and /health
        # live at the server root, while chat completions live under /v1.
        self.root = base_url.rstrip("/").removesuffix("/v1")
        self.base_url = self.root + "/v1"
        self.model = model
        self.timeout = timeout
        self.max_context_chars = max_context_chars
        self._client = (
            client
            if client is not None
            else OpenAI(
                api_key="local",
                base_url=self.base_url,
                http_client=httpx.Client(timeout=timeout, trust_env=False),
            )
        )

    @classmethod
    def from_env(cls) -> LocalLLM:
        return cls(
            base_url=os.getenv(
                "RAG_LOCAL_LLM_BASE_URL",
                os.getenv("RAG_LOCAL_BASE_URL", DEFAULT_BASE_URL),
            ),
            model=os.getenv(
                "RAG_LOCAL_LLM_MODEL_NAME",
                os.getenv("RAG_LOCAL_MODEL", DEFAULT_MODEL),
            ),
        )

    def is_available(self) -> bool:
        """Return whether a local OpenAI-compatible model server is reachable."""

        try:
            with urllib.request.urlopen(self.root + "/health", timeout=1.0) as response:
                if response.status != 200:
                    return False
            with urllib.request.urlopen(self.base_url + "/models", timeout=1.0) as response:
                if response.status != 200:
                    return False
                payload = json.loads(response.read())
            models = payload.get("data") if isinstance(payload, dict) else None
            return isinstance(models, list) and any(
                isinstance(item, dict) and str(item.get("id") or "").strip()
                for item in models
            )
        except (urllib.error.URLError, OSError, UnicodeError, ValueError):
            return False

    def health(self) -> bool:
        """Return whether the server is up and the model loaded, without raising."""

        return self.is_available()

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
        if "reasoner" not in self.model.lower():
            kwargs["temperature"] = 0
        return kwargs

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
        """Answer locally from retrieved hits without cloud sensitivity blocking."""

        context, sources = build_numbered_context(
            hits,
            max_chars=self.max_context_chars,
            allow_sensitive=True,
        )
        if not sources:
            return Answer(
                answer="I don't know: no local retrieval evidence is available.",
                sources=[],
                model=self.model,
            )
        messages = build_grounded_messages(
            question,
            context,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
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
            raise RuntimeError("Local LLM returned an invalid chat completion response") from exc
        answer_text = content.strip() if isinstance(content, str) else ""
        if not answer_text:
            raise RuntimeError("Local LLM returned an empty answer")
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
        """Stream local OpenAI-compatible chat completions for RAG answers."""

        context, sources = build_numbered_context(
            hits,
            max_chars=self.max_context_chars,
            allow_sensitive=True,
        )
        yield "sources", sources
        if not sources:
            yield "token", "I don't know: no local retrieval evidence is available."
            return

        messages = build_grounded_messages(
            question,
            context,
            style=style,
            history=history,
            context_pack=context_pack,
            answer_mode=answer_mode,
        )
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
        """Alias for :meth:`answer` for parity with cloud answerers."""

        return self.answer(
            question,
            hits,
            allow_sensitive=allow_sensitive,
            style=style,
            max_output_tokens=1200,
        )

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
        kwargs["temperature"] = temperature
        response = self._client.chat.completions.create(**kwargs)
        try:
            content = response.choices[0].message.content
        except (AttributeError, IndexError, TypeError) as exc:
            raise RuntimeError(
                "Local LLM returned an invalid chat completion response"
            ) from exc
        text = content.strip() if isinstance(content, str) else ""
        if not text:
            raise RuntimeError("Local LLM returned an empty answer")
        return text

    def _complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        response_prefix: str = "",
    ) -> str:
        """Run one ChatML completion and return the raw generated text ('' on error)."""

        payload = {
            "prompt": _chatml(system, user) + response_prefix,
            "n_predict": max_tokens,
            "temperature": 0.0,
            "stop": _STOP,
        }
        request = urllib.request.Request(
            self.root + "/completion",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError):
            return ""
        content = data.get("content") or ""
        # A reasoning model may re-open a think block despite the prefill; keep only
        # what follows the final </think>.
        if "</think>" in content:
            content = content.rsplit("</think>", 1)[-1]
        return (response_prefix + content).strip()

    def complete_json(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 500,
        response_prefix: str = "",
    ) -> dict[str, Any]:
        """Run one ChatML completion and parse a single JSON object from the reply."""

        return _parse_json_object(
            self._complete(
                system,
                user,
                max_tokens=max_tokens,
                response_prefix=response_prefix,
            )
        )

    def complete_text(self, system: str, user: str, *, max_tokens: int = 1200) -> str:
        """Run one ChatML completion and return the raw text reply."""

        return self._complete(system, user, max_tokens=max_tokens)


def classify_session(
    llm: LocalLLM,
    block: str,
    *,
    max_chars: int = CLASSIFICATION_WINDOW_CHARS,
    overlap_chars: int = _CLASSIFICATION_OVERLAP_CHARS,
    min_window_chars: int = _MIN_CLASSIFICATION_WINDOW_CHARS,
) -> dict[str, Any]:
    """Ask the local model to judge one conversation block; normalise the result."""

    categories: list[str] = []
    category_set: set[str] = set()
    redact: list[str] = []
    redact_set: set[str] = set()
    all_junk = True
    for window in _overlapping_windows(
        block, max_chars=max_chars, overlap_chars=overlap_chars
    ):
        data = llm.complete_json(
            _CLASSIFY_SYSTEM,
            _CLASSIFY_USER.format(block=window),
            response_prefix='{"sensitive":',
        )
        if not _is_valid_classification(data):
            if len(window) <= min_window_chars or max_chars <= min_window_chars:
                return _invalid_classification()
            next_max_chars = max(
                min_window_chars,
                min(max_chars // 2, max(1, len(window) // 2)),
            )
            next_overlap_chars = min(overlap_chars, next_max_chars // 10)
            data = classify_session(
                llm,
                window,
                max_chars=next_max_chars,
                overlap_chars=next_overlap_chars,
                min_window_chars=min_window_chars,
            )
            if data.get("review_error") is True:
                return _invalid_classification()
        for category in data["categories"]:
            normalized = category.strip()
            if normalized and normalized not in category_set:
                category_set.add(normalized)
                categories.append(normalized)
        for span in data["redact"]:
            normalized = span.strip()
            if normalized and normalized not in redact_set:
                redact_set.add(normalized)
                redact.append(normalized)
        if data["sensitive"]:
            return {
                "sensitive": True,
                "categories": categories,
                "junk": False,
                "redact": redact,
                "review_error": False,
            }
        all_junk = all_junk and data["junk"]
    return {
        "sensitive": False,
        "categories": categories,
        "junk": all_junk,
        "redact": redact,
        "review_error": False,
    }


def extract_knowledge(llm: LocalLLM, block: str, *, max_chars: int = 6000) -> list[str]:
    """Mine self-contained knowledge statements from one conversation window."""

    data = llm.complete_json(
        _KNOWLEDGE_SYSTEM,
        _KNOWLEDGE_USER.format(block=block[:max_chars]),
        max_tokens=800,
        response_prefix='{"points":',
    )
    points = data.get("points") or []
    return [str(p).strip() for p in points if isinstance(p, str) and p.strip()]


def find_names(
    llm: LocalLLM,
    block: str,
    *,
    max_chars: int = 1500,
    overlap_chars: int = 100,
    min_window_chars: int = _MIN_NAME_WINDOW_CHARS,
) -> list[str]:
    """Detect person names mentioned in a chat block (LLM named-entity recognition)."""

    result: list[str] = []
    seen: set[str] = set()
    for window in _overlapping_windows(
        block, max_chars=max_chars, overlap_chars=overlap_chars
    ):
        data = llm.complete_json(
            _NAMES_SYSTEM,
            _NAMES_USER.format(block=window),
            response_prefix='{"names":',
        )
        names = data.get("names")
        if not _is_string_list(names):
            if len(window) <= min_window_chars or max_chars <= min_window_chars:
                raise ValueError("local name response missing names")
            next_max_chars = max(
                min_window_chars,
                min(max_chars // 2, max(1, len(window) // 2)),
            )
            next_overlap_chars = min(overlap_chars, next_max_chars // 10)
            names = find_names(
                llm,
                window,
                max_chars=next_max_chars,
                overlap_chars=next_overlap_chars,
                min_window_chars=min_window_chars,
            )
        for name in names:
            normalized = name.strip()
            if normalized and normalized not in seen:
                seen.add(normalized)
                result.append(normalized)
    return result


def extract_cognition(llm: LocalLLM, block: str, *, max_chars: int = 6000) -> list[str]:
    """Mine signals of how the person thinks (views, values, decision tendencies)."""

    data = llm.complete_json(
        _COGNITION_SYSTEM,
        _COGNITION_USER.format(block=block[:max_chars]),
        max_tokens=800,
        response_prefix='{"signals":',
    )
    signals = data.get("signals") or []
    return [str(s).strip() for s in signals if isinstance(s, str) and s.strip()]


def synthesize_persona(llm: LocalLLM, signals: list[str], *, max_signals: int = 400) -> str:
    """Reduce collected cognition signals into the persona's markdown sections."""

    body = "\n".join(f"- {signal}" for signal in signals[:max_signals])
    return llm.complete_text(_PERSONA_SYSTEM, "认知信号：\n" + body, max_tokens=1500)


def digest(text: str) -> str:
    """Stable cache key for a text block."""

    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def names_cache_key(text: str) -> str:
    """Versioned cache key for strict local-model name detection results."""

    return digest(_NAMES_CACHE_NAMESPACE + "\0" + text)


def load_cache(path: Path) -> dict[str, Any]:
    """Load a JSON result cache, returning {} when absent or unreadable."""

    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_cache(path: Path, cache: dict[str, Any]) -> None:
    """Persist the result cache as UTF-8 JSON."""

    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cache, ensure_ascii=False)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(payload)
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
