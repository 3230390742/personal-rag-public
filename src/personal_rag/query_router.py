"""Closed query routing contract for the physically isolated profiles."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from inspect import Parameter, signature
from types import MappingProxyType
from typing import Protocol
from uuid import UUID

from personal_rag.answer_modes import AnswerMode, coerce_answer_mode
from personal_rag.models import ChatTurn, SearchHit
from personal_rag.profile_runtime import ProfileUnavailable, RuntimeClosed
from personal_rag.profile_types import ProfileName
from personal_rag.prompts import build_retrieval_query
from personal_rag.provider_clients import ProviderSnapshot, TextCompleter
from personal_rag.query_expansion import ExpansionResult, QueryExpander
from personal_rag.rerank import RerankState
from personal_rag.response_modes import ResponseMode, ResponsePolicy
from personal_rag.retrieval_service import RetrievalResult, RetrievalServiceLease
from personal_rag.safety import scan_sensitive


class EventKind(StrEnum):
    SOURCES = "sources"
    META = "meta"
    REASONING = "reasoning"
    TOKEN = "token"
    ERROR = "error"
    DONE = "done"
    PROGRESS = "progress"
    TIMING = "timing"


class RetrievalStore(Protocol):
    def query(
        self,
        text: str,
        top_k: int = 5,
        **kwargs: object,
    ) -> list[object]: ...


class ActiveRuntimeLease(Protocol):
    @property
    def store(self) -> RetrievalStore: ...


_PROGRESS_STAGE_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "runtime": "正在加载检索运行时",
        "retrieval": "正在检索本地资料",
        "rerank_model": "正在加载重排模型",
        "generation": "正在等待模型回答",
    }
)

_TIMING_DURATION_FIELDS = frozenset(
    {
        "runtime_wait_ms",
        "query_expansion_ms",
        "vector_search_ms",
        "rerank_ms",
        "retrieval_ms",
        "provider_setup_ms",
        "total_ms",
    }
)

_TIMING_BOOLEAN_FIELDS = frozenset(
    {"cache_hit", "rerank_applied", "observation_saved", "generated"}
)

_TIMING_FIELDS = frozenset(
    {
        "response_id",
        *_TIMING_DURATION_FIELDS,
        "first_token_ms",
        *_TIMING_BOOLEAN_FIELDS,
        "observation_error_code",
    }
)


class RouterErrorCode(StrEnum):
    PROFILE_MISMATCH = "profile_mismatch"
    HISTORY_PROFILE_REQUIRED = "history_profile_required"
    HISTORY_PROFILE_MISMATCH = "history_profile_mismatch"
    MODE_UNSUPPORTED = "mode_unsupported"
    PROFILE_UNAVAILABLE = "profile_unavailable"
    SENSITIVE_QUESTION = "sensitive_question"
    SENSITIVE_SOURCE = "sensitive_source"
    NO_RESULTS = "no_results"
    STYLE_NOT_ALLOWED = "style_not_allowed"
    RETRIEVAL_FAILED = "retrieval_failed"
    RUNTIME_LOAD_FAILED = "runtime_load_failed"
    CLOUD_FAILED = "cloud_failed"
    CLOUD_AUTH_FAILED = "cloud_auth_failed"
    CLOUD_RATE_LIMITED = "cloud_rate_limited"
    CLOUD_MODEL_UNAVAILABLE = "cloud_model_unavailable"
    CLOUD_ENDPOINT_FAILED = "cloud_endpoint_failed"
    CLOUD_EMPTY_RESPONSE = "cloud_empty_response"


_ERROR_MESSAGES: Mapping[RouterErrorCode, str] = MappingProxyType(
    {
        RouterErrorCode.PROFILE_MISMATCH: "profile mismatch",
        RouterErrorCode.HISTORY_PROFILE_REQUIRED: "history profile required",
        RouterErrorCode.HISTORY_PROFILE_MISMATCH: "history profile mismatch",
        RouterErrorCode.MODE_UNSUPPORTED: "mode unsupported",
        RouterErrorCode.PROFILE_UNAVAILABLE: "profile unavailable",
        RouterErrorCode.SENSITIVE_QUESTION: "question is not cloud safe",
        RouterErrorCode.SENSITIVE_SOURCE: "retrieval is not cloud safe",
        RouterErrorCode.NO_RESULTS: "no retrieval results",
        RouterErrorCode.STYLE_NOT_ALLOWED: "style asset is not cloud allowed",
        RouterErrorCode.RETRIEVAL_FAILED: "retrieval failed",
        RouterErrorCode.RUNTIME_LOAD_FAILED: (
            "检索运行时加载失败，请检查 embedding/rerank 模型、离线缓存或索引兼容性。"
        ),
        RouterErrorCode.CLOUD_FAILED: "cloud generation failed",
        RouterErrorCode.CLOUD_AUTH_FAILED: "云模型认证失败，请检查当前供应商的 API Key。",
        RouterErrorCode.CLOUD_RATE_LIMITED: "云模型请求受到限流，请稍后重试并检查账户额度。",
        RouterErrorCode.CLOUD_MODEL_UNAVAILABLE: "云模型不可用，请检查当前供应商的模型名。",
        RouterErrorCode.CLOUD_ENDPOINT_FAILED: "云模型接口连接失败，请检查 Base URL 或网络连接。",
        RouterErrorCode.CLOUD_EMPTY_RESPONSE: "云模型返回了空响应，请检查模型或供应商状态。",
    }
)


@dataclass(frozen=True, slots=True)
class RouterEvent:
    kind: EventKind
    data: Mapping[str, object]

    def __post_init__(self) -> None:
        if type(self.kind) is not EventKind or not isinstance(self.data, Mapping):
            raise TypeError("router events require a closed kind and mapping data")
        copied = dict(self.data)
        if self.kind is EventKind.DONE and (
            set(copied) != {"generated"} or type(copied["generated"]) is not bool
        ):
            raise ValueError("DONE requires exactly one strict boolean generated field")
        if self.kind is EventKind.ERROR:
            if set(copied) != {"code", "message"}:
                raise ValueError("ERROR requires exactly code and message")
            try:
                code = RouterErrorCode(copied["code"])
            except (TypeError, ValueError) as error:
                raise ValueError("ERROR requires a closed code") from error
            if copied["message"] != _ERROR_MESSAGES[code]:
                raise ValueError("ERROR message must match its closed code")
        if self.kind is EventKind.PROGRESS:
            if set(copied) != {"stage", "label", "response_id"}:
                raise ValueError("PROGRESS requires exactly stage, label, and response_id")
            stage = copied["stage"]
            if type(stage) is not str or copied["label"] != _PROGRESS_STAGE_LABELS.get(stage):
                raise ValueError("PROGRESS requires a closed stage and server-owned label")
            _validate_response_id(copied["response_id"])
        if self.kind is EventKind.TIMING:
            if set(copied) != _TIMING_FIELDS:
                raise ValueError("TIMING requires its exact closed payload")
            _validate_response_id(copied["response_id"])
            if any(
                type(copied[field]) is not int or copied[field] < 0
                for field in _TIMING_DURATION_FIELDS
            ):
                raise ValueError("TIMING durations must be non-negative integers")
            first_token_ms = copied["first_token_ms"]
            if first_token_ms is not None and (
                type(first_token_ms) is not int or first_token_ms < 0
            ):
                raise ValueError("TIMING first_token_ms must be null or non-negative integer")
            if any(type(copied[field]) is not bool for field in _TIMING_BOOLEAN_FIELDS):
                raise ValueError("TIMING flags must be strict booleans")
            if copied["observation_error_code"] not in {
                None,
                "observation_save_failed",
            }:
                raise ValueError("TIMING requires a closed observation error code")
        object.__setattr__(self, "data", MappingProxyType(copied))


def _validate_response_id(value: object) -> None:
    if type(value) is UUID:
        return
    if type(value) is str and value:
        return
    raise ValueError("response_id must be a UUID or non-empty string")


@dataclass(frozen=True, slots=True)
class StyleAsset:
    text: str
    cloud_allowed: bool


@dataclass(frozen=True, slots=True)
class QueryRequest:
    profile: ProfileName
    question: str
    response_id: str
    policy: ResponsePolicy
    history: tuple[ChatTurn, ...] = ()
    retrieval_only: bool = False
    as_me: bool = False
    context_pack: str | None = None
    answer_mode: AnswerMode = AnswerMode.GROUNDED

    def __post_init__(self) -> None:
        if type(self.profile) is not ProfileName:
            raise TypeError("profile must be a closed ProfileName")
        if type(self.question) is not str or not self.question.strip():
            raise ValueError("question must not be empty")
        _validate_response_id(self.response_id)
        if not isinstance(self.policy, ResponsePolicy):
            raise TypeError("policy must be a ResponsePolicy")
        if not all(type(value) is bool for value in (self.retrieval_only, self.as_me)):
            raise TypeError("query flags must be strict booleans")
        if self.context_pack is not None and type(self.context_pack) is not str:
            raise TypeError("context_pack must be a string or None")
        object.__setattr__(self, "answer_mode", coerce_answer_mode(self.answer_mode))
        try:
            history = tuple(self.history)
        except TypeError as error:
            raise TypeError("history must be an iterable of ChatTurn") from error
        if not all(isinstance(turn, ChatTurn) for turn in history):
            raise TypeError("history must contain only ChatTurn")
        object.__setattr__(self, "history", history)

    @classmethod
    def ai(
        cls,
        question: str,
        *,
        response_id: str,
        policy: ResponsePolicy,
        history: Sequence[ChatTurn] = (),
        retrieval_only: bool = False,
        as_me: bool = False,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.HYBRID,
    ) -> QueryRequest:
        return cls(
            profile=ProfileName.AI_RESEARCH,
            question=question,
            response_id=response_id,
            policy=policy,
            history=tuple(history),
            retrieval_only=retrieval_only,
            as_me=as_me,
            context_pack=context_pack,
            answer_mode=coerce_answer_mode(answer_mode),
        )

    @classmethod
    def personal(
        cls,
        question: str,
        *,
        response_id: str,
        policy: ResponsePolicy,
        history: Sequence[ChatTurn] = (),
        retrieval_only: bool = True,
        as_me: bool = False,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
    ) -> QueryRequest:
        return cls(
            profile=ProfileName.PERSONAL_MEMORY,
            question=question,
            response_id=response_id,
            policy=policy,
            history=tuple(history),
            retrieval_only=retrieval_only,
            as_me=as_me,
            context_pack=context_pack,
            answer_mode=coerce_answer_mode(answer_mode),
        )

    @classmethod
    def activity(
        cls,
        question: str,
        *,
        response_id: str,
        policy: ResponsePolicy,
        history: Sequence[ChatTurn] = (),
        retrieval_only: bool = True,
        as_me: bool = False,
        context_pack: str | None = None,
        answer_mode: AnswerMode | str = AnswerMode.GROUNDED,
    ) -> QueryRequest:
        return cls(
            profile=ProfileName.AI_ACTIVITY,
            question=question,
            response_id=response_id,
            policy=policy,
            history=tuple(history),
            retrieval_only=retrieval_only,
            as_me=as_me,
            context_pack=context_pack,
            answer_mode=coerce_answer_mode(answer_mode),
        )


class CloudAnswerer(Protocol):
    def stream_answer(
        self,
        question: str,
        hits: list[SearchHit],
        *,
        history: Sequence[ChatTurn],
        style: str | None,
        deep: bool,
        max_output_tokens: int,
    ) -> Iterator[str | tuple[str, object]]: ...


LocalFactory = Callable[[], CloudAnswerer]
StyleProvider = Callable[[], StyleAsset | None]
RetrievalObserver = Callable[[ProfileName, tuple[SearchHit, ...]], None]


def _error(code: RouterErrorCode) -> RouterEvent:
    return RouterEvent(
        EventKind.ERROR,
        {"code": code.value, "message": _ERROR_MESSAGES[code]},
    )


def router_error(code: RouterErrorCode) -> RouterEvent:
    return _error(code)


def classify_cloud_error(error: Exception) -> RouterErrorCode:
    text = str(error).lower()
    if "api key" in text or "unauthorized" in text or "401" in text or "403" in text:
        return RouterErrorCode.CLOUD_AUTH_FAILED
    if (
        "429" in text
        or "rate limit" in text
        or "rate_limit" in text
        or "insufficient_quota" in text
        or "quota exceeded" in text
    ):
        return RouterErrorCode.CLOUD_RATE_LIMITED
    if "model" in text and (
        "not found" in text
        or "does not exist" in text
        or "unavailable" in text
        or "404" in text
    ):
        return RouterErrorCode.CLOUD_MODEL_UNAVAILABLE
    if (
        "empty answer" in text
        or "empty response" in text
        or "empty responses answer" in text
    ):
        return RouterErrorCode.CLOUD_EMPTY_RESPONSE
    if (
        "base_url" in text
        or "getaddrinfo" in text
        or "connection" in text
        or "connect" in text
        or "timed out" in text
        or "timeout" in text
        or "invalid messages response" in text
    ):
        return RouterErrorCode.CLOUD_ENDPOINT_FAILED
    return RouterErrorCode.CLOUD_FAILED


def _done(generated: bool) -> RouterEvent:
    return RouterEvent(EventKind.DONE, {"generated": bool(generated)})


def _request_error(request: QueryRequest, expected: ProfileName) -> RouterErrorCode | None:
    if request.profile is not expected:
        return RouterErrorCode.PROFILE_MISMATCH
    for turn in request.history:
        if turn.profile is None:
            return RouterErrorCode.HISTORY_PROFILE_REQUIRED
        if turn.profile is not expected:
            return RouterErrorCode.HISTORY_PROFILE_MISMATCH
    return None


def _safe_sources(hits: Sequence[SearchHit]) -> tuple[Mapping[str, object], ...]:
    sources: list[Mapping[str, object]] = []
    for hit in hits:
        document_id = hit.metadata.get("document_id_hash")
        source = {
            "chunk_id": hit.chunk_id,
            "document_id_hash": document_id if isinstance(document_id, str) else "",
            "locator": hit.locator,
            "score": float(hit.score),
            "vector_score": float(hit.vector_score or 0.0),
            "rerank_score": (
                float(hit.rerank_score) if hit.rerank_score is not None else None
            ),
            "relevance_score": float(hit.relevance_score or hit.score),
        }
        sources.append(MappingProxyType(source))
    return tuple(sources)


def _cloud_events(
    answerer: CloudAnswerer,
    request: QueryRequest,
    hits: list[SearchHit],
    style: str | None,
    *,
    reasoner_applied: bool,
) -> Iterator[RouterEvent]:
    method = answerer.stream_answer
    parameters = signature(method).parameters
    kwargs: dict[str, object] = {
        "history": request.history,
        "style": style,
    }
    if "deep" in parameters or any(
        parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()
    ):
        kwargs["deep"] = reasoner_applied
    if request.context_pack is not None and (
        "context_pack" in parameters
        or any(parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values())
    ):
        kwargs["context_pack"] = request.context_pack
    if "answer_mode" in parameters or any(
        parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()
    ):
        kwargs["answer_mode"] = request.answer_mode
    if "max_output_tokens" in parameters or any(
        parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()
    ):
        kwargs["max_output_tokens"] = request.policy.max_output_tokens
    for item in method(request.question, hits, **kwargs):  # type: ignore[arg-type]
        if type(item) is str:
            yield RouterEvent(EventKind.TOKEN, {"text": item})
            continue
        if type(item) is not tuple or len(item) != 2 or type(item[0]) is not str:
            raise TypeError("cloud stream emitted an invalid event")
        kind, data = item
        if kind == EventKind.SOURCES.value:
            # Retrieval sources were already emitted through the safe projection.
            continue
        if kind == EventKind.REASONING.value and type(data) is str:
            yield RouterEvent(EventKind.REASONING, {"text": data})
            continue
        if kind == EventKind.TOKEN.value and type(data) is str:
            yield RouterEvent(EventKind.TOKEN, {"text": data})
            continue
        raise TypeError("cloud stream emitted an unknown event")


def _retrieval_query(request: QueryRequest) -> str:
    return build_retrieval_query(
        request.question,
        request.history,
        context_pack=(
            request.context_pack
            if request.profile is ProfileName.AI_RESEARCH
            else None
        ),
    )


def _progress(stage: str, response_id: str) -> RouterEvent:
    return RouterEvent(
        EventKind.PROGRESS,
        {
            "stage": stage,
            "label": _PROGRESS_STAGE_LABELS[stage],
            "response_id": response_id,
        },
    )


def _record_and_observe(
    observer: RetrievalObserver | object | None,
    profile: ProfileName,
    hits: tuple[SearchHit, ...],
    expansion: ExpansionResult,
    result: RetrievalResult,
) -> None:
    if observer is None:
        return
    record = getattr(observer, "record_retrieval", None)
    if callable(record):
        record(
            query_expansion_ms=expansion.duration_ms,
            vector_search_ms=result.vector_search_ms,
            rerank_ms=result.rerank_ms,
            cache_hit=result.cache_hit,
            rerank_applied=result.rerank_applied,
        )
    if callable(observer):
        observer(profile, hits)


def _fallback_code(
    provider: str | None,
    expansion: str | None,
    rerank: str | None,
) -> str | None:
    return provider or expansion or rerank


class LocalOnlyRouter:
    """Local-only retrieval for closed profiles (personal_memory, ai_activity)."""

    def __init__(
        self,
        expected_profile: ProfileName,
        runtime_lease: ActiveRuntimeLease,
        retrieval_lease: RetrievalServiceLease,
        *,
        allow_as_me: bool = False,
        local_factory: LocalFactory | None = None,
        retrieval_observer: RetrievalObserver | object | None = None,
    ) -> None:
        self.expected_profile = expected_profile
        self.runtime = runtime_lease
        self.retrieval = retrieval_lease
        self.allow_as_me = allow_as_me
        self.local_factory = local_factory
        self.retrieval_observer = retrieval_observer

    def stream(self, request: QueryRequest) -> Iterator[RouterEvent]:
        if (code := _request_error(request, self.expected_profile)) is not None:
            yield _error(code)
            yield _done(False)
            return
        if (
            request.as_me and not self.allow_as_me
        ) or request.policy.response_mode is ResponseMode.DEEP:
            yield _error(RouterErrorCode.MODE_UNSUPPORTED)
            yield _done(False)
            return
        try:
            expansion = ExpansionResult(_retrieval_query(request), False, None, 0)
            result = self.retrieval.search(
                self.runtime,
                request.profile,
                expansion.query,
                request.policy,
            )
            hits = tuple(result.hits)
            _record_and_observe(
                self.retrieval_observer,
                request.profile,
                hits,
                expansion,
                result,
            )
        except (ProfileUnavailable, RuntimeClosed):
            yield _error(RouterErrorCode.PROFILE_UNAVAILABLE)
            yield _done(False)
            return
        except Exception:
            yield _error(RouterErrorCode.RETRIEVAL_FAILED)
            yield _done(False)
            return
        yield RouterEvent(EventKind.SOURCES, {"sources": _safe_sources(hits)})
        if request.retrieval_only or self.local_factory is None:
            yield _done(False)
            return
        try:
            answerer = self.local_factory()
            yield RouterEvent(
                EventKind.META,
                {
                    "profile": request.profile.value,
                    "deep": False,
                    "answer_mode": request.answer_mode.value,
                    "response_mode": (
                        request.policy.response_mode.value
                        if request.policy.response_mode is not None
                        else None
                    ),
                    "reasoner_applied": False,
                    "query_expansion_applied": False,
                    "rerank_applied": result.rerank_applied,
                    "max_output_tokens": request.policy.max_output_tokens,
                    "fallback_code": result.fallback_code,
                    "provider": "local",
                    "provider_name": "Local",
                    "model": str(getattr(answerer, "model", "local")),
                    "streaming_capability": "token",
                },
            )
            yield from _cloud_events(
                answerer,
                request,
                list(hits),
                None,
                reasoner_applied=False,
            )
        except Exception as exc:
            yield _error(classify_cloud_error(exc))
            yield _done(False)
            return
        yield _done(True)


class PersonalRouter(LocalOnlyRouter):
    def __init__(
        self,
        runtime_lease: ActiveRuntimeLease,
        retrieval_lease: RetrievalServiceLease,
        *,
        local_factory: LocalFactory | None = None,
        retrieval_observer: RetrievalObserver | object | None = None,
    ) -> None:
        super().__init__(
            ProfileName.PERSONAL_MEMORY,
            runtime_lease,
            retrieval_lease,
            allow_as_me=False,
            local_factory=local_factory,
            retrieval_observer=retrieval_observer,
        )


class AiRouter:
    def __init__(
        self,
        runtime_lease: ActiveRuntimeLease,
        retrieval_lease: RetrievalServiceLease,
        *,
        answerer: CloudAnswerer | None,
        complete_text: TextCompleter | None,
        provider_snapshot: ProviderSnapshot | None,
        reasoner_applied: bool,
        provider_fallback_code: str | None,
        style_provider: StyleProvider | None = None,
        retrieval_observer: RetrievalObserver | object | None = None,
    ) -> None:
        self.runtime = runtime_lease
        self.retrieval = retrieval_lease
        self.answerer = answerer
        self.complete_text = complete_text
        self.provider_snapshot = provider_snapshot
        self.reasoner_applied = bool(reasoner_applied)
        self.provider_fallback_code = provider_fallback_code
        self.style_provider = style_provider
        self.retrieval_observer = retrieval_observer

    def stream(self, request: QueryRequest) -> Iterator[RouterEvent]:
        if (code := _request_error(request, ProfileName.AI_RESEARCH)) is not None:
            yield _error(code)
            yield _done(False)
            return
        use_local = self.provider_snapshot is None and (
            self.answerer is not None or self.complete_text is not None
        )
        if not use_local and scan_sensitive(request.question):
            yield _error(RouterErrorCode.SENSITIVE_QUESTION)
            yield _done(False)
            return

        base_query = _retrieval_query(request)
        expansion = (
            QueryExpander().expand(base_query, self.complete_text)
            if request.policy.expand_query
            else ExpansionResult(base_query, False, None, 0)
        )
        if request.policy.use_reranker and self.retrieval.reranker_state in {
            RerankState.IDLE,
            RerankState.LOADING,
        }:
            yield _progress("rerank_model", request.response_id)
        try:
            result = self.retrieval.search(
                self.runtime,
                request.profile,
                expansion.query,
                request.policy,
            )
            hits = tuple(result.hits)
            _record_and_observe(
                self.retrieval_observer,
                request.profile,
                hits,
                expansion,
                result,
            )
        except (ProfileUnavailable, RuntimeClosed):
            yield _error(RouterErrorCode.PROFILE_UNAVAILABLE)
            yield _done(False)
            return
        except Exception:
            yield _error(RouterErrorCode.RETRIEVAL_FAILED)
            yield _done(False)
            return
        if not use_local and any(
            hit.sensitive or bool(scan_sensitive(hit.text)) for hit in hits
        ):
            yield _error(RouterErrorCode.SENSITIVE_SOURCE)
            yield _done(False)
            return
        if not hits:
            yield _error(RouterErrorCode.NO_RESULTS)
            yield _done(False)
            return

        style: str | None = None
        if request.as_me:
            try:
                asset = self.style_provider() if self.style_provider is not None else None
            except Exception:
                asset = None
            if not isinstance(asset, StyleAsset) or asset.cloud_allowed is not True:
                yield _error(RouterErrorCode.STYLE_NOT_ALLOWED)
                yield _done(False)
                return
            style = asset.text

        yield RouterEvent(EventKind.SOURCES, {"sources": _safe_sources(hits)})
        if request.retrieval_only:
            yield _done(False)
            return

        try:
            answerer = self.answerer
            if answerer is None:
                raise RuntimeError("answerer is unavailable")
            fallback_code = _fallback_code(
                self.provider_fallback_code,
                expansion.fallback_code,
                result.fallback_code,
            )
            provider_meta = (
                self.provider_snapshot.public_meta(self.reasoner_applied)
                if self.provider_snapshot is not None
                else {
                    "provider": "local",
                    "provider_name": "Local",
                    "model": str(getattr(answerer, "model", "local")),
                    "streaming_capability": "token",
                }
            )
            yield RouterEvent(
                EventKind.META,
                {
                    "profile": request.profile.value,
                    "deep": self.reasoner_applied,
                    "answer_mode": request.answer_mode.value,
                    "response_mode": (
                        request.policy.response_mode.value
                        if request.policy.response_mode is not None
                        else None
                    ),
                    "reasoner_applied": self.reasoner_applied,
                    "query_expansion_applied": expansion.applied,
                    "rerank_applied": result.rerank_applied,
                    "max_output_tokens": request.policy.max_output_tokens,
                    "fallback_code": fallback_code,
                    **provider_meta,
                },
            )
            yield from _cloud_events(
                answerer,
                request,
                list(hits),
                style,
                reasoner_applied=self.reasoner_applied,
            )
        except Exception as exc:
            yield _error(classify_cloud_error(exc))
            yield _done(False)
            return
        yield _done(True)


class QueryRouter:
    def __init__(
        self,
        ai: AiRouter,
        personal: PersonalRouter,
        activity: LocalOnlyRouter | None = None,
    ) -> None:
        self.ai = ai
        self.personal = personal
        self.activity = (
            activity
            if activity is not None
            else LocalOnlyRouter(
                ProfileName.AI_ACTIVITY,
                personal.runtime,
                personal.retrieval,
                allow_as_me=False,
                local_factory=personal.local_factory,
                retrieval_observer=personal.retrieval_observer,
            )
        )

    def stream(self, request: QueryRequest) -> Iterator[RouterEvent]:
        if request.profile is ProfileName.AI_RESEARCH:
            return self.ai.stream(request)
        if request.profile is ProfileName.PERSONAL_MEMORY:
            return self.personal.stream(request)
        if request.profile is ProfileName.AI_ACTIVITY:
            return self.activity.stream(request)
        raise ValueError("unknown query profile")
