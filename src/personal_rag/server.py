"""FastAPI server exposing explicit profile routing for the web UI."""

from __future__ import annotations

import hmac
import json
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Literal
from urllib import request as urllib_request
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

from personal_rag import __version__
from personal_rag.answer_modes import AnswerMode
from personal_rag.app_generation import (
    AppGeneration,
    AppGenerationStore,
    build_app_generation,
)
from personal_rag.chat_observability import (
    ChatTimer,
    ChatTiming,
    ProgressStage,
    progress_event,
)
from personal_rag.chat_sessions import (
    ChatMessageRecord,
    ChatSession,
    ChatSessionDetail,
    ChatSessionStore,
    bounded_source_previews,
)
from personal_rag.cloud_llm import CloudAnswerer
from personal_rag.config import PROJECT_ROOT, Settings, reload_env_file
from personal_rag.context_pack import context_pack_status
from personal_rag.deposit import (
    DepositError,
    DepositInput,
    DepositSource,
    write_deposit,
)
from personal_rag.llm import looks_hard
from personal_rag.local_llm import LocalLLM
from personal_rag.model_providers import (
    ProviderKind,
    delete_provider_api_key,
    load_provider_registry,
    save_provider_api_key,
    save_provider_registry,
    set_active_provider,
    validate_provider_api_key_env,
    validate_provider_url,
)
from personal_rag.models import ChatTurn, SearchHit
from personal_rag.profile_runtime import ProfileUnavailable, RuntimeClosed
from personal_rag.profile_status import profile_statuses
from personal_rag.profile_types import ProfileName
from personal_rag.prompts import extract_quick_prompt
from personal_rag.provider_clients import (
    ClientLease,
    ProviderCompletionUnsupported,
    ProviderSnapshot,
    TextCompleter,
    create_cloud_answerer,
    create_cloud_text_completer,
)
from personal_rag.query_router import (
    AiRouter,
    EventKind,
    PersonalRouter,
    QueryRequest,
    QueryRouter,
    RouterErrorCode,
    RouterEvent,
    StyleAsset,
    classify_cloud_error,
    router_error,
)
from personal_rag.report_api import (
    report_validation_error_handler,
)
from personal_rag.report_api import (
    router as report_router,
)
from personal_rag.response_modes import (
    ModeUnsupported,
    ResponseMode,
    ResponsePolicy,
    resolve_response_policy,
)
from personal_rag.retrieval_service import RetrievalServiceLease
from personal_rag.runtime import create_profile_runtime
from personal_rag.runtime_manager import ManagedProfileLease, manifest_preflight

_STYLE_PROFILE = PROJECT_ROOT / "06_Skills" / "分身" / "style-profile.md"


def _resolve_web_dist(
    *,
    project_root: Path = PROJECT_ROOT,
    bundle_root: Path | None = None,
) -> Path:
    candidates = []
    if bundle_root is not None:
        candidates.append(bundle_root / "web" / "dist")
    candidates.append(project_root / "web" / "dist")
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


_WEB_DIST = _resolve_web_dist(
    bundle_root=Path(sys._MEIPASS) if getattr(sys, "frozen", False) else None
)


class ChatTurnIn(BaseModel):
    role: Literal["user", "assistant"]
    content: str
    profile: ProfileName


class ChatRequest(BaseModel):
    profile: ProfileName
    question: str
    session_id: str | None = None
    as_me: bool = False
    retrieval_only: bool = False
    response_mode: ResponseMode | None = None
    deep: bool = False
    expand_query: bool = False
    use_local: bool = False
    answer_mode: AnswerMode | None = None
    history: list[ChatTurnIn] = Field(default_factory=list)

    @field_validator("history")
    @classmethod
    def _history_must_match_profile(cls, value: list[ChatTurnIn], info: Any) -> list[ChatTurnIn]:
        profile = info.data.get("profile")
        if isinstance(profile, ProfileName) and any(turn.profile is not profile for turn in value):
            raise ValueError("history profile mismatch")
        return value


class SessionCreateRequest(BaseModel):
    profile: ProfileName
    title: str | None = None


class ResponseFeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    helpful: StrictBool | None = None
    citation_inaccurate: StrictBool | None = None


class DepositSourceIn(BaseModel):
    chunk_id: str = ""
    document_id_hash: str = ""
    locator: str = ""
    score: float | None = None


class DepositRequest(BaseModel):
    profile: ProfileName
    question: str = Field(min_length=1)
    answer: str = Field(min_length=1)
    reasoning: str = ""
    sources: list[DepositSourceIn] = Field(default_factory=list)
    answer_mode: AnswerMode = AnswerMode.HYBRID
    session_id: str | None = None

    @field_validator("question", "answer")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("field must not be blank")
        return value


class ProviderTestRequest(BaseModel):
    provider_id: str | None = None


class ProviderConfigIn(BaseModel):
    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    kind: ProviderKind
    base_url: str = Field(min_length=1)
    api_key_env: str = Field(min_length=1)
    default_model: str = Field(min_length=1)
    reasoning_model: str | None = None
    reasoning_effort: str | None = None
    supports_reasoning_effort: bool = False
    supports_model_discovery: bool = False


class ProviderRegistrySaveRequest(BaseModel):
    active_provider: str = Field(min_length=1)
    providers: list[ProviderConfigIn] = Field(min_length=1)


class ProviderActiveRequest(BaseModel):
    provider_id: str


class ProviderModelsRequest(BaseModel):
    provider_id: str | None = None


class ProviderKeyRequest(BaseModel):
    provider_id: str = Field(min_length=1)
    api_key: str = Field(min_length=1)


_MODEL_DISCOVERY_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_MODEL_DISCOVERY_MAX_REDIRECTS = 3
_MODEL_DISCOVERY_URL_LOCK = threading.Lock()


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    def http_error_301(
        self, _request: Any, response: Any, _code: int, _message: str, _headers: Any
    ) -> Any:
        return response

    def http_error_302(
        self, _request: Any, response: Any, _code: int, _message: str, _headers: Any
    ) -> Any:
        return response

    def http_error_303(
        self, _request: Any, response: Any, _code: int, _message: str, _headers: Any
    ) -> Any:
        return response

    def http_error_307(
        self, _request: Any, response: Any, _code: int, _message: str, _headers: Any
    ) -> Any:
        return response

    def http_error_308(
        self, _request: Any, response: Any, _code: int, _message: str, _headers: Any
    ) -> Any:
        return response


def _open_model_discovery(request: Any, *, timeout: int) -> Any:
    with _MODEL_DISCOVERY_URL_LOCK:
        previous_opener = urllib_request._opener
        urllib_request._opener = urllib_request.build_opener(_NoRedirectHandler)
        try:
            return urllib_request.urlopen(request, timeout=timeout)
        finally:
            urllib_request._opener = previous_opener


def _response_status(response: Any) -> int:
    status = getattr(response, "status", None)
    if isinstance(status, int):
        return status
    getcode = getattr(response, "getcode", None)
    if callable(getcode):
        code = getcode()
        if isinstance(code, int):
            return code
    return 200


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, hostname, port


def _redirect_target(response: Any, current_url: str) -> str:
    headers = getattr(response, "headers", None)
    location = headers.get("Location") if headers is not None else None
    if not location and headers is not None:
        location = headers.get("location")
    if not isinstance(location, str) or not location.strip():
        raise ValueError("provider model discovery redirect has no location")
    return urljoin(current_url, location)


def _model_discovery_models(provider: Any) -> dict[str, object]:
    current_url = provider.base_url.rstrip("/") + "/models"
    validate_provider_url(current_url, kind=provider.kind)
    authorization = f"Bearer {provider.api_key}"
    for redirect_count in range(_MODEL_DISCOVERY_MAX_REDIRECTS + 1):
        headers = {"Authorization": authorization} if authorization else {}
        req = urllib_request.Request(current_url, headers=headers)
        try:
            with _open_model_discovery(req, timeout=10) as response:
                status = _response_status(response)
                if status in _MODEL_DISCOVERY_REDIRECT_CODES:
                    if redirect_count >= _MODEL_DISCOVERY_MAX_REDIRECTS:
                        raise ValueError("provider model discovery redirect limit exceeded")
                    next_url = _redirect_target(response, current_url)
                    validate_provider_url(next_url, kind=provider.kind)
                    if _url_origin(next_url) != _url_origin(current_url):
                        authorization = ""
                    current_url = next_url
                    continue
                data = json.loads(response.read().decode("utf-8"))
        except ValueError:
            raise
        except Exception as exc:
            error_event = router_error(classify_cloud_error(exc))
            raise HTTPException(status_code=400, detail=error_event.data["message"]) from exc
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="供应商返回的模型列表格式无效。")
        models = [
            item["id"]
            for item in data.get("data", [])
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        ]
        return {"supported": True, "models": models}
    raise ValueError("provider model discovery redirect limit exceeded")


def validate_server_workers(workers: int) -> None:
    if type(workers) is not int or workers != 1:
        raise ValueError("profile runtime requires single worker mode")


def reload_project_env(env_file: Path | None = None) -> None:
    reload_env_file(env_file or PROJECT_ROOT / ".env")


def generation_for(app_obj: FastAPI) -> AppGeneration:
    """Return one request-visible generation snapshot."""
    generations: AppGenerationStore = app_obj.state.generations
    return generations.current()


def reload_runtime_state(app_obj: FastAPI) -> dict[str, Any]:
    lock = getattr(app_obj.state, "runtime_reload_lock", None)
    if lock is None:
        lock = threading.Lock()
        app_obj.state.runtime_reload_lock = lock
    with lock:
        reload_project_env()
        next_settings = Settings.from_env()
        generations: AppGenerationStore = app_obj.state.generations
        reload_result = generations.reload(next_settings)
        result: dict[str, Any] = {
            "ok": reload_result.error_code is None,
            "epoch": reload_result.epoch,
            "runtime_reset": reload_result.runtime_reset,
            "reload_pending": reload_result.reload_pending,
            "error_code": reload_result.error_code,
            "settings": {
                "embedding_model": next_settings.embedding_model,
                "embedding_revision": next_settings.embedding_revision,
                "rerank_enabled": next_settings.rerank_enabled,
                "local_llm_enabled": next_settings.local_llm_enabled,
                "local_llm_model_name": next_settings.local_llm_model_name,
                "context_pack_enabled": next_settings.context_pack_enabled,
            },
        }
        return result


def create_local_answerer(settings: Settings) -> LocalLLM:
    return LocalLLM(
        base_url=settings.local_llm_base_url,
        model=settings.local_llm_model_name,
        max_context_chars=settings.max_context_chars,
    )


def _load_style_asset() -> StyleAsset | None:
    if not _STYLE_PROFILE.exists():
        return None
    prompt = extract_quick_prompt(_STYLE_PROFILE.read_text(encoding="utf-8"))
    if not prompt:
        return None
    return StyleAsset(prompt, cloud_allowed=True)


@asynccontextmanager
async def lifespan(app: FastAPI) -> Any:
    settings = Settings.from_env()
    validate_server_workers(1)
    initial = build_app_generation(
        settings,
        epoch=1,
        runtime_factory=create_profile_runtime,
        runtime_preflight=manifest_preflight,
    )
    app.state.generations = AppGenerationStore(
        initial,
        prewarm_retrieval=True,
    )
    app.state.runtime_reload_lock = threading.Lock()
    initial.runtime_manager.start_warmup()
    try:
        yield
    finally:
        app.state.generations.close(timeout=2.0)
        initial.cloud_client_pool.close()


app = FastAPI(title="Personal RAG", lifespan=lifespan)
app.add_exception_handler(RequestValidationError, report_validation_error_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def protect_desktop_private_api(request: Request, call_next: Any) -> Any:
    expected = getattr(request.app.state, "management_token", None)
    public_reads = {
        "/api/health",
        "/api/desktop/health",
        "/api/status",
        "/api/model-providers",
        "/api/local-llm/status",
    }
    is_public_read = (
        request.method in {"GET", "HEAD"} and request.url.path in public_reads
    )
    if (
        isinstance(expected, str)
        and expected
        and request.url.path.startswith("/api/")
        and request.method != "OPTIONS"
        and not is_public_read
    ):
        provided = request.headers.get("X-Personal-RAG-Token", "")
        if not hmac.compare_digest(provided, expected):
            return JSONResponse(
                status_code=403,
                content={"detail": "desktop management token required"},
            )
    return await call_next(request)


def router_event_to_sse(event: RouterEvent) -> str:
    if not isinstance(event, RouterEvent):
        raise TypeError("SSE mapper accepts only RouterEvent")
    payload: dict[str, object] = {"type": event.kind.value, **_jsonable(event.data)}
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


@dataclass(frozen=True, slots=True)
class PreparedChatSession:
    store: ChatSessionStore
    history: tuple[ChatTurn, ...]
    session_id: str | None


@dataclass(frozen=True, slots=True)
class ChatExecution:
    query: QueryRequest
    router: QueryRouter
    use_local: bool
    provider: ProviderSnapshot | None
    local_model: str
    reasoner_applied: bool = False

    def with_provider_meta(self, event: RouterEvent) -> RouterEvent:
        if event.kind is not EventKind.META:
            raise ValueError("provider metadata requires a meta event")
        data = dict(event.data)
        if self.use_local:
            data.update(
                {
                    "provider": "local",
                    "provider_name": "Local",
                    "model": self.local_model,
                    "streaming_capability": "token",
                }
            )
        else:
            if self.provider is None:
                raise RuntimeError("cloud provider metadata is unavailable")
            data.update(self.provider.public_meta(self.reasoner_applied))
        return RouterEvent(EventKind.META, data)


def _jsonable(value: object) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_jsonable(item) for item in value]
    return value


def _message_json(message: ChatMessageRecord) -> dict[str, Any]:
    return {
        "id": message.id,
        "session_id": message.session_id,
        "role": message.role,
        "profile": message.profile.value,
        "content": message.content,
        "reasoning": message.reasoning,
        "sources": message.sources,
        "error": message.error,
        "created_at": message.created_at,
        "response_id": message.response_id,
        "timing": message.timing,
        "feedback": {
            "helpful": message.feedback.helpful,
            "citation_inaccurate": message.feedback.citation_inaccurate,
        },
    }


def _session_json(session: ChatSession | ChatSessionDetail) -> dict[str, Any]:
    return {
        "id": session.id,
        "profile": session.profile.value,
        "title": session.title,
        "created_at": session.created_at,
        "updated_at": session.updated_at,
    }


def _local_llm_status(settings: Settings) -> dict[str, object]:
    available = False
    if settings.local_llm_enabled:
        try:
            available = create_local_answerer(settings).is_available()
        except Exception:
            available = False
    return {
        "enabled": settings.local_llm_enabled,
        "available": available,
        "model_name": settings.local_llm_model_name,
        "model_configured": bool(settings.local_llm_model_path),
        "for_personal": settings.local_llm_for_personal,
    }


@app.get("/api/health")
async def health() -> dict[str, bool]:
    return {"ok": True}


@app.get("/api/desktop/health")
async def desktop_health(request: Request, instance_id: str) -> dict[str, bool]:
    expected = getattr(request.app.state, "desktop_instance_id", None)
    if (
        not isinstance(expected, str)
        or not expected
        or not hmac.compare_digest(instance_id, expected)
    ):
        raise HTTPException(status_code=409, detail="desktop instance mismatch")
    return {"ok": True}


def _cloud_status(settings: Settings) -> dict[str, object]:
    try:
        return load_provider_registry(settings).status()
    except Exception:
        return {
            "enabled": False,
            "active_provider": "",
            "provider_name": "",
            "kind": "",
            "model": "",
            "reasoning_model": None,
            "reasoning_effort": None,
            "api_key_configured": False,
            "error_code": "provider_status_unavailable",
        }


def _provider_test_hits() -> list[SearchHit]:
    return [
        SearchHit(
            chunk_id="provider-test",
            source_path=Path("synthetic-provider-test.md"),
            text="synthetic provider connectivity check",
            score=1.0,
            locator="synthetic",
            metadata={"document_id_hash": "0" * 64},
        )
    ]


@app.get("/api/sessions")
def sessions(request: Request) -> dict[str, Any]:
    store = generation_for(request.app).chat_sessions
    return {"sessions": [_session_json(session) for session in store.list_sessions()]}


@app.post("/api/sessions")
def create_session(request: Request, payload: SessionCreateRequest) -> dict[str, Any]:
    store = generation_for(request.app).chat_sessions
    return _session_json(store.create_session(payload.profile, payload.title))


@app.get("/api/sessions/{session_id}")
def get_session(request: Request, session_id: str) -> dict[str, Any]:
    store = generation_for(request.app).chat_sessions
    session = store.get_session(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="session not found")
    return {
        **_session_json(session),
        "messages": [_message_json(item) for item in session.messages],
    }


@app.delete("/api/sessions/{session_id}")
def delete_session(request: Request, session_id: str) -> dict[str, bool]:
    store = generation_for(request.app).chat_sessions
    return {"deleted": store.delete_session(session_id)}


@app.post("/api/responses/{response_id}/source-previews")
def response_source_previews(request: Request, response_id: str) -> dict[str, Any]:
    previews = generation_for(request.app).chat_sessions.source_previews(response_id)
    if previews is None:
        raise HTTPException(status_code=404, detail="response not found")
    return {
        "previews": [
            {
                **asdict(preview),
                "profile": preview.profile.value,
            }
            for preview in previews
        ]
    }


@app.put("/api/responses/{response_id}/feedback")
def response_feedback(
    request: Request,
    response_id: str,
    payload: ResponseFeedbackIn,
) -> dict[str, Any]:
    feedback = generation_for(request.app).chat_sessions.upsert_feedback(
        response_id,
        helpful=payload.helpful,
        citation_inaccurate=payload.citation_inaccurate,
    )
    if feedback is None:
        raise HTTPException(status_code=404, detail="response not found")
    return {
        "feedback": {
            "helpful": feedback.helpful,
            "citation_inaccurate": feedback.citation_inaccurate,
        }
    }


@app.post("/api/deposit")
def deposit(request: Request, payload: DepositRequest) -> dict[str, Any]:
    if payload.profile is ProfileName.PERSONAL_MEMORY:
        raise HTTPException(
            status_code=400,
            detail="personal_memory does not support Obsidian deposit",
        )
    with request.app.state.generations.acquire_chat(payload.profile) as active:
        generation = active.generation
        runtime_lease = active.runtime
        retrieval_lease = active.retrieval
        assert generation is not None
        assert runtime_lease is not None
        assert retrieval_lease is not None
        settings = generation.settings
        # Near-duplicate check: query the pinned ai_research generation and
        # flag if the top hit is very similar (score > 0.92).
        near_duplicate: dict[str, object] | None = None
        _NEAR_DUP_THRESHOLD = 0.92
        try:
            duplicate_policy = ResponsePolicy(
                response_mode=None,
                is_legacy=True,
                use_reasoner=False,
                expand_query=False,
                use_reranker=False,
                top_k=1,
                candidate_k=1,
                max_output_tokens=600,
            )
            duplicate_result = retrieval_lease.search(
                runtime_lease,
                ProfileName.AI_RESEARCH,
                payload.question,
                duplicate_policy,
            )
            hits = duplicate_result.hits
            if hits and hits[0].score >= _NEAR_DUP_THRESHOLD:
                top = hits[0]
                near_duplicate = {
                    "locator": top.locator,
                    "score": float(top.score),
                    "chunk_id": top.chunk_id,
                }
        except Exception:
            pass  # near-duplicate check is best-effort; never block deposit

        try:
            result = write_deposit(
                settings.vault_root,
                DepositInput(
                    profile=payload.profile,
                    question=payload.question,
                    answer=payload.answer,
                    reasoning=payload.reasoning,
                    sources=tuple(
                        DepositSource(
                            chunk_id=item.chunk_id,
                            document_id_hash=item.document_id_hash,
                            locator=item.locator,
                            score=item.score,
                        )
                        for item in payload.sources
                    ),
                    answer_mode=payload.answer_mode,
                    session_id=payload.session_id,
                ),
            )
        except DepositError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
    return {
        "path": result.path,
        "title": result.title,
        "created": result.created,
        "near_duplicate": near_duplicate,
    }


@app.get("/api/status")
def status(request: Request) -> dict[str, Any]:
    generation = generation_for(request.app)
    settings = generation.settings
    profiles = profile_statuses(settings)
    ai = profiles[ProfileName.AI_RESEARCH.value]
    return {
        "version": __version__,
        "profiles": profiles,
        "documents": ai["documents"],
        "chunks": ai["chunks"],
        "deepseek": bool(settings.deepseek_api_key),
        "model": settings.deepseek_model,
        "cloud": _cloud_status(settings),
        "local_llm": _local_llm_status(settings),
        "has_style": _STYLE_PROFILE.exists(),
        "context_pack": context_pack_status(generation.context_pack),
        "retrieval_runtime": generation.runtime_manager.status(),
        "app_generation": request.app.state.generations.status(),
        "fast_top_k": settings.fast_top_k,
        "top_k": settings.retrieval_top_k,
        "rerank_candidate_k": settings.rerank_candidate_k,
        "rerank_configured": settings.rerank_enabled,
        "rerank_ready": (
            generation.retrieval_service.reranker_state is not None
            and generation.retrieval_service.reranker_state.value == "ready"
        ),
    }


@app.post("/api/runtime/reload")
def runtime_reload(request: Request) -> dict[str, Any]:
    try:
        result = reload_runtime_state(request.app)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail="runtime reload failed") from exc
    generation = generation_for(request.app)
    result["status"] = status(request)
    result["model_providers"] = load_provider_registry(
        generation.settings
    ).public_dict()
    return result


@app.get("/api/model-providers")
def model_providers(request: Request) -> dict[str, object]:
    settings = generation_for(request.app).settings
    return load_provider_registry(settings).public_dict()


@app.put("/api/model-providers")
def model_providers_save(
    request: Request, payload: ProviderRegistrySaveRequest
) -> dict[str, object]:
    generation = generation_for(request.app)
    try:
        updated = save_provider_registry(
            generation.settings,
            active_provider=payload.active_provider,
            providers=[
                provider.model_dump(mode="json", exclude_none=False)
                for provider in payload.providers
            ],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    generation.cloud_client_pool.commit(generation.settings)
    return updated.public_dict()


@app.post("/api/model-providers/active")
def model_provider_active(
    request: Request, payload: ProviderActiveRequest
) -> dict[str, object]:
    generation = generation_for(request.app)
    if not payload.provider_id.strip():
        raise HTTPException(status_code=400, detail="unknown model provider")
    try:
        updated = set_active_provider(generation.settings, payload.provider_id)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail="unknown model provider") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="provider configuration invalid") from exc
    generation.cloud_client_pool.commit(generation.settings)
    return updated.public_dict()


@app.post("/api/model-providers/key")
def model_provider_key(request: Request, payload: ProviderKeyRequest) -> dict[str, object]:
    generation = generation_for(request.app)
    try:
        updated = save_provider_api_key(
            generation.settings,
            provider_id=payload.provider_id,
            api_key=payload.api_key,
            env_path=PROJECT_ROOT / ".env",
        )
    except KeyError as exc:
        raise HTTPException(status_code=400, detail="unknown model provider") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    generation.cloud_client_pool.commit(generation.settings)
    return updated.public_dict()


@app.delete("/api/model-providers/{provider_id}/key")
def model_provider_key_delete(request: Request, provider_id: str) -> dict[str, object]:
    generation = generation_for(request.app)
    try:
        updated = delete_provider_api_key(
            generation.settings,
            provider_id=provider_id,
            env_path=PROJECT_ROOT / ".env",
        )
    except KeyError as exc:
        raise HTTPException(status_code=400, detail="unknown model provider") from exc
    generation.cloud_client_pool.commit(generation.settings)
    return updated.public_dict()


@app.post("/api/model-providers/models")
def model_provider_models(
    request: Request, payload: ProviderModelsRequest
) -> dict[str, object]:
    settings = generation_for(request.app).settings
    requested_provider = payload.provider_id
    if requested_provider is not None and not requested_provider.strip():
        raise HTTPException(status_code=400, detail="unknown model provider")
    try:
        registry = load_provider_registry(settings)
        provider = registry.get(requested_provider or registry.active_provider)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail="unknown model provider") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="供应商配置无效。") from exc
    if not provider.supports_model_discovery:
        return {"supported": False, "models": []}
    if provider.kind not in {
        ProviderKind.OPENAI_RESPONSES,
        ProviderKind.OPENAI_CHAT_COMPATIBLE,
        ProviderKind.LOCAL_OPENAI_COMPATIBLE,
    }:
        return {"supported": False, "models": []}
    try:
        validate_provider_api_key_env(provider)
        return _model_discovery_models(provider)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="供应商地址或配置无效。") from exc
    except Exception as exc:
        error_event = router_error(classify_cloud_error(exc))
        raise HTTPException(status_code=400, detail=error_event.data["message"]) from exc


@app.post("/api/model-providers/test")
def model_provider_test(request: Request, payload: ProviderTestRequest) -> dict[str, object]:
    generation = generation_for(request.app)
    requested_provider = payload.provider_id
    if requested_provider is not None and not requested_provider.strip():
        raise HTTPException(status_code=400, detail="unknown model provider")
    try:
        started = time.perf_counter()
        with generation.cloud_client_pool.acquire(
            provider_id=requested_provider
        ) as lease:
            answerer = create_cloud_answerer(lease.snapshot, lease, deep=False)
            answerer.answer(
                "ping",
                _provider_test_hits(),
                max_output_tokens=600,
            )
            provider_id = lease.snapshot.id
            model = lease.snapshot.default_model
        latency_ms = int((time.perf_counter() - started) * 1000)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail="unknown model provider") from exc
    except Exception as exc:
        error_event = router_error(classify_cloud_error(exc))
        raise HTTPException(status_code=400, detail=error_event.data["message"]) from exc
    return {
        "ok": True,
        "provider": provider_id,
        "model": model,
        "latency_ms": latency_ms,
    }


@app.get("/api/local-llm/status")
def local_llm_status(request: Request) -> dict[str, object]:
    settings = generation_for(request.app).settings
    return _local_llm_status(settings)


def preflight_chat_session(
    generation: AppGeneration,
    payload: ChatRequest,
) -> PreparedChatSession:
    """Validate session identity before returning an HTTP 200 stream."""
    store = generation.chat_sessions
    settings = generation.settings
    if payload.session_id:
        session = store.get_session(payload.session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="session not found")
        if session.profile is not payload.profile:
            raise HTTPException(status_code=400, detail="session profile mismatch")
        history = store.history_for(
            payload.session_id,
            limit=settings.history_max_turns,
        )
    else:
        selected = (
            payload.history[-settings.history_max_turns :]
            if settings.history_max_turns
            else []
        )
        history = tuple(
            ChatTurn(role=turn.role, content=turn.content, profile=turn.profile)
            for turn in selected
        )
    return PreparedChatSession(
        store=store,
        history=history,
        session_id=payload.session_id,
    )


def _effective_use_local(
    settings: Settings,
    payload: ChatRequest,
) -> bool:
    return (
        payload.use_local
        and settings.local_llm_enabled
        and (
            payload.profile is ProfileName.AI_RESEARCH
            or settings.local_llm_for_personal
        )
    )


def _resolve_chat_policy(
    settings: Settings,
    payload: ChatRequest,
    question: str,
    *,
    use_local: bool,
) -> ResponsePolicy:
    return resolve_response_policy(
        profile=payload.profile,
        response_mode=payload.response_mode,
        legacy_deep=payload.deep,
        legacy_expand_query=payload.expand_query,
        auto_reasoner=settings.auto_reasoner,
        looks_hard=looks_hard(question),
        use_local=use_local,
        fast_top_k=settings.fast_top_k,
        top_k=settings.retrieval_top_k,
        rerank_enabled=settings.rerank_enabled,
        candidate_k=settings.rerank_candidate_k,
    )


def build_chat_execution(
    generation: AppGeneration,
    runtime_lease: ManagedProfileLease,
    retrieval_lease: RetrievalServiceLease,
    payload: ChatRequest,
    prepared: PreparedChatSession,
    *,
    response_id: str,
    policy: ResponsePolicy,
    provider_snapshot: ProviderSnapshot | None = None,
    cloud_answerer: CloudAnswerer | None = None,
    complete_text: TextCompleter | None = None,
    reasoner_applied: bool = False,
    provider_fallback_code: str | None = None,
    retrieval_observer: object | None = None,
) -> ChatExecution:
    """Build query and routers from one pinned generation and runtime lease."""
    if generation.chat_sessions is not prepared.store:
        raise RuntimeError("prepared chat store does not match app generation")
    if payload.session_id != prepared.session_id:
        raise RuntimeError("prepared chat session does not match request")

    settings = generation.settings
    question = payload.question.strip()
    use_local = _effective_use_local(settings, payload)
    memory_text = (
        generation.memory_store.to_context_string()
        if payload.profile is ProfileName.AI_RESEARCH
        else ""
    )
    context_pack_text = (
        generation.context_pack.text
        if (
            payload.profile is ProfileName.AI_RESEARCH
            and generation.context_pack.enabled
        )
        else None
    )
    if memory_text:
        memory_section = f"用户记忆：\n{memory_text}"
        context_pack_text = (
            f"{context_pack_text}\n\n{memory_section}"
            if context_pack_text
            else memory_section
        )
    answer_mode = (
        (payload.answer_mode or AnswerMode.HYBRID)
        if payload.profile is ProfileName.AI_RESEARCH
        else AnswerMode.GROUNDED
    )
    query = QueryRequest(
        profile=payload.profile,
        question=question,
        response_id=response_id,
        policy=policy,
        history=prepared.history,
        retrieval_only=payload.retrieval_only,
        as_me=payload.as_me,
        context_pack=context_pack_text,
        answer_mode=answer_mode,
    )
    ai_answerer = cloud_answerer
    ai_complete_text = complete_text
    if use_local and payload.profile is ProfileName.AI_RESEARCH:
        local_answerer = create_local_answerer(settings)
        ai_answerer = local_answerer
        ai_complete_text = (
            local_answerer.complete_messages if policy.expand_query else None
        )
    personal_local_factory = (
        (lambda: create_local_answerer(settings))
        if settings.local_llm_enabled and settings.local_llm_for_personal
        else None
    )
    router = QueryRouter(
        AiRouter(
            runtime_lease,
            retrieval_lease,
            answerer=ai_answerer,
            complete_text=ai_complete_text,
            provider_snapshot=provider_snapshot,
            reasoner_applied=reasoner_applied,
            provider_fallback_code=provider_fallback_code,
            style_provider=_load_style_asset,
            retrieval_observer=retrieval_observer,
        ),
        PersonalRouter(
            runtime_lease,
            retrieval_lease,
            local_factory=personal_local_factory,
            retrieval_observer=retrieval_observer,
        ),
    )
    return ChatExecution(
        query=query,
        router=router,
        use_local=use_local,
        provider=provider_snapshot,
        local_model=settings.local_llm_model_name,
        reasoner_applied=reasoner_applied,
    )


def schedule_existing_memory_extraction_if_allowed(
    app_obj: FastAPI,
    payload: ChatRequest,
    *,
    question: str,
    answer: str,
    generated: bool,
    use_local: bool,
) -> None:
    if (
        not generated
        or use_local
        or payload.profile is not ProfileName.AI_RESEARCH
        or not answer.strip()
    ):
        return
    question_text = str(question)
    answer_text = str(answer)

    def _extract_and_store() -> None:
        from personal_rag.memory_extractor import extract_memories  # noqa: PLC0415

        try:
            current = generation_for(app_obj)
            with current.cloud_client_pool.acquire() as lease:
                complete_text = create_cloud_text_completer(lease.snapshot, lease)
                new_memories = extract_memories(
                    question_text,
                    answer_text,
                    existing_keys=current.memory_store.keys(),
                    complete_text=complete_text,
                )
            for item in new_memories:
                current.memory_store.upsert(item["key"], item["value"])
        except Exception:
            return

    threading.Thread(target=_extract_and_store, daemon=True).start()


@dataclass(frozen=True, slots=True)
class ProviderBinding:
    snapshot: ProviderSnapshot
    lease: ClientLease
    answerer: CloudAnswerer
    reasoner_applied: bool
    fallback_code: str | None


@contextmanager
def _provider_binding(
    generation: AppGeneration,
    *,
    use_reasoner: bool,
) -> Iterator[ProviderBinding]:
    with generation.cloud_client_pool.acquire() as lease:
        snapshot = lease.snapshot
        reasoner_applied = use_reasoner and snapshot.reasoning_model is not None
        answerer = create_cloud_answerer(
            snapshot,
            lease,
            deep=reasoner_applied,
        )
        yield ProviderBinding(
            snapshot=snapshot,
            lease=lease,
            answerer=answerer,
            reasoner_applied=reasoner_applied,
            fallback_code=(
                "reasoning_model_unavailable"
                if use_reasoner and not reasoner_applied
                else None
            ),
        )


@dataclass(slots=True)
class _ChatStreamState:
    answer: str = ""
    reasoning: str = ""
    sources: list[dict[str, object]] = field(default_factory=list)
    error: str = ""
    generated: bool = False
    phase: str = "runtime"


@dataclass(slots=True)
class _RetrievalObservation:
    timer: ChatTimer
    profile: ProfileName | None = None
    hits: tuple[SearchHit, ...] = ()

    def record_retrieval(
        self,
        *,
        query_expansion_ms: int,
        vector_search_ms: int,
        rerank_ms: int,
        cache_hit: bool,
        rerank_applied: bool,
    ) -> None:
        self.timer.record_retrieval(
            query_expansion_ms=query_expansion_ms,
            vector_search_ms=vector_search_ms,
            rerank_ms=rerank_ms,
            cache_hit=cache_hit,
            rerank_applied=rerank_applied,
        )

    def __call__(
        self,
        profile: ProfileName,
        hits: tuple[SearchHit, ...],
    ) -> None:
        self.profile = profile
        self.hits = tuple(hits)


def _persist_response_observation(
    prepared: PreparedChatSession,
    payload: ChatRequest,
    *,
    response_id: str,
    state: _ChatStreamState,
    observation: _RetrievalObservation,
    base_timing: ChatTiming,
) -> ChatTiming:
    if prepared.session_id is None:
        return base_timing
    saved_timing = replace(
        base_timing,
        observation_saved=True,
        observation_error_code=None,
    )
    try:
        previews = bounded_source_previews(payload.profile, observation.hits)
        prepared.store.append_completed_assistant(
            prepared.session_id,
            profile=payload.profile,
            content=state.answer,
            reasoning=state.reasoning,
            sources=state.sources,
            error=state.error,
            response_id=response_id,
            timing=asdict(saved_timing),
            previews=previews,
        )
    except Exception:
        return replace(
            base_timing,
            observation_saved=False,
            observation_error_code="observation_save_failed",
        )
    return saved_timing


def _emit_chat_router_events(
    execution: ChatExecution,
    *,
    response_id: str,
    timer: ChatTimer,
    state: _ChatStreamState,
) -> Iterator[str]:
    query = execution.query
    upstream = execution.router.stream(query)
    try:
        for event in upstream:
            if event.kind is EventKind.SOURCES:
                raw_sources = _jsonable(event.data.get("sources", ()))
                state.sources = raw_sources if isinstance(raw_sources, list) else []
                yield router_event_to_sse(event)
                if not query.retrieval_only:
                    state.phase = "generation"
                    yield router_event_to_sse(
                        progress_event(ProgressStage.GENERATION, response_id)
                    )
                continue
            if event.kind is EventKind.TOKEN:
                token_text = str(event.data.get("text", ""))
                if token_text:
                    timer.mark_first_answer_token()
                state.answer += token_text
            elif event.kind is EventKind.REASONING:
                state.reasoning += str(event.data.get("text", ""))
            elif event.kind is EventKind.ERROR:
                state.error = str(event.data.get("message", ""))
            elif event.kind is EventKind.DONE:
                state.generated = bool(event.data["generated"])
                continue
            yield router_event_to_sse(event)
    finally:
        close = getattr(upstream, "close", None)
        if callable(close):
            close()


def chat_event_stream(
    app_obj: FastAPI,
    payload: ChatRequest,
    prepared: PreparedChatSession,
    response_id: str,
    *,
    timer: ChatTimer | None = None,
) -> Iterator[str]:
    timer = timer or ChatTimer(response_id)
    state = _ChatStreamState()
    observation = _RetrievalObservation(timer)
    yield router_event_to_sse(
        progress_event(ProgressStage.RUNTIME, response_id)
    )
    current = generation_for(app_obj)
    question = payload.question.strip()
    if prepared.session_id:
        prepared.store.append_message(
            prepared.session_id,
            role="user",
            profile=payload.profile,
            content=question,
        )
    preflight_use_local = _effective_use_local(current.settings, payload)
    try:
        if payload.response_mode is ResponseMode.DEEP and (
            payload.profile is ProfileName.PERSONAL_MEMORY
            or payload.use_local
        ):
            raise ModeUnsupported(
                "deep mode is unavailable for this local-only request"
            )
        policy = _resolve_chat_policy(
            current.settings,
            payload,
            question,
            use_local=preflight_use_local,
        )
    except ModeUnsupported:
        error_event = router_error(RouterErrorCode.MODE_UNSUPPORTED)
        state.error = str(error_event.data["message"])
        yield router_event_to_sse(error_event)
        timing = _persist_response_observation(
            prepared,
            payload,
            response_id=response_id,
            state=state,
            observation=observation,
            base_timing=timer.finish(generated=False),
        )
        yield router_event_to_sse(timing.to_event())
        yield router_event_to_sse(
            RouterEvent(EventKind.DONE, {"generated": False})
        )
        return
    try:
        with app_obj.state.generations.acquire_chat(payload.profile) as request_lease:
            generation = request_lease.generation
            runtime_lease = request_lease.runtime
            retrieval_lease = request_lease.retrieval
            if (
                generation is None
                or runtime_lease is None
                or retrieval_lease is None
            ):
                raise RuntimeClosed("app request lease is inactive")
            timer.mark_runtime_ready()
            state.phase = "retrieval"
            yield router_event_to_sse(
                progress_event(ProgressStage.RETRIEVAL, response_id)
            )
            use_local = _effective_use_local(generation.settings, payload)
            cloud_needed = (
                payload.profile is ProfileName.AI_RESEARCH
                and not use_local
                and (not payload.retrieval_only or policy.expand_query)
            )
            if cloud_needed:
                provider_started = time.perf_counter()
                provider_setup_recorded = False
                state.phase = "generation"
                try:
                    with _provider_binding(
                        generation,
                        use_reasoner=policy.use_reasoner,
                    ) as binding:
                        try:
                            complete_text = (
                                create_cloud_text_completer(
                                    binding.snapshot,
                                    binding.lease,
                                )
                                if policy.expand_query
                                else None
                            )
                        except ProviderCompletionUnsupported:
                            complete_text = None
                        timer.record_provider_setup(
                            time.perf_counter() - provider_started
                        )
                        provider_setup_recorded = True
                        state.phase = "retrieval"
                        execution = build_chat_execution(
                            generation,
                            runtime_lease,
                            retrieval_lease,
                            payload,
                            prepared,
                            response_id=response_id,
                            policy=policy,
                            provider_snapshot=binding.snapshot,
                            cloud_answerer=binding.answerer,
                            complete_text=complete_text,
                            reasoner_applied=binding.reasoner_applied,
                            provider_fallback_code=binding.fallback_code,
                            retrieval_observer=observation,
                        )
                        yield from _emit_chat_router_events(
                            execution,
                            response_id=response_id,
                            timer=timer,
                            state=state,
                        )
                finally:
                    if not provider_setup_recorded:
                        timer.record_provider_setup(
                            time.perf_counter() - provider_started
                        )
            else:
                execution = build_chat_execution(
                    generation,
                    runtime_lease,
                    retrieval_lease,
                    payload,
                    prepared,
                    response_id=response_id,
                    policy=policy,
                    retrieval_observer=observation,
                )
                yield from _emit_chat_router_events(
                    execution,
                    response_id=response_id,
                    timer=timer,
                    state=state,
                )
            schedule_existing_memory_extraction_if_allowed(
                app_obj,
                payload,
                question=execution.query.question,
                answer=state.answer,
                generated=state.generated,
                use_local=execution.use_local,
            )
    except GeneratorExit:
        raise
    except (ProfileUnavailable, RuntimeClosed):
        error_event = router_error(RouterErrorCode.RUNTIME_LOAD_FAILED)
        state.error = str(error_event.data["message"])
        yield router_event_to_sse(error_event)
    except Exception:
        code = (
            RouterErrorCode.RUNTIME_LOAD_FAILED
            if state.phase == "runtime"
            else (
                RouterErrorCode.CLOUD_FAILED
                if state.phase == "generation"
                else RouterErrorCode.RETRIEVAL_FAILED
            )
        )
        error_event = router_error(code)
        state.error = str(error_event.data["message"])
        yield router_event_to_sse(error_event)
    timing = _persist_response_observation(
        prepared,
        payload,
        response_id=response_id,
        state=state,
        observation=observation,
        base_timing=timer.finish(generated=state.generated),
    )
    yield router_event_to_sse(timing.to_event())
    yield router_event_to_sse(
        RouterEvent(EventKind.DONE, {"generated": state.generated})
    )


@app.post("/api/chat")
def chat(request: Request, payload: ChatRequest) -> StreamingResponse:
    if payload.profile is ProfileName.AI_ACTIVITY and (
        payload.response_mode is ResponseMode.DEEP
        or payload.deep
        or payload.as_me
    ):
        raise HTTPException(
            status_code=400, detail="unsupported mode for activity profile"
        )
    response_id = str(uuid4())
    timer = ChatTimer(response_id)
    generation = generation_for(request.app)
    prepared = preflight_chat_session(generation, payload)
    return StreamingResponse(
        chat_event_stream(
            request.app,
            payload,
            prepared,
            response_id,
            timer=timer,
        ),
        media_type="text/event-stream",
    )


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1)
    profile: ProfileName = ProfileName.AI_RESEARCH
    top_k: int | None = Field(default=None, ge=1, le=50)
    response_mode: ResponseMode = ResponseMode.FAST
    use_reranker: bool | None = None


@app.post("/api/search")
def search(request: Request, payload: SearchRequest) -> dict[str, Any]:
    """Retrieve raw chunks and scores for agents like DeepSeek Harness (dsh)."""
    if payload.profile is not ProfileName.AI_RESEARCH:
        raise HTTPException(
            status_code=400,
            detail="search endpoint only supports ai_research profile for agent integration",
        )
    query = payload.query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="query must not be empty")

    with request.app.state.generations.acquire_chat(ProfileName.AI_RESEARCH) as request_lease:
        generation = request_lease.generation
        runtime_lease = request_lease.runtime
        retrieval_lease = request_lease.retrieval
        if generation is None or runtime_lease is None or retrieval_lease is None:
            raise HTTPException(status_code=503, detail="retrieval runtime unavailable")

        settings = generation.settings
        top_k = payload.top_k or (
            settings.retrieval_top_k
            if payload.response_mode is ResponseMode.DEEP
            else settings.fast_top_k
        )
        rerank_enabled = (
            payload.use_reranker
            if payload.use_reranker is not None
            else (settings.rerank_enabled and payload.response_mode is ResponseMode.DEEP)
        )

        policy = ResponsePolicy(
            response_mode=payload.response_mode,
            is_legacy=False,
            use_reasoner=False,
            expand_query=False,
            use_reranker=rerank_enabled,
            top_k=top_k,
            candidate_k=settings.rerank_candidate_k if rerank_enabled else top_k,
            max_output_tokens=8192,
        )

        result = retrieval_lease.search(
            runtime_lease, ProfileName.AI_RESEARCH, query, policy
        )

        hits_data = []
        for hit in result.hits:
            source_rel = None
            if hit.source_path:
                try:
                    source_rel = str(
                        Path(hit.source_path).relative_to(settings.vault_root)
                    ).replace("\\", "/")
                except Exception:
                    source_rel = str(hit.source_path).replace("\\", "/")
            hits_data.append(
                {
                    "chunk_id": hit.chunk_id,
                    "locator": hit.locator,
                    "text": hit.text,
                    "score": float(hit.score),
                    "relevance_score": float(hit.relevance_score or hit.score),
                    "vector_score": float(hit.vector_score or 0.0),
                    "rerank_score": (
                        float(hit.rerank_score)
                        if hit.rerank_score is not None
                        else None
                    ),
                    "source_path": source_rel,
                    "metadata": {
                        k: v
                        for k, v in hit.metadata.items()
                        if isinstance(v, (str, int, float, bool, list, dict)) or v is None
                    },
                }
            )

        return {
            "query": query,
            "profile": payload.profile.value,
            "total": len(hits_data),
            "hits": hits_data,
            "cache_hit": result.cache_hit,
            "rerank_applied": result.rerank_applied,
            "vector_search_ms": result.vector_search_ms,
            "rerank_ms": result.rerank_ms,
            "fallback_code": result.fallback_code,
        }


class MemoryUpsertRequest(BaseModel):
    key: str = Field(min_length=1)
    value: str = Field(min_length=1)


@app.get("/api/memories")
def get_memories(request: Request) -> dict[str, Any]:
    store = generation_for(request.app).memory_store
    return {
        "memories": [
            {"key": e.key, "value": e.value, "updated_at": e.updated_at}
            for e in store.load()
        ]
    }


@app.post("/api/memories")
def upsert_memory(request: Request, payload: MemoryUpsertRequest) -> dict[str, bool]:
    store = generation_for(request.app).memory_store
    try:
        store.upsert(payload.key, payload.value)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {"ok": True}


@app.delete("/api/memories/{key}")
def delete_memory(request: Request, key: str) -> dict[str, bool]:
    store = generation_for(request.app).memory_store
    return {"deleted": store.delete(key)}


class TriageApplyRequest(BaseModel):
    confirm: bool = False


@app.get("/api/triage/preview")
def triage_preview(request: Request) -> dict[str, Any]:
    """Return triage scores for all Inbox notes without moving files."""
    generation = generation_for(request.app)
    from personal_rag.triage import iter_inbox_files, triage_note  # noqa: PLC0415
    files = iter_inbox_files(generation.settings.vault_root)
    if files:
        with generation.cloud_client_pool.acquire() as lease:
            complete_text = create_cloud_text_completer(lease.snapshot, lease)
            results = [
                triage_note(
                    path,
                    generation.settings.vault_root,
                    complete_text=complete_text,
                )
                for path in files
            ]
    else:
        results = []
    return {
        "items": [
            {
                "path": r.path.relative_to(generation.settings.vault_root).as_posix(),
                "grade": r.grade,
                "score": r.score,
                "reason": r.reason,
                "target_dir": r.target_dir,
                "error": r.error,
            }
            for r in results
        ]
    }


@app.post("/api/triage/apply")
def triage_apply(request: Request, payload: TriageApplyRequest) -> dict[str, Any]:
    """Re-run triage and move files."""
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="confirm must be true")
    generation = generation_for(request.app)
    from personal_rag.triage import apply_triage, iter_inbox_files, triage_note  # noqa: PLC0415
    files = iter_inbox_files(generation.settings.vault_root)
    if files:
        with generation.cloud_client_pool.acquire() as lease:
            complete_text = create_cloud_text_completer(lease.snapshot, lease)
            results = [
                triage_note(
                    path,
                    generation.settings.vault_root,
                    complete_text=complete_text,
                )
                for path in files
            ]
            audit_path = (
                generation.settings.vault_root / "data" / "audit" / "triage.jsonl"
            )
            outcomes = apply_triage(
                generation.settings.vault_root,
                results,
                dry_run=False,
                audit_path=audit_path,
            )
    else:
        outcomes = []
    moved = sum(1 for _, _, status in outcomes if status == "moved")
    skipped = sum(1 for _, _, status in outcomes if status.startswith("skip"))
    return {"moved": moved, "skipped": skipped}


class DraftRequest(BaseModel):
    days: int = 7


@app.post("/api/draft")
def draft_weekly(request: Request, payload: DraftRequest) -> dict[str, Any]:
    """Generate a weekly review draft from recent daily reports."""
    generation = generation_for(request.app)
    from personal_rag.draft import draft_weekly_review  # noqa: PLC0415
    try:
        with generation.cloud_client_pool.acquire() as lease:
            result = draft_weekly_review(
                generation.settings.vault_root,
                complete_text=create_cloud_text_completer(lease.snapshot, lease),
                days=payload.days,
            )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {"path": result.path, "week_label": result.week_label}


app.include_router(report_router)


if _WEB_DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(_WEB_DIST), html=True), name="web")
