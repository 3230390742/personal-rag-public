"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import configparser
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from personal_rag.profiles import (
    DEFAULT_AI_ACTIVITY_PROFILE_ROOT,
    DEFAULT_AI_PROFILE_ROOT,
    DEFAULT_PERSONAL_PROFILE_ROOT,
    REGISTERED_VAULT_ALIAS,
    REGISTERED_VAULT_FINAL,
    ProfileRegistry,
)


@dataclass(frozen=True, slots=True)
class RuntimeEnvSpec:
    """Describe a runtime environment key and its shadow-copy policy."""

    name: str
    copy_to_shadow: bool = True


_RUNTIME_ENV_SPECS = (
    RuntimeEnvSpec("RAG_VAULT_ROOT"),
    RuntimeEnvSpec("RAG_AI_PROFILE_ROOT"),
    RuntimeEnvSpec("RAG_PERSONAL_PROFILE_ROOT"),
    RuntimeEnvSpec("RAG_REVIEW_RECEIPT"),
    RuntimeEnvSpec("HF_HOME"),
    RuntimeEnvSpec("RAG_CHAT_API_URL", copy_to_shadow=False),
    RuntimeEnvSpec("RAG_CONTEXT_PACK_ENABLED"),
    RuntimeEnvSpec("RAG_CONTEXT_PACK_MAX_CHARS"),
    RuntimeEnvSpec("RAG_EMBEDDING_MODEL"),
    RuntimeEnvSpec("RAG_EMBEDDING_REVISION"),
    RuntimeEnvSpec("RAG_EMBEDDING_BATCH_SIZE"),
    RuntimeEnvSpec("RAG_CHUNK_SIZE"),
    RuntimeEnvSpec("RAG_CHUNK_OVERLAP"),
    RuntimeEnvSpec("RAG_FAST_TOP_K"),
    RuntimeEnvSpec("RAG_TOP_K"),
    RuntimeEnvSpec("RAG_RERANK_ENABLED"),
    RuntimeEnvSpec("RAG_RERANK_MODEL"),
    RuntimeEnvSpec("RAG_RERANK_REVISION"),
    RuntimeEnvSpec("RAG_RERANK_CANDIDATES"),
    RuntimeEnvSpec("RAG_HYBRID_SEARCH"),
    RuntimeEnvSpec("RAG_LOCAL_LLM_ENABLED"),
    RuntimeEnvSpec("RAG_LOCAL_LLM_BASE_URL"),
    RuntimeEnvSpec("RAG_LOCAL_LLM_MODEL_PATH", copy_to_shadow=False),
    RuntimeEnvSpec("RAG_LOCAL_LLM_MODEL_NAME"),
    RuntimeEnvSpec("RAG_LOCAL_LLM_FOR_PERSONAL"),
    RuntimeEnvSpec("RAG_LOCAL_LLM_CHAT_TEMPLATE"),
    RuntimeEnvSpec("RAG_MAX_CONTEXT_CHARS"),
    RuntimeEnvSpec("RAG_HISTORY_MAX_TURNS"),
    RuntimeEnvSpec("RAG_MAX_FILE_MIB"),
    RuntimeEnvSpec("DEEPSEEK_API_KEY", copy_to_shadow=False),
    RuntimeEnvSpec("DEEPSEEK_BASE_URL"),
    RuntimeEnvSpec("DEEPSEEK_MODEL"),
    RuntimeEnvSpec("DEEPSEEK_REASONER_MODEL"),
    RuntimeEnvSpec("RAG_AUTO_REASONER"),
)
RUNTIME_ENV_KEYS = tuple(spec.name for spec in _RUNTIME_ENV_SPECS)
SHADOW_ENV_KEYS = tuple(
    spec.name for spec in _RUNTIME_ENV_SPECS if spec.copy_to_shadow
)
# NOTE: bare IPv6 NO_PROXY sanitisation lives in personal_rag/__init__.py
# (main 1ec9bab) so it also covers entry points that never import config.


def _resolve_project_root(
    module_file: Path,
    *,
    frozen: bool = getattr(sys, "frozen", False),
    executable: Path = Path(sys.executable),
    environment: Mapping[str, str] | None = None,
) -> Path:
    if frozen:
        env = os.environ if environment is None else environment
        override = (env.get("PERSONAL_RAG_PROJECT_ROOT") or "").strip()
        if override:
            return Path(override).expanduser().resolve()

        local_app_data = (env.get("LOCALAPPDATA") or "").strip()
        if local_app_data:
            install_config = (
                Path(local_app_data) / "PersonalKnowledgeBase" / "install.ini"
            )
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read(install_config, encoding="utf-8")
                configured = parser.get("Application", "VaultRoot", fallback="").strip()
            except (configparser.Error, OSError, UnicodeError):
                configured = ""
            if configured:
                return Path(configured).expanduser().resolve()

        return executable.resolve().parents[2]
    return module_file.resolve().parents[2]


PROJECT_ROOT = _resolve_project_root(Path(__file__))


def reload_env_file(env_file: Path | None = None) -> None:
    """Apply project .env changes to the current process on explicit reload."""
    load_dotenv(env_file or PROJECT_ROOT / ".env", override=True)


def _split_paths(raw: str) -> list[Path]:
    return [Path(item.strip()).expanduser().absolute() for item in raw.split(";") if item.strip()]


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(slots=True)
class Settings:
    """Application settings with safe local-first defaults."""

    data_dir: Path
    source_dirs: list[Path] = field(default_factory=list)
    collection_name: str = "personal_knowledge"
    embedding_model: str = "BAAI/bge-small-zh-v1.5"
    embedding_revision: str | None = None
    embedding_batch_size: int = 16
    chunk_size: int = 1200
    chunk_overlap: int = 150
    fast_top_k: int = 4
    retrieval_top_k: int = 8
    rerank_enabled: bool = True
    rerank_model: str = "BAAI/bge-reranker-base"
    rerank_revision: str | None = None
    rerank_candidate_k: int = 40
    hybrid_search: bool = False
    local_llm_enabled: bool = False
    local_llm_base_url: str = "http://127.0.0.1:8080/v1"
    local_llm_model_path: str = ""
    local_llm_model_name: str = "local"
    local_llm_for_personal: bool = False
    local_llm_chat_template: str = ""
    max_context_chars: int = 18_000
    history_max_turns: int = 8
    max_file_mib: int = 250
    deepseek_api_key: str | None = None
    deepseek_base_url: str = "https://api.deepseek.com"
    deepseek_model: str = "deepseek-v4-flash"
    deepseek_reasoner_model: str = "deepseek-v4-pro"
    auto_reasoner: bool = True
    vault_root: Path = REGISTERED_VAULT_ALIAS
    ai_profile_root: Path = DEFAULT_AI_PROFILE_ROOT
    personal_profile_root: Path = DEFAULT_PERSONAL_PROFILE_ROOT
    activity_profile_root: Path = DEFAULT_AI_ACTIVITY_PROFILE_ROOT
    receipt_path: Path | None = None
    chat_api_url: str = "http://127.0.0.1:8010/api/chat"
    context_pack_enabled: bool = True
    context_pack_max_chars: int = 3000

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not self.collection_name.strip():
            raise ValueError("RAG_COLLECTION 不能为空")
        if not self.embedding_model.strip():
            raise ValueError("RAG_EMBEDDING_MODEL 不能为空")
        if self.embedding_batch_size < 1:
            raise ValueError("RAG_EMBEDDING_BATCH_SIZE 必须大于 0")
        if self.chunk_size < 2:
            raise ValueError("RAG_CHUNK_SIZE 必须至少为 2")
        if self.chunk_overlap < 0 or self.chunk_overlap >= self.chunk_size:
            raise ValueError("RAG_CHUNK_OVERLAP 必须大于等于 0 且小于 RAG_CHUNK_SIZE")
        if self.retrieval_top_k < 1:
            raise ValueError("RAG_TOP_K 必须大于 0")
        if self.retrieval_top_k > 200:
            raise ValueError("RAG_TOP_K 不能大于 200")
        if self.fast_top_k < 1 or self.fast_top_k > self.retrieval_top_k:
            raise ValueError("RAG_FAST_TOP_K 必须在 1 到 RAG_TOP_K 之间")
        if self.rerank_candidate_k < 1:
            raise ValueError("RAG_RERANK_CANDIDATES 必须大于 0")
        if self.rerank_candidate_k > 200:
            raise ValueError("RAG_RERANK_CANDIDATES 不能大于 200")
        if not self.rerank_model.strip():
            raise ValueError("RAG_RERANK_MODEL 不能为空")
        if self.local_llm_enabled:
            if not self.local_llm_base_url.strip():
                raise ValueError("RAG_LOCAL_LLM_BASE_URL must not be empty")
            if not self.local_llm_model_path.strip():
                raise ValueError(
                    "RAG_LOCAL_LLM_MODEL_PATH must be set when RAG_LOCAL_LLM_ENABLED=true"
                )
            if not self.local_llm_model_name.strip():
                raise ValueError("RAG_LOCAL_LLM_MODEL_NAME must not be empty")
        if not self.deepseek_reasoner_model.strip():
            raise ValueError("DEEPSEEK_REASONER_MODEL 不能为空")
        if self.max_context_chars < 1:
            raise ValueError("RAG_MAX_CONTEXT_CHARS 必须大于 0")
        if self.history_max_turns < 0:
            raise ValueError("RAG_HISTORY_MAX_TURNS 必须大于等于 0")
        if self.max_file_mib <= 0:
            raise ValueError("RAG_MAX_FILE_MIB 必须大于 0")
        if not self.deepseek_model.strip():
            raise ValueError("DEEPSEEK_MODEL 不能为空")

        if not self.chat_api_url.strip():
            raise ValueError("RAG_CHAT_API_URL must not be empty")
        if self.context_pack_max_chars < 0:
            raise ValueError("RAG_CONTEXT_PACK_MAX_CHARS must be greater than or equal to 0")

    @property
    def index_dir(self) -> Path:
        return self.data_dir / "index"

    @property
    def manifest_path(self) -> Path:
        return self.index_dir / "manifest.json"

    @property
    def model_provider_config_path(self) -> Path:
        return self.data_dir / "model_providers.json"

    @property
    def registry(self) -> ProfileRegistry:
        registered = (REGISTERED_VAULT_ALIAS, REGISTERED_VAULT_FINAL)
        vault = Path(os.path.abspath(self.vault_root))
        registered_are_distinct = (
            os.path.normcase(os.fspath(Path(os.path.abspath(REGISTERED_VAULT_ALIAS))))
            != os.path.normcase(os.fspath(Path(os.path.abspath(REGISTERED_VAULT_FINAL))))
        )
        if registered_are_distinct and any(
            os.path.normcase(os.fspath(vault))
            == os.path.normcase(os.fspath(Path(os.path.abspath(root))))
            for root in registered
        ):
            return ProfileRegistry.for_production(
                vault,
                self.ai_profile_root,
                self.personal_profile_root,
                self.activity_profile_root,
            )
        return ProfileRegistry.for_test(
            vault,
            self.ai_profile_root,
            self.personal_profile_root,
            self.activity_profile_root,
        )

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Settings:
        load_dotenv(env_file or PROJECT_ROOT / ".env", override=False)

        default_data = PROJECT_ROOT / "data"
        data_dir = default_data.resolve()
        source_raw = str(PROJECT_ROOT / "data" / "inbox")

        vault_root = (
            Path(os.getenv("RAG_VAULT_ROOT", str(REGISTERED_VAULT_ALIAS))).expanduser().absolute()
        )
        ai_profile_root = (
            Path(os.getenv("RAG_AI_PROFILE_ROOT", str(DEFAULT_AI_PROFILE_ROOT)))
            .expanduser()
            .absolute()
        )
        personal_profile_root = (
            Path(os.getenv("RAG_PERSONAL_PROFILE_ROOT", str(DEFAULT_PERSONAL_PROFILE_ROOT)))
            .expanduser()
            .absolute()
        )
        activity_profile_root = (
            Path(os.getenv("RAG_AI_ACTIVITY_PROFILE_ROOT", str(DEFAULT_AI_ACTIVITY_PROFILE_ROOT)))
            .expanduser()
            .absolute()
        )
        receipt_raw = (os.getenv("RAG_REVIEW_RECEIPT") or "").strip()

        return cls(
            data_dir=data_dir,
            source_dirs=_split_paths(source_raw),
            vault_root=vault_root,
            ai_profile_root=ai_profile_root,
            personal_profile_root=personal_profile_root,
            activity_profile_root=activity_profile_root,
            receipt_path=Path(receipt_raw).expanduser().absolute() if receipt_raw else None,
            chat_api_url=os.getenv("RAG_CHAT_API_URL", "http://127.0.0.1:8010/api/chat"),
            context_pack_enabled=_env_bool("RAG_CONTEXT_PACK_ENABLED", True),
            context_pack_max_chars=int(os.getenv("RAG_CONTEXT_PACK_MAX_CHARS", "3000")),
            collection_name="personal_knowledge",
            embedding_model=os.getenv("RAG_EMBEDDING_MODEL", "BAAI/bge-small-zh-v1.5"),
            embedding_revision=(os.getenv("RAG_EMBEDDING_REVISION") or "").strip() or None,
            embedding_batch_size=int(os.getenv("RAG_EMBEDDING_BATCH_SIZE", "16")),
            chunk_size=int(os.getenv("RAG_CHUNK_SIZE", "1200")),
            chunk_overlap=int(os.getenv("RAG_CHUNK_OVERLAP", "150")),
            fast_top_k=int(os.getenv("RAG_FAST_TOP_K", "4")),
            retrieval_top_k=int(os.getenv("RAG_TOP_K", "8")),
            rerank_enabled=_env_bool("RAG_RERANK_ENABLED", True),
            rerank_model=os.getenv("RAG_RERANK_MODEL", "BAAI/bge-reranker-base"),
            rerank_revision=(os.getenv("RAG_RERANK_REVISION") or "").strip() or None,
            rerank_candidate_k=int(os.getenv("RAG_RERANK_CANDIDATES", "40")),
            hybrid_search=_env_bool("RAG_HYBRID_SEARCH", False),
            local_llm_enabled=_env_bool("RAG_LOCAL_LLM_ENABLED", False),
            local_llm_base_url=os.getenv("RAG_LOCAL_LLM_BASE_URL", "http://127.0.0.1:8080/v1"),
            local_llm_model_path=os.getenv("RAG_LOCAL_LLM_MODEL_PATH", ""),
            local_llm_model_name=os.getenv("RAG_LOCAL_LLM_MODEL_NAME", "local"),
            local_llm_for_personal=_env_bool("RAG_LOCAL_LLM_FOR_PERSONAL", False),
            local_llm_chat_template=os.getenv("RAG_LOCAL_LLM_CHAT_TEMPLATE", ""),
            max_context_chars=int(os.getenv("RAG_MAX_CONTEXT_CHARS", "18000")),
            history_max_turns=int(os.getenv("RAG_HISTORY_MAX_TURNS", "8")),
            max_file_mib=int(os.getenv("RAG_MAX_FILE_MIB", "250")),
            deepseek_api_key=os.getenv("DEEPSEEK_API_KEY") or None,
            deepseek_base_url=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
            deepseek_model=os.getenv("DEEPSEEK_MODEL", "deepseek-v4-flash"),
            deepseek_reasoner_model=os.getenv("DEEPSEEK_REASONER_MODEL", "deepseek-v4-pro"),
            auto_reasoner=_env_bool("RAG_AUTO_REASONER", True),
        )

    def ensure_directories(self) -> None:
        self.validate()
        project_data = (PROJECT_ROOT / "data").resolve()
        resolved_data = self.data_dir.resolve()
        if PROJECT_ROOT.resolve() in (resolved_data, *resolved_data.parents):
            try:
                resolved_data.relative_to(project_data)
            except ValueError as exc:
                raise ValueError(
                    "RAG_DATA_DIR 位于 Git 工作树内但不在受保护的 data/ 目录，已拒绝启动"
                ) from exc
        self.index_dir.mkdir(parents=True, exist_ok=True)
