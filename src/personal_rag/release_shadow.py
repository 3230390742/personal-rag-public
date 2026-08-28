from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

from personal_rag.config import SHADOW_ENV_KEYS
from personal_rag.release_evidence import ReleaseVerificationError

_PROVIDER_FIELDS = (
    "id",
    "name",
    "kind",
    "base_url",
    "api_key_env",
    "default_model",
    "reasoning_model",
    "reasoning_effort",
    "supports_reasoning_effort",
    "supports_model_discovery",
)
_PROVIDER_MODES = frozenset({"active-copy", "offline-local"})


@dataclass(frozen=True, slots=True)
class ShadowEvidence:
    env_keys: int
    provider_count: int
    secret_values_copied: bool


def _is_child(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return path != parent


def _provider_registry(project_root: Path) -> dict[str, object]:
    path = project_root / "data" / "model_providers.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        providers = raw["providers"]
        active = raw["active_provider"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise ReleaseVerificationError("provider_registry_unavailable") from error
    if not isinstance(active, str) or not isinstance(providers, list):
        raise ReleaseVerificationError("provider_registry_invalid")
    clean: list[dict[str, object]] = []
    for provider in providers:
        if not isinstance(provider, dict):
            raise ReleaseVerificationError("provider_registry_invalid")
        item = {field: provider.get(field) for field in _PROVIDER_FIELDS}
        required_str = ("id", "name", "kind", "base_url", "api_key_env", "default_model")
        if not all(isinstance(item[field], str) for field in required_str):
            raise ReleaseVerificationError("provider_registry_invalid")
        clean.append(item)
    return {"active_provider": active, "providers": clean}


def _offline_local_provider_registry() -> dict[str, object]:
    return {
        "active_provider": "release-shadow-local",
        "providers": [
            {
                "id": "release-shadow-local",
                "name": "Release lifecycle offline provider",
                "kind": "local_openai_compatible",
                "base_url": "http://127.0.0.1:9/v1",
                "api_key_env": "LOCAL_OPENAI_API_KEY",
                "default_model": "release-shadow-no-network",
                "reasoning_model": None,
                "reasoning_effort": None,
                "supports_reasoning_effort": False,
                "supports_model_discovery": False,
            }
        ],
    }


def prepare_shadow_vault(
    project_root: Path,
    shadow_root: Path,
    *,
    provider_mode: str = "active-copy",
) -> ShadowEvidence:
    if provider_mode not in _PROVIDER_MODES:
        raise ReleaseVerificationError("shadow_provider_mode_invalid")
    project = project_root.resolve()
    shadow = shadow_root.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if not _is_child(shadow, temp_root):
        raise ReleaseVerificationError("shadow_outside_temp")
    if shadow.exists():
        raise ReleaseVerificationError("shadow_already_exists")
    values = dotenv_values(project / ".env")
    selected = {
        key: str(values[key])
        for key in SHADOW_ENV_KEYS
        if values.get(key) not in {None, ""}
    }
    if "RAG_VAULT_ROOT" not in selected:
        selected["RAG_VAULT_ROOT"] = os.fspath(project)
    selected["RAG_LOCAL_LLM_ENABLED"] = "false"
    for value in selected.values():
        if "\n" in value or "\r" in value:
            raise ReleaseVerificationError("shadow_env_invalid")
    provider = (
        _provider_registry(project)
        if provider_mode == "active-copy"
        else _offline_local_provider_registry()
    )

    (shadow / "data").mkdir(parents=True)
    (shadow / "00_Inbox").mkdir()
    (shadow / "AGENTS.md").write_text(
        "# Release candidate shadow Vault\n\nNo user-authored content may be written here.\n",
        encoding="utf-8",
    )
    env_text = "".join(
        f"{key}={json.dumps(value, ensure_ascii=False)}\n"
        for key, value in sorted(selected.items())
    )
    (shadow / ".env").write_text(env_text, encoding="utf-8")
    (shadow / "data" / "model_providers.json").write_text(
        json.dumps(provider, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return ShadowEvidence(
        env_keys=len(selected),
        provider_count=len(provider["providers"]),
        secret_values_copied=False,
    )
