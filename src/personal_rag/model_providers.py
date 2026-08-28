"""Project-local model provider registry."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import tempfile
from collections.abc import Sequence
from dataclasses import InitVar, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from personal_rag.config import Settings


class ProviderKind(StrEnum):
    OPENAI_RESPONSES = "openai_responses"
    OPENAI_CHAT_COMPATIBLE = "openai_chat_compatible"
    ANTHROPIC_MESSAGES = "anthropic_messages"
    LOCAL_OPENAI_COMPATIBLE = "local_openai_compatible"


class ReasoningEffort(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    MAX = "max"


_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{1,127}$")
_CUSTOM_API_KEY_ENVS = frozenset({"CUSTOM_API_KEY", "CUSTOM_OPENAI_API_KEY"})
_LOCAL_API_KEY_ENVS = frozenset({"LOCAL_API_KEY", "LOCAL_OPENAI_API_KEY"})
_BLOCKED_PROVIDER_HOSTNAMES = frozenset(
    {
        "instance-data.ec2.internal",
        "metadata",
        "metadata.google.internal",
    }
)
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")
_PUBLIC_DNS_ENDPOINT = "https://dns.alidns.com/resolve"
_PUBLIC_DNS_RECORD_TYPES = (1, 28)
_PUBLIC_DNS_RESPONSE_LIMIT = 64 * 1024
_PUBLIC_DNS_TIMEOUT_SECONDS = 5.0
# Registry loads run at process startup before the desktop server is up, so
# persisted providers only get shape validation there; full network/DNS
# validation (SSRF-safe address resolution) is enforced lazily at first client
# acquisition and again on every outbound request.
_PERSISTED_SHAPE_ONLY_LOAD = object()


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    id: str
    name: str
    kind: ProviderKind
    base_url: str
    api_key_env: str
    default_model: str = ""
    reasoning_model: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    supports_reasoning_effort: bool = False
    supports_model_discovery: bool = False

    def public_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind.value,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "default_model": self.default_model,
            "reasoning_model": self.reasoning_model,
            "reasoning_effort": self.reasoning_effort.value if self.reasoning_effort else None,
            "supports_reasoning_effort": self.supports_reasoning_effort,
            "supports_model_discovery": self.supports_model_discovery,
        }


PROVIDER_PRESETS: tuple[ProviderPreset, ...] = (
    ProviderPreset(
        id="openai",
        name="OpenAI / GPT",
        kind=ProviderKind.OPENAI_RESPONSES,
        base_url="https://api.openai.com/v1",
        api_key_env="OPENAI_API_KEY",
        supports_reasoning_effort=True,
        supports_model_discovery=True,
    ),
    ProviderPreset(
        id="anthropic",
        name="Claude",
        kind=ProviderKind.ANTHROPIC_MESSAGES,
        base_url="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
    ),
    ProviderPreset(
        id="custom-compatible",
        name="Custom OpenAI Compatible",
        kind=ProviderKind.OPENAI_CHAT_COMPATIBLE,
        base_url="",
        api_key_env="CUSTOM_OPENAI_API_KEY",
        supports_model_discovery=True,
    ),
    ProviderPreset(
        id="local-compatible",
        name="Local OpenAI Compatible",
        kind=ProviderKind.LOCAL_OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8080/v1",
        api_key_env="LOCAL_OPENAI_API_KEY",
        supports_model_discovery=True,
    ),
)


@dataclass(frozen=True, slots=True)
class ModelProvider:
    id: str
    name: str
    kind: ProviderKind
    base_url: str
    api_key_env: str
    default_model: str
    reasoning_model: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    supports_reasoning_effort: bool = False
    supports_model_discovery: bool = False
    _api_key: str | None = field(default=None, repr=False, compare=False)
    _validation_context: InitVar[object | None] = None

    def __post_init__(self, _validation_context: object | None) -> None:
        for field_name in ("id", "name", "base_url", "api_key_env", "default_model"):
            if not isinstance(getattr(self, field_name), str):
                raise ValueError(f"provider {field_name} must be a string")
        if self.reasoning_model is not None and not isinstance(self.reasoning_model, str):
            raise ValueError("provider reasoning_model must be a string when present")
        if not isinstance(self.kind, ProviderKind):
            raise ValueError("provider kind must be a ProviderKind")
        if self.reasoning_effort is not None and not isinstance(
            self.reasoning_effort, ReasoningEffort
        ):
            raise ValueError("provider reasoning_effort must be a ReasoningEffort")
        if not self.id.strip() or any(ch.isspace() for ch in self.id):
            raise ValueError("provider id must be non-empty and whitespace-free")
        if not self.name.strip():
            raise ValueError("provider name must not be empty")
        if not self.base_url.strip():
            raise ValueError("provider base_url must not be empty")
        if not self.api_key_env.strip():
            raise ValueError("provider api_key_env must not be empty")
        if not self.default_model.strip():
            raise ValueError("provider default_model must not be empty")
        if (
            self.reasoning_effort is ReasoningEffort.MAX
            and not _supports_max_reasoning_effort(self)
        ):
            raise ValueError(
                "provider reasoning_effort max requires an official DeepSeek V4 provider"
            )
        validate_provider_api_key_env(self)
        if _validation_context is _PERSISTED_SHAPE_ONLY_LOAD:
            _validate_provider_url_shape(self.base_url, kind=self.kind)
        else:
            validate_provider_url(self.base_url, kind=self.kind)

    @property
    def api_key(self) -> str:
        if self._api_key:
            return self._api_key.strip()
        return os.getenv(self.api_key_env, "").strip()

    @property
    def active_reasoning_model(self) -> str:
        return self.reasoning_model or self.default_model

    def public_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind.value,
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "default_model": self.default_model,
            "reasoning_model": self.reasoning_model,
            "reasoning_effort": self.reasoning_effort.value if self.reasoning_effort else None,
            "supports_reasoning_effort": self.supports_reasoning_effort,
            "supports_model_discovery": self.supports_model_discovery,
            "api_key_configured": bool(self.api_key),
        }


def _supports_max_reasoning_effort(provider: ModelProvider) -> bool:
    try:
        host = urlparse(provider.base_url).hostname
    except ValueError:
        return False
    reasoning_model = provider.reasoning_model or ""
    return (
        provider.id == "deepseek"
        and provider.kind is ProviderKind.OPENAI_CHAT_COMPATIBLE
        and host == "api.deepseek.com"
        and (
            reasoning_model == "deepseek-reasoner"
            or reasoning_model.startswith("deepseek-v4-")
        )
    )


@dataclass(frozen=True, slots=True)
class ProviderRegistry:
    path: Path
    active_provider: str
    providers: Sequence[ModelProvider]

    def __post_init__(self) -> None:
        if not isinstance(self.active_provider, str):
            raise ValueError("active_provider must be a string")
        ids = [provider.id for provider in self.providers]
        if len(set(ids)) != len(ids):
            raise ValueError("provider ids must be unique")
        if self.active_provider not in ids:
            raise ValueError("active provider must reference a configured provider")

    @property
    def active(self) -> ModelProvider:
        return self.get(self.active_provider)

    def get(self, provider_id: str) -> ModelProvider:
        for provider in self.providers:
            if provider.id == provider_id:
                return provider
        raise KeyError(provider_id)

    def status(self) -> dict[str, object]:
        provider = self.active
        return {
            "enabled": bool(provider.api_key),
            "active_provider": provider.id,
            "provider_name": provider.name,
            "kind": provider.kind.value,
            "model": provider.default_model,
            "reasoning_model": provider.reasoning_model,
            "reasoning_effort": (
                provider.reasoning_effort.value if provider.reasoning_effort else None
            ),
            "api_key_configured": bool(provider.api_key),
        }

    def public_dict(self) -> dict[str, object]:
        return {
            "active_provider": self.active_provider,
            "providers": [provider.public_dict() for provider in self.providers],
            "presets": [preset.public_dict() for preset in PROVIDER_PRESETS],
        }


def _required_str(raw: dict[str, Any], field_name: str) -> str:
    value = raw.get(field_name)
    if not isinstance(value, str):
        raise ValueError(f"provider {field_name} must be a string")
    return value


def _required_top_level_str(raw: dict[str, Any], field_name: str) -> str:
    value = raw.get(field_name)
    if not isinstance(value, str):
        raise ValueError(f"provider config {field_name} must be a string")
    return value


def _optional_str(raw: dict[str, Any], field_name: str) -> str | None:
    if field_name not in raw or raw[field_name] is None:
        return None
    value = raw[field_name]
    if not isinstance(value, str):
        raise ValueError(f"provider {field_name} must be a string when present")
    return value


def _optional_bool(raw: dict[str, Any], field_name: str) -> bool:
    if field_name not in raw:
        return False
    value = raw[field_name]
    if not isinstance(value, bool):
        raise ValueError(f"provider {field_name} must be a boolean")
    return value


def _provider_kind(raw: dict[str, Any]) -> ProviderKind:
    value = _required_str(raw, "kind")
    try:
        return ProviderKind(value)
    except ValueError as exc:
        raise ValueError(f"provider kind has unsupported value: {value}") from exc


def _reasoning_effort(raw: dict[str, Any]) -> ReasoningEffort | None:
    value = _optional_str(raw, "reasoning_effort")
    if value is None or not value:
        return None
    try:
        return ReasoningEffort(value)
    except ValueError as exc:
        raise ValueError(f"provider reasoning_effort has unsupported value: {value}") from exc


def _provider_from_mapping(
    raw: dict[str, Any],
    *,
    _validation_context: object | None = None,
) -> ModelProvider:
    if "api_key" in raw:
        raise ValueError("provider config must reference api_key_env instead of storing api_key")
    return ModelProvider(
        id=_required_str(raw, "id"),
        name=_required_str(raw, "name"),
        kind=_provider_kind(raw),
        base_url=_required_str(raw, "base_url"),
        api_key_env=_required_str(raw, "api_key_env"),
        default_model=_required_str(raw, "default_model"),
        reasoning_model=_optional_str(raw, "reasoning_model"),
        reasoning_effort=_reasoning_effort(raw),
        supports_reasoning_effort=_optional_bool(raw, "supports_reasoning_effort"),
        supports_model_discovery=_optional_bool(raw, "supports_model_discovery"),
        _validation_context=_validation_context,
    )


def _approved_api_key_envs(provider: ModelProvider | ProviderPreset) -> frozenset[str]:
    if provider.kind is ProviderKind.OPENAI_RESPONSES:
        return frozenset({"OPENAI_API_KEY"})
    if provider.kind is ProviderKind.ANTHROPIC_MESSAGES:
        return frozenset({"ANTHROPIC_API_KEY"})
    if provider.kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE:
        return _LOCAL_API_KEY_ENVS
    if provider.id == "deepseek":
        return frozenset({"DEEPSEEK_API_KEY"})
    return _CUSTOM_API_KEY_ENVS


def validate_provider_api_key_env(provider: ModelProvider | ProviderPreset) -> None:
    _validate_env_name(provider.api_key_env)
    if provider.api_key_env not in _approved_api_key_envs(provider):
        raise ValueError("provider api_key_env is not approved for this provider")


def _is_safe_remote_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_global and not (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_provider_hostname(hostname: str, port: int) -> tuple[str, ...]:
    try:
        results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (OSError, socket.gaierror) as exc:
        raise ValueError("provider base_url hostname could not be resolved") from exc
    addresses = {
        result[4][0]
        for result in results
        if len(result) >= 5 and result[4] and isinstance(result[4][0], str)
    }
    if not addresses:
        raise ValueError("provider base_url hostname resolved to no addresses")
    return tuple(sorted(addresses))


def _normalize_dns_name(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("provider public DNS response is invalid")
    try:
        return value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("provider public DNS response is invalid") from exc


def _addresses_from_public_dns_response(
    payload: object,
    *,
    hostname: str,
    record_type: int,
) -> tuple[str, ...]:
    if (
        type(record_type) is not int
        or record_type not in _PUBLIC_DNS_RECORD_TYPES
        or not isinstance(payload, dict)
    ):
        raise ValueError("provider public DNS response is invalid")
    status = payload.get("Status")
    if type(status) is not int:
        raise ValueError("provider public DNS response is invalid")
    if status != 0 or payload.get("TC") is not False:
        raise ValueError("provider public DNS resolution failed")

    raw_question = payload.get("Question")
    questions = raw_question if isinstance(raw_question, list) else [raw_question]
    normalized_hostname = _normalize_dns_name(hostname)
    if len(questions) != 1 or not isinstance(questions[0], dict):
        raise ValueError("provider public DNS response is invalid")
    question = questions[0]
    question_type = question.get("type")
    if (
        _normalize_dns_name(question.get("name")) != normalized_hostname
        or type(question_type) is not int
        or question_type != record_type
    ):
        raise ValueError("provider public DNS response is invalid")

    raw_answers = payload.get("Answer", [])
    if (
        not isinstance(raw_answers, list)
        or not all(isinstance(answer, dict) for answer in raw_answers)
        or not all(type(answer.get("type")) is int for answer in raw_answers)
    ):
        raise ValueError("provider public DNS response is invalid")

    admitted_names = {normalized_hostname}
    for _ in range(len(raw_answers)):
        previous_count = len(admitted_names)
        for answer in raw_answers:
            if answer.get("type") != 5:
                continue
            owner = _normalize_dns_name(answer.get("name"))
            if owner in admitted_names:
                admitted_names.add(_normalize_dns_name(answer.get("data")))
        if len(admitted_names) == previous_count:
            break

    addresses: set[str] = set()
    expected_version = 4 if record_type == 1 else 6
    for answer in raw_answers:
        if answer.get("type") != record_type:
            continue
        owner = _normalize_dns_name(answer.get("name"))
        if owner not in admitted_names:
            continue
        try:
            address = ipaddress.ip_address(answer.get("data"))
        except ValueError as exc:
            raise ValueError("provider public DNS response is invalid") from exc
        if address.version != expected_version:
            raise ValueError("provider public DNS response is invalid")
        addresses.add(str(address))
    return tuple(sorted(addresses))


def _fetch_public_dns_response(hostname: str, record_type: int) -> dict[str, object]:
    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=_PUBLIC_DNS_TIMEOUT_SECONDS,
            trust_env=False,
        ) as client:
            with client.stream(
                "GET",
                _PUBLIC_DNS_ENDPOINT,
                params={"name": hostname, "type": str(record_type)},
                headers={"accept": "application/dns-json"},
            ) as response:
                response.raise_for_status()
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > _PUBLIC_DNS_RESPONSE_LIMIT:
                        raise ValueError("provider public DNS response is too large")
                    body.extend(chunk)
    except (httpx.HTTPError, OSError) as exc:
        raise ValueError("provider public DNS resolution failed") from exc
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("provider public DNS response is invalid") from exc
    if not isinstance(payload, dict):
        raise ValueError("provider public DNS response is invalid")
    return payload


def _resolve_public_provider_hostname(hostname: str) -> tuple[str, ...]:
    normalized_hostname = _normalize_dns_name(hostname)
    addresses: set[str] = set()
    for record_type in _PUBLIC_DNS_RECORD_TYPES:
        payload = _fetch_public_dns_response(normalized_hostname, record_type)
        addresses.update(
            _addresses_from_public_dns_response(
                payload,
                hostname=normalized_hostname,
                record_type=record_type,
            )
        )
    if not addresses:
        raise ValueError("provider public DNS hostname resolved to no addresses")
    return tuple(sorted(addresses))


def _is_fake_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and ip in _FAKE_IP_NETWORK


def _is_local_provider_ip(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return ip.is_loopback and (ip.version == 4 or ip == ipaddress.IPv6Address("::1"))


def _validate_provider_url_shape(url: str, *, kind: ProviderKind) -> tuple[str, int]:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("provider base_url is invalid") from exc
    if (
        not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.scheme.lower() not in {"http", "https"}
    ):
        raise ValueError("provider base_url is invalid")

    normalized_hostname = hostname.lower().rstrip(".")
    if kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE:
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("local provider base_url must use HTTP or HTTPS")
        if normalized_hostname != "localhost" and not _is_local_provider_ip(
            normalized_hostname
        ):
            raise ValueError("local provider base_url must use loopback")
    else:
        if parsed.scheme.lower() != "https":
            raise ValueError("non-local provider base_url must use HTTPS")
        if normalized_hostname in _BLOCKED_PROVIDER_HOSTNAMES:
            raise ValueError("provider base_url targets a blocked hostname")
        try:
            literal_ip = ipaddress.ip_address(normalized_hostname)
        except ValueError:
            pass
        else:
            if not _is_safe_remote_ip(str(literal_ip)):
                raise ValueError("provider base_url resolved to an unsafe address")
    return normalized_hostname, port or (
        80 if kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE else 443
    )


def validate_provider_url(url: str, *, kind: ProviderKind) -> tuple[str, ...]:
    normalized_hostname, port = _validate_provider_url_shape(url, kind=kind)
    if kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE:
        if _is_local_provider_ip(normalized_hostname):
            return (str(ipaddress.ip_address(normalized_hostname)),)
        resolved = _resolve_provider_hostname(normalized_hostname, port)
        if not all(_is_local_provider_ip(address) for address in resolved):
            raise ValueError("local provider base_url must use loopback")
        return resolved

    try:
        literal_ip = ipaddress.ip_address(normalized_hostname)
    except ValueError:
        resolved = _resolve_provider_hostname(normalized_hostname, port)
        if resolved and all(_is_fake_ip(address) for address in resolved):
            resolved = _resolve_public_provider_hostname(normalized_hostname)
        if not resolved or not all(_is_safe_remote_ip(address) for address in resolved):
            raise ValueError("provider base_url resolved to an unsafe address") from None
        return resolved
    return (str(literal_ip),)


def validate_provider_request_url(url: str, *, kind: ProviderKind) -> tuple[str, ...]:
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise ValueError("provider request URL is invalid") from exc
    return validate_provider_url(
        parsed._replace(query="", fragment="").geturl(),
        kind=kind,
    )


def migrate_deepseek_v4_provider(
    provider: ModelProvider,
    *,
    _validation_context: object | None = None,
) -> ModelProvider:
    """Map retired official DeepSeek model aliases without mutating saved config."""
    try:
        host = urlparse(provider.base_url).hostname
    except ValueError:
        return provider
    if not (
        provider.id == "deepseek"
        and provider.kind is ProviderKind.OPENAI_CHAT_COMPATIBLE
        and host == "api.deepseek.com"
    ):
        return provider
    return replace(
        provider,
        default_model=(
            "deepseek-v4-flash"
            if provider.default_model == "deepseek-chat"
            else provider.default_model
        ),
        reasoning_model=(
            "deepseek-v4-pro"
            if provider.reasoning_model == "deepseek-reasoner"
            else provider.reasoning_model
        ),
        _validation_context=_validation_context,
    )


def _legacy_deepseek_registry(settings: Settings, path: Path) -> ProviderRegistry:
    provider = migrate_deepseek_v4_provider(ModelProvider(
        id="deepseek",
        name="DeepSeek",
        kind=ProviderKind.OPENAI_CHAT_COMPATIBLE,
        base_url=settings.deepseek_base_url,
        api_key_env="DEEPSEEK_API_KEY",
        default_model=settings.deepseek_model,
        reasoning_model=settings.deepseek_reasoner_model,
        supports_reasoning_effort=False,
        supports_model_discovery=False,
        _api_key=os.getenv("DEEPSEEK_API_KEY") or settings.deepseek_api_key,
        _validation_context=_PERSISTED_SHAPE_ONLY_LOAD,
    ), _validation_context=_PERSISTED_SHAPE_ONLY_LOAD)
    return ProviderRegistry(path=path, active_provider=provider.id, providers=[provider])


def provider_config_path(settings: Settings) -> Path:
    return settings.model_provider_config_path


def load_provider_registry(settings: Settings) -> ProviderRegistry:
    path = provider_config_path(settings)
    if not path.exists():
        return _legacy_deepseek_registry(settings, path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("provider config must be a JSON object")
    active_provider = _required_top_level_str(raw, "active_provider")
    providers_raw = raw.get("providers")
    if not isinstance(providers_raw, list):
        raise ValueError("provider config requires a providers list")
    providers: list[ModelProvider] = []
    for index, item in enumerate(providers_raw):
        if not isinstance(item, dict):
            raise ValueError(f"providers[{index}] must be a JSON object")
        # Every persisted provider (active included) loads shape-only: registry
        # loads run inside app lifespan, where a DNS-dependent failure (proxy
        # Fake-IP view, DoH outage, NXDOMAIN) must not kill desktop startup.
        # Full address validation happens at first client acquisition and per
        # outbound request in provider_clients.
        providers.append(
            migrate_deepseek_v4_provider(
                _provider_from_mapping(
                    item, _validation_context=_PERSISTED_SHAPE_ONLY_LOAD
                ),
                _validation_context=_PERSISTED_SHAPE_ONLY_LOAD,
            )
        )
    return ProviderRegistry(
        path=path,
        active_provider=active_provider,
        providers=providers,
    )


def _provider_config_dict(provider: ModelProvider) -> dict[str, object]:
    return {
        key: value
        for key, value in provider.public_dict().items()
        if key != "api_key_configured"
    }


def _validate_env_name(name: str) -> str:
    if not _ENV_NAME_RE.fullmatch(name):
        raise ValueError("api_key_env must be an uppercase environment variable name")
    return name


def _quote_env_value(value: str) -> str:
    if value and not any(ch.isspace() or ch in '#"\\' for ch in value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def write_project_env_value(env_path: Path, name: str, value: str) -> None:
    _validate_env_name(name)
    stripped = value.strip()
    if not stripped:
        raise ValueError("api key must not be empty")
    if "\n" in stripped or "\r" in stripped:
        raise ValueError("api key must not contain newlines")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    encoded = f"{name}={_quote_env_value(stripped)}"
    prefix = f"{name}="
    replaced = False
    updated: list[str] = []
    for line in lines:
        if line.startswith(prefix):
            updated.append(encoded)
            replaced = True
        else:
            updated.append(line)
    if not replaced:
        if updated and updated[-1].strip():
            updated.append("")
        updated.append(encoded)
    env_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    os.environ[name] = stripped


def delete_project_env_value(env_path: Path, name: str) -> None:
    _validate_env_name(name)
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    prefix = f"{name}="
    retained = [line for line in lines if not line.startswith(prefix)]
    if env_path.exists():
        rendered = "\n".join(retained)
        env_path.write_text(rendered + ("\n" if rendered else ""), encoding="utf-8")
    os.environ.pop(name, None)


def _write_registry(registry: ProviderRegistry) -> None:
    registry.path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "active_provider": registry.active_provider,
        "providers": [_provider_config_dict(provider) for provider in registry.providers],
    }
    encoded = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=registry.path.parent,
            prefix=registry.path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(encoded)
        os.replace(tmp_path, registry.path)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def set_active_provider(settings: Settings, provider_id: str) -> ProviderRegistry:
    registry = load_provider_registry(settings)
    registry.get(provider_id)
    updated = ProviderRegistry(
        path=registry.path,
        active_provider=provider_id,
        providers=registry.providers,
    )
    validate_provider_url(updated.active.base_url, kind=updated.active.kind)
    _write_registry(updated)
    return updated


def save_provider_registry(
    settings: Settings,
    *,
    active_provider: str,
    providers: Sequence[dict[str, Any]],
) -> ProviderRegistry:
    if not isinstance(active_provider, str) or not active_provider.strip():
        raise ValueError("active_provider must be a string")
    parsed: list[ModelProvider] = []
    for index, item in enumerate(providers):
        if not isinstance(item, dict):
            raise ValueError(f"providers[{index}] must be a JSON object")
        parsed.append(_provider_from_mapping(item))
    updated = ProviderRegistry(
        path=provider_config_path(settings),
        active_provider=active_provider,
        providers=parsed,
    )
    _write_registry(updated)
    return updated


def save_provider_api_key(
    settings: Settings,
    *,
    provider_id: str,
    api_key: str,
    env_path: Path,
) -> ProviderRegistry:
    registry = load_provider_registry(settings)
    provider = registry.get(provider_id)
    write_project_env_value(env_path, provider.api_key_env, api_key)
    return load_provider_registry(settings)


def delete_provider_api_key(
    settings: Settings,
    *,
    provider_id: str,
    env_path: Path,
) -> ProviderRegistry:
    registry = load_provider_registry(settings)
    provider = registry.get(provider_id)
    was_legacy_registry = not registry.path.exists()
    delete_project_env_value(env_path, provider.api_key_env)
    if was_legacy_registry:
        _write_registry(registry)
    return load_provider_registry(settings)
