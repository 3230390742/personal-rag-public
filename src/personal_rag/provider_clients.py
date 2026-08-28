"""Immutable provider snapshots and reusable provider client ownership."""

from __future__ import annotations

import ipaddress
import ssl
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol
from urllib.parse import urlparse
from urllib.request import getproxies, proxy_bypass

import httpcore
import httpx
from openai import DEFAULT_CONNECTION_LIMITS, DEFAULT_TIMEOUT, OpenAI

from personal_rag.cloud_llm import (
    AnthropicMessagesLLM,
    CloudAnswerer,
    MissingAPIKeyError,
    OpenAIChatCompatibleLLM,
    OpenAIResponsesLLM,
)
from personal_rag.config import Settings
from personal_rag.model_providers import (
    ModelProvider,
    ProviderKind,
    load_provider_registry,
    validate_provider_request_url,
    validate_provider_url,
)


class StreamingCapability(StrEnum):
    TOKEN = "token"
    BUFFERED = "buffered"


@dataclass(frozen=True, slots=True)
class ProviderSnapshot:
    config_generation: int
    id: str
    name: str
    kind: ProviderKind
    base_url: str
    api_key: str = field(repr=False, compare=False)
    default_model: str
    reasoning_model: str | None
    reasoning_effort: str | None
    supports_model_discovery: bool
    max_context_chars: int
    streaming_capability: StreamingCapability

    @classmethod
    def capture(
        cls,
        settings: Settings,
        *,
        config_generation: int,
        provider_id: str | None = None,
    ) -> ProviderSnapshot:
        if type(config_generation) is not int or config_generation < 1:
            raise ValueError("config_generation must be a positive integer")
        registry = load_provider_registry(settings)
        provider = registry.get(provider_id) if provider_id is not None else registry.active
        return cls.from_provider(
            provider,
            config_generation=config_generation,
            max_context_chars=settings.max_context_chars,
        )

    @classmethod
    def from_provider(
        cls,
        provider: ModelProvider,
        *,
        config_generation: int,
        max_context_chars: int,
    ) -> ProviderSnapshot:
        capability = (
            StreamingCapability.TOKEN
            if provider.kind
            in {ProviderKind.OPENAI_CHAT_COMPATIBLE, ProviderKind.LOCAL_OPENAI_COMPATIBLE}
            else StreamingCapability.BUFFERED
        )
        return cls(
            config_generation=config_generation,
            id=provider.id,
            name=provider.name,
            kind=provider.kind,
            base_url=provider.base_url,
            api_key=provider.api_key,
            default_model=provider.default_model,
            reasoning_model=provider.reasoning_model,
            reasoning_effort=(
                provider.reasoning_effort.value if provider.reasoning_effort is not None else None
            ),
            supports_model_discovery=provider.supports_model_discovery,
            max_context_chars=max_context_chars,
            streaming_capability=capability,
        )

    def model_for(self, deep: bool) -> str:
        if type(deep) is not bool:
            raise TypeError("deep must be a strict boolean")
        return (self.reasoning_model or self.default_model) if deep else self.default_model

    def public_meta(self, deep: bool) -> dict[str, str]:
        return {
            "provider": self.id,
            "provider_name": self.name,
            "model": self.model_for(deep),
            "streaming_capability": self.streaming_capability.value,
        }


class PoolClosedError(RuntimeError):
    pass


ClientFactory = Callable[[ProviderSnapshot], Any]


class TextCompleter(Protocol):
    def __call__(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> str:
        raise NotImplementedError


class ProviderCompletionUnsupported(RuntimeError):
    """The selected adapter has no public provider-neutral completion method."""


_PINNED_PROVIDER_ADDRESS_EXTENSION = "pkb_pinned_provider_address"


def _provider_request_guard(snapshot: ProviderSnapshot) -> Callable[[httpx.Request], None]:
    def validate_request(request: httpx.Request) -> None:
        original_hostname = request.url.host
        if not original_hostname:
            raise ValueError("provider request URL is invalid")
        original_host_header = request.headers.get("host")
        addresses = validate_provider_request_url(str(request.url), kind=snapshot.kind)
        pinned_address = next(
            (
                address
                for address in addresses
                if ipaddress.ip_address(address).version == 4
            ),
            addresses[0],
        )
        request.extensions[_PINNED_PROVIDER_ADDRESS_EXTENSION] = pinned_address
        if original_host_header is not None and request.headers.get("host") != original_host_header:
            raise ValueError("provider request Host header changed during validation")
        request.extensions["sni_hostname"] = original_hostname

    return validate_request


def _merge_proxy_headers(
    default_headers: Sequence[tuple[bytes, bytes]],
    override_headers: Sequence[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    overridden = {key.lower() for key, _value in override_headers}
    return [
        (key, value)
        for key, value in default_headers
        if key.lower() not in overridden
    ] + list(override_headers)


def _normalize_environment_proxy_url(proxy_url: str) -> str:
    normalized = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
    httpx.Proxy(normalized)
    return normalized


class _PinnedTunnelHTTPConnection(httpcore.ConnectionInterface):
    def __init__(
        self,
        *,
        proxy_origin: httpcore.Origin,
        remote_origin: httpcore.Origin,
        server_hostname: str,
        ssl_context: ssl.SSLContext | None = None,
        proxy_ssl_context: ssl.SSLContext | None = None,
        proxy_headers: Sequence[tuple[bytes, bytes]] = (),
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        network_backend: httpcore.NetworkBackend,
        socket_options: Any = None,
    ) -> None:
        self._connection: httpcore.ConnectionInterface = httpcore.HTTPConnection(
            origin=proxy_origin,
            keepalive_expiry=keepalive_expiry,
            network_backend=network_backend,
            socket_options=socket_options,
            ssl_context=proxy_ssl_context,
        )
        self._proxy_origin = proxy_origin
        self._remote_origin = remote_origin
        self._server_hostname = server_hostname
        self._ssl_context = ssl_context
        self._proxy_headers = list(proxy_headers)
        self._keepalive_expiry = keepalive_expiry
        self._http1 = http1
        self._http2 = http2
        self._connect_lock = threading.Lock()
        self._connected = False

    @staticmethod
    def _authority(origin: httpcore.Origin) -> bytes:
        host = origin.host
        if b":" in host:
            host = b"[" + host + b"]"
        return b"%b:%d" % (host, origin.port)

    def handle_request(self, request: httpcore.Request) -> httpcore.Response:
        request_server_hostname = request.extensions.get("sni_hostname")
        if request_server_hostname != self._server_hostname:
            raise ValueError("provider proxy TLS hostname changed after validation")
        timeouts = request.extensions.get("timeout", {})
        timeout = timeouts.get("connect")

        with self._connect_lock:
            if not self._connected:
                target = self._authority(self._remote_origin)
                connect_extensions = dict(request.extensions)
                connect_extensions.pop("sni_hostname", None)
                connect_request = httpcore.Request(
                    method=b"CONNECT",
                    url=httpcore.URL(
                        scheme=self._proxy_origin.scheme,
                        host=self._proxy_origin.host,
                        port=self._proxy_origin.port,
                        target=target,
                    ),
                    headers=_merge_proxy_headers(
                        [(b"Host", target), (b"Accept", b"*/*")],
                        self._proxy_headers,
                    ),
                    extensions=connect_extensions,
                )
                try:
                    connect_response = self._connection.handle_request(connect_request)
                    if not 200 <= connect_response.status <= 299:
                        reason = connect_response.extensions.get("reason_phrase", b"")
                        reason_text = reason.decode("ascii", errors="ignore")
                        raise httpcore.ProxyError(
                            f"{connect_response.status} {reason_text}"
                        )
                    stream = connect_response.extensions["network_stream"]
                    ssl_context = self._ssl_context or httpcore.default_ssl_context()
                    ssl_context.set_alpn_protocols(
                        ["http/1.1", "h2"] if self._http2 else ["http/1.1"]
                    )
                    stream = stream.start_tls(
                        ssl_context=ssl_context,
                        server_hostname=self._server_hostname,
                        timeout=timeout,
                    )
                    ssl_object = stream.get_extra_info("ssl_object")
                    http2_negotiated = (
                        ssl_object is not None
                        and ssl_object.selected_alpn_protocol() == "h2"
                    )
                    connection_type = (
                        httpcore.HTTP2Connection
                        if http2_negotiated or (self._http2 and not self._http1)
                        else httpcore.HTTP11Connection
                    )
                    self._connection = connection_type(
                        origin=self._remote_origin,
                        stream=stream,
                        keepalive_expiry=self._keepalive_expiry,
                    )
                    self._connected = True
                except BaseException:
                    self._connection.close()
                    raise
        return self._connection.handle_request(request)

    def can_handle_request(self, origin: httpcore.Origin) -> bool:
        return origin == self._remote_origin

    def close(self) -> None:
        self._connection.close()

    def info(self) -> str:
        return self._connection.info()

    def is_available(self) -> bool:
        return self._connection.is_available()

    def has_expired(self) -> bool:
        return self._connection.has_expired()

    def is_idle(self) -> bool:
        return self._connection.is_idle()

    def is_closed(self) -> bool:
        return self._connection.is_closed()


class _PinnedHTTPProxy(httpcore.HTTPProxy):
    def __init__(
        self,
        proxy_url: httpcore.URL | bytes | str,
        *,
        server_hostname: str,
        proxy_auth: tuple[bytes | str, bytes | str] | None = None,
        proxy_headers: Sequence[tuple[bytes | str, bytes | str]] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        proxy_ssl_context: ssl.SSLContext | None = None,
        max_connections: int | None = 10,
        max_keepalive_connections: int | None = None,
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        retries: int = 0,
        local_address: str | None = None,
        uds: str | None = None,
        network_backend: httpcore.NetworkBackend | None = None,
        socket_options: Any = None,
    ) -> None:
        if not isinstance(server_hostname, str) or not server_hostname:
            raise ValueError("provider proxy TLS hostname is invalid")
        backend = network_backend if network_backend is not None else httpcore.SyncBackend()
        super().__init__(
            proxy_url=proxy_url,
            proxy_auth=proxy_auth,
            proxy_headers=proxy_headers,
            ssl_context=ssl_context,
            proxy_ssl_context=proxy_ssl_context,
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=keepalive_expiry,
            http1=http1,
            http2=http2,
            retries=retries,
            local_address=local_address,
            uds=uds,
            network_backend=backend,
            socket_options=socket_options,
        )
        self._pinned_server_hostname = server_hostname
        self._pinned_proxy_origin = self._proxy_url.origin
        self._pinned_proxy_headers = tuple(self._proxy_headers)
        self._pinned_ssl_context = ssl_context
        self._pinned_proxy_ssl_context = proxy_ssl_context
        self._pinned_network_backend = backend
        self._pinned_socket_options = socket_options

    def create_connection(
        self,
        origin: httpcore.Origin,
    ) -> httpcore.ConnectionInterface:
        if origin.scheme == b"http":
            return super().create_connection(origin)
        return _PinnedTunnelHTTPConnection(
            proxy_origin=self._pinned_proxy_origin,
            proxy_headers=self._pinned_proxy_headers,
            remote_origin=origin,
            server_hostname=self._pinned_server_hostname,
            ssl_context=self._pinned_ssl_context,
            proxy_ssl_context=self._pinned_proxy_ssl_context,
            keepalive_expiry=self._keepalive_expiry,
            http1=self._http1,
            http2=self._http2,
            network_backend=self._pinned_network_backend,
            socket_options=self._pinned_socket_options,
        )


class _PinnedProxyTransport(httpx.HTTPTransport):
    def __init__(
        self,
        proxy_url: str,
        *,
        server_hostname: str,
        limits: httpx.Limits | None = None,
    ) -> None:
        proxy = httpx.Proxy(proxy_url)
        if proxy.url.scheme not in {"http", "https"}:
            raise ValueError("pinned HTTP proxy transport requires HTTP or HTTPS")
        effective_limits = limits or httpx.Limits(
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=5.0,
        )
        ssl_context = httpx.create_ssl_context(verify=True, trust_env=True)
        self._pool = _PinnedHTTPProxy(
            proxy_url=httpcore.URL(
                scheme=proxy.url.raw_scheme,
                host=proxy.url.raw_host,
                port=proxy.url.port,
                target=proxy.url.raw_path,
            ),
            server_hostname=server_hostname,
            proxy_auth=proxy.raw_auth,
            proxy_headers=proxy.headers.raw,
            ssl_context=ssl_context,
            proxy_ssl_context=proxy.ssl_context,
            max_connections=effective_limits.max_connections,
            max_keepalive_connections=effective_limits.max_keepalive_connections,
            keepalive_expiry=effective_limits.keepalive_expiry,
        )


class _ProviderRoutingTransport(httpx.BaseTransport):
    def __init__(
        self,
        snapshot: ProviderSnapshot,
        *,
        limits: httpx.Limits | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._snapshot = snapshot
        self._limits = limits
        self._transport_lock = threading.Lock()
        self._closed = False
        self._owned_transports: list[httpx.BaseTransport] = []
        self._fixed_direct = transport
        self._transports: dict[tuple[str, str, str], httpx.BaseTransport] = {}
        self._proxy_urls: dict[str, str] = {}
        if self._fixed_direct is not None:
            self._owned_transports.append(self._fixed_direct)
            return
        if snapshot.kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE:
            return

        proxies = {key.lower(): value for key, value in getproxies().items() if value}
        for scheme in ("http", "https"):
            proxy = proxies.get(scheme) or proxies.get("all")
            if proxy:
                self._proxy_urls[scheme] = _normalize_environment_proxy_url(proxy)

    @staticmethod
    def _new_transport(
        *,
        limits: httpx.Limits | None = None,
    ) -> httpx.BaseTransport:
        kwargs: dict[str, object] = {}
        if limits is not None:
            kwargs["limits"] = limits
        return httpx.HTTPTransport(**kwargs)

    def _get_or_create_transport(
        self,
        key: tuple[str, str, str],
        factory: Callable[[], httpx.BaseTransport],
    ) -> httpx.BaseTransport:
        with self._transport_lock:
            if self._closed:
                raise RuntimeError("provider routing transport is closed")
            existing = self._transports.get(key)
            if existing is not None:
                return existing
            transport = factory()
            self._transports[key] = transport
            self._owned_transports.append(transport)
            return transport

    def _transport_for_url(
        self,
        url: httpx.URL,
        server_hostname: str,
    ) -> httpx.BaseTransport:
        if self._fixed_direct is not None:
            return self._fixed_direct
        if not url.host:
            raise ValueError("provider request URL is invalid")
        if self._snapshot.kind is ProviderKind.LOCAL_OPENAI_COMPATIBLE:
            return self._get_or_create_transport(
                ("direct", "", server_hostname),
                lambda: self._new_transport(limits=self._limits),
            )
        try:
            bypass = proxy_bypass(url.netloc.decode("ascii"))
        except OSError as exc:
            raise ValueError("provider proxy routing could not be determined") from exc
        proxy_url = None if bypass else self._proxy_urls.get(url.scheme)
        if proxy_url is None:
            return self._get_or_create_transport(
                ("direct", "", server_hostname),
                lambda: self._new_transport(limits=self._limits),
            )
        proxy_scheme = httpx.URL(proxy_url).scheme
        return self._get_or_create_transport(
            ("proxy", proxy_url, server_hostname),
            lambda: (
                _PinnedProxyTransport(
                    proxy_url,
                    server_hostname=server_hostname,
                    limits=self._limits,
                )
                if proxy_scheme in {"http", "https"}
                else httpx.HTTPTransport(proxy=proxy_url, limits=self._limits)
                if self._limits is not None
                else httpx.HTTPTransport(proxy=proxy_url)
            ),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self._transport_lock:
            if self._closed:
                raise RuntimeError("provider routing transport is closed")
        server_hostname = request.extensions.get("sni_hostname")
        if not isinstance(server_hostname, str) or server_hostname != request.url.host:
            raise ValueError("provider request TLS hostname changed after validation")
        transport = self._transport_for_url(request.url, server_hostname)
        pinned_address = request.extensions.get(_PINNED_PROVIDER_ADDRESS_EXTENSION)
        if not isinstance(pinned_address, str):
            raise ValueError("provider request has no validated address")
        try:
            normalized_address = str(ipaddress.ip_address(pinned_address))
        except ValueError as exc:
            raise ValueError("provider request has an invalid validated address") from exc

        original_url = request.url
        request.url = original_url.copy_with(host=normalized_address)
        try:
            return transport.handle_request(request)
        finally:
            request.url = original_url

    def close(self) -> None:
        with self._transport_lock:
            self._closed = True
            transports = list(self._owned_transports)
        seen: set[int] = set()
        pending: list[httpx.BaseTransport] = []
        for transport in transports:
            identity = id(transport)
            if identity not in seen:
                seen.add(identity)
                pending.append(transport)
        first_error: BaseException | None = None
        for _attempt in range(2):
            failed: list[httpx.BaseTransport] = []
            for transport in pending:
                try:
                    transport.close()
                except BaseException as exc:
                    failed.append(transport)
                    if first_error is None:
                        first_error = exc
            pending = failed
            if not pending:
                break
        with self._transport_lock:
            self._owned_transports.clear()
            self._transports.clear()
        if pending and first_error is not None:
            raise first_error


def _build_guarded_http_client(
    snapshot: ProviderSnapshot,
    **kwargs: Any,
) -> httpx.Client:
    explicit_transport = kwargs.pop("transport", None)
    limits = kwargs.get("limits")
    routing_transport = _ProviderRoutingTransport(
        snapshot,
        limits=limits if isinstance(limits, httpx.Limits) else None,
        transport=explicit_transport,
    )
    try:
        return httpx.Client(
            event_hooks={"request": [_provider_request_guard(snapshot)]},
            follow_redirects=False,
            transport=routing_transport,
            trust_env=False,
            **kwargs,
        )
    except BaseException:
        routing_transport.close()
        raise


def _build_sdk_client(snapshot: ProviderSnapshot) -> Any:
    if not snapshot.api_key.strip():
        raise MissingAPIKeyError("cloud provider API key is required")
    if snapshot.kind in {
        ProviderKind.OPENAI_RESPONSES,
        ProviderKind.OPENAI_CHAT_COMPATIBLE,
        ProviderKind.LOCAL_OPENAI_COMPATIBLE,
    }:
        http_client = _build_guarded_http_client(
            snapshot,
            limits=DEFAULT_CONNECTION_LIMITS,
            timeout=DEFAULT_TIMEOUT,
        )
        try:
            return OpenAI(
                api_key=snapshot.api_key,
                base_url=snapshot.base_url,
                http_client=http_client,
            )
        except BaseException:
            http_client.close()
            raise
    if snapshot.kind is ProviderKind.ANTHROPIC_MESSAGES:
        return _build_guarded_http_client(
            snapshot,
            base_url=snapshot.base_url,
            headers={
                "x-api-key": snapshot.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            timeout=60.0,
        )
    raise ValueError(f"unsupported cloud provider kind: {snapshot.kind.value}")


@dataclass(slots=True)
class _ClientEntry:
    key: tuple[int, str, ProviderKind]
    client: Any = field(repr=False, compare=False)
    ref_count: int = 0
    retired: bool = False


class ClientLease:
    def __init__(
        self,
        pool: CloudClientPool,
        entry: _ClientEntry,
        snapshot: ProviderSnapshot,
    ) -> None:
        self._pool = pool
        self._entry = entry
        self._snapshot = snapshot
        self._released = False

    @property
    def snapshot(self) -> ProviderSnapshot:
        return self._snapshot

    @property
    def client(self) -> Any:
        if self._released:
            raise PoolClosedError("provider client lease is closed")
        return self._entry.client

    def close(self) -> None:
        if self._released:
            return
        self._released = True
        self._pool._release(self._entry)

    def __enter__(self) -> ClientLease:
        if self._released:
            raise PoolClosedError("provider client lease is closed")
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()


class CloudClientPool:
    def __init__(
        self,
        settings: Settings,
        *,
        client_factory: ClientFactory = _build_sdk_client,
    ) -> None:
        self._lock = threading.RLock()
        self._client_factory = client_factory
        self._config_generation = 1
        self._entries: dict[tuple[int, str, ProviderKind], _ClientEntry] = {}
        self._active_provider, self._snapshots = self._capture(settings, 1)
        self._closed = False

    @property
    def config_generation(self) -> int:
        with self._lock:
            return self._config_generation

    @staticmethod
    def _capture(
        settings: Settings,
        generation: int,
    ) -> tuple[str, dict[str, ProviderSnapshot]]:
        registry = load_provider_registry(settings)
        snapshots = {
            provider.id: ProviderSnapshot.from_provider(
                provider,
                config_generation=generation,
                max_context_chars=settings.max_context_chars,
            )
            for provider in registry.providers
        }
        return registry.active_provider, snapshots

    def acquire(self, provider_id: str | None = None) -> ClientLease:
        with self._lock:
            if self._closed:
                raise PoolClosedError("provider client pool is closed")
            selected_id = provider_id or self._active_provider
            if selected_id is None or selected_id not in self._snapshots:
                raise KeyError(selected_id)
            snapshot = self._snapshots[selected_id]
            key = (snapshot.config_generation, snapshot.id, snapshot.kind)
            entry = self._entries.get(key)
            if entry is None:
                # First use of a provider in this generation: run the full
                # network/DNS validation that registry loading defers. A failure
                # here degrades this provider (surfaced to the caller) instead
                # of having killed the app at startup.
                validate_provider_url(snapshot.base_url, kind=snapshot.kind)
                entry = _ClientEntry(key=key, client=self._client_factory(snapshot))
                self._entries[key] = entry
            entry.ref_count += 1
            return ClientLease(self, entry, snapshot)

    def commit(self, settings: Settings) -> int:
        clients: list[Any] = []
        with self._lock:
            if self._closed:
                raise PoolClosedError("provider client pool is closed")
            # Capture under the same lock that publishes the generation. A failed
            # capture changes no field, and concurrent commits receive unique,
            # monotonically increasing generation numbers.
            next_generation = self._config_generation + 1
            active_provider, snapshots = self._capture(settings, next_generation)
            retired_generation = self._config_generation
            self._config_generation = next_generation
            self._active_provider = active_provider
            self._snapshots = snapshots
            for key, entry in tuple(self._entries.items()):
                if key[0] != retired_generation:
                    continue
                entry.retired = True
                if entry.ref_count == 0:
                    self._entries.pop(key, None)
                    clients.append(entry.client)
        self._close_all(clients)
        return next_generation

    def _release(self, entry: _ClientEntry) -> None:
        client: Any | None = None
        with self._lock:
            if entry.ref_count <= 0:
                return
            entry.ref_count -= 1
            if entry.retired and entry.ref_count == 0:
                self._entries.pop(entry.key, None)
                client = entry.client
        if client is not None:
            self._close_all([client])

    @staticmethod
    def _close_all(clients: list[Any]) -> None:
        for client in clients:
            close = getattr(client, "close", None)
            if not callable(close):
                continue
            try:
                close()
            except Exception:
                continue

    def close(self) -> None:
        clients: list[Any] = []
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._config_generation += 1
            self._active_provider = None
            self._snapshots = {}
            for key, entry in tuple(self._entries.items()):
                entry.retired = True
                if entry.ref_count == 0:
                    self._entries.pop(key, None)
                    clients.append(entry.client)
        self._close_all(clients)


def _require_matching_lease(snapshot: ProviderSnapshot, lease: ClientLease) -> Any:
    if lease.snapshot is not snapshot:
        raise ValueError("snapshot must belong to lease")
    return lease.client


def _uses_official_deepseek_v4(snapshot: ProviderSnapshot, model: str) -> bool:
    return (
        snapshot.id == "deepseek"
        and snapshot.kind is ProviderKind.OPENAI_CHAT_COMPATIBLE
        and urlparse(snapshot.base_url).hostname == "api.deepseek.com"
        and model.startswith("deepseek-v4-")
    )


def create_cloud_answerer(
    snapshot: ProviderSnapshot,
    lease: ClientLease,
    *,
    deep: bool = False,
) -> CloudAnswerer:
    client = _require_matching_lease(snapshot, lease)
    model = snapshot.model_for(deep)
    if snapshot.kind in {
        ProviderKind.OPENAI_CHAT_COMPATIBLE,
        ProviderKind.LOCAL_OPENAI_COMPATIBLE,
    }:
        uses_official_deepseek_v4 = _uses_official_deepseek_v4(snapshot, model)
        return OpenAIChatCompatibleLLM(
            snapshot.api_key,
            base_url=snapshot.base_url,
            model=model,
            thinking_enabled=deep if uses_official_deepseek_v4 else None,
            reasoning_effort=(
                "max" if snapshot.reasoning_effort == "max" else "high"
            )
            if uses_official_deepseek_v4 and deep
            else None,
            max_context_chars=snapshot.max_context_chars,
            client=client,
        )
    if snapshot.kind is ProviderKind.OPENAI_RESPONSES:
        return OpenAIResponsesLLM(
            snapshot.api_key,
            base_url=snapshot.base_url,
            model=model,
            reasoning_effort=snapshot.reasoning_effort if deep else None,
            max_context_chars=snapshot.max_context_chars,
            client=client,
        )
    if snapshot.kind is ProviderKind.ANTHROPIC_MESSAGES:
        return AnthropicMessagesLLM(
            snapshot.api_key,
            base_url=snapshot.base_url,
            model=model,
            max_context_chars=snapshot.max_context_chars,
            client=client,
        )
    raise ValueError(f"unsupported cloud provider kind: {snapshot.kind.value}")


def create_cloud_text_completer(
    snapshot: ProviderSnapshot,
    lease: ClientLease,
) -> TextCompleter:
    answerer = create_cloud_answerer(snapshot, lease, deep=False)
    complete_messages = getattr(answerer, "complete_messages", None)
    if not callable(complete_messages):
        raise ProviderCompletionUnsupported(
            "active cloud provider does not support text completion"
        )

    def complete_text(
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> str:
        _require_matching_lease(snapshot, lease)
        return str(
            complete_messages(
                messages,
                max_tokens=max_tokens,
                temperature=temperature,
            )
        ).strip()

    return complete_text
