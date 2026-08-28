from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from types import MappingProxyType

from .profile_manifest import canonical_json_bytes

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIX = re.compile(r"^[0-9a-f]{8,64}$")
_IMPORT_STATUSES = frozenset(
    {
        "planned",
        "dry_run",
        "applied",
        "completed",
        "partial",
        "failed",
        "already_imported",
        "no_change",
    }
)

class ActivityProvider(StrEnum):
    CODEX = "codex"
    CHATGPT = "chatgpt"


class ActivityErrorCode(StrEnum):
    NONE = "none"
    INVALID_INPUT = "invalid_input"
    INVALID_PATH = "invalid_path"
    MANIFEST_FAILURE = "manifest_failure"
    IMPORT_FAILURE = "import_failure"
    CODEX_APP_SERVER_UNAVAILABLE = "codex_app_server_unavailable"
    PROVIDER_PROTOCOL_ERROR = "provider_protocol_error"
    PROVIDER_TIMEOUT = "provider_timeout"
    ARCHIVE_FAILURE = "archive_failure"
    LOCAL_MODEL_UNAVAILABLE = "local_model_unavailable"


def _invalid_payload() -> ValueError:
    return ValueError("activity_payload_invalid")


def _freeze_json(value: object) -> object:
    if isinstance(value, Mapping):
        frozen: dict[str, object] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise _invalid_payload()
            frozen[key] = _freeze_json(item)
        return MappingProxyType(frozen)
    if isinstance(value, (tuple, list)):
        return tuple(_freeze_json(item) for item in value)
    if value is None or type(value) in {str, int, bool}:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise _invalid_payload()


def _safe_relative_path(value: object) -> str:
    if type(value) is not str or not value or len(value) > 4096:
        raise ValueError("activity_relative_path_invalid")
    if "\\" in value or ":" in value or any(ord(character) < 32 for character in value):
        raise ValueError("activity_relative_path_invalid")
    raw_parts = value.split("/")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError("activity_relative_path_invalid")
    return path.as_posix()


def _frozen_paths(values: Sequence[str]) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)):
        raise ValueError("activity_relative_path_invalid")
    return tuple(_safe_relative_path(value) for value in values)


def _validate_count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("activity_count_invalid")
    return value


def _optional_string(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ValueError("activity_message_invalid")
    return value


@dataclass(frozen=True, slots=True)
class ConversationMessage:
    message_id: str
    role: str
    text: str
    timestamp: str | None = None
    model: str | None = None
    parent_id: str | None = None
    branch_id: str | None = None
    content_kind: str = "text"
    attachment_refs: tuple[str, ...] = ()
    visible: bool = True

    def __post_init__(self) -> None:
        if (
            type(self.message_id) is not str
            or not self.message_id
            or type(self.role) is not str
            or not self.role
            or type(self.text) is not str
            or type(self.content_kind) is not str
            or not self.content_kind
            or type(self.visible) is not bool
            or (not self.visible and self.text)
        ):
            raise ValueError("activity_message_invalid")
        for name in ("timestamp", "model", "parent_id", "branch_id"):
            object.__setattr__(self, name, _optional_string(getattr(self, name)))
        object.__setattr__(self, "attachment_refs", _frozen_paths(self.attachment_refs))


@dataclass(frozen=True, slots=True)
class ConversationSnapshot:
    provider: ActivityProvider
    source_conversation_id: str = ""
    title: str = ""
    created_at: str | None = None
    updated_at: str | None = None
    messages: tuple[ConversationMessage, ...] = ()
    raw_payload: Mapping[str, object] = field(default_factory=dict)
    supplemental_identity_fields: InitVar[object | None] = None
    content_sha256: str = field(init=False)

    def __post_init__(self, supplemental_identity_fields: object | None) -> None:
        try:
            provider = ActivityProvider(self.provider)
        except (TypeError, ValueError) as error:
            raise ValueError("activity_provider_invalid") from error
        if (
            type(self.source_conversation_id) is not str
            or type(self.title) is not str
            or any(
                value is not None and type(value) is not str
                for value in (self.created_at, self.updated_at)
            )
        ):
            raise ValueError("activity_snapshot_invalid")
        if isinstance(self.messages, (str, bytes)) or not all(
            isinstance(message, ConversationMessage) for message in self.messages
        ):
            raise ValueError("activity_snapshot_invalid")
        if not isinstance(self.raw_payload, Mapping):
            raise _invalid_payload()
        frozen = _freeze_json(self.raw_payload)
        if not isinstance(frozen, Mapping):
            raise _invalid_payload()
        identity: Mapping[str, object] = frozen
        if supplemental_identity_fields is not None:
            if not isinstance(supplemental_identity_fields, Mapping):
                raise _invalid_payload()
            supplemental = _freeze_json(supplemental_identity_fields)
            if not isinstance(supplemental, Mapping) or any(
                key in frozen for key in supplemental
            ):
                raise _invalid_payload()
            identity = dict(frozen)
            identity.update(supplemental)
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "messages", tuple(self.messages))
        object.__setattr__(self, "raw_payload", frozen)
        object.__setattr__(
            self,
            "content_sha256",
            hashlib.sha256(canonical_json_bytes(identity)).hexdigest(),
        )

    @classmethod
    def from_payload(
        cls,
        *,
        provider: ActivityProvider,
        payload: object,
        supplemental_identity_fields: object | None = None,
        source_conversation_id: str = "",
        title: str = "",
        created_at: str | None = None,
        updated_at: str | None = None,
        messages: Sequence[ConversationMessage] = (),
    ) -> ConversationSnapshot:
        if not isinstance(payload, Mapping):
            raise _invalid_payload()
        return cls(
            provider=provider,
            source_conversation_id=source_conversation_id,
            title=title,
            created_at=created_at,
            updated_at=updated_at,
            messages=tuple(messages),
            raw_payload=payload,
            supplemental_identity_fields=supplemental_identity_fields,
        )


@dataclass(frozen=True, slots=True)
class ImportPlan:
    provider: ActivityProvider
    source_sha256: str
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    rejected: int = 0
    relative_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            provider = ActivityProvider(self.provider)
        except (TypeError, ValueError) as error:
            raise ValueError("activity_provider_invalid") from error
        if type(self.source_sha256) is not str or not _SHA256.fullmatch(self.source_sha256):
            raise ValueError("activity_sha256_invalid")
        object.__setattr__(self, "provider", provider)
        for name in ("created", "updated", "unchanged", "rejected"):
            object.__setattr__(self, name, _validate_count(getattr(self, name)))
        object.__setattr__(self, "relative_paths", _frozen_paths(self.relative_paths))


@dataclass(frozen=True, slots=True)
class ImportResult:
    provider: ActivityProvider
    source_sha256_prefix: str = ""
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    rejected: int = 0
    status: str = "completed"
    error_code: ActivityErrorCode = ActivityErrorCode.NONE
    relative_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            provider = ActivityProvider(self.provider)
            error_code = ActivityErrorCode(self.error_code)
        except (TypeError, ValueError) as error:
            raise ValueError("activity_result_invalid") from error
        if (
            type(self.source_sha256_prefix) is not str
            or (
                self.source_sha256_prefix
                and not _SHA256_PREFIX.fullmatch(self.source_sha256_prefix)
            )
            or type(self.status) is not str
            or self.status not in _IMPORT_STATUSES
        ):
            raise ValueError("activity_result_invalid")
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "error_code", error_code)
        for name in ("created", "updated", "unchanged", "rejected"):
            object.__setattr__(self, name, _validate_count(getattr(self, name)))
        object.__setattr__(self, "relative_paths", _frozen_paths(self.relative_paths))
