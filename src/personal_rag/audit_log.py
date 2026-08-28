"""Append-only, content-free operation audit writer."""

from __future__ import annotations

import errno
import json
import os
import re
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from personal_rag.profile_locks import terminal_audit_lock
from personal_rag.profile_types import ProfileName
from personal_rag.strict_json import strict_json_loads

_THREAD_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}
_WINDOWS_LOCK_CONTENTION = {33, 36}
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_EVENT_FIELDS = {
    "operation_id",
    "profile",
    "action",
    "timestamp",
    "pipeline_digest",
    "model_digest",
    "input_files",
    "processed_files",
    "sessions",
    "kept",
    "quarantined",
    "dropped",
    "redactions",
    "input_tree_digest",
    "error_code",
    "version",
}


class OperationAction(StrEnum):
    STARTED = "started"
    PROCESSING_FAILED = "processing_failed"
    PUBLICATION_FAILED = "publication_failed"
    PUBLICATION_SUCCEEDED = "publication_succeeded"


class OperationErrorCode(StrEnum):
    NONE = ""
    PROCESSING_FAILED = "processing_failed"
    PUBLICATION_FAILED = "publication_failed"


@dataclass(frozen=True, slots=True)
class OperationAuditEvent:
    operation_id: str
    profile: ProfileName
    action: OperationAction
    timestamp: str
    pipeline_digest: str
    model_digest: str
    input_files: int = 0
    processed_files: int = 0
    sessions: int = 0
    kept: int = 0
    quarantined: int = 0
    dropped: int = 0
    redactions: int = 0
    input_tree_digest: str = "0" * 64
    error_code: OperationErrorCode = OperationErrorCode.NONE
    version: int = 1

    def __post_init__(self) -> None:
        if type(self.operation_id) is not str or not _HEX32.fullmatch(self.operation_id):
            raise ValueError("operation_id must be 32 lowercase hexadecimal characters")
        if type(self.profile) is not ProfileName:
            raise ValueError("profile must be a closed ProfileName enum")
        if type(self.action) is not OperationAction:
            raise ValueError("action must be a closed OperationAction enum")
        if type(self.error_code) is not OperationErrorCode:
            raise ValueError("error_code must be a closed OperationErrorCode enum")
        if type(self.version) is not int or self.version != 1:
            raise ValueError("operation audit version must be the exact integer 1")
        if type(self.timestamp) is not str:
            raise ValueError("timestamp must be a timezone-aware ISO 8601 string")
        try:
            parsed_timestamp = datetime.fromisoformat(self.timestamp)
        except ValueError as error:
            raise ValueError("timestamp must be a timezone-aware ISO 8601 string") from error
        if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
            raise ValueError("timestamp must be a timezone-aware ISO 8601 string")
        aggregates = (
            self.input_files,
            self.processed_files,
            self.sessions,
            self.kept,
            self.quarantined,
            self.dropped,
            self.redactions,
        )
        if any(type(value) is not int for value in aggregates):
            raise ValueError("operation audit aggregates must be exact integers")
        if any(value < 0 for value in aggregates):
            raise ValueError("operation audit aggregates must be non-negative")
        for value in (self.pipeline_digest, self.model_digest, self.input_tree_digest):
            if type(value) is not str or not _HEX64.fullmatch(value):
                raise ValueError("operation audit digests must be lowercase SHA-256")

    def model_dump(self) -> dict[str, object]:
        data = asdict(self)
        data["profile"] = self.profile.value
        data["action"] = self.action.value
        data["error_code"] = self.error_code.value
        return data

    @classmethod
    def from_mapping(cls, raw: object) -> OperationAuditEvent:
        """Restore one event from its exact persisted object schema."""

        if type(raw) is not dict or set(raw) != _EVENT_FIELDS:
            raise ValueError("invalid operation audit schema")
        data = dict(raw)
        for field_name, enum_type in (
            ("profile", ProfileName),
            ("action", OperationAction),
            ("error_code", OperationErrorCode),
        ):
            value = data[field_name]
            if type(value) is not str:
                raise ValueError("invalid operation audit schema")
            data[field_name] = enum_type(value)
        return cls(**data)


@contextmanager
def _kernel_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    key = str(path.resolve())
    with _THREAD_GUARD:
        thread_lock = _THREAD_LOCKS.setdefault(key, threading.Lock())
    with thread_lock, path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as error:
                    winerror = getattr(error, "winerror", None)
                    contention = (
                        winerror in _WINDOWS_LOCK_CONTENTION
                        if winerror is not None
                        else error.errno in {errno.EACCES, errno.EAGAIN}
                    )
                    if not contention:
                        raise
                    time.sleep(0.01)
            try:
                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def append_operation_event(path: str | Path, event: OperationAuditEvent) -> None:
    append_audit_record(path, event.model_dump())


def append_audit_record(
    path: str | Path, record: Mapping[str, object]
) -> None:
    """Append one JSON object under the audit file's terminal kernel lock."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    with terminal_audit_lock(destination.parent / "audit.lock"):
        with destination.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())


def read_operation_events(path: str | Path) -> list[OperationAuditEvent]:
    result: list[OperationAuditEvent] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        result.append(OperationAuditEvent.from_mapping(strict_json_loads(line)))
    return result
