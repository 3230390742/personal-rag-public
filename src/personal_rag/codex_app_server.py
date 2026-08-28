"""Closed, read-only client for stable Codex App Server history APIs."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

from .ai_activity_models import (
    ActivityErrorCode,
    ActivityProvider,
    ConversationMessage,
    ConversationSnapshot,
)

STABLE_SOURCE_KINDS = (
    "cli",
    "vscode",
    "exec",
    "appServer",
    "subAgent",
    "subAgentReview",
    "subAgentCompact",
    "subAgentThreadSpawn",
    "subAgentOther",
    "unknown",
)
STABLE_USER_INPUT_KINDS = (
    "text",
    "image",
    "localImage",
    "audio",
    "localAudio",
    "skill",
    "mention",
)

_DEFAULT_COMMAND = ("codex.cmd", "app-server")
_IS_WINDOWS = os.name == "nt"
_TURN_STATUSES = {"completed", "interrupted", "failed", "inProgress"}
_USER_INPUT_REQUIRED_FIELDS = {
    "text": ("text",),
    "image": ("url",),
    "localImage": ("path",),
    "audio": ("url",),
    "localAudio": ("path",),
    "skill": ("name", "path"),
    "mention": ("name", "path"),
}
_USER_INPUT_PATH_KINDS = {"localImage", "localAudio", "skill", "mention"}
_CLIENT_INFO = {
    "name": "personal_rag",
    "title": "Personal RAG",
    "version": "0.1.3",
}


class CodexAppServerError(RuntimeError):
    """Fixed-code error that does not disclose provider or local details."""

    def __init__(self, code: ActivityErrorCode) -> None:
        self.code = ActivityErrorCode(code)
        super().__init__(self.code.value)


def _raise(code: ActivityErrorCode) -> None:
    raise CodexAppServerError(code)


def _resolved_file(value: str | None) -> Path | None:
    if not value:
        return None
    try:
        path = Path(value)
        if (
            not path.is_absolute()
            or not path.is_file()
            or not os.access(path, os.X_OK)
        ):
            return None
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None


def resolve_codex_command() -> tuple[str, str]:
    """Resolve a runnable Codex command without accepting a WindowsApps alias."""

    if _IS_WINDOWS:
        for name, required_suffix in (("codex.cmd", ".cmd"), ("codex", None)):
            path = _resolved_file(shutil.which(name))
            if path is None:
                continue
            lowered_parts = {part.lower() for part in path.parts}
            if "windowsapps" in lowered_parts or (
                required_suffix is not None and path.suffix.lower() != required_suffix
            ):
                continue
            return (str(path), "app-server")
        _raise(ActivityErrorCode.CODEX_APP_SERVER_UNAVAILABLE)

    path = _resolved_file(shutil.which("codex"))
    if path is None:
        _raise(ActivityErrorCode.CODEX_APP_SERVER_UNAVAILABLE)
    return (str(path), "app-server")


def _protocol_error() -> CodexAppServerError:
    return CodexAppServerError(ActivityErrorCode.PROVIDER_PROTOCOL_ERROR)


def _timestamp(value: object) -> str | None:
    if type(value) not in {int, float} or not math.isfinite(float(value)):
        return None
    try:
        return (
            datetime.fromtimestamp(float(value), tz=UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
    except (OverflowError, OSError, ValueError):
        return None


def _optional_string(value: object) -> str | None:
    return value if type(value) is str else None


def _safe_attachment_ref(value: str) -> str | None:
    if (
        not value
        or len(value) > 4096
        or value.startswith("/")
        or "\\" in value
        or ":" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        return None
    return value


class CodexAppServerClient:
    """Synchronous history reader over newline-delimited App Server JSON."""

    def __init__(
        self,
        command: Sequence[str] = _DEFAULT_COMMAND,
        timeout_seconds: float = 30,
    ) -> None:
        if (
            isinstance(command, (str, bytes))
            or not command
            or not all(type(part) is str and part for part in command)
        ):
            raise ValueError("codex_app_server_command_invalid")
        if (
            type(timeout_seconds) not in {int, float}
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ValueError("codex_app_server_timeout_invalid")

        normalized_command = tuple(command)
        if normalized_command == _DEFAULT_COMMAND:
            normalized_command = resolve_codex_command()
        self._timeout_seconds = float(timeout_seconds)
        self._condition = threading.Condition()
        self._write_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._responses: dict[int, Mapping[str, object]] = {}
        self._pending: set[int] = set()
        self._next_request_id = 1
        self._reader_failed = False
        self._stdout_closed = False
        self._stdin_closed = False
        self._closed = False
        self._process: subprocess.Popen[bytes]
        try:
            self._process = subprocess.Popen(
                normalized_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
        except (OSError, ValueError):
            _raise(ActivityErrorCode.CODEX_APP_SERVER_UNAVAILABLE)

        self._stdout_thread = threading.Thread(
            target=self._read_stdout,
            name="codex-app-server-stdout",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="codex-app-server-stderr",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()
        try:
            self.request("initialize", {"clientInfo": dict(_CLIENT_INFO)})
            self._notify("initialized", {})
        except BaseException:
            self._close_stdin()
            try:
                self._process.wait(timeout=self._timeout_seconds)
            except subprocess.TimeoutExpired:
                pass
            raise

    def __enter__(self) -> CodexAppServerClient:
        return self

    def __exit__(
        self,
        _exception_type: type[BaseException] | None,
        _exception: BaseException | None,
        _traceback: object | None,
    ) -> None:
        self.close()

    @staticmethod
    def _decode_line(line: bytes) -> Mapping[str, object]:
        try:
            value = json.loads(
                line.decode("utf-8"),
                parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
            )
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            raise _protocol_error() from None
        if not isinstance(value, Mapping) or "jsonrpc" in value:
            raise _protocol_error()
        return value

    def _mark_reader_failed(self) -> None:
        with self._condition:
            self._reader_failed = True
            self._condition.notify_all()

    def _read_stdout(self) -> None:
        stdout = self._process.stdout
        if stdout is None:
            self._mark_reader_failed()
            return
        try:
            while line := stdout.readline():
                try:
                    value = self._decode_line(line)
                except CodexAppServerError:
                    self._mark_reader_failed()
                    return
                response_id = value.get("id")
                if response_id is None:
                    if type(value.get("method")) is not str:
                        self._mark_reader_failed()
                        return
                    continue
                if type(response_id) is not int:
                    self._mark_reader_failed()
                    return
                has_result = "result" in value
                has_error = "error" in value
                if has_result == has_error:
                    self._mark_reader_failed()
                    return
                with self._condition:
                    if response_id in self._pending:
                        self._responses[response_id] = value
                        self._condition.notify_all()
        except OSError:
            self._mark_reader_failed()
        finally:
            with self._condition:
                self._stdout_closed = True
                self._condition.notify_all()

    def _drain_stderr(self) -> None:
        stderr = self._process.stderr
        if stderr is None:
            return
        try:
            while stderr.read(64 * 1024):
                pass
        except OSError:
            pass

    def _write(self, payload: Mapping[str, object]) -> None:
        stdin: IO[bytes] | None = self._process.stdin
        if stdin is None or self._stdin_closed:
            raise _protocol_error()
        try:
            encoded = (
                json.dumps(
                    payload,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                + b"\n"
            )
            with self._write_lock:
                stdin.write(encoded)
                stdin.flush()
        except (BrokenPipeError, OSError, TypeError, ValueError):
            raise _protocol_error() from None

    def _notify(self, method: str, params: Mapping[str, object]) -> None:
        self._write({"method": method, "params": dict(params)})

    def request(
        self, method: str, params: Mapping[str, object]
    ) -> Mapping[str, object]:
        if type(method) is not str or not method or not isinstance(params, Mapping):
            raise ValueError("codex_app_server_request_invalid")
        with self._condition:
            request_id = self._next_request_id
            self._next_request_id += 1
            self._pending.add(request_id)
        try:
            self._write({"method": method, "id": request_id, "params": dict(params)})
        except BaseException:
            with self._condition:
                self._pending.discard(request_id)
            raise

        deadline = time.monotonic() + self._timeout_seconds
        with self._condition:
            while request_id not in self._responses:
                if self._reader_failed or self._stdout_closed:
                    self._pending.discard(request_id)
                    raise _protocol_error()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._pending.discard(request_id)
                    _raise(ActivityErrorCode.PROVIDER_TIMEOUT)
                self._condition.wait(timeout=remaining)
            response = self._responses.pop(request_id)
            self._pending.discard(request_id)

        if "error" in response:
            raise _protocol_error()
        result = response.get("result")
        if not isinstance(result, Mapping):
            raise _protocol_error()
        return dict(result)

    def list_threads(
        self, *, cwd: str | None, archived: bool
    ) -> tuple[Mapping[str, object], ...]:
        if (cwd is not None and type(cwd) is not str) or type(archived) is not bool:
            raise ValueError("codex_app_server_list_invalid")
        rows: list[Mapping[str, object]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        while True:
            params: dict[str, object] = {
                "archived": archived,
                "sourceKinds": list(STABLE_SOURCE_KINDS),
            }
            if cwd is not None:
                params["cwd"] = cwd
            if cursor is not None:
                params["cursor"] = cursor
            result = self.request("thread/list", params)
            data = result.get("data")
            next_cursor = result.get("nextCursor")
            if "nextCursor" not in result or not isinstance(data, list) or not (
                next_cursor is None or (type(next_cursor) is str and next_cursor)
            ):
                raise _protocol_error()
            for row in data:
                if not isinstance(row, Mapping):
                    raise _protocol_error()
                thread_id = row.get("id")
                if type(thread_id) is not str or not thread_id:
                    raise _protocol_error()
                rows.append(dict(row))
            if next_cursor is None:
                return tuple(rows)
            if next_cursor in seen_cursors:
                raise _protocol_error()
            seen_cursors.add(next_cursor)
            cursor = next_cursor

    def read_thread(self, thread_id: str) -> Mapping[str, object]:
        if type(thread_id) is not str or not thread_id:
            raise ValueError("codex_app_server_thread_invalid")
        result = self.request(
            "thread/read", {"threadId": thread_id, "includeTurns": True}
        )
        thread = result.get("thread")
        if not isinstance(thread, Mapping) or thread.get("id") != thread_id:
            raise _protocol_error()
        self._validate_turns(thread.get("turns"))
        return dict(thread)

    @staticmethod
    def _validate_turns(value: object) -> Sequence[object]:
        if not isinstance(value, list):
            raise _protocol_error()
        for turn in value:
            if not isinstance(turn, Mapping):
                raise _protocol_error()
            if type(turn.get("id")) is not str or not turn.get("id"):
                raise _protocol_error()
            status = turn.get("status")
            if type(status) is not str or status not in _TURN_STATUSES:
                raise _protocol_error()
            items = turn.get("items")
            if not isinstance(items, list):
                raise _protocol_error()
            if not all(isinstance(item, Mapping) for item in items):
                raise _protocol_error()
        return value

    @staticmethod
    def _messages(thread: Mapping[str, object]) -> tuple[ConversationMessage, ...]:
        turns = CodexAppServerClient._validate_turns(thread.get("turns"))
        thread_model = _optional_string(thread.get("model"))
        messages: list[ConversationMessage] = []
        for turn in turns:
            assert isinstance(turn, Mapping)
            turn_model = _optional_string(turn.get("model")) or thread_model
            started_at = _timestamp(turn.get("startedAt"))
            completed_at = _timestamp(turn.get("completedAt")) or started_at
            items = turn["items"]
            assert isinstance(items, list)
            for item in items:
                assert isinstance(item, Mapping)
                item_type = item.get("type")
                if type(item_type) is not str:
                    raise _protocol_error()
                if item_type not in {"userMessage", "agentMessage"}:
                    continue
                message_id = item.get("id")
                if type(message_id) is not str or not message_id:
                    raise _protocol_error()
                model = _optional_string(item.get("model")) or turn_model
                if item_type == "agentMessage":
                    text = item.get("text")
                    if type(text) is not str:
                        raise _protocol_error()
                    role = "assistant"
                    timestamp = completed_at
                    content_kind = "text"
                    attachment_refs: tuple[str, ...] = ()
                else:
                    content = item.get("content")
                    if not isinstance(content, list):
                        raise _protocol_error()
                    parts: list[str] = []
                    attachments: list[str] = []
                    seen_attachments: set[str] = set()
                    has_non_text = False
                    for user_input in content:
                        if not isinstance(user_input, Mapping):
                            raise _protocol_error()
                        input_type = user_input.get("type")
                        if type(input_type) is not str:
                            raise _protocol_error()
                        required_fields = _USER_INPUT_REQUIRED_FIELDS.get(input_type)
                        if required_fields is None:
                            has_non_text = True
                            continue
                        if any(
                            type(user_input.get(field)) is not str
                            for field in required_fields
                        ):
                            raise _protocol_error()
                        if input_type == "text":
                            input_text = user_input["text"]
                            assert isinstance(input_text, str)
                            parts.append(input_text)
                            continue
                        has_non_text = True
                        if input_type in _USER_INPUT_PATH_KINDS:
                            path = user_input["path"]
                            assert isinstance(path, str)
                            attachment = _safe_attachment_ref(path)
                            if attachment is not None and attachment not in seen_attachments:
                                seen_attachments.add(attachment)
                                attachments.append(attachment)
                    text = "\n".join(parts)
                    role = "user"
                    timestamp = started_at
                    content_kind = "multimodal_text" if has_non_text else "text"
                    attachment_refs = tuple(attachments)
                messages.append(
                    ConversationMessage(
                        message_id=message_id,
                        role=role,
                        text=text,
                        timestamp=timestamp,
                        model=model,
                        content_kind=content_kind,
                        attachment_refs=attachment_refs,
                    )
                )
        return tuple(messages)

    @staticmethod
    def _snapshot(thread: Mapping[str, object]) -> ConversationSnapshot:
        thread_id = thread.get("id")
        if type(thread_id) is not str or not thread_id:
            raise _protocol_error()
        name = _optional_string(thread.get("name"))
        preview = _optional_string(thread.get("preview"))
        title = name or preview or ""
        try:
            return ConversationSnapshot.from_payload(
                provider=ActivityProvider.CODEX,
                payload=thread,
                source_conversation_id=thread_id,
                title=title,
                created_at=_timestamp(thread.get("createdAt")),
                updated_at=_timestamp(thread.get("updatedAt")),
                messages=CodexAppServerClient._messages(thread),
            )
        except ValueError:
            raise _protocol_error() from None

    def iter_snapshots(
        self,
        *,
        cwds: Sequence[str | None],
        include_archived: bool = True,
    ) -> Iterator[ConversationSnapshot]:
        if (
            isinstance(cwds, (str, bytes))
            or not isinstance(cwds, Sequence)
            or not all(cwd is None or type(cwd) is str for cwd in cwds)
            or type(include_archived) is not bool
        ):
            raise ValueError("codex_app_server_cwds_invalid")
        seen_thread_ids: set[str] = set()
        thread_ids: list[str] = []
        for cwd in cwds:
            archive_states = (False, True) if include_archived else (False,)
            for archived in archive_states:
                for row in self.list_threads(cwd=cwd, archived=archived):
                    thread_id = row["id"]
                    assert isinstance(thread_id, str)
                    if thread_id in seen_thread_ids:
                        continue
                    seen_thread_ids.add(thread_id)
                    thread_ids.append(thread_id)
        for thread_id in thread_ids:
            yield self._snapshot(self.read_thread(thread_id))

    def _close_stdin(self) -> None:
        if self._stdin_closed:
            return
        self._stdin_closed = True
        stdin = self._process.stdin
        if stdin is not None:
            try:
                stdin.close()
            except OSError:
                pass

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._close_stdin()
            try:
                self._process.wait(timeout=self._timeout_seconds)
            except subprocess.TimeoutExpired:
                _raise(ActivityErrorCode.PROVIDER_TIMEOUT)
            self._closed = True
            self._stdout_thread.join(timeout=self._timeout_seconds)
            self._stderr_thread.join(timeout=self._timeout_seconds)
