"""Bounded, local-only parser for official ChatGPT data exports."""

from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import unicodedata
import zipfile
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .ai_activity_models import (
    ActivityProvider,
    ConversationMessage,
    ConversationSnapshot,
)
from .strict_json import strict_json_loads

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SAFE_KIND = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CONVERSATION_FILE = re.compile(
    r"^conversations(?:[-_](\d+))?\.json$",
    re.IGNORECASE,
)
_FILE_ID = re.compile(r"file-[A-Za-z0-9]+", re.IGNORECASE)
_WINDOWS_DEVICES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{value}" for value in range(1, 10)}
    | {f"lpt{value}" for value in range(1, 10)}
)
_ATTACHMENT_ROOTS = frozenset(
    {"attachments", "files", "audio", "dalle-generations"}
)
_VISIBLE_ROLES = frozenset({"user", "assistant", "tool"})
_TEXT_CONTENT_KINDS = frozenset({"text", "multimodal_text"})
_MAX_COMPRESSION_RATIO = 200
_READ_CHUNK_BYTES = 1024 * 1024
_REPARSE_ATTRIBUTE = 0x400


class ChatGptArchiveError(ValueError):
    """Closed archive error that never includes source data or local paths."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_entries: int = 20_000
    max_total_bytes: int = 2 * 1024 * 1024 * 1024
    max_entry_bytes: int = 256 * 1024 * 1024
    max_json_depth: int = 128

    def __post_init__(self) -> None:
        values = (
            self.max_entries,
            self.max_total_bytes,
            self.max_entry_bytes,
            self.max_json_depth,
        )
        if any(type(value) is not int or value < 1 for value in values):
            raise ValueError("archive_limits_invalid")


_DEFAULT_LIMITS = ArchiveLimits()


@dataclass(frozen=True, slots=True)
class ChatGptExport:
    source_path: Path
    source_sha256: str
    snapshots: tuple[ConversationSnapshot, ...]
    attachments: tuple[str, ...]
    warnings: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.source_path, Path) or not _SHA256.fullmatch(
            self.source_sha256
        ):
            raise ValueError("archive_result_invalid")
        if not all(
            isinstance(snapshot, ConversationSnapshot)
            and snapshot.provider is ActivityProvider.CHATGPT
            for snapshot in self.snapshots
        ):
            raise ValueError("archive_result_invalid")
        if not all(type(value) is str and value for value in self.attachments):
            raise ValueError("archive_result_invalid")
        if not all(value == "conversation_invalid" for value in self.warnings):
            raise ValueError("archive_result_invalid")
        object.__setattr__(self, "snapshots", tuple(self.snapshots))
        object.__setattr__(self, "attachments", tuple(self.attachments))
        object.__setattr__(self, "warnings", tuple(self.warnings))


@dataclass(frozen=True, slots=True)
class _Member:
    name: str
    size: int
    reference: zipfile.ZipInfo | Path
    state: tuple[int, int, int, int, int] | None = None


def _raise(code: str) -> None:
    raise ChatGptArchiveError(code)


def _stat_state(value: os.stat_result) -> tuple[int, ...]:
    # Windows reports st_ctime_ns (creation time) with ~1-4 ms of drift
    # between the directory-entry query (walk/lstat) and the file-handle
    # query (fstat) on freshly created files, in either direction — it is
    # not a stable identity field there.  POSIX st_ctime_ns is a genuine
    # inode-change signal and stays in the comparison.
    fields = (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    if os.name != "nt":
        fields += (value.st_ctime_ns,)
    return fields


def _is_reparse(value: os.stat_result) -> bool:
    return stat.S_ISLNK(value.st_mode) or bool(
        getattr(value, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE
    )


def _member_name(value: object, *, directory: bool) -> tuple[str, str]:
    if type(value) is not str or not value or len(value) > 4096:
        _raise("archive_path_unsafe")
    if "\\" in value or ":" in value or any(ord(character) < 32 for character in value):
        _raise("archive_path_unsafe")
    raw = value[:-1] if directory and value.endswith("/") else value
    if not raw or raw.startswith("/"):
        _raise("archive_path_unsafe")
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        _raise("archive_path_unsafe")
    normalized_parts: list[str] = []
    for part in parts:
        normalized = unicodedata.normalize("NFC", part)
        if not normalized or normalized.rstrip(" .") != normalized:
            _raise("archive_path_unsafe")
        if normalized.split(".", 1)[0].casefold() in _WINDOWS_DEVICES:
            _raise("archive_path_unsafe")
        normalized_parts.append(normalized)
    canonical = "/".join(normalized_parts)
    if PurePosixPath(canonical).is_absolute():
        _raise("archive_path_unsafe")
    return canonical, canonical.casefold()


def _check_entry_limits(
    *,
    count: int,
    size: int,
    total: int,
    limits: ArchiveLimits,
) -> None:
    if count > limits.max_entries:
        _raise("archive_too_many_entries")
    if size > limits.max_entry_bytes:
        _raise("archive_entry_too_large")
    if total > limits.max_total_bytes:
        _raise("archive_total_too_large")


def _zip_members(archive: zipfile.ZipFile, limits: ArchiveLimits) -> tuple[_Member, ...]:
    members: list[_Member] = []
    identities: set[str] = set()
    total = 0
    infos = archive.infolist()
    if len(infos) > limits.max_entries:
        _raise("archive_too_many_entries")
    for count, info in enumerate(infos, start=1):
        directory = info.is_dir()
        name, identity = _member_name(info.filename, directory=directory)
        if identity in identities:
            _raise("archive_path_collision")
        identities.add(identity)
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode) or info.external_attr & _REPARSE_ATTRIBUTE:
            _raise("archive_symlink_forbidden")
        if info.flag_bits & 0x1:
            _raise("archive_encrypted")
        if info.file_size < 0 or info.compress_size < 0:
            _raise("archive_entry_invalid")
        total += info.file_size
        _check_entry_limits(
            count=count,
            size=info.file_size,
            total=total,
            limits=limits,
        )
        if (
            not directory
            and info.file_size
            and info.file_size > max(info.compress_size, 1) * _MAX_COMPRESSION_RATIO
        ):
            _raise("archive_compression_ratio")
        if not directory:
            members.append(_Member(name=name, size=info.file_size, reference=info))
    return tuple(members)


def _directory_members(root: Path, limits: ArchiveLimits) -> tuple[_Member, ...]:
    root_state = root.lstat()
    if _is_reparse(root_state):
        _raise("archive_symlink_forbidden")
    identities: set[str] = set()
    members: list[_Member] = []
    total = 0
    count = 0
    def walk_error(_: OSError) -> None:
        _raise("archive_failure")

    for current, directory_names, file_names in os.walk(
        root,
        onerror=walk_error,
        followlinks=False,
    ):
        directory_names.sort(key=str.casefold)
        file_names.sort(key=str.casefold)
        current_path = Path(current)
        for directory_name in tuple(directory_names):
            candidate = current_path / directory_name
            state = candidate.lstat()
            if _is_reparse(state):
                _raise("archive_symlink_forbidden")
            relative = candidate.relative_to(root).as_posix()
            _, identity = _member_name(relative, directory=True)
            if identity in identities:
                _raise("archive_path_collision")
            identities.add(identity)
            count += 1
            _check_entry_limits(count=count, size=0, total=total, limits=limits)
        for file_name in file_names:
            candidate = current_path / file_name
            state = candidate.lstat()
            if _is_reparse(state):
                _raise("archive_symlink_forbidden")
            if not stat.S_ISREG(state.st_mode):
                _raise("archive_entry_invalid")
            relative = candidate.relative_to(root).as_posix()
            name, identity = _member_name(relative, directory=False)
            if identity in identities:
                _raise("archive_path_collision")
            identities.add(identity)
            count += 1
            total += state.st_size
            _check_entry_limits(
                count=count,
                size=state.st_size,
                total=total,
                limits=limits,
            )
            members.append(
                _Member(
                    name=name,
                    size=state.st_size,
                    reference=candidate,
                    state=_stat_state(state),
                )
            )
    return tuple(sorted(members, key=lambda item: (item.name.casefold(), item.name)))


def _hash_stream(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(_READ_CHUNK_BYTES), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _hash_directory(members: Sequence[_Member]) -> str:
    digest = hashlib.sha256(b"chatgpt-directory-v1\0")
    for member in members:
        path = member.reference
        if not isinstance(path, Path) or member.state is None:
            _raise("archive_source_changed")
        encoded_name = member.name.encode("utf-8")
        digest.update(len(encoded_name).to_bytes(8, "big"))
        digest.update(encoded_name)
        digest.update(member.size.to_bytes(8, "big"))
        with path.open("rb") as stream:
            if _stat_state(os.fstat(stream.fileno())) != member.state:
                _raise("archive_source_changed")
            for chunk in iter(lambda: stream.read(_READ_CHUNK_BYTES), b""):
                digest.update(chunk)
            if _stat_state(os.fstat(stream.fileno())) != member.state:
                _raise("archive_source_changed")
    return digest.hexdigest()


def _check_json_depth(raw: bytes, limit: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for value in raw:
        if in_string:
            if escaped:
                escaped = False
            elif value == 0x5C:
                escaped = True
            elif value == 0x22:
                in_string = False
            continue
        if value == 0x22:
            in_string = True
        elif value in {0x5B, 0x7B}:
            depth += 1
            if depth > limit:
                _raise("archive_json_too_deep")
        elif value in {0x5D, 0x7D}:
            depth -= 1
            if depth < 0:
                _raise("archive_json_invalid")


def _decode_json(stream: BinaryIO, *, size: int, limits: ArchiveLimits) -> object:
    raw = bytearray()
    for chunk in iter(lambda: stream.read(_READ_CHUNK_BYTES), b""):
        raw.extend(chunk)
        if len(raw) > size or len(raw) > limits.max_entry_bytes:
            _raise("archive_source_changed")
    if len(raw) != size:
        _raise("archive_source_changed")
    _check_json_depth(raw, limits.max_json_depth)
    try:
        text = bytes(raw).decode("utf-8-sig")
        return strict_json_loads(text)
    except (UnicodeDecodeError, ValueError):
        raise ChatGptArchiveError("archive_json_invalid") from None


def _conversation_sort_key(member: _Member) -> tuple[int, str, str]:
    match = _CONVERSATION_FILE.fullmatch(PurePosixPath(member.name).name)
    if match is None:
        return (2**31 - 1, member.name.casefold(), member.name)
    suffix = match.group(1)
    return (-1 if suffix is None else int(suffix), member.name.casefold(), member.name)


def _conversation_members(members: Sequence[_Member]) -> tuple[_Member, ...]:
    selected = tuple(
        member
        for member in members
        if _CONVERSATION_FILE.fullmatch(PurePosixPath(member.name).name)
    )
    if not selected:
        _raise("archive_conversations_missing")
    return tuple(sorted(selected, key=_conversation_sort_key))


def _is_attachment(name: str) -> bool:
    parts = PurePosixPath(name).parts
    if not parts:
        return False
    first = parts[0].casefold()
    return first in _ATTACHMENT_ROOTS or PurePosixPath(name).name.casefold().startswith(
        "file-"
    )


def _payload_sequence(value: object) -> Sequence[object]:
    if isinstance(value, Mapping):
        value = value.get("conversations")
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        _raise("archive_json_invalid")
    return value


def _parse_members(
    members: Sequence[_Member],
    loader: Callable[[_Member], object],
) -> tuple[tuple[ConversationSnapshot, ...], tuple[str, ...]]:
    snapshots: list[ConversationSnapshot] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()
    attachment_resolver = _build_attachment_resolver(
        tuple(member.name for member in members if _is_attachment(member.name))
    )
    for member in _conversation_members(members):
        for payload in _payload_sequence(loader(member)):
            if not isinstance(payload, Mapping):
                warnings.append("conversation_invalid")
                continue
            try:
                snapshot = _parse_chatgpt_conversation(
                    payload,
                    attachment_resolver=attachment_resolver,
                )
            except (ChatGptArchiveError, TypeError, ValueError):
                warnings.append("conversation_invalid")
                continue
            if snapshot.source_conversation_id in seen_ids:
                warnings.append("conversation_invalid")
                continue
            seen_ids.add(snapshot.source_conversation_id)
            snapshots.append(snapshot)
    return tuple(snapshots), tuple(warnings)


def _zip_export(path: Path, limits: ArchiveLimits) -> ChatGptExport:
    try:
        with path.open("rb") as source:
            before = _stat_state(os.fstat(source.fileno()))
            source_sha256 = _hash_stream(source)
            source.seek(0)
            with zipfile.ZipFile(source) as archive:
                members = _zip_members(archive, limits)

                def load(member: _Member) -> object:
                    info = member.reference
                    if not isinstance(info, zipfile.ZipInfo):
                        _raise("archive_entry_invalid")
                    with archive.open(info, "r") as stream:
                        return _decode_json(stream, size=member.size, limits=limits)

                snapshots, warnings = _parse_members(members, load)
            if _stat_state(os.fstat(source.fileno())) != before:
                _raise("archive_source_changed")
    except ChatGptArchiveError:
        raise
    except (OSError, RuntimeError, zipfile.BadZipFile):
        raise ChatGptArchiveError("archive_failure") from None
    attachments = tuple(
        sorted(
            (member.name for member in members if _is_attachment(member.name)),
            key=lambda value: (value.casefold(), value),
        )
    )
    return ChatGptExport(
        source_path=path,
        source_sha256=source_sha256,
        snapshots=snapshots,
        attachments=attachments,
        warnings=warnings,
    )


def _directory_export(path: Path, limits: ArchiveLimits) -> ChatGptExport:
    try:
        members = _directory_members(path, limits)
        source_sha256 = _hash_directory(members)

        def load(member: _Member) -> object:
            source = member.reference
            if not isinstance(source, Path) or member.state is None:
                _raise("archive_entry_invalid")
            with source.open("rb") as stream:
                if _stat_state(os.fstat(stream.fileno())) != member.state:
                    _raise("archive_source_changed")
                value = _decode_json(stream, size=member.size, limits=limits)
                if _stat_state(os.fstat(stream.fileno())) != member.state:
                    _raise("archive_source_changed")
                return value

        snapshots, warnings = _parse_members(members, load)
        if _directory_members(path, limits) != members:
            _raise("archive_source_changed")
    except ChatGptArchiveError:
        raise
    except OSError:
        raise ChatGptArchiveError("archive_failure") from None
    attachments = tuple(member.name for member in members if _is_attachment(member.name))
    return ChatGptExport(
        source_path=path,
        source_sha256=source_sha256,
        snapshots=snapshots,
        attachments=attachments,
        warnings=warnings,
    )


def read_chatgpt_export(
    path: Path,
    *,
    limits: ArchiveLimits = _DEFAULT_LIMITS,
) -> ChatGptExport:
    """Read a bounded ZIP or extracted export without modifying the source tree."""

    if not isinstance(limits, ArchiveLimits):
        raise ValueError("archive_limits_invalid")
    candidate = Path(path)
    if candidate.is_file():
        return _zip_export(candidate, limits)
    if candidate.is_dir():
        return _directory_export(candidate, limits)
    raise ChatGptArchiveError("archive_source_unavailable")


def _timestamp(value: object) -> str | None:
    if value is None:
        return None
    if type(value) in {int, float} and math.isfinite(float(value)):
        try:
            return (
                datetime.fromtimestamp(float(value), UTC)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (OverflowError, OSError, ValueError):
            _raise("archive_conversation_invalid")
    if type(value) is str and len(value) <= 256 and not any(
        ord(character) < 32 for character in value
    ):
        return value
    _raise("archive_conversation_invalid")


def _safe_string(value: object, *, required: bool) -> str:
    if type(value) is not str or (required and not value) or len(value) > 4096:
        _raise("archive_conversation_invalid")
    if any(ord(character) < 32 and character not in "\r\n\t" for character in value):
        _raise("archive_conversation_invalid")
    return value


def _attachment_ref(value: object) -> str | None:
    try:
        name, _ = _member_name(value, directory=False)
    except ChatGptArchiveError:
        return None
    return name


def _build_attachment_resolver(
    attachment_names: Sequence[str],
) -> Callable[[object], str | None]:
    aliases: dict[str, set[str]] = {}
    reversed_basenames: list[tuple[str, str]] = []

    def add(alias: str, name: str) -> None:
        key = unicodedata.normalize("NFC", alias).casefold()
        if key:
            aliases.setdefault(key, set()).add(name)

    for value in attachment_names:
        name = str(value)
        basename = PurePosixPath(name).name
        add(name, name)
        add(basename, name)
        reversed_basenames.append((basename.casefold()[::-1], name))
        file_id = _FILE_ID.match(basename)
        if file_id is not None:
            add(file_id.group(0), name)
            display_name = basename[file_id.end() :].lstrip("-_")
            if display_name:
                add(display_name, name)
    reversed_basenames.sort()
    suffix_keys = tuple(value[0] for value in reversed_basenames)

    def resolve(value: object) -> str | None:
        if type(value) is not str or not value:
            return None
        candidate = unicodedata.normalize("NFC", value)
        for prefix in ("file-service://", "sandbox:/mnt/data/"):
            if candidate.casefold().startswith(prefix):
                candidate = candidate[len(prefix) :]
                break
        key = unicodedata.normalize("NFC", candidate).casefold()
        matches = set(aliases.get(key, set()))
        if not matches and "/" not in candidate and not key.startswith("file-"):
            prefix = key[::-1] + "-"
            start = bisect_left(suffix_keys, prefix)
            end = bisect_right(suffix_keys, prefix + chr(0x10FFFF))
            for index in range(start, end):
                matches.add(reversed_basenames[index][1])
                if len(matches) > 1:
                    break
        return next(iter(matches)) if len(matches) == 1 else None

    return resolve


def _attachment_refs(
    content: Mapping[str, object],
    metadata: Mapping[str, object],
    resolver: Callable[[object], str | None] | None,
) -> tuple[str, ...]:
    values: list[str] = []

    def add_candidates(item: Mapping[str, object]) -> None:
        keys = (
            ("path", "id", "asset_pointer", "name")
            if resolver is not None
            else ("path", "name", "id")
        )
        for key in keys:
            raw = item.get(key)
            candidate = resolver(raw) if resolver is not None else _attachment_ref(raw)
            if candidate is not None:
                values.append(candidate)
                break

    attachments = metadata.get("attachments", ())
    if isinstance(attachments, Sequence) and not isinstance(attachments, (str, bytes)):
        for item in attachments:
            if isinstance(item, Mapping):
                add_candidates(item)
    parts = content.get("parts", ())
    if isinstance(parts, Sequence) and not isinstance(parts, (str, bytes)):
        for item in parts:
            if isinstance(item, Mapping):
                add_candidates(item)
    return tuple(dict.fromkeys(values))


def _message_from_node(
    node_id: str,
    node: Mapping[str, object],
    *,
    branch_id: str,
    attachment_resolver: Callable[[object], str | None] | None,
) -> ConversationMessage | None:
    raw_message = node.get("message")
    if raw_message is None:
        return None
    if not isinstance(raw_message, Mapping):
        _raise("archive_conversation_invalid")
    author = raw_message.get("author")
    if not isinstance(author, Mapping):
        _raise("archive_conversation_invalid")
    role = author.get("role")
    if type(role) is not str:
        _raise("archive_conversation_invalid")
    metadata_value = raw_message.get("metadata", {})
    if not isinstance(metadata_value, Mapping):
        _raise("archive_conversation_invalid")
    hidden = any(
        metadata_value.get(key) is True
        for key in ("is_visually_hidden_from_conversation", "is_hidden", "hidden")
    )
    if role not in _VISIBLE_ROLES or hidden:
        return None
    content_value = raw_message.get("content")
    if not isinstance(content_value, Mapping):
        _raise("archive_conversation_invalid")
    raw_kind = content_value.get("content_type", "unknown")
    content_kind = (
        raw_kind
        if type(raw_kind) is str and _SAFE_KIND.fullmatch(raw_kind)
        else "unknown"
    )
    text = ""
    if content_kind in _TEXT_CONTENT_KINDS:
        parts = content_value.get("parts", ())
        if type(parts) is str:
            text = parts
        elif isinstance(parts, Sequence) and not isinstance(parts, (bytes, bytearray)):
            text = "\n".join(item for item in parts if type(item) is str)
        else:
            _raise("archive_conversation_invalid")
    message_id = _safe_string(raw_message.get("id", node_id), required=True)
    parent = node.get("parent")
    parent_id = None if parent is None else _safe_string(parent, required=True)
    model_value = metadata_value.get("model_slug")
    model = None if model_value is None else _safe_string(model_value, required=False)
    return ConversationMessage(
        message_id=message_id,
        role=role,
        text=text,
        timestamp=_timestamp(raw_message.get("create_time")),
        model=model,
        parent_id=parent_id,
        branch_id=branch_id,
        content_kind=content_kind,
        attachment_refs=_attachment_refs(
            content_value,
            metadata_value,
            attachment_resolver,
        ),
        visible=True,
    )


def _node_sort_key(
    item: tuple[str, Mapping[str, object]],
) -> tuple[int, float | str, str]:
    node_id, node = item
    message = node.get("message")
    timestamp: object = None
    if isinstance(message, Mapping):
        timestamp = message.get("create_time")
    if type(timestamp) in {int, float} and math.isfinite(float(timestamp)):
        return (0, float(timestamp), node_id)
    if type(timestamp) is str:
        return (1, timestamp, node_id)
    return (2, node_id, node_id)


def _validated_roots(parents: Mapping[str, str | None]) -> dict[str, str]:
    roots: dict[str, str] = {}
    for start in parents:
        if start in roots:
            continue
        trail: list[str] = []
        visiting: set[str] = set()
        cursor = start
        while cursor not in roots:
            if cursor in visiting or cursor not in parents:
                _raise("archive_graph_invalid")
            visiting.add(cursor)
            trail.append(cursor)
            parent = parents[cursor]
            if parent is None:
                root = cursor
                break
            cursor = parent
        else:
            root = roots[cursor]
        for node_id in trail:
            roots[node_id] = root
    return roots


def _parse_chatgpt_conversation(
    payload: Mapping[str, object],
    *,
    attachment_resolver: Callable[[object], str | None] | None,
) -> ConversationSnapshot:

    if not isinstance(payload, Mapping):
        _raise("archive_conversation_invalid")
    conversation_id = _safe_string(payload.get("id"), required=True)
    title = _safe_string(payload.get("title", ""), required=False)
    mapping_value = payload.get("mapping")
    current_node = payload.get("current_node")
    if not isinstance(mapping_value, Mapping) or type(current_node) is not str:
        _raise("archive_graph_invalid")
    nodes: dict[str, Mapping[str, object]] = {}
    parents: dict[str, str | None] = {}
    for key, value in mapping_value.items():
        if type(key) is not str or not key or not isinstance(value, Mapping):
            _raise("archive_graph_invalid")
        declared_id = value.get("id", key)
        if declared_id != key:
            _raise("archive_graph_invalid")
        parent = value.get("parent")
        if parent is not None and (type(parent) is not str or not parent):
            _raise("archive_graph_invalid")
        nodes[key] = value
        parents[key] = parent
    if current_node not in nodes or not nodes:
        _raise("archive_graph_invalid")
    roots = _validated_roots(parents)
    if len(set(roots.values())) != 1:
        _raise("archive_graph_invalid")

    main_path: list[str] = []
    cursor: str | None = current_node
    while cursor is not None:
        main_path.append(cursor)
        cursor = parents[cursor]
    main_path.reverse()
    main_set = set(main_path)
    children: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    for node_id, parent in parents.items():
        if parent is not None:
            children[parent].append(node_id)
    for _parent, child_ids in children.items():
        child_ids.sort(key=lambda child: _node_sort_key((child, nodes[child])))

    messages: list[ConversationMessage] = []
    for node_id in main_path:
        message = _message_from_node(
            node_id,
            nodes[node_id],
            branch_id="main",
            attachment_resolver=attachment_resolver,
        )
        if message is not None:
            messages.append(message)
    branch_roots = [
        node_id
        for node_id, parent in parents.items()
        if node_id not in main_set and parent in main_set
    ]
    branch_roots.sort(key=lambda node_id: _node_sort_key((node_id, nodes[node_id])))
    next_branch_number = 1

    def allocate_branch() -> str:
        nonlocal next_branch_number
        value = f"branch-{next_branch_number}"
        next_branch_number += 1
        return value

    for root in branch_roots:
        stack = [(root, allocate_branch())]
        while stack:
            node_id, branch_id = stack.pop()
            message = _message_from_node(
                node_id,
                nodes[node_id],
                branch_id=branch_id,
                attachment_resolver=attachment_resolver,
            )
            if message is not None:
                messages.append(message)
            child_ids = children[node_id]
            if len(child_ids) > 1:
                child_branches = [
                    (child_id, allocate_branch()) for child_id in child_ids
                ]
            else:
                child_branches = [(child_id, branch_id) for child_id in child_ids]
            stack.extend(reversed(child_branches))
    try:
        attachment_refs = sorted(
            {
                reference
                for message in messages
                for reference in message.attachment_refs
            }
        )
        supplemental_identity_fields = (
            {"_personal_rag_attachment_refs_v1": attachment_refs}
            if attachment_refs
            else None
        )
        return ConversationSnapshot.from_payload(
            provider=ActivityProvider.CHATGPT,
            payload=payload,
            supplemental_identity_fields=supplemental_identity_fields,
            source_conversation_id=conversation_id,
            title=title,
            created_at=_timestamp(payload.get("create_time")),
            updated_at=_timestamp(payload.get("update_time")),
            messages=messages,
        )
    except ValueError:
        raise ChatGptArchiveError("archive_conversation_invalid") from None


def parse_chatgpt_conversation(payload: Mapping[str, object]) -> ConversationSnapshot:
    """Normalize one ChatGPT mapping graph into deterministic visible messages."""

    return _parse_chatgpt_conversation(payload, attachment_resolver=None)
