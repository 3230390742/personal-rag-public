"""Staged, idempotent publication of local AI conversation archives."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
import unicodedata
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .ai_activity_manifest import ActivityManifest, ConversationRecord
from .ai_activity_models import (
    ActivityErrorCode,
    ActivityProvider,
    ConversationSnapshot,
    ImportResult,
)
from .ai_activity_paths import ActivityPathError, ActivityPaths
from .ai_activity_render import render_transcript, render_transcript_index
from .chatgpt_archive import read_chatgpt_export
from .profile_manifest import canonical_json_bytes
from .safety import scan_sensitive_document
from .source_policy import UnsafeFrontmatter, load_bounded_frontmatter

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_FORBIDDEN = re.compile(r"[<>:\"/\\|?*\x00-\x1f]")


class ActivityImportError(ValueError):
    """Closed import failure that never exposes source or transcript data."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _ConversationPlan:
    snapshot: ConversationSnapshot
    previous: ConversationRecord | None
    raw_relative: str
    markdown_relative: str
    markdown: bytes
    state: str


def _raise(code: str) -> None:
    raise ActivityImportError(code) from None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _file_state(value: os.stat_result) -> tuple[int, ...]:
    # Windows st_ctime_ns (creation time) drifts ~1-4 ms between the
    # directory-entry and file-handle query paths on fresh files, so it
    # cannot anchor the stability comparison there; POSIX keeps it as a
    # real inode-change signal.  Content integrity is anchored by sha256.
    fields = (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    if os.name != "nt":
        fields += (value.st_ctime_ns,)
    return fields


def _is_reparse(value: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(value, "st_file_attributes", 0) & reparse_flag)


def _ordinary_source(path: Path) -> bool:
    try:
        state = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(state.st_mode) and not path.is_symlink() and not _is_reparse(state)


def _hash_stable_file(path: Path) -> str:
    if not _ordinary_source(path):
        _raise("activity_source_invalid")
    try:
        before = path.stat()
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
            closed = os.fstat(handle.fileno())
        after = path.stat()
    except OSError:
        _raise("activity_source_unavailable")
    if not (
        _file_state(before)
        == _file_state(opened)
        == _file_state(closed)
        == _file_state(after)
    ):
        _raise("activity_source_changed")
    return digest.hexdigest()


def _hash_stable_source(path: Path, provider: ActivityProvider) -> str:
    if path.is_file():
        return _hash_stable_file(path)
    if provider is not ActivityProvider.CHATGPT or not path.is_dir() or path.is_symlink():
        _raise("activity_source_invalid")
    try:
        return read_chatgpt_export(path).source_sha256
    except (OSError, RuntimeError, ValueError):
        _raise("activity_source_invalid")


def _copy_stable_file(source: Path, destination: Path, expected_sha256: str) -> None:
    if not _ordinary_source(source):
        _raise("activity_source_invalid")
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        before = source.stat()
        digest = hashlib.sha256()
        with source.open("rb") as reader, destination.open("xb") as writer:
            opened = os.fstat(reader.fileno())
            while chunk := reader.read(1024 * 1024):
                digest.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
            closed = os.fstat(reader.fileno())
        after = source.stat()
    except (FileExistsError, OSError):
        try:
            destination.unlink()
        except OSError:
            pass
        _raise("activity_source_unavailable")
    if not (
        _file_state(before)
        == _file_state(opened)
        == _file_state(closed)
        == _file_state(after)
    ) or digest.hexdigest() != expected_sha256:
        try:
            destination.unlink()
        except OSError:
            pass
        _raise("activity_source_changed")


def _copy_stable_source(
    source: Path,
    destination: Path,
    provider: ActivityProvider,
    expected_sha256: str,
) -> None:
    if source.is_file():
        _copy_stable_file(source, destination, expected_sha256)
        return
    if provider is not ActivityProvider.CHATGPT or not source.is_dir():
        _raise("activity_source_invalid")
    try:
        before = read_chatgpt_export(source).source_sha256
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, destination, symlinks=False)
        copied = read_chatgpt_export(destination).source_sha256
        after = read_chatgpt_export(source).source_sha256
    except (OSError, RuntimeError, ValueError):
        shutil.rmtree(destination, ignore_errors=True)
        _raise("activity_source_changed")
    if before != expected_sha256 or copied != expected_sha256 or after != expected_sha256:
        shutil.rmtree(destination, ignore_errors=True)
        _raise("activity_source_changed")


def _sha256_file(path: Path) -> str:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        _raise("activity_immutable_artifact_mismatch")


def _promote_immutable(source: Path, destination: Path, expected_sha256: str) -> None:
    if destination.exists():
        if not _ordinary_source(destination) or _sha256_file(destination) != expected_sha256:
            _raise("activity_immutable_artifact_mismatch")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with source.open("rb") as reader, destination.open("xb") as writer:
            created = True
            digest = hashlib.sha256()
            while chunk := reader.read(1024 * 1024):
                digest.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        if digest.hexdigest() != expected_sha256:
            _raise("activity_immutable_artifact_mismatch")
    except ActivityImportError:
        if created:
            destination.unlink(missing_ok=True)
        raise
    except (FileExistsError, OSError):
        if created:
            destination.unlink(missing_ok=True)
        if (
            destination.exists()
            and _ordinary_source(destination)
            and _sha256_file(destination) == expected_sha256
        ):
            return
        _raise("activity_immutable_artifact_mismatch")


def _promote_immutable_source(
    source: Path,
    destination: Path,
    provider: ActivityProvider,
    expected_sha256: str,
) -> None:
    if source.is_file():
        _promote_immutable(source, destination, expected_sha256)
        return
    if provider is not ActivityProvider.CHATGPT or not source.is_dir():
        _raise("activity_immutable_artifact_mismatch")
    if destination.exists():
        try:
            matches = (
                destination.is_dir()
                and not destination.is_symlink()
                and read_chatgpt_export(destination).source_sha256 == expected_sha256
            )
        except (OSError, RuntimeError, ValueError):
            matches = False
        if not matches:
            _raise("activity_immutable_artifact_mismatch")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(source, destination)
    except OSError:
        if destination.exists():
            try:
                if read_chatgpt_export(destination).source_sha256 == expected_sha256:
                    return
            except (OSError, RuntimeError, ValueError):
                pass
        _raise("activity_immutable_artifact_mismatch")


def _atomic_write_bytes(destination: Path, raw: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def _date_for(snapshot: ConversationSnapshot, imported_at: str) -> str:
    for candidate in (snapshot.created_at, snapshot.updated_at, imported_at):
        if type(candidate) is not str:
            continue
        try:
            suffix = "+00:00" if candidate.endswith("Z") else ""
            parsed = datetime.fromisoformat(candidate.removesuffix("Z") + suffix)
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            return parsed.astimezone(UTC).date().isoformat()
    _raise("activity_snapshot_invalid")


def _slug(value: str) -> str:
    normalized = unicodedata.normalize("NFC", value)
    normalized = _WINDOWS_FORBIDDEN.sub(" ", normalized)
    normalized = " ".join(normalized.split()).strip(" .")
    return (normalized or "conversation")[:80].rstrip(" .")


def _stored_relative(provider: ActivityProvider, source: Path, source_sha256: str) -> str:
    if source.is_dir():
        return f"raw/{provider.value}/{source_sha256}"
    suffix = source.suffix.casefold()
    if not suffix or len(suffix) > 10 or not re.fullmatch(r"\.[a-z0-9]+", suffix):
        suffix = ".bin"
    return f"raw/{provider.value}/{source_sha256}{suffix}"


def _markdown_relative(snapshot: ConversationSnapshot, imported_at: str) -> str:
    day = _date_for(snapshot, imported_at)
    provider = "Codex" if snapshot.provider is ActivityProvider.CODEX else "ChatGPT"
    identity = hashlib.sha256(snapshot.source_conversation_id.encode("utf-8")).hexdigest()[:12]
    return f"01_Sources/AI对话/{provider}/{day[:4]}/{day[:7]}/{_slug(snapshot.title)}-{identity}.md"


def _codex_raw_relative(snapshot: ConversationSnapshot) -> str:
    identity = hashlib.sha256(snapshot.source_conversation_id.encode("utf-8")).hexdigest()[:16]
    return f"raw/codex/conversations/{identity}/{snapshot.content_sha256}.json"


def _data_artifact(paths: ActivityPaths, relative: str) -> Path:
    return paths.data_root / Path(relative)


def _vault_artifact(paths: ActivityPaths, relative: str) -> Path:
    return paths.vault_root / Path(relative)


def _frontmatter(markdown: str) -> dict[str, object]:
    if not markdown.startswith("---\n") or "\n---\n" not in markdown[4:]:
        _raise("activity_render_invalid")
    raw = markdown[4:].split("\n---\n", 1)[0]
    try:
        return load_bounded_frontmatter(raw)
    except UnsafeFrontmatter:
        _raise("activity_render_invalid")


def _validate_safe_content(snapshot: ConversationSnapshot, markdown: str) -> None:
    try:
        raw_identity = canonical_json_bytes(snapshot.raw_payload).decode("utf-8")
    except (TypeError, UnicodeError, ValueError):
        _raise("activity_snapshot_invalid")
    if scan_sensitive_document(raw_identity) or scan_sensitive_document(markdown):
        _raise("activity_sensitive_content")


def _plan(
    paths: ActivityPaths,
    manifest: ActivityManifest | None,
    provider: ActivityProvider,
    stored_relative: str,
    snapshots: Sequence[ConversationSnapshot],
    imported_at: str,
) -> tuple[_ConversationPlan, ...]:
    planned: list[_ConversationPlan] = []
    markdown_paths: set[str] = set()
    for snapshot in snapshots:
        if not isinstance(snapshot, ConversationSnapshot) or snapshot.provider is not provider:
            _raise("activity_snapshot_invalid")
        if manifest is not None:
            previous = manifest.latest_conversation(provider, snapshot.source_conversation_id)
        else:
            previous = None
        if previous is not None:
            markdown_relative = previous.markdown_path
        else:
            markdown_relative = _markdown_relative(snapshot, imported_at)
        if provider is ActivityProvider.CHATGPT:
            raw_relative = stored_relative
        else:
            raw_relative = _codex_raw_relative(snapshot)
        if markdown_relative in markdown_paths:
            _raise("activity_view_collision")
        markdown_paths.add(markdown_relative)
        markdown_sha256 = stored_relative.rsplit("/", 1)[-1].split(".", 1)[0]
        markdown = render_transcript(
            snapshot,
            provenance_sha256=markdown_sha256,
            imported_at=imported_at,
        )
        _frontmatter(markdown)
        _validate_safe_content(snapshot, markdown)
        if previous is None:
            state = "created"
        elif previous.latest_content_sha256 == snapshot.content_sha256:
            state = "unchanged"
        else:
            state = "updated"
        planned.append(
            _ConversationPlan(
                snapshot=snapshot,
                previous=previous,
                raw_relative=raw_relative,
                markdown_relative=markdown_relative,
                markdown=markdown.encode("utf-8"),
                state=state,
            )
        )
    return tuple(planned)


def _repair_completed_views(paths: ActivityPaths, planned: Sequence[_ConversationPlan]) -> None:
    for item in planned:
        if (
            item.previous is None
            or item.previous.latest_content_sha256 != item.snapshot.content_sha256
        ):
            continue
        destination = _vault_artifact(paths, item.markdown_relative)
        paths.relative_to_vault(destination)
        replacement = item.markdown
        if destination.is_file():
            try:
                existing = destination.read_text(encoding="utf-8")
                metadata = _frontmatter(existing)
                imported_at = metadata.get("imported_at")
                if type(imported_at) is str:
                    provenance = _frontmatter(item.markdown.decode("utf-8"))[
                        "provenance_source_sha256"
                    ]
                    assert isinstance(provenance, str)
                    replacement = render_transcript(
                        item.snapshot,
                        provenance_sha256=provenance.removeprefix("sha256:"),
                        imported_at=imported_at,
                    ).encode("utf-8")
            except (OSError, UnicodeError, ActivityImportError):
                metadata = {}
            if (
                metadata.get("provenance_source_sha256")
                == _frontmatter(item.markdown.decode("utf-8"))["provenance_source_sha256"]
                and metadata.get("conversation_version_sha256")
                == f"sha256:{item.snapshot.content_sha256}"
                and destination.read_bytes() == replacement
            ):
                continue
        paths.relative_to_vault(destination)
        _atomic_write_bytes(destination, replacement)


def _archive_chatgpt_attachments(source: Path, paths: ActivityPaths) -> None:
    dest_root = paths.data_root / "attachments"
    if source.is_dir():
        for prefix in ("attachments", "files", "audio", "dalle-generations"):
            sub = source / prefix
            if sub.is_dir():
                for item in sub.rglob("*"):
                    if item.is_file() and not item.is_symlink():
                        rel = item.relative_to(source)
                        target = dest_root / rel
                        try:
                            paths.relative_to_data(target)
                            _atomic_write_bytes(target, item.read_bytes())
                        except ActivityPathError:
                            pass
    elif source.is_file():
        import zipfile
        try:
            with zipfile.ZipFile(source, "r") as archive:
                for name in archive.namelist():
                    parts = Path(name).parts
                    if parts and parts[0] in ("attachments", "files", "audio", "dalle-generations"):
                        if not name.endswith("/") and not name.endswith("\\"):
                            target = dest_root / Path(name)
                            try:
                                paths.relative_to_data(target)
                                _atomic_write_bytes(target, archive.read(name))
                            except ActivityPathError:
                                pass
        except (zipfile.BadZipFile, OSError):
            pass



def import_snapshots(
    paths: ActivityPaths,
    manifest: ActivityManifest | None,
    provider: ActivityProvider,
    source_path: Path,
    source_sha256: str,
    snapshots: Sequence[ConversationSnapshot],
    *,
    apply: bool,
) -> ImportResult:
    """Plan or atomically publish one provider source and its conversation views."""

    if (
        not isinstance(paths, ActivityPaths)
        or type(apply) is not bool
        or type(source_sha256) is not str
        or not _SHA256.fullmatch(source_sha256)
    ):
        _raise("activity_import_invalid")
    try:
        normalized_provider = ActivityProvider(provider)
    except (TypeError, ValueError):
        _raise("activity_import_invalid")
    if isinstance(snapshots, (str, bytes)):
        _raise("activity_snapshot_invalid")
    source = Path(source_path)
    if _hash_stable_source(source, normalized_provider) != source_sha256:
        _raise("activity_source_changed")
    imported_at = _now()
    stored_relative = _stored_relative(normalized_provider, source, source_sha256)
    planned = _plan(
        paths, manifest, normalized_provider, stored_relative, tuple(snapshots), imported_at
    )
    created = sum(item.state == "created" for item in planned)
    updated = sum(item.state == "updated" for item in planned)
    unchanged = sum(item.state == "unchanged" for item in planned)
    relative_paths = tuple(
        dict.fromkeys((stored_relative, *(item.markdown_relative for item in planned)))
    )
    if not apply:
        return ImportResult(
            provider=normalized_provider,
            source_sha256_prefix=source_sha256[:12],
            created=created,
            updated=updated,
            unchanged=unchanged,
            status="dry_run",
            relative_paths=relative_paths,
        )
    if manifest is None:
        _raise("activity_manifest_required")

    run_id = uuid.uuid4().hex
    staging = paths.data_root / "staging" / run_id
    staged_source = staging / "source"
    raw_destination = _data_artifact(paths, stored_relative)
    import_id: int | None = None
    try:
        paths.relative_to_data(staging)
        paths.relative_to_data(raw_destination)
        _copy_stable_source(
            source,
            staged_source,
            normalized_provider,
            source_sha256,
        )
        _promote_immutable_source(
            staged_source,
            raw_destination,
            normalized_provider,
            source_sha256,
        )
        for item in planned:
            if normalized_provider is ActivityProvider.CODEX:
                raw = canonical_json_bytes(item.snapshot.raw_payload)
                staged_snapshot = staging / item.snapshot.content_sha256
                _atomic_write_bytes(staged_snapshot, raw)
                destination = _data_artifact(paths, item.raw_relative)
                paths.relative_to_data(destination)
                _promote_immutable(staged_snapshot, destination, hashlib.sha256(raw).hexdigest())

        record = manifest.begin_import(normalized_provider, source_sha256, stored_relative)
        if record.status == "completed":
            _repair_completed_views(paths, planned)
            return ImportResult(
                provider=normalized_provider,
                source_sha256_prefix=source_sha256[:12],
                created=created,
                updated=updated,
                unchanged=unchanged,
                status="already_imported",
                relative_paths=relative_paths,
            )
        import_id = record.import_id
        for item in planned:
            markdown_destination = _vault_artifact(paths, item.markdown_relative)
            paths.relative_to_vault(markdown_destination)
            _atomic_write_bytes(markdown_destination, item.markdown)
            manifest.record_conversation_version(
                import_id,
                item.snapshot,
                item.raw_relative,
                item.markdown_relative,
            )

        if normalized_provider is ActivityProvider.CHATGPT:
            _archive_chatgpt_attachments(source, paths)

        conversations = manifest.list_conversations()
        index_markdown = render_transcript_index(conversations).encode("utf-8")
        index_dest = paths.transcript_root / "AI对话索引.md"
        paths.relative_to_vault(index_dest)
        _atomic_write_bytes(index_dest, index_markdown)

        receipt_payload = {
            "schema": "ai_activity_import_receipt",
            "version": 1,
            "timestamp": imported_at,
            "provider": normalized_provider.value,
            "source_sha256": source_sha256,
            "created": created,
            "updated": updated,
            "unchanged": unchanged,
            "status": "completed",
            "relative_paths": list(relative_paths),
        }
        receipt_bytes = canonical_json_bytes(receipt_payload)
        ts_clean = imported_at.replace(":", "").replace("-", "")
        receipt_name = f"{ts_clean}_{uuid.uuid4().hex[:8]}.json"
        receipt_dest = paths.data_root / "audit" / receipt_name
        paths.relative_to_data(receipt_dest)
        _atomic_write_bytes(receipt_dest, receipt_bytes)

        manifest.complete_import(import_id, completed_at=imported_at)
        import_id = None
    except ActivityImportError:
        if import_id is not None:
            try:
                manifest.fail_import(import_id, ActivityErrorCode.IMPORT_FAILURE)
            except (RuntimeError, ValueError):
                pass
        raise
    except (ActivityPathError, OSError, RuntimeError, UnicodeError, ValueError):
        if import_id is not None:
            try:
                manifest.fail_import(import_id, ActivityErrorCode.IMPORT_FAILURE)
            except (RuntimeError, ValueError):
                pass
        _raise("activity_import_failure")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        try:
            staging.parent.rmdir()
        except OSError:
            pass
    return ImportResult(
        provider=normalized_provider,
        source_sha256_prefix=source_sha256[:12],
        created=created,
        updated=updated,
        unchanged=unchanged,
        status="completed",
        relative_paths=relative_paths,
    )


def import_chatgpt(
    paths: ActivityPaths,
    source_path: Path,
    *,
    apply: bool,
    manifest: ActivityManifest | None = None,
) -> ImportResult:
    """Parse and import one official ChatGPT export."""

    exported = read_chatgpt_export(Path(source_path))
    owned_manifest = manifest
    if owned_manifest is None:
        if apply:
            owned_manifest = ActivityManifest.initialize(paths.manifest)
        else:
            owned_manifest = ActivityManifest.open_existing(paths.manifest)
    try:
        return import_snapshots(
            paths,
            owned_manifest,
            ActivityProvider.CHATGPT,
            exported.source_path,
            exported.source_sha256,
            exported.snapshots,
            apply=apply,
        )
    finally:
        if manifest is None and owned_manifest is not None:
            owned_manifest.close()


def import_codex(
    paths: ActivityPaths,
    snapshots: Sequence[ConversationSnapshot],
    *,
    apply: bool,
    manifest: ActivityManifest | None = None,
) -> ImportResult:
    """Import a deterministic bundle of complete Codex thread snapshots."""

    frozen = tuple(snapshots)
    bundle = canonical_json_bytes([snapshot.raw_payload for snapshot in frozen]) + b"\n"
    with tempfile.TemporaryDirectory(prefix="personal-rag-codex-import-") as temporary:
        source = Path(temporary) / "codex.json"
        source.write_bytes(bundle)
        owned_manifest = manifest
        if owned_manifest is None:
            if apply:
                owned_manifest = ActivityManifest.initialize(paths.manifest)
            else:
                owned_manifest = ActivityManifest.open_existing(paths.manifest)
        try:
            return import_snapshots(
                paths,
                owned_manifest,
                ActivityProvider.CODEX,
                source,
                hashlib.sha256(bundle).hexdigest(),
                frozen,
                apply=apply,
            )
        finally:
            if manifest is None and owned_manifest is not None:
                owned_manifest.close()
