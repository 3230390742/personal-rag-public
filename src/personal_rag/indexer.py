"""Incremental, safety-aware document indexing."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from .chunking import chunk_segments
from .config import Settings
from .documents import is_unsafe_source_root, iter_document_paths, load_document
from .manifest import Manifest, ManifestEntry
from .models import IndexStats
from .safety import mark_sensitive_chunks
from .vector_store import VectorStore

INDEX_SCHEMA_VERSION = 2


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _is_within(path: Path, roots: Iterable[Path]) -> bool:
    resolved = path.resolve()
    for root in roots:
        try:
            resolved.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False


def build_index_signature(settings: Settings) -> str:
    configuration = {
        "schema_version": INDEX_SCHEMA_VERSION,
        "collection": settings.collection_name,
        "embedding_model": settings.embedding_model,
        "embedding_revision": settings.embedding_revision,
        "chunk_size": settings.chunk_size,
        "chunk_overlap": settings.chunk_overlap,
        "max_file_mib": settings.max_file_mib,
        "hybrid_search": settings.hybrid_search,
    }
    encoded = json.dumps(configuration, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def index_readiness_issues(
    settings: Settings,
    manifest: Manifest,
    *,
    vector_count: int | None = None,
) -> list[str]:
    """Return reasons queries must wait for a complete, coherent index."""

    issues: list[str] = []
    if manifest.signature != build_index_signature(settings):
        issues.append("索引配置已变化，需要重新同步")
    transitional = sum(
        entry.status in {"stale", "indexing"} for entry in manifest.entries.values()
    )
    if transitional:
        issues.append(f"仍有 {transitional} 个文档等待同步")
    expected_count = sum(
        entry.chunk_count for entry in manifest.entries.values() if entry.status == "indexed"
    )
    if vector_count is not None and vector_count != expected_count:
        issues.append("向量库与索引清单数量不一致")
    return issues


class KnowledgeIndexer:
    """Synchronise source directories into the local vector collection."""

    def __init__(self, settings: Settings, store: VectorStore) -> None:
        self.settings = settings
        self.store = store
        self.manifest = Manifest(settings.manifest_path)

    def index(
        self,
        source_dirs: Iterable[Path] | None = None,
        *,
        rebuild: bool = False,
        batch_size: int = 64,
    ) -> IndexStats:
        self.settings.validate()
        configured_sources = source_dirs or self.settings.source_dirs
        # Keep the root itself unresolved so document discovery can reject a source
        # that is a symlink or Windows junction rather than silently following it.
        roots = [Path(path).expanduser().absolute() for path in configured_sources]
        if not roots:
            raise ValueError("至少需要一个知识来源目录")
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")

        stats = IndexStats()
        expected_signature = build_index_signature(self.settings)
        signature_changed = self.manifest.signature != expected_signature
        expected_points = sum(
            entry.chunk_count
            for entry in self.manifest.entries.values()
            if entry.status == "indexed"
        )
        has_transitional_entries = any(
            entry.status in {"stale", "indexing"} for entry in self.manifest.entries.values()
        )
        store_inconsistent = (
            not has_transitional_entries and self.store.count() != expected_points
        )
        if signature_changed and self.manifest.entries:
            stats.warnings.append("索引配置已变化，将重新处理现有文档")
        if store_inconsistent and self.manifest.entries:
            stats.warnings.append("向量库与索引清单数量不一致，将重新处理现有文档")
        if signature_changed or store_inconsistent or rebuild:
            for entry in self.manifest.entries.values():
                if signature_changed or store_inconsistent or _is_within(Path(entry.path), roots):
                    entry.status = "stale"
            self.manifest.signature = expected_signature
            self.manifest.save()

        paths: list[Path] = []
        complete_roots: list[Path] = []
        for root in roots:
            if is_unsafe_source_root(root):
                stats.warnings.append(f"来源根目录是符号链接或重解析点，保留已有索引: {root}")
                continue
            root_warnings: list[str] = []
            paths.extend(iter_document_paths(root, warnings=root_warnings))
            incomplete = any(
                warning.startswith(("无法读取目录", "路径不存在或不可读"))
                for warning in root_warnings
            )
            if not incomplete:
                complete_roots.append(root)
            else:
                stats.warnings.append(f"来源扫描不完整，保留其已有索引: {root}")
            stats.warnings.extend(root_warnings)
        stats.discovered = len(paths)
        discovered_keys = {Manifest.key(path.resolve()) for path in paths}

        # Remove files that disappeared from the roots being synchronised. Entries from
        # other roots remain untouched when a caller indexes only one directory.
        for key, entry in list(self.manifest.entries.items()):
            entry_path = Path(entry.path)
            if _is_within(entry_path, complete_roots) and key not in discovered_keys:
                self.store.delete_by_source(entry.path)
                self.manifest.entries.pop(key, None)
                stats.deleted += 1

        max_bytes = self.settings.max_file_mib * 1024 * 1024
        for source in paths:
            path = source.resolve()
            try:
                stat = path.stat()
            except OSError as exc:
                stats.failed += 1
                stats.warnings.append(f"无法读取文件属性 {path}: {exc}")
                continue

            existing = self.manifest.get(path)
            if stat.st_size > max_bytes:
                if existing:
                    self.store.delete_by_source(existing.path)
                warning = f"文件超过 {self.settings.max_file_mib} MiB，已跳过: {path}"
                self.manifest.set(
                    path,
                    ManifestEntry(
                        path=str(path),
                        size=stat.st_size,
                        mtime_ns=stat.st_mtime_ns,
                        sha256="",
                        chunk_count=0,
                        status="skipped",
                        warning=warning,
                    ),
                )
                stats.skipped += 1
                stats.warnings.append(warning)
                continue

            was_indexed = existing is not None and existing.status == "indexed"
            file_hash: str | None = None
            unchanged_metadata = (
                was_indexed
                and existing is not None
                and existing.size == stat.st_size
                and existing.mtime_ns == stat.st_mtime_ns
            )
            if unchanged_metadata and not rebuild:
                try:
                    file_hash = _sha256(path)
                except Exception as exc:
                    self.manifest.set(
                        path,
                        ManifestEntry(
                            path=str(path),
                            size=stat.st_size,
                            mtime_ns=stat.st_mtime_ns,
                            sha256=existing.sha256 if existing else "",
                            chunk_count=existing.chunk_count if existing else 0,
                            status="indexing",
                        ),
                    )
                    self.manifest.save()
                    stats.failed += 1
                    stats.warnings.append(
                        f"校验失败 {path}: {type(exc).__name__}: {exc}"
                    )
                    continue
                if existing is not None and existing.sha256 == file_hash:
                    stats.unchanged += 1
                    continue

            self.manifest.set(
                path,
                ManifestEntry(
                    path=str(path),
                    size=stat.st_size,
                    mtime_ns=stat.st_mtime_ns,
                    sha256=existing.sha256 if existing else "",
                    chunk_count=existing.chunk_count if existing else 0,
                    status="indexing",
                ),
            )
            # Query readiness must become false before hashing or parsing, since either
            # operation can fail while stale vectors from the old file still exist.
            self.manifest.save()

            try:
                if file_hash is None:
                    file_hash = _sha256(path)
                if (
                    not rebuild
                    and was_indexed
                    and existing is not None
                    and existing.sha256 == file_hash
                ):
                    existing.size = stat.st_size
                    existing.mtime_ns = stat.st_mtime_ns
                    existing.status = "indexed"
                    self.manifest.set(path, existing)
                    self.manifest.save()
                    stats.unchanged += 1
                    continue

                parse_warnings: list[str] = []
                segments = load_document(path, warnings=parse_warnings)
                parse_failures = [
                    warning for warning in parse_warnings if warning.startswith("解析文件失败")
                ]
                if parse_failures:
                    raise RuntimeError("；".join(parse_failures))
                candidate_chunks = mark_sensitive_chunks(
                    chunk_segments(
                        segments,
                        max_chars=self.settings.chunk_size,
                        overlap_chars=self.settings.chunk_overlap,
                    )
                )
                stats.warnings.extend(parse_warnings)
                sensitive_count = sum(chunk.sensitive for chunk in candidate_chunks)
                chunks = [chunk for chunk in candidate_chunks if not chunk.sensitive]

                # Replacement is path-scoped and deterministic, so an interrupted run can
                # be safely retried without accumulating stale chunks.
                self.manifest.set(
                    path,
                    ManifestEntry(
                        path=str(path),
                        size=stat.st_size,
                        mtime_ns=stat.st_mtime_ns,
                        sha256=file_hash,
                        chunk_count=0,
                        status="indexing",
                    ),
                )
                self.manifest.save()
                self.store.delete_by_source(str(path))
                if not chunks:
                    if sensitive_count:
                        warning = f"所有片段均疑似包含敏感信息，未写入向量库: {path}"
                    else:
                        warning = f"没有可索引文本，可能需要 OCR 或格式转换: {path}"
                    self.manifest.set(
                        path,
                        ManifestEntry(
                            path=str(path),
                            size=stat.st_size,
                            mtime_ns=stat.st_mtime_ns,
                            sha256=file_hash,
                            chunk_count=0,
                            status="skipped",
                            warning=warning,
                        ),
                    )
                    stats.skipped += 1
                    stats.warnings.append(warning)
                    continue

                for offset in range(0, len(chunks), batch_size):
                    self.store.upsert_chunks(chunks[offset : offset + batch_size])

                if sensitive_count:
                    stats.warnings.append(
                        f"{path}: {sensitive_count} 个片段疑似包含敏感信息，已完全排除"
                    )
                self.manifest.set(
                    path,
                    ManifestEntry(
                        path=str(path),
                        size=stat.st_size,
                        mtime_ns=stat.st_mtime_ns,
                        sha256=file_hash,
                        chunk_count=len(chunks),
                    ),
                )
                stats.indexed += 1
                stats.chunks += len(chunks)
            except Exception as exc:  # keep one damaged file from aborting the full scan
                stats.failed += 1
                stats.warnings.append(f"索引失败 {path}: {type(exc).__name__}: {exc}")

            # Preserve progress during long first-time embedding runs.
            self.manifest.save()

        self.manifest.save()
        self._save_report(stats, roots)
        return stats

    def _save_report(self, stats: IndexStats, roots: list[Path]) -> None:
        """Persist warnings without document text so OCR/format work is auditable."""

        report_dir = self.settings.data_dir / "logs"
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path = report_dir / "latest-index-report.json"
        temporary = report_path.with_suffix(".json.tmp")
        created_at = datetime.now(UTC)
        payload = {
            "created_at": created_at.isoformat(),
            "sources": [str(root) for root in roots],
            "stats": asdict(stats),
        }
        rendered = json.dumps(payload, ensure_ascii=False, indent=2)
        temporary.write_text(rendered, encoding="utf-8")
        os.replace(temporary, report_path)
        archived = report_dir / f"index-report-{created_at:%Y%m%d-%H%M%SZ}.json"
        archived.write_text(rendered, encoding="utf-8")
