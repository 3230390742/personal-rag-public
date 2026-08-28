"""Content-free proof that a complete private review was safely published."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from personal_rag.profile_types import PathIdentity, make_path_identity
from personal_rag.profiles import REGISTERED_VAULT_ALIAS, REGISTERED_VAULT_FINAL
from personal_rag.safe_capture import capture_file
from personal_rag.safety import scan_sensitive_document
from personal_rag.source_policy import UnsafeFrontmatter, load_bounded_frontmatter
from personal_rag.strict_json import strict_json_loads

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
PRODUCTION_SOURCE_ROOT_ID = "vault-main-v1"
PRODUCTION_REVIEWED_PREFIX = PurePosixPath("01_Sources/聊天审核")
PRODUCTION_VAULT_ROOTS = tuple(
    dict.fromkeys((REGISTERED_VAULT_ALIAS, REGISTERED_VAULT_FINAL))
)


class ReceiptIdentityError(ValueError):
    pass


def registered_production_vault_roots() -> tuple[Path, ...]:
    return PRODUCTION_VAULT_ROOTS


@dataclass(frozen=True, slots=True)
class ReceiptIdentityContext:
    source_root_id: str
    vault_root: Path
    reviewed_prefix: PurePosixPath

    def validate_publication_root(self, reviewed_root: Path, *, production: bool = False) -> None:
        if production and (
            self.source_root_id != PRODUCTION_SOURCE_ROOT_ID
            or self.reviewed_prefix != PRODUCTION_REVIEWED_PREFIX
        ):
            raise ReceiptIdentityError("publication identity is not production canonical")
        vault = self.vault_root.resolve(strict=True)
        if production:
            registered: list[Path] = []
            for root in registered_production_vault_roots():
                try:
                    registered.append(root.resolve(strict=True))
                except OSError:
                    continue
            if not any(_same_final_identity(vault, root) for root in registered):
                raise ReceiptIdentityError("vault root is not a registered production identity")
        expected = self.vault_root.joinpath(*self.reviewed_prefix.parts)
        if _lexical(reviewed_root) != _lexical(expected):
            raise ReceiptIdentityError("publication target does not match canonical prefix")
        if os.path.lexists(expected) and not expected.is_dir():
            raise ReceiptIdentityError("reviewed publication target must be a directory")
        current = expected
        existing: list[Path] = []
        while not os.path.lexists(current):
            if current == self.vault_root or current.parent == current:
                break
            current = current.parent
        while _lexical(current) != _lexical(self.vault_root):
            existing.append(current)
            if current.parent == current:
                raise ReceiptIdentityError("publication target is outside vault")
            current = current.parent
        for path in existing:
            if path.is_symlink() or _is_reparse(path):
                raise ReceiptIdentityError("publication target has nested reparse")
            try:
                path.resolve(strict=True).relative_to(vault)
            except (OSError, ValueError) as error:
                raise ReceiptIdentityError("publication parent changed final identity") from error

    def identity_for(self, published_file: Path) -> PathIdentity:
        self.validate_publication_root(
            self.vault_root.joinpath(*self.reviewed_prefix.parts), production=False
        )
        try:
            relative = _lexical(published_file).relative_to(_lexical(self.vault_root))
        except ValueError as error:
            raise ReceiptIdentityError("published file is outside canonical vault") from error
        expected_prefix = PurePosixPath(*self.reviewed_prefix.parts)
        relative_posix = PurePosixPath(relative.as_posix())
        if not relative_posix.is_relative_to(expected_prefix):
            raise ReceiptIdentityError("published file is outside reviewed prefix")
        return make_path_identity(self.source_root_id, relative_posix.as_posix())

    def identity_for_staged(
        self, stage_root: Path, staged_file: Path, reviewed_target: Path
    ) -> PathIdentity:
        self.validate_publication_root(reviewed_target, production=False)
        try:
            relative = _lexical(staged_file).relative_to(_lexical(stage_root))
        except ValueError as error:
            raise ReceiptIdentityError("staged file is outside approved stage") from error
        if any(part in {"", ".", ".."} for part in relative.parts):
            raise ReceiptIdentityError("unsafe staged path")
        return make_path_identity(
            self.source_root_id,
            (self.reviewed_prefix / PurePosixPath(relative.as_posix())).as_posix(),
        )


@dataclass(frozen=True, slots=True)
class ReviewedDocumentBinding:
    document_id_hash: str
    content_sha256: str
    provenance_source_sha256: str

    def __post_init__(self) -> None:
        for value in (
            self.document_id_hash,
            self.content_sha256,
            self.provenance_source_sha256,
        ):
            if not _HEX64.fullmatch(value):
                raise ValueError("receipt digest must be lowercase SHA-256")


@dataclass(frozen=True, slots=True)
class ReviewReceipt:
    version: int
    success: bool
    published: bool
    run_mode: Literal["full"]
    full_coverage: Literal[True]
    max_files: Literal[0]
    input_files: int
    processed_files: int
    pii_findings: Literal[0]
    errors: Literal[0]
    audit_id: str
    pipeline_digest: str
    model_digest: str
    input_inventory_sha256: str
    coverage_sha256: str
    published_tree_sha256: str
    documents: tuple[ReviewedDocumentBinding, ...]

    def __post_init__(self) -> None:
        integer_fields = (
            self.version,
            self.max_files,
            self.input_files,
            self.processed_files,
            self.pii_findings,
            self.errors,
        )
        if any(type(value) is not int for value in integer_fields):
            raise ValueError("receipt count fields must be exact integers")
        if not self.is_complete:
            raise ValueError("receipt must prove complete successful coverage")
        for value in (
            self.audit_id,
            self.pipeline_digest,
            self.model_digest,
            self.input_inventory_sha256,
            self.coverage_sha256,
            self.published_tree_sha256,
        ):
            if not _HEX64.fullmatch(value):
                raise ValueError("receipt digest must be lowercase SHA-256")
        if tuple(sorted(self.documents, key=lambda item: item.document_id_hash)) != self.documents:
            raise ValueError("receipt document bindings must be sorted")
        if len({item.document_id_hash for item in self.documents}) != len(self.documents):
            raise ValueError("receipt document bindings must be unique")
        if self.published_tree_sha256 != _tree_digest(self.documents):
            raise ValueError("receipt published tree digest does not match document bindings")

    @property
    def is_complete(self) -> bool:
        return (
            self.version == 1
            and self.success is True
            and self.published is True
            and self.run_mode == "full"
            and self.full_coverage is True
            and self.max_files == 0
            and self.input_files >= 0
            and self.processed_files == self.input_files
            and self.coverage_sha256 == self.input_inventory_sha256
            and self.pii_findings == 0
            and self.errors == 0
        )

    def model_dump(self) -> dict[str, object]:
        return asdict(self)

    def model_dump_json(self) -> str:
        return json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def model_validate_json(cls, raw: str) -> ReviewReceipt:
        data = strict_json_loads(raw)
        allowed = {
            "version",
            "success",
            "published",
            "run_mode",
            "full_coverage",
            "max_files",
            "input_files",
            "processed_files",
            "pii_findings",
            "errors",
            "audit_id",
            "pipeline_digest",
            "model_digest",
            "input_inventory_sha256",
            "coverage_sha256",
            "published_tree_sha256",
            "documents",
        }
        if not isinstance(data, dict) or set(data) != allowed:
            raise ValueError("invalid receipt schema")
        documents = data.get("documents")
        if not isinstance(documents, list):
            raise ValueError("invalid receipt document bindings")
        data["documents"] = tuple(ReviewedDocumentBinding(**item) for item in documents)
        return cls(**data)


@dataclass(frozen=True, slots=True)
class SampleReport:
    version: int
    run_mode: Literal["sample"]
    input_files: int
    processed_files: int
    pii_findings: int
    errors: int
    published: bool

    def __post_init__(self) -> None:
        counts = (
            self.version,
            self.input_files,
            self.processed_files,
            self.pii_findings,
            self.errors,
        )
        if any(type(value) is not int for value in counts):
            raise ValueError("sample report counts must be exact integers")
        if type(self.published) is not bool:
            raise ValueError("sample report published must be an exact boolean")
        if self.version != 1 or self.run_mode != "sample":
            raise ValueError("invalid sample report")
        if min(self.input_files, self.processed_files, self.pii_findings, self.errors) < 0:
            raise ValueError("sample report counts must be non-negative")
        if self.processed_files > self.input_files:
            raise ValueError("sample report cannot exceed input inventory")

    def model_dump(self) -> dict[str, object]:
        return asdict(self)

    def model_dump_json(self) -> str:
        return json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def model_validate_json(cls, raw: str) -> SampleReport:
        data = strict_json_loads(raw)
        expected = {
            "version",
            "run_mode",
            "input_files",
            "processed_files",
            "pii_findings",
            "errors",
            "published",
        }
        if not isinstance(data, dict) or set(data) != expected:
            raise ValueError("invalid sample report schema")
        return cls(**data)


@dataclass(frozen=True, slots=True)
class ReceiptVerification:
    valid: bool
    code: str
    documents: tuple[VerifiedReviewedDocument, ...] = ()


@dataclass(frozen=True, slots=True)
class VerifiedReviewedDocument:
    """Exact bytes and parsed metadata proven by one receipt verification pass."""

    path: Path
    binding: ReviewedDocumentBinding
    raw: bytes
    size: int
    mtime_ns: int
    text: str
    metadata: dict[str, object]


def _capture_documents(
    context: ReceiptIdentityContext,
    reviewed_root: Path,
    *,
    published_root: Path | None = None,
) -> tuple[VerifiedReviewedDocument, ...]:
    result: list[VerifiedReviewedDocument] = []
    for path in _safe_markdown_files(reviewed_root):
        capture_root = reviewed_root if published_root is not None else context.vault_root
        captured = capture_file(path, expected_root=capture_root)
        raw = captured.raw
        text = raw.decode("utf-8")
        metadata = _frontmatter(text)
        if {"source_hash", "review_model"}.intersection(metadata):
            raise ValueError("reviewed note contains forbidden legacy metadata")
        provenance_field = metadata.get("provenance_source_sha256")
        if not isinstance(provenance_field, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", provenance_field
        ):
            raise ValueError("reviewed note lacks strict provenance sha256 digest")
        provenance = provenance_field.removeprefix("sha256:")
        identity = (
            context.identity_for_staged(reviewed_root, path, published_root)
            if published_root is not None
            else context.identity_for(path)
        )
        result.append(
            VerifiedReviewedDocument(
                path=captured.final_path,
                binding=ReviewedDocumentBinding(
                    document_id_hash=identity.document_id_hash,
                    content_sha256=hashlib.sha256(raw).hexdigest(),
                    provenance_source_sha256=provenance,
                ),
                raw=raw,
                size=captured.size,
                mtime_ns=captured.mtime_ns,
                text=text,
                metadata=metadata,
            )
        )
    return tuple(sorted(result, key=lambda item: item.binding.document_id_hash))


def _bindings(
    context: ReceiptIdentityContext,
    reviewed_root: Path,
    *,
    published_root: Path | None = None,
) -> tuple[ReviewedDocumentBinding, ...]:
    captured = _capture_documents(context, reviewed_root, published_root=published_root)
    return tuple(item.binding for item in captured)


def _tree_digest(bindings: tuple[ReviewedDocumentBinding, ...]) -> str:
    payload = [
        {
            "document_id_hash": item.document_id_hash,
            "content_sha256": item.content_sha256,
        }
        for item in sorted(bindings, key=lambda item: item.document_id_hash)
    ]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def make_review_receipt(
    *,
    context: ReceiptIdentityContext,
    reviewed_root: Path,
    audit_id: str,
    pipeline_digest: str,
    model_digest: str,
    input_files: int,
    processed_files: int,
    input_inventory_sha256: str,
    coverage_sha256: str,
    published_root: Path | None = None,
) -> ReviewReceipt:
    bindings = _bindings(context, reviewed_root, published_root=published_root)
    return ReviewReceipt(
        version=1,
        success=True,
        published=True,
        run_mode="full",
        full_coverage=True,
        max_files=0,
        input_files=input_files,
        processed_files=processed_files,
        pii_findings=0,
        errors=0,
        audit_id=audit_id,
        pipeline_digest=pipeline_digest,
        model_digest=model_digest,
        input_inventory_sha256=input_inventory_sha256,
        coverage_sha256=coverage_sha256,
        published_tree_sha256=_tree_digest(bindings),
        documents=bindings,
    )


def verify_reviewed_tree(
    context: ReceiptIdentityContext, reviewed_root: Path, receipt: ReviewReceipt
) -> ReceiptVerification:
    if not receipt.is_complete:
        return ReceiptVerification(False, "receipt_incomplete")
    try:
        context.validate_publication_root(reviewed_root, production=False)
        captured = _capture_documents(context, reviewed_root)
        bindings = tuple(item.binding for item in captured)
    except (OSError, UnicodeError, ValueError, UnsafeFrontmatter):
        return ReceiptVerification(False, "reviewed_tree_invalid")
    if bindings != receipt.documents or _tree_digest(bindings) != receipt.published_tree_sha256:
        return ReceiptVerification(False, "published_tree_mismatch")
    for item in captured:
        text = item.text
        metadata = item.metadata
        if not (
            metadata.get("status") == "active"
            and metadata.get("review_status") == "reviewed"
            and metadata.get("scope") == "personal_memory"
            and metadata.get("local_only") is True
            and metadata.get("audit_id") == receipt.audit_id
            and isinstance(metadata.get("review_pipeline"), str)
        ):
            return ReceiptVerification(False, "review_metadata_invalid")
        if scan_sensitive_document(text):
            return ReceiptVerification(False, "pii_detected")
    return ReceiptVerification(True, "valid", captured)


def _frontmatter(text: str) -> dict[str, object]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n"):
        raise UnsafeFrontmatter("frontmatter missing")
    if "\n---\n" not in normalized:
        raise UnsafeFrontmatter("frontmatter closing delimiter missing")
    raw = normalized.split("\n---\n", 1)[0].removeprefix("---\n")
    return load_bounded_frontmatter(raw)


def _safe_markdown_files(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink() or _is_reparse(root):
        raise ValueError("reviewed root is not a plain directory")
    result: list[Path] = []
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in directories:
            directory = current_path / name
            if directory.is_symlink() or _is_reparse(directory):
                raise ValueError("reviewed tree contains a linked directory")
        directories[:] = sorted(directories)
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink() or _is_reparse(path):
                raise ValueError("reviewed tree contains a linked file")
            if path.suffix.casefold() != ".md":
                raise ValueError("reviewed tree contains a non-Markdown file")
            result.append(path)
    return sorted(result, key=lambda path: path.relative_to(root).as_posix())


def _lexical(path: Path) -> Path:
    return Path(os.path.abspath(path))


def _same_final_identity(first: Path, second: Path) -> bool:
    try:
        return os.path.samefile(first, second)
    except OSError:
        return first.resolve(strict=True) == second.resolve(strict=True)


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return path.is_symlink()
