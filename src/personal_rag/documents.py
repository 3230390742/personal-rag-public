"""Document discovery and text extraction for the ingestion pipeline."""

from __future__ import annotations

import csv
import io
import os
import posixpath
import stat
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from xml.etree import ElementTree

if TYPE_CHECKING:
    from personal_rag.models import DocumentSegment

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".pdf",
        ".docx",
        ".pptx",
        ".xlsx",
        ".csv",
        ".html",
        ".htm",
        ".epub",
    }
)
LEGACY_EXTENSIONS = frozenset({".doc", ".xls"})
_ARCHIVE_EXTENSIONS = frozenset({".docx", ".pptx", ".xlsx", ".epub"})
_MAX_ARCHIVE_MEMBERS = 10_000
_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
_MAX_ARCHIVE_RATIO = 1_000

_EXCLUDED_DIRECTORY_NAMES = frozenset(
    {
        ".cache",
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".svn",
        ".venv",
        "__pycache__",
        "build",
        "cache",
        "caches",
        "dist",
        "node_modules",
        "out",
        "target",
        "venv",
    }
)


def _warn(warnings: list[str] | None, message: str) -> None:
    if warnings is not None:
        warnings.append(message)


def _is_hidden_directory(path: Path) -> bool:
    if path.name.startswith("."):
        return True
    try:
        attributes = getattr(os.lstat(path), "st_file_attributes", 0)
        hidden_flag = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2)
        return bool(attributes & hidden_flag)
    except OSError:
        return False


def _is_reparse_point(path: Path) -> bool:
    """Reject Windows junctions as well as regular symbolic links."""

    try:
        attributes = getattr(os.lstat(path), "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(attributes & reparse_flag)
    except OSError:
        return False


def _normalise_roots(roots: str | Path | Iterable[str | Path]) -> list[Path]:
    if isinstance(roots, (str, Path)):
        return [Path(roots)]
    return [Path(root) for root in roots]


def is_unsafe_source_root(path: str | Path) -> bool:
    """Return whether a configured root would cross a link/reparse boundary."""

    root = Path(path)
    return root.is_symlink() or _is_reparse_point(root)


def iter_document_paths(
    roots: str | Path | Iterable[str | Path], *, warnings: list[str] | None = None
) -> Iterator[Path]:
    """Yield supported documents in deterministic order without following links.

    Build/cache directories, hidden directories, and symbolic links are pruned. Legacy
    Office files are reported rather than being passed to parsers that cannot safely
    interpret their binary format.
    """

    for root in sorted(_normalise_roots(roots), key=lambda item: str(item).casefold()):
        if root.is_symlink() or _is_reparse_point(root):
            _warn(warnings, f"跳过符号链接: {root}")
            continue
        if root.is_file():
            suffix = root.suffix.casefold()
            if suffix in SUPPORTED_EXTENSIONS:
                yield root
            elif suffix in LEGACY_EXTENSIONS:
                _warn(warnings, f"跳过旧版 Office 格式 {suffix}: {root}")
            continue
        if not root.is_dir():
            _warn(warnings, f"路径不存在或不可读: {root}")
            continue

        yield from _walk_directory(root, warnings)


_PRUNED_ROUTES = frozenset(
    {
        "data",
        "01_sources/ai对话",
        "00_inbox/ai任务候选",
        "00_inbox/ai知识候选",
    }
)


def _should_prune_directory(path: Path) -> bool:
    if path.name.casefold() in _EXCLUDED_DIRECTORY_NAMES or _is_hidden_directory(path):
        return True
    parts = [p.casefold() for p in path.parts]
    joined = "/".join(parts)
    for route in _PRUNED_ROUTES:
        if joined.endswith("/" + route) or joined == route or ("/" + route + "/") in joined:
            return True
    return False


def _walk_directory(root: Path, warnings: list[str] | None) -> Iterator[Path]:
    try:
        children = sorted(root.iterdir(), key=lambda item: item.name.casefold())
    except OSError as exc:
        _warn(warnings, f"无法读取目录 {root}: {exc}")
        return

    for child in children:
        if child.is_symlink() or _is_reparse_point(child):
            _warn(warnings, f"跳过符号链接: {child}")
            continue
        if child.is_dir():
            if _should_prune_directory(child):
                continue
            yield from _walk_directory(child, warnings)
            continue

        suffix = child.suffix.casefold()
        if suffix in SUPPORTED_EXTENSIONS:
            yield child
        elif suffix in LEGACY_EXTENSIONS:
            _warn(warnings, f"跳过旧版 Office 格式 {suffix}: {child}")


def load_document(path: str | Path, *, warnings: list[str] | None = None) -> list[DocumentSegment]:
    """Extract logical text segments from one supported document."""

    source = Path(path)
    if source.is_symlink() or _is_reparse_point(source):
        _warn(warnings, f"跳过符号链接: {source}")
        return []

    suffix = source.suffix.casefold()
    if suffix in LEGACY_EXTENSIONS:
        _warn(warnings, f"跳过旧版 Office 格式 {suffix}: {source}")
        return []
    if suffix not in SUPPORTED_EXTENSIONS:
        _warn(warnings, f"不支持的文件格式 {suffix or '<none>'}: {source}")
        return []
    if not source.is_file():
        _warn(warnings, f"文件不存在或不可读: {source}")
        return []

    loaders = {
        ".md": _load_plain_text,
        ".markdown": _load_plain_text,
        ".txt": _load_plain_text,
        ".pdf": _load_pdf,
        ".docx": _load_docx,
        ".pptx": _load_pptx,
        ".xlsx": _load_xlsx,
        ".csv": _load_csv,
        ".html": _load_html,
        ".htm": _load_html,
        ".epub": _load_epub,
    }
    try:
        if suffix in _ARCHIVE_EXTENSIONS:
            _validate_archive(source)
        return loaders[suffix](source, warnings)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        _warn(warnings, f"解析文件失败 {source}: {exc}")
        return []


parse_document = load_document


def _validate_archive(path: Path) -> None:
    """Bound Office/EPUB ZIP expansion before a parser allocates its contents."""

    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) > _MAX_ARCHIVE_MEMBERS:
            raise ValueError(f"压缩包成员过多（{len(members)}）")
        total_uncompressed = sum(member.file_size for member in members)
        total_compressed = sum(member.compress_size for member in members)
        if total_uncompressed > _MAX_ARCHIVE_UNCOMPRESSED_BYTES:
            raise ValueError("压缩包解压后超过 256 MiB")
        suspicious_ratio = total_uncompressed > max(total_compressed, 1) * _MAX_ARCHIVE_RATIO
        if total_uncompressed and suspicious_ratio:
            raise ValueError("压缩包压缩比异常，疑似 zip bomb")


def _decode_text(data: bytes, path: Path, warnings: list[str] | None) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    _warn(warnings, f"文本编码无法确定，已替换无效字符: {path}")
    return data.decode("utf-8", errors="replace")


def _segment(path: Path, text: str, locator: str = "", **metadata: object) -> DocumentSegment:
    from personal_rag.models import DocumentSegment

    return DocumentSegment(
        source_path=path,
        text=text.strip(),
        locator=locator,
        metadata=dict(metadata),
    )


def _load_plain_text(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    text = _decode_text(path.read_bytes(), path, warnings).strip()
    return [_segment(path, text)] if text else []


def _load_pdf(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    try:
        import fitz
    except ImportError as exc:  # pragma: no cover - depends on the install profile
        raise ValueError("缺少 PDF 解析依赖 pymupdf") from exc

    segments: list[DocumentSegment] = []
    with fitz.open(path) as document:
        for page_index, page in enumerate(document, start=1):
            text = page.get_text("text").strip()
            if not text:
                _warn(warnings, f"PDF 第 {page_index} 页无可提取文本，可能需要 OCR: {path}")
                continue
            segments.append(_segment(path, text, f"page:{page_index}", page=page_index))
    return segments


def _load_docx(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    del warnings
    try:
        from docx import Document
    except ImportError as exc:  # pragma: no cover
        raise ValueError("缺少 DOCX 解析依赖 python-docx") from exc

    document = Document(path)
    blocks = [paragraph.text.strip() for paragraph in document.paragraphs if paragraph.text.strip()]
    for table in document.tables:
        for row in table.rows:
            cells = [cell.text.strip() for cell in row.cells]
            if any(cells):
                blocks.append(" | ".join(cells))
    text = "\n\n".join(blocks)
    return [_segment(path, text)] if text else []


def _load_pptx(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    del warnings
    try:
        from pptx import Presentation
    except ImportError as exc:  # pragma: no cover
        raise ValueError("缺少 PPTX 解析依赖 python-pptx") from exc

    presentation = Presentation(path)
    segments: list[DocumentSegment] = []
    for slide_index, slide in enumerate(presentation.slides, start=1):
        parts = [
            shape.text.strip()
            for shape in slide.shapes
            if hasattr(shape, "text") and shape.text.strip()
        ]
        if parts:
            segments.append(
                _segment(path, "\n".join(parts), f"slide:{slide_index}", slide=slide_index)
            )
    return segments


def _load_xlsx(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    del warnings
    try:
        from openpyxl import load_workbook
    except ImportError as exc:  # pragma: no cover
        raise ValueError("缺少 XLSX 解析依赖 openpyxl") from exc

    workbook = load_workbook(path, read_only=True, data_only=True)
    segments: list[DocumentSegment] = []
    try:
        for worksheet in workbook.worksheets:
            rows = []
            for values in worksheet.iter_rows(values_only=True):
                rendered = ["" if value is None else str(value) for value in values]
                if any(cell.strip() for cell in rendered):
                    rows.append("\t".join(rendered).rstrip())
            if rows:
                segments.append(
                    _segment(
                        path, "\n".join(rows), f"sheet:{worksheet.title}", sheet=worksheet.title
                    )
                )
    finally:
        workbook.close()
    return segments


def _load_csv(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    decoded = _decode_text(path.read_bytes(), path, warnings)
    sample = decoded[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
    except csv.Error:
        dialect = csv.excel
    rows = ["\t".join(row).rstrip() for row in csv.reader(io.StringIO(decoded), dialect)]
    text = "\n".join(row for row in rows if row.strip())
    return [_segment(path, text)] if text else []


def _html_to_text(data: bytes | str) -> str:
    try:
        from bs4 import BeautifulSoup
    except ImportError as exc:  # pragma: no cover
        raise ValueError("缺少 HTML 解析依赖 beautifulsoup4") from exc

    soup = BeautifulSoup(data, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    lines = [line.strip() for line in soup.get_text("\n").splitlines()]
    return "\n".join(line for line in lines if line)


def _load_html(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    del warnings
    text = _html_to_text(path.read_bytes())
    return [_segment(path, text)] if text else []


def _epub_content_entries(archive: zipfile.ZipFile) -> list[str]:
    names = set(archive.namelist())
    try:
        container = ElementTree.fromstring(archive.read("META-INF/container.xml"))
        rootfile = next(
            element.attrib["full-path"]
            for element in container.iter()
            if element.tag.rsplit("}", 1)[-1] == "rootfile"
        )
        package = ElementTree.fromstring(archive.read(rootfile))
        manifest = {
            element.attrib["id"]: element.attrib["href"]
            for element in package.iter()
            if element.tag.rsplit("}", 1)[-1] == "item"
            and element.attrib.get("media-type") in {"application/xhtml+xml", "text/html"}
        }
        base = posixpath.dirname(rootfile)
        ordered = []
        for element in package.iter():
            if element.tag.rsplit("}", 1)[-1] != "itemref":
                continue
            href = manifest.get(element.attrib.get("idref", ""))
            if href:
                entry = str(PurePosixPath(base, href)) if base else str(PurePosixPath(href))
                if entry in names:
                    ordered.append(entry)
        if ordered:
            return ordered
    except (KeyError, StopIteration, ElementTree.ParseError):
        pass
    return sorted(
        name
        for name in names
        if PurePosixPath(name).suffix.casefold() in {".xhtml", ".html", ".htm"}
    )


def _load_epub(path: Path, warnings: list[str] | None) -> list[DocumentSegment]:
    del warnings
    segments: list[DocumentSegment] = []
    with zipfile.ZipFile(path) as archive:
        for chapter_index, entry in enumerate(_epub_content_entries(archive), start=1):
            text = _html_to_text(archive.read(entry))
            if text:
                segments.append(
                    _segment(
                        path,
                        text,
                        f"chapter:{chapter_index}",
                        chapter=chapter_index,
                        entry=entry,
                    )
                )
    return segments
