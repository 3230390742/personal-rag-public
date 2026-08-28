"""Fail-closed source admission policies for the two index profiles."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path, PurePosixPath

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
from yaml.tokens import AliasToken, AnchorToken, TagToken

from personal_rag.profile_types import PolicySpec, ProfileName, normalize_relative_path

MAX_FRONTMATTER_BYTES = 64 * 1024
MAX_FRONTMATTER_DEPTH = 16
_WIKILINK = re.compile(r"^\[\[([^]|#]+)(?:[|#][^]]*)?\]\]$")


class UnsafeFrontmatter(ValueError):
    """Raised when YAML cannot be admitted without ambiguity."""


class DenialCode(StrEnum):
    ALLOWED = "allowed"
    ROUTE_DENIED = "route_denied"
    SCOPE_MISMATCH = "scope_mismatch"
    LOCAL_ONLY_FORBIDDEN = "local_only_forbidden"
    TYPE_MISMATCH = "type_mismatch"
    STATUS_MISMATCH = "status_mismatch"
    WEB_PROVENANCE_MISSING = "web_provenance_missing"
    EVIDENCE_SOURCE_DENIED = "evidence_source_denied"
    UNSUPPORTED_SOURCE_KIND = "unsupported_source_kind"


class _UniqueSafeLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(
    loader: _UniqueSafeLoader, node: MappingNode, deep: bool = False
) -> dict[object, object]:
    result: dict[object, object] = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, ScalarNode):
            raise UnsafeFrontmatter("frontmatter keys must be scalars")
        key = loader.construct_object(key_node, deep=deep)
        if key == "<<":
            raise UnsafeFrontmatter("merge keys are forbidden")
        if key in result:
            raise UnsafeFrontmatter("duplicate frontmatter key")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _node_depth(node: Node) -> int:
    if isinstance(node, ScalarNode):
        return 1
    if isinstance(node, SequenceNode):
        return 1 + max((_node_depth(child) for child in node.value), default=0)
    if isinstance(node, MappingNode):
        return 1 + max(
            (_node_depth(child) for pair in node.value for child in pair), default=0
        )
    return MAX_FRONTMATTER_DEPTH + 1


def load_bounded_frontmatter(text: str) -> dict[str, object]:
    """Load a small, alias-free, duplicate-free YAML mapping."""

    if len(text.encode("utf-8")) > MAX_FRONTMATTER_BYTES:
        raise UnsafeFrontmatter("frontmatter exceeds size limit")
    try:
        tokens = yaml.scan(text)
        if any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in tokens):
            raise UnsafeFrontmatter("anchors, aliases and custom tags are forbidden")
        node = yaml.compose(text, Loader=_UniqueSafeLoader)
        if node is not None and _node_depth(node) > MAX_FRONTMATTER_DEPTH:
            raise UnsafeFrontmatter("frontmatter exceeds depth limit")
        loaded = yaml.load(text, Loader=_UniqueSafeLoader) or {}
    except UnsafeFrontmatter:
        raise
    except (yaml.YAMLError, ConstructorError, UnicodeError, RecursionError) as error:
        raise UnsafeFrontmatter("unsafe or invalid frontmatter") from error
    if not isinstance(loaded, dict) or not all(isinstance(key, str) for key in loaded):
        raise UnsafeFrontmatter("frontmatter must be a string-keyed mapping")
    return loaded


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    code: DenialCode


_ALLOW = PolicyDecision(True, DenialCode.ALLOWED)


def _deny(code: DenialCode | str) -> PolicyDecision:
    return PolicyDecision(False, DenialCode(code))


class AiResearchPolicy:
    spec = PolicySpec(
        profile=ProfileName.AI_RESEARCH,
        version=1,
        allowed_routes=(
            "01_Sources/论文报告/**",
            "01_Sources/网页剪藏/**",
            "01_Sources/会议纪要/**",
            "01_Sources/项目资料/**",
            "02_Knowledge/AI/**",
            "03_Topics/AI/**",
            "04_Outputs/报告/**",
        ),
        denied_routes=("01_Sources/聊天*/**", "data/**", ".*/**"),
    )

    def _route(self, relative: str) -> str | None:
        try:
            display = PurePosixPath(relative.replace("\\", "/")).as_posix()
            normalized = normalize_relative_path(display)
        except ValueError:
            return None
        if not normalized.endswith(".md") or any(
            part.startswith(".") for part in normalized.split("/")
        ):
            return None
        parts = normalized.split("/")
        if len(parts) < 3:
            return None
        if parts[:2] == ["01_sources", "论文报告"]:
            return "paper"
        if parts[:2] == ["01_sources", "网页剪藏"]:
            return "web"
        if parts[:2] == ["01_sources", "会议纪要"]:
            return "meeting"
        if parts[:2] == ["01_sources", "项目资料"]:
            return "project"
        if parts[:2] == ["02_knowledge", "ai"] and parts[-1] not in {
            "知识索引.md",
            "index.md",
        }:
            return "knowledge"
        if parts[:2] == ["03_topics", "ai"]:
            return "topic"
        if parts[:2] == ["04_outputs", "报告"]:
            return "report"
        return None

    def pre_read(self, relative: str) -> PolicyDecision:
        return _ALLOW if self._route(relative) is not None else _deny("route_denied")

    def post_parse(self, relative: str, metadata: dict[str, object]) -> PolicyDecision:
        route = self._route(relative)
        if route is None:
            return _deny("route_denied")
        if metadata.get("scope") != ProfileName.AI_RESEARCH.value:
            return _deny("scope_mismatch")
        if metadata.get("local_only") is not False:
            return _deny("local_only_forbidden")
        expected_type = {
            "paper": "source",
            "web": "source",
            "meeting": "source",
            "project": "source",
            "knowledge": "knowledge",
            "topic": "topic",
            "report": "report",
        }[route]
        if metadata.get("type") != expected_type:
            return _deny("type_mismatch")
        allowed_status = {
            "paper": {"active", "archived"},
            "web": {"active", "archived"},
            "meeting": {"active", "archived"},
            "project": {"active", "archived"},
            "knowledge": {"active", "done"},
            "topic": {"active", "seed", "done"},
            "report": {"draft", "done"},
        }[route]
        if metadata.get("status") not in allowed_status:
            return _deny("status_mismatch")
        if route == "web" and not self._valid_web_provenance(metadata):
            return _deny("web_provenance_missing")
        if route == "knowledge" and not self._evidence_sources_allowed(metadata.get("source")):
            return _deny("evidence_source_denied")
        evidence = metadata.get("source")
        if route in {"topic", "report"} and evidence is not None and evidence != "":
            if not self._evidence_sources_allowed(evidence):
                return _deny("evidence_source_denied")
        return _ALLOW

    def _valid_web_provenance(self, metadata: dict[str, object]) -> bool:
        source_url = metadata.get("source_url")
        retrieved = metadata.get("retrieved")
        if not isinstance(source_url, str) or not source_url.startswith(
            ("http://", "https://")
        ):
            return False
        if type(retrieved) is date:
            normalized = retrieved.isoformat()
        elif type(retrieved) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}", retrieved):
            try:
                normalized = date.fromisoformat(retrieved).isoformat()
            except ValueError:
                return False
            if normalized != retrieved:
                return False
        else:
            return False
        metadata["retrieved"] = normalized
        return True

    def _evidence_sources_allowed(self, value: object) -> bool:
        values = value if isinstance(value, list) else [value]
        if not values or values == [None]:
            return False
        for raw in values:
            if not isinstance(raw, str) or not (match := _WIKILINK.fullmatch(raw.strip())):
                return False
            target = match.group(1)
            if not target.casefold().endswith(".md"):
                target += ".md"
            if not self.pre_read(target).allowed:
                return False
        return True

    def validate_requested_source(self, registered_root: Path, requested: Path) -> None:
        registered_lexical = Path(os.path.abspath(registered_root))
        requested_lexical = Path(os.path.abspath(requested))
        root = registered_root.resolve(strict=True)
        candidate = requested.resolve(strict=True)
        trusted_boundary: Path | None = None
        for boundary in (registered_lexical, root):
            try:
                requested_lexical.relative_to(boundary)
            except ValueError:
                continue
            trusted_boundary = boundary
            break
        if trusted_boundary is None:
            current = requested_lexical
            while current != current.parent:
                if current.is_symlink() or _is_reparse(current):
                    raise ValueError("nested reparse source is forbidden")
                current = current.parent
            raise ValueError("source must remain under the registered root")
        current = requested_lexical
        while current != trusted_boundary:
            if current.is_symlink() or _is_reparse(current):
                raise ValueError("nested reparse source is forbidden")
            current = current.parent

        try:
            relative = candidate.relative_to(root)
        except ValueError as error:
            raise ValueError("source must remain under the registered root") from error
        normalized = normalize_relative_path(relative.as_posix())
        allowed_prefixes = (
            "01_sources/论文报告",
            "01_sources/网页剪藏",
            "01_sources/会议纪要",
            "01_sources/项目资料",
            "02_knowledge/ai",
            "03_topics/ai",
            "04_outputs/报告",
        )
        if not any(
            normalized == prefix or normalized.startswith(prefix + "/")
            for prefix in allowed_prefixes
        ):
            raise ValueError("source is outside the AI route allowlist")


class PersonalMemoryPolicy:
    spec = PolicySpec(
        profile=ProfileName.PERSONAL_MEMORY,
        version=1,
        allowed_routes=("01_Sources/聊天审核/**",),
        denied_routes=("02_Knowledge/**", "01_Sources/聊天记录/**"),
    )

    def pre_read(self, relative: str) -> PolicyDecision:
        try:
            normalized = normalize_relative_path(relative)
        except ValueError:
            return _deny("route_denied")
        if normalized.startswith("01_sources/聊天审核/") and normalized.endswith(".md"):
            return _ALLOW
        if normalized.startswith("02_knowledge/"):
            return _deny("unsupported_source_kind")
        return _deny("route_denied")

    def accepts_receipt(self, receipt: object) -> bool:
        from personal_rag.review_receipt import ReviewReceipt

        return isinstance(receipt, ReviewReceipt) and receipt.is_complete

    def validate_requested_source(self, registered_root: Path, requested: Path) -> None:
        registered = Path(os.path.abspath(registered_root)).resolve(strict=True)
        candidate = Path(os.path.abspath(requested)).resolve(strict=True)
        try:
            relative = candidate.relative_to(registered)
        except ValueError as error:
            raise ValueError("source must remain under the registered root") from error
        current = Path(os.path.abspath(requested))
        boundary = Path(os.path.abspath(registered_root))
        while current != boundary:
            if current.is_symlink() or _is_reparse(current):
                raise ValueError("nested reparse source is forbidden")
            current = current.parent
        normalized = normalize_relative_path(relative.as_posix())
        prefix = normalize_relative_path("01_Sources/聊天审核")
        if normalized != prefix and not normalized.startswith(prefix + "/"):
            raise ValueError("source is outside the personal reviewed route")


class AiActivityPolicy:
    spec = PolicySpec(
        profile=ProfileName.AI_ACTIVITY,
        version=1,
        allowed_routes=("03_Topics/项目/AI任务/本地/**",),
        denied_routes=(
            "01_Sources/AI对话/**",
            "00_Inbox/AI任务候选/**",
            "00_Inbox/AI知识候选/**",
            "data/**",
        ),
    )

    def pre_read(self, relative: str) -> PolicyDecision:
        try:
            normalized = normalize_relative_path(relative)
        except ValueError:
            return _deny("route_denied")
        prefix = normalize_relative_path("03_Topics/项目/AI任务/本地")
        if (normalized == prefix or normalized.startswith(prefix + "/")) and normalized.endswith(
            ".md"
        ):
            return _ALLOW
        return _deny("route_denied")

    def validate_requested_source(self, registered_root: Path, requested: Path) -> None:
        registered = Path(os.path.abspath(registered_root)).resolve(strict=True)
        candidate = Path(os.path.abspath(requested)).resolve(strict=True)
        try:
            relative = candidate.relative_to(registered)
        except ValueError as error:
            raise ValueError("source must remain under the registered root") from error
        current = Path(os.path.abspath(requested))
        boundary = Path(os.path.abspath(registered_root))
        while current != boundary:
            if current.is_symlink() or _is_reparse(current):
                raise ValueError("nested reparse source is forbidden")
            current = current.parent
        normalized = normalize_relative_path(relative.as_posix())
        prefix = normalize_relative_path("03_Topics/项目/AI任务/本地")
        if normalized != prefix and not normalized.startswith(prefix + "/"):
            raise ValueError("source is outside the activity local task route")


def _is_reparse(path: Path) -> bool:
    try:
        return bool(path.lstat().st_file_attributes & 0x400)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return os.path.islink(path)
