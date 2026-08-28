"""Visible Markdown and safe Obsidian wikilink helpers."""

from __future__ import annotations

import re
import unicodedata
from pathlib import PurePosixPath

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(?:[^`]*)$")
_WIKILINK = re.compile(r"(!?)\[\[([^\[\]\r\n]+)\]\]")


def without_inline_code(line: str) -> str:
    """Blank matched variable-length backtick code spans in one line."""

    characters = list(line)
    index = 0
    while index < len(line):
        if line[index] != "`":
            index += 1
            continue
        end = index
        while end < len(line) and line[end] == "`":
            end += 1
        delimiter_length = end - index
        closing = end
        while closing < len(line):
            if line[closing] != "`":
                closing += 1
                continue
            closing_end = closing
            while closing_end < len(line) and line[closing_end] == "`":
                closing_end += 1
            if closing_end - closing == delimiter_length:
                for position in range(index, closing_end):
                    characters[position] = " "
                index = closing_end
                break
            closing = closing_end
        else:
            index = end
    return "".join(characters)


def visible_markdown_lines(text: str) -> tuple[str, ...]:
    """Blank fenced code while retaining physical lines for section parsing."""

    lines = text.splitlines()
    visible: list[str] = []
    fence_character: str | None = None
    fence_length = 0
    for line in lines:
        if fence_character is not None:
            visible.append("")
            close = re.fullmatch(
                rf" {{0,3}}{re.escape(fence_character)}{{{fence_length},}}[ \t]*",
                line,
            )
            if close is not None:
                fence_character = None
                fence_length = 0
            continue
        opening = _FENCE.match(line)
        if opening is None:
            visible.append(line)
            continue
        marker = opening.group(1)
        fence_character = marker[0]
        fence_length = len(marker)
        visible.append("")
    return tuple(visible)


def normalized_wikilink_targets(text: str) -> tuple[str, ...]:
    """Return canonical Markdown targets visible outside code spans and fences."""

    targets: list[str] = []
    for line in visible_markdown_lines(text):
        for match in _WIKILINK.finditer(without_inline_code(line)):
            inner = match.group(2)
            alias_parts = inner.split("|")
            if len(alias_parts) > 2 or (len(alias_parts) == 2 and not alias_parts[1].strip()):
                continue
            raw_target = alias_parts[0].split("#", 1)[0].split("^", 1)[0].strip()
            if not raw_target or "\\" in raw_target or re.match(r"^[A-Za-z]:", raw_target):
                continue
            normalized_target = unicodedata.normalize("NFC", raw_target)
            if normalized_target.startswith("/") or any(
                part in {"", ".", ".."} for part in normalized_target.split("/")
            ):
                continue
            normalized = PurePosixPath(normalized_target).as_posix()
            targets.append(
                normalized
                if normalized.casefold().endswith(".md")
                else normalized + ".md"
            )
    return tuple(targets)
