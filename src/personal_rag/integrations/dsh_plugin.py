"""DeepSeek Harness (dsh) / Cordis plugin for Personal Knowledge Base."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class PathTraversalError(ValueError):
    """Raised when an agent attempts to access paths outside allowed directories."""


class SecurityBoundaryError(ValueError):
    """Raised when an operation violates privacy or profile boundaries."""


@dataclass(frozen=True, slots=True)
class SearchHitResult:
    chunk_id: str
    locator: str
    text: str
    score: float
    relevance_score: float
    source_path: str | None
    metadata: Mapping[str, Any]


class PersonalKnowledgeBaseClient:
    """Client for communicating with the local Personal RAG backend."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8010",
        token: str | None = None,
        vault_root: Path | str | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token or os.environ.get("PERSONAL_RAG_TOKEN", "")
        self.vault_root = (
            Path(vault_root).resolve()
            if vault_root
            else Path(os.environ.get("RAG_VAULT_ROOT", ".")).resolve()
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["X-Personal-RAG-Token"] = self.token
        return headers

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        deep: bool = False,
    ) -> list[SearchHitResult]:
        """Perform semantic search on the AI research knowledge base."""
        query_str = query.strip()
        if not query_str:
            return []

        payload = {
            "query": query_str,
            "profile": "ai_research",
            "top_k": top_k,
            "response_mode": "deep" if deep else "fast",
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/search",
            data=data,
            headers=self._headers(),
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"PKB search failed (HTTP {exc.code}): {err_body}") from exc
        except Exception as exc:
            raise RuntimeError(f"Failed to connect to Personal Knowledge Base: {exc}") from exc

        hits: list[SearchHitResult] = []
        for raw in result.get("hits", []):
            hits.append(
                SearchHitResult(
                    chunk_id=str(raw.get("chunk_id", "")),
                    locator=str(raw.get("locator", "")),
                    text=str(raw.get("text", "")),
                    score=float(raw.get("score", 0.0)),
                    relevance_score=float(raw.get("relevance_score", 0.0)),
                    source_path=raw.get("source_path"),
                    metadata=raw.get("metadata", {}),
                )
            )
        return hits

    def read_document(self, relative_path: str) -> str:
        """Safely read a markdown note or paper from the Vault."""
        cleaned = relative_path.replace("\\", "/").strip().lstrip("/")
        if not cleaned:
            raise ValueError("relative_path must not be empty")

        # Boundary check: agents may only read the standard knowledge directories.
        allowed_prefixes = (
            "00_Inbox",
            "01_Sources",
            "02_Knowledge",
            "03_Topics",
            "04_Outputs",
            "05_Review",
            "06_Skills",
        )
        if not any(cleaned.startswith(prefix) for prefix in allowed_prefixes):
            raise SecurityBoundaryError(
                f"Reading outside standard knowledge directories is restricted: {cleaned}"
            )

        target = (self.vault_root / cleaned).resolve()
        # Path traversal check: is_relative_to, not string prefix — a sibling
        # directory like "<vault>-secret" must not pass the vault boundary.
        if not target.is_relative_to(self.vault_root):
            raise PathTraversalError(f"Path traversal detected: {relative_path}")

        if not target.is_file():
            raise FileNotFoundError(f"Document not found: {cleaned}")

        return target.read_text(encoding="utf-8")


class PersonalKnowledgeBasePlugin:
    """Cordis / DeepSeek Harness (dsh) plugin definition.

    Deliberately read-only: aligned with the Node dsh plugin boundary, the
    plugin exposes search and document reading but no Vault write surface.
    Report drafts stay inside the gated report workflow.
    """

    name = "personal_knowledge_base"
    description = (
        "Semantic search and document retrieval tool for the user's personal AI research "
        "knowledge base (Obsidian Vault with scientific papers, notes, and topic cards)."
    )

    def __init__(self, client: PersonalKnowledgeBaseClient | None = None) -> None:
        self.client = client or PersonalKnowledgeBaseClient()

    def get_tools(self) -> list[dict[str, Any]]:
        """Return tool definitions schema for dsh / Cordis."""
        return [
            {
                "name": "search_ai_knowledge",
                "description": (
                    "Search user's personal knowledge base for relevant paper excerpts, notes, "
                    "concepts, and research findings using semantic vector search & reranking."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Natural language research query or keyword.",
                        },
                        "top_k": {
                            "type": "integer",
                            "description": "Number of relevant chunks to retrieve (default: 5).",
                            "default": 5,
                        },
                        "deep": {
                            "type": "boolean",
                            "description": (
                                "Enable Deep mode with CrossEncoder reranking "
                                "for higher precision."
                            ),
                            "default": False,
                        },
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "read_vault_document",
                "description": (
                    "Read the full markdown text of a source paper or knowledge "
                    "card from the Vault."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "relative_path": {
                            "type": "string",
                            "description": (
                                "Relative path in Vault, e.g. "
                                "'01_Sources/paper.md' or '02_Knowledge/concept.md'."
                            ),
                        },
                    },
                    "required": ["relative_path"],
                },
            },
        ]

    def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        """Dispatch tool calls invoked by dsh."""
        if tool_name == "search_ai_knowledge":
            hits = self.client.search(
                query=arguments.get("query", ""),
                top_k=int(arguments.get("top_k", 5)),
                deep=bool(arguments.get("deep", False)),
            )
            return {
                "count": len(hits),
                "results": [
                    {
                        "locator": h.locator,
                        "source_path": h.source_path,
                        "score": round(h.score, 4),
                        "relevance_score": round(h.relevance_score, 4),
                        "text": h.text,
                    }
                    for h in hits
                ],
            }
        if tool_name == "read_vault_document":
            text = self.client.read_document(arguments.get("relative_path", ""))
            return {"content": text}
        raise ValueError(f"Unknown tool: {tool_name}")
