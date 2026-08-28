"""Standard MCP (Model Context Protocol) Server for Personal Knowledge Base.

Enables DeepSeek Harness (dsh), Claude, Codex, Cursor, and other agent harnesses
to connect to the knowledge base via stdio JSON-RPC.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from personal_rag.integrations.dsh_plugin import (
    PersonalKnowledgeBaseClient,
    PersonalKnowledgeBasePlugin,
)


class MCPServer:
    """Stdio JSON-RPC MCP Server."""

    def __init__(self, plugin: PersonalKnowledgeBasePlugin | None = None) -> None:
        self.plugin = plugin or PersonalKnowledgeBasePlugin(PersonalKnowledgeBaseClient())

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = request.get("id")
        method = request.get("method")
        params = request.get("params", {})

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "personal-knowledge-base",
                        "version": "0.1.4",
                    },
                },
            }

        if method == "notifications/initialized":
            return None

        if method == "tools/list":
            tools = self.plugin.get_tools()
            formatted_tools = [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "inputSchema": t["parameters"],
                }
                for t in tools
            ]
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": formatted_tools},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            try:
                result = self.plugin.execute_tool(tool_name, arguments)
                result_text = (
                    json.dumps(result, ensure_ascii=False, indent=2)
                    if isinstance(result, (dict, list))
                    else str(result)
                )
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": result_text}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        if msg_id is not None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return None

    def run_stdio(self) -> None:
        """Process requests from stdin and write responses to stdout."""
        for line in sys.stdin:
            line_str = line.strip()
            if not line_str:
                continue
            try:
                req = json.loads(line_str)
                resp = self.handle_request(req)
                if resp is not None:
                    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
            except json.JSONDecodeError:
                pass


def main() -> None:
    server = MCPServer()
    server.run_stdio()


if __name__ == "__main__":
    main()
