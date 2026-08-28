"""Personal RAG knowledge base."""

import os
from importlib.metadata import version

__version__ = version("personal-rag")


def _sanitize_no_proxy_env() -> None:
    """Drop bare IPv6 loopback NO_PROXY entries that crash httpx URL parsing.

    Windows shells export ``NO_PROXY``/``no_proxy`` lists containing ``::1``
    or ``::1/128``; httpx cannot parse those entries as URLs
    (``ValueError: invalid literal for int() with base 10: ':1'``) when the
    OpenAI SDK builds its transport, which broke local-model health checks
    in proxied sessions. Ported from codex/ai-activity-archive (config.py).
    """
    for key in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(key)
        if not raw:
            continue
        parts = [entry.strip() for entry in raw.split(",")]
        cleaned = [entry for entry in parts if entry not in ("::1", "::1/128")]
        if cleaned != parts:
            os.environ[key] = ",".join(cleaned)


_sanitize_no_proxy_env()
