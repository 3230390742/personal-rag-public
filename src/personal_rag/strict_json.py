"""Strict JSON decoding shared by persisted security-boundary models."""

from __future__ import annotations

import json
from typing import Any


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def strict_json_loads(raw: str) -> Any:
    """Decode JSON while rejecting duplicate members at every object level."""

    return json.loads(raw, object_pairs_hook=_unique_object)
