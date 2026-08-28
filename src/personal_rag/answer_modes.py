"""Closed answer mode values for AI research generation."""

from __future__ import annotations

from enum import StrEnum


class AnswerMode(StrEnum):
    GROUNDED = "grounded"
    HYBRID = "hybrid"


def coerce_answer_mode(value: AnswerMode | str) -> AnswerMode:
    if type(value) is AnswerMode:
        return value
    if type(value) is str:
        try:
            return AnswerMode(value)
        except ValueError as error:
            raise ValueError("answer_mode must be 'grounded' or 'hybrid'") from error
    raise TypeError("answer_mode must be an AnswerMode or string")
