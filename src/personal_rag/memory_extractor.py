"""LLM-based extraction of stable user facts from conversations."""

from __future__ import annotations

import json
from typing import Any

_EXTRACT_SYSTEM = """\
你是一个用户信息提取助手。分析对话内容，提取值得长期记住的关于「用户本人」的稳定信息。

只提取以下类型的信息：
- 用户身份（学生/研究员/工程师等）
- 学习或研究方向
- 明确表达的偏好（如：回答风格、语言习惯）
- 明确的目标或计划
- 关于用户自身的特定技能水平或背景

不要提取：
- 问题本身的知识内容
- AI 回答中的信息
- 临时性的话题或状态
- 推测或猜测的内容

key 使用英文 snake_case（如 user_role, answer_style, research_topic）
value 使用简短中文（10字以内）

如果没有值得记录的内容，返回空数组。
只输出 JSON 数组，不要其他文字：[{"key": "...", "value": "..."}]"""


def _call_llm(messages: list[dict[str, str]], complete_text) -> str:
    return complete_text(messages, max_tokens=300, temperature=0)


def _parse(raw: str) -> list[dict[str, str]]:
    cleaned = raw.strip()
    if "```" in cleaned:
        start = cleaned.find("[")
        end = cleaned.rfind("]")
        if start != -1 and end > start:
            cleaned = cleaned[start:end + 1]
    try:
        data: Any = json.loads(cleaned)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    result = []
    for item in data:
        if (
            isinstance(item, dict)
            and isinstance(item.get("key"), str)
            and isinstance(item.get("value"), str)
            and item["key"].strip()
            and item["value"].strip()
        ):
            result.append({"key": item["key"].strip(), "value": item["value"].strip()})
    return result


def extract_memories(
    question: str,
    answer: str,
    existing_keys: list[str],
    *,
    complete_text,
) -> list[dict[str, str]]:
    """Extract stable user facts from one Q&A exchange.

    Returns a list of ``{"key": ..., "value": ...}`` dicts, possibly empty.
    Never raises — returns [] on any error.
    """
    user_content = (
        f"用户提问：{question.strip()[:400]}\n\n"
        f"AI回答摘要：{answer.strip()[:600]}\n\n"
        f"已记录的key（不重复提取相同key，除非要更新）：{', '.join(existing_keys) or '无'}"
    )
    try:
        raw = _call_llm(
            [
                {"role": "system", "content": _EXTRACT_SYSTEM},
                {"role": "user", "content": user_content},
            ],
            complete_text,
        )
        return _parse(raw)
    except Exception:
        return []
