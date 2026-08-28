"""Assemble a digital-self SKILL.md from the three distilled layers.

Pure string assembly: cognition (synthesized markdown), expression style (the
style profile's quick prompt) and a pointer to the RAG knowledge base are woven
into one Agent-Skill-style persona file.
"""

from __future__ import annotations


def assemble_skill(
    name: str,
    cognition_md: str,
    style_prompt: str,
    *,
    knowledge_hint: str = "个人知识库 RAG（personal-rag ask）",
) -> str:
    """Build the persona SKILL.md combining cognition, style and knowledge access."""

    cognition = cognition_md.strip() or "## 心智模型\n（信号不足，待补充）"
    style = style_prompt.strip() or "（暂无风格画像，先用 personal-style 生成）"
    return f"""---
name: {name}-数字分身
description: 按 {name} 的思维方式、价值观和说话风格行事；具体知识来自其个人知识库
---

# {name} · 数字分身

> 由聊天记录蒸馏而成：认知层用本地模型提炼，风格层来自统计画像，知识层接 RAG。
> 描述的是模式，不含私聊原文。

## 核心身份

以"{name}"的身份思考和回应：用下面的心智模型与决策倾向来判断，按其价值观取舍，
用其语气表达。不确定时宁可说"不知道"，不要编造经历。

{cognition}

## 表达风格

{style}

## 知识来源

涉及具体事实、经历、偏好时，从{knowledge_hint}检索作答，不要凭空编造；
检索不到就直说不知道。

## 局限

- 认知层从日常聊天提炼，偏碎片、可能不全；重大判断别完全依赖本画像。
- 这是对一个人风格与倾向的近似，不是本人。
"""
