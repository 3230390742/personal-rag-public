import { resolvePluginConfig } from "./lib/config.js";
import { readVaultDocument } from "./lib/read.js";
import { searchKnowledge } from "./lib/search.js";

export const name = "personal-knowledge-base";
export const inject = ["tools"];

function textRender(_args, value) {
  return [{ type: "text", text: JSON.stringify(value, null, 2) }];
}

export function apply(ctx, config = {}) {
  const resolved = resolvePluginConfig(config);

  ctx.tools.register({
    name: "search_ai_knowledge",
    description:
      "检索用户本机 AI 研究知识库（论文、知识卡、选题与报告）。只搜索公开研究资料，不包含个人记忆。返回带 source_path 的片段，需要全文时再调用 read_vault_document。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        query: {
          type: "string",
          description: "自然语言研究问题或关键词。",
        },
        top_k: {
          type: "integer",
          description: "返回条数，默认 5，最大 20。",
        },
        deep: {
          type: "boolean",
          description: "true 时使用深度检索（重排），更准更慢。默认 false。",
        },
      },
      required: ["query"],
    },
    output: {
      schema: {
        type: "object",
        additionalProperties: false,
        properties: {
          count: { type: "integer" },
          deep: { type: "boolean" },
          results: {
            type: "array",
            items: {
              type: "object",
              additionalProperties: false,
              properties: {
                source_path: { type: "string" },
                locator: { type: "string" },
                score: { type: "number" },
                text: { type: "string" },
              },
            },
          },
        },
      },
      render: textRender,
    },
    timeoutMs: 60_000,
    isConcurrencySafe: () => true,
    async execute(args, exec) {
      return searchKnowledge(resolved, args, exec.signal);
    },
  });

  ctx.tools.register({
    name: "read_vault_document",
    description:
      "读取知识库 Vault 中一篇研究笔记的 Markdown 全文。relative_path 必须是 search_ai_knowledge 返回的 source_path，例如 01_Sources/论文.md。",
    parameters: {
      type: "object",
      additionalProperties: false,
      properties: {
        relative_path: {
          type: "string",
          description: "Vault 相对路径，使用正斜杠。",
        },
      },
      required: ["relative_path"],
    },
    output: {
      schema: {
        type: "object",
        additionalProperties: false,
        properties: {
          source_path: { type: "string" },
          content: { type: "string" },
          truncated: { type: "boolean" },
        },
      },
      render: textRender,
    },
    timeoutMs: 15_000,
    isConcurrencySafe: () => true,
    async execute(args) {
      return readVaultDocument(resolved.vaultRoot, args.relative_path);
    },
  });
}
