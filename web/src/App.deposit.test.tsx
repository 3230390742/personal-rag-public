import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

vi.mock("./Background", () => ({ default: () => <div data-testid="background" /> }));

import App from "./App";
import type { ChatBody } from "./api";
import type {
  ChatEvent,
  ChatSessionDetail,
  ChatSessionSummary,
  DepositBody,
  DepositResult,
  ModelProviderPublic,
  Status,
} from "./types";

const status: Status = {
  documents: 1,
  chunks: 1,
  deepseek: true,
  model: "deepseek-chat",
  fast_top_k: 4,
  top_k: 8,
  rerank_candidate_k: 40,
  rerank_configured: true,
  rerank_ready: false,
  cloud: {
    enabled: true,
    active_provider: "deepseek",
    provider_name: "DeepSeek",
    kind: "openai_chat_compatible",
    model: "deepseek-chat",
    reasoning_model: "deepseek-reasoner",
    reasoning_effort: null,
    api_key_configured: true,
  },
  has_style: false,
  context_pack: {
    enabled: true,
    sources: 1,
    updated_at: "2026-07-02T00:00:00Z",
  },
  retrieval_runtime: {
    state: "ready",
    started_at: "2026-07-02T00:00:00Z",
    ready_at: "2026-07-02T00:00:01Z",
    warmup_ms: 1000,
    error_code: null,
  },
  profiles: {
    ai_research: {
      state: "ready",
      documents: 1,
      chunks: 1,
      generation: "g",
      count_match: true,
      busy: false,
      cloud_allowed: true,
    },
    personal_memory: {
      state: "empty",
      documents: 0,
      chunks: 0,
      generation: null,
      count_match: true,
      busy: false,
      cloud_allowed: false,
    },
    ai_activity: {
      state: "empty",
      documents: 0,
      chunks: 0,
      generation: null,
      count_match: true,
      busy: false,
      cloud_allowed: false,
    },
  },
};

const provider: ModelProviderPublic = {
  id: "deepseek",
  name: "DeepSeek",
  kind: "openai_chat_compatible",
  base_url: "https://api.deepseek.com",
  api_key_env: "DEEPSEEK_API_KEY",
  default_model: "deepseek-chat",
  reasoning_model: "deepseek-reasoner",
  reasoning_effort: null,
  supports_reasoning_effort: false,
  supports_model_discovery: false,
  api_key_configured: true,
};

function fakeApi() {
  const requests: ChatBody[] = [];
  const deposits: DepositBody[] = [];
  const sessions: ChatSessionSummary[] = [];
  return {
    requests,
    deposits,
    getStatus: vi.fn().mockResolvedValue(status),
    getSessions: vi.fn().mockResolvedValue({ sessions }),
    createSession: vi.fn().mockImplementation(async (body: { profile: "ai_research" }) => {
      const session = {
        id: "new-session",
        profile: body.profile,
        title: "新对话",
        created_at: "2026-07-02T00:00:00Z",
        updated_at: "2026-07-02T00:00:00Z",
      };
      sessions.unshift(session);
      return session;
    }),
    getSession: vi.fn().mockImplementation(async (): Promise<ChatSessionDetail | undefined> => undefined),
    deleteSession: vi.fn().mockResolvedValue({ deleted: true }),
    deposit: vi.fn().mockImplementation(async (body: DepositBody): Promise<DepositResult> => {
      deposits.push(body);
      return {
        path: "00_Inbox/AI沉淀/2026-07-02-怎么写AI报告.md",
        title: "怎么写 AI 报告",
        created: true,
      };
    }),
    getMemories: vi.fn().mockResolvedValue({ memories: [] }),
    upsertMemory: vi.fn().mockResolvedValue({ ok: true }),
    deleteMemory: vi.fn().mockResolvedValue({ deleted: true }),
    getTriagePreview: vi.fn().mockResolvedValue({ items: [] }),
    applyTriage: vi.fn().mockResolvedValue({ moved: 0, skipped: 0 }),
    generateDraft: vi.fn().mockResolvedValue({ path: "05_Review/草稿.md", week_label: "2026-W27" }),
    getModelProviders: vi.fn().mockResolvedValue({
      active_provider: "deepseek",
      providers: [provider],
      presets: [],
    }),
    setActiveProvider: vi.fn().mockResolvedValue({
      active_provider: "deepseek",
      providers: [provider],
      presets: [],
    }),
    saveModelProviders: vi.fn().mockResolvedValue({
      active_provider: "deepseek",
      providers: [provider],
      presets: [],
    }),
    saveProviderKey: vi.fn().mockResolvedValue({
      active_provider: "deepseek",
      providers: [provider],
      presets: [],
    }),
    fetchProviderModels: vi.fn().mockResolvedValue({ supported: false, models: [] }),
    testModelProvider: vi.fn().mockResolvedValue({ ok: true, provider: "deepseek", model: "deepseek-chat", latency_ms: 1 }),
    reloadRuntimeConfig: vi.fn(),
    getReports: vi.fn().mockResolvedValue({
      drafts: [],
      completed: [],
      read_at: "2026-07-28T00:00:00Z",
    }),
    checkReport: vi.fn(),
    completeReport: vi.fn(),
    auditReport: vi.fn(),
    openReport: vi.fn().mockResolvedValue({ opened: true }),
    async *streamChat(body: ChatBody): AsyncGenerator<ChatEvent> {
      requests.push(body);
      yield {
        type: "meta",
        model: "deepseek-chat",
        deep: false,
        answer_mode: body.answer_mode,
        response_mode: body.response_mode ?? null,
        reasoner_applied: false,
        query_expansion_applied: body.response_mode === "deep",
        rerank_applied: false,
        max_output_tokens: body.response_mode === "deep" ? 2400 : 600,
        fallback_code: null,
        streaming_capability: "token",
        provider: "deepseek",
        provider_name: "DeepSeek",
      };
      yield { type: "token", text: "回答" };
      yield { type: "done", generated: true };
    },
  };
}

describe("App Obsidian deposit", () => {
  it("deposits a completed ai research answer into Obsidian Inbox", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(screen.getByRole("textbox"));
    await user.keyboard("怎么写 AI 报告？{Enter}");
    await user.click(await screen.findByRole("button", { name: "沉淀到 Obsidian" }));

    await waitFor(() => expect(api.deposit).toHaveBeenCalledTimes(1));
    expect(api.deposits[0]).toEqual({
      profile: "ai_research",
      question: "怎么写 AI 报告？",
      answer: "回答",
      reasoning: "",
      sources: [],
      answer_mode: "hybrid",
      session_id: "new-session",
    });
    expect(
      await screen.findByText("已沉淀到 Obsidian：00_Inbox/AI沉淀/2026-07-02-怎么写AI报告.md"),
    ).toBeInTheDocument();
  });
});
