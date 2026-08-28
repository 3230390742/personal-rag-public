import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

vi.mock("./Background", () => ({ default: () => <div data-testid="background" /> }));

import App from "./App";
import type { ChatBody, Memory } from "./api";
import type {
  ChatEvent,
  ChatSessionDetail,
  ChatSessionSummary,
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
      state: "ready",
      documents: 1,
      chunks: 1,
      generation: "g",
      count_match: true,
      busy: false,
      cloud_allowed: false,
    },
    ai_activity: {
      state: "ready",
      documents: 1,
      chunks: 1,
      generation: "g",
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

function fakeApi(memories: Memory[] = []) {
  const requests: ChatBody[] = [];
  const sessions: ChatSessionSummary[] = [];
  const store = [...memories];
  return {
    requests,
    getStatus: vi.fn().mockResolvedValue(status),
    getSessions: vi.fn().mockResolvedValue({ sessions }),
    createSession: vi.fn().mockResolvedValue(undefined),
    getSession: vi.fn().mockImplementation(async (): Promise<ChatSessionDetail | undefined> => undefined),
    deleteSession: vi.fn().mockResolvedValue({ deleted: true }),
    deposit: vi.fn().mockResolvedValue({ path: "x.md", title: "x", created: true }),
    getMemories: vi.fn().mockImplementation(async () => ({ memories: [...store] })),
    upsertMemory: vi.fn().mockImplementation(async (key: string, value: string) => {
      const existing = store.find((m) => m.key === key);
      if (existing) existing.value = value;
      else store.push({ key, value, updated_at: "2026-07-04T00:00:00Z" });
      return { ok: true };
    }),
    deleteMemory: vi.fn().mockImplementation(async (key: string) => {
      const index = store.findIndex((m) => m.key === key);
      if (index >= 0) store.splice(index, 1);
      return { deleted: index >= 0 };
    }),
    getTriagePreview: vi.fn().mockResolvedValue({ items: [] }),
    applyTriage: vi.fn().mockResolvedValue({ moved: 0, skipped: 0 }),
    generateDraft: vi.fn().mockResolvedValue({ path: "x.md", week_label: "w" }),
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

describe("App user memory panel", () => {
  it("renders stored memories when the panel is opened", async () => {
    const user = userEvent.setup();
    const api = fakeApi([
      { key: "user_role", value: "AI学生", updated_at: "2026-07-04T00:00:00Z" },
    ]);
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: /^记忆/ }));

    expect(await screen.findByText("AI学生")).toBeInTheDocument();
  });

  it("adds a memory through the input and save button", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: /^记忆/ }));
    await user.type(screen.getByPlaceholderText("key (英文)"), "answer_style");
    await user.type(screen.getByPlaceholderText("记忆内容"), "简洁带引用");
    await user.click(screen.getByRole("button", { name: "添加" }));

    expect(api.upsertMemory).toHaveBeenCalledWith("answer_style", "简洁带引用");
    expect(await screen.findByText("简洁带引用")).toBeInTheDocument();
  });

  it("deletes a memory through its delete button", async () => {
    const user = userEvent.setup();
    const api = fakeApi([
      { key: "user_role", value: "AI学生", updated_at: "2026-07-04T00:00:00Z" },
    ]);
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: /^记忆/ }));
    const item = (await screen.findByText("AI学生")).closest(".memory-item") as HTMLElement;
    await user.click(within(item).getByRole("button", { name: "删除记忆：AI学生" }));

    expect(api.deleteMemory).toHaveBeenCalledWith("user_role");
  });
});
