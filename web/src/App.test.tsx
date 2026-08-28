import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

vi.mock("./Background", () => ({ default: () => <div data-testid="background" /> }));
vi.mock("./Message", async () => {
  const { default: ActualMessage } = await vi.importActual<typeof import("./Message")>("./Message");
  return {
    default: (props: {
      message: import("./types").ChatMessage;
      onDeposit?: () => void;
      onFeedback?: (
        responseId: string,
        feedback: import("./types").ResponseFeedback,
      ) => void;
    }) => (
      <div data-testid={`message-${props.message.responseId ?? props.message.role}`}>
        <ActualMessage message={props.message} onDeposit={props.onDeposit} />
        {props.message.responseId && (
          <>
            <button
              aria-label={`feedback-${props.message.responseId}`}
              onClick={() =>
                props.onFeedback?.(props.message.responseId!, {
                  helpful: true,
                  citation_inaccurate: null,
                })
              }
              type="button"
            />
            <span data-testid={`preview-count-${props.message.responseId}`}>
              {props.message.sourcePreviews?.length ?? 0}
            </span>
            <span data-testid={`feedback-value-${props.message.responseId}`}>
              {JSON.stringify(props.message.feedback)}
            </span>
          </>
        )}
      </div>
    ),
  };
});

import App from "./App";
import type { ChatBody } from "./api";
import type {
  ChatEvent,
  ChatSessionDetail,
  ChatSessionSummary,
  DepositBody,
  DepositResult,
  ModelProviderConfig,
  ModelProviderPublic,
  ModelProviderRegistry,
  Status,
} from "./types";

const deepseekProvider: ModelProviderPublic = {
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

const openaiPreset: ModelProviderConfig = {
  id: "openai",
  name: "OpenAI",
  kind: "openai_responses",
  base_url: "https://api.openai.com/v1",
  api_key_env: "OPENAI_API_KEY",
  default_model: "gpt-5.5",
  reasoning_model: "gpt-5.5",
  reasoning_effort: "low",
  supports_reasoning_effort: true,
  supports_model_discovery: true,
};

const openaiProvider: ModelProviderPublic = {
  ...openaiPreset,
  api_key_configured: false,
};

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
  local_llm: {
    enabled: false,
    available: false,
    model_name: "local",
    model_configured: false,
    for_personal: false,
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

function fakeApi(options?: {
  sessions?: ChatSessionSummary[];
  details?: Record<string, ChatSessionDetail>;
  status?: Status;
  registry?: ModelProviderRegistry;
}) {
  const requests: ChatBody[] = [];
  const deposits: DepositBody[] = [];
  const sessions = [...(options?.sessions ?? [])];
  let activeProvider = options?.registry?.active_provider ?? "deepseek";
  let providerStore = [...(options?.registry?.providers ?? [deepseekProvider])];
  const presets = options?.registry?.presets ?? [openaiPreset];
  const snapshot = (): ModelProviderRegistry => ({
    active_provider: activeProvider,
    providers: providerStore,
    presets,
  });

  return {
    requests,
    deposits,
    getStatus: vi.fn().mockResolvedValue(options?.status ?? status),
    getSessions: vi.fn().mockResolvedValue({ sessions }),
    createSession: vi.fn().mockImplementation(async (body: { profile: "ai_research" | "personal_memory" }) => {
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
    getSession: vi.fn().mockImplementation(async (id: string) => options?.details?.[id]),
    getSourcePreviews: vi.fn().mockImplementation(async (responseId: string) => ({
      previews: [
        {
          response_id: responseId,
          ordinal: 0,
          profile: "ai_research",
          chunk_id: "c1",
          document_id_hash: "d".repeat(64),
          locator: "section-1",
          excerpt: "evidence",
          vector_score: 0.7,
          rerank_score: null,
          relevance_score: 0.7,
        },
      ],
    })),
    setResponseFeedback: vi.fn().mockImplementation(async (_responseId, feedback) => ({
      feedback,
    })),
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
    generateDraft: vi.fn().mockResolvedValue({ path: "05_Review/2026-W27 草稿.md", week_label: "2026-W27" }),
    getModelProviders: vi.fn().mockImplementation(async () => snapshot()),
    setActiveProvider: vi.fn().mockImplementation(async (providerId: string) => {
      activeProvider = providerId;
      return snapshot();
    }),
    saveModelProviders: vi.fn().mockImplementation(async (body: {
      active_provider: string;
      providers: ModelProviderConfig[];
    }) => {
      activeProvider = body.active_provider;
      providerStore = body.providers.map((provider) => ({
        ...provider,
        api_key_configured:
          providerStore.find((existing) => existing.id === provider.id)?.api_key_configured ?? false,
      }));
      return snapshot();
    }),
    saveProviderKey: vi.fn().mockImplementation(async (providerId: string) => {
      providerStore = providerStore.map((provider) =>
        provider.id === providerId ? { ...provider, api_key_configured: true } : provider,
      );
      return snapshot();
    }),
    fetchProviderModels: vi.fn().mockResolvedValue({ supported: true, models: ["gpt-5.5", "gpt-5.5-mini"] }),
    testModelProvider: vi.fn().mockResolvedValue({ ok: true, provider: "openai", model: "gpt-5.5", latency_ms: 42 }),
    reloadRuntimeConfig: vi.fn().mockImplementation(async () => ({
      ok: true,
      runtime_reset: true,
      settings: {
        embedding_model: "BAAI/bge-small-zh-v1.5",
        embedding_revision: null,
        rerank_enabled: true,
        local_llm_enabled: false,
        local_llm_model_name: "local",
        context_pack_enabled: true,
      },
      status: options?.status ?? status,
      model_providers: snapshot(),
    })),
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
      yield { type: "done", generated: false };
    },
  };
}

const reportSessionSummary: ChatSessionSummary = {
  id: "session-1",
  title: "保留的会话",
  profile: "ai_research",
  created_at: "2026-07-28T00:00:00Z",
  updated_at: "2026-07-28T00:00:00Z",
};

async function send(user: ReturnType<typeof userEvent.setup>, text: string) {
  await user.click(screen.getByPlaceholderText("问点什么..."));
  await user.keyboard(text);
  await user.click(screen.getByRole("button", { name: "发送" }));
}

async function selectProfile(
  user: ReturnType<typeof userEvent.setup>,
  profile: "ai_research" | "personal_memory",
): Promise<void> {
  await user.click(
    screen.getByRole("button", {
      name: profile === "ai_research" ? "AI 研究" : "个人记忆",
    }),
  );
}

function providerCardByName(name: string): HTMLElement {
  const title = screen.getByText(name);
  const card = title.closest(".provider-card");
  if (!card) throw new Error(`provider card not found: ${name}`);
  return card as HTMLElement;
}

function savedResponseSession(): ChatSessionDetail {
  const feedback = { helpful: null, citation_inaccurate: null };
  const timing = {
    response_id: "r1",
    runtime_wait_ms: 0,
    query_expansion_ms: 0,
    vector_search_ms: 10,
    rerank_ms: 0,
    retrieval_ms: 10,
    provider_setup_ms: 0,
    first_token_ms: 20,
    total_ms: 30,
    cache_hit: false,
    rerank_applied: false,
    observation_saved: true,
    observation_error_code: null,
    generated: true,
  } as const;
  return {
    id: "s1",
    profile: "ai_research",
    title: "带观测的旧对话",
    created_at: "2026-07-02T00:00:00Z",
    updated_at: "2026-07-02T00:00:00Z",
    messages: [
      {
        id: 1,
        session_id: "s1",
        role: "assistant",
        profile: "ai_research",
        content: "回答正文",
        reasoning: "",
        sources: [
          {
            chunk_id: "r1-chunk",
            document_id_hash: "1".repeat(64),
            locator: "r1-source",
            score: 0.71,
            vector_score: 0.61,
            rerank_score: 0.71,
            relevance_score: 0.71,
          },
        ],
        error: "",
        response_id: "r1",
        timing,
        feedback,
        created_at: "2026-07-02T00:00:01Z",
      },
      {
        id: 2,
        session_id: "s1",
        role: "assistant",
        profile: "ai_research",
        content: "回答正文",
        reasoning: "",
        sources: [
          {
            chunk_id: "r2-chunk",
            document_id_hash: "2".repeat(64),
            locator: "r2-source",
            score: 0.72,
            vector_score: 0.62,
            rerank_score: 0.72,
            relevance_score: 0.72,
          },
        ],
        error: "",
        response_id: "r2",
        timing: { ...timing, response_id: "r2" },
        feedback,
        created_at: "2026-07-02T00:00:02Z",
      },
    ],
  };
}

function retrievalSidebarSession(
  id: string,
  title: string,
  sourceCount: number,
): ChatSessionDetail {
  return {
    id,
    profile: "ai_research",
    title,
    created_at: "2026-08-25T00:00:00Z",
    updated_at: "2026-08-25T00:00:00Z",
    messages: [
      {
        id: 1,
        session_id: id,
        role: "assistant",
        profile: "ai_research",
        content: `${title}正文`,
        reasoning: "",
        sources: Array.from({ length: sourceCount }, (_, index) => ({
          chunk_id: `${id}-chunk-${index + 1}`,
          document_id_hash: String(index + 1).repeat(64),
          locator: `${title}来源${index + 1}`,
          score: 0.9 - index * 0.01,
          vector_score: 0.8 - index * 0.01,
          rerank_score: 0.9 - index * 0.01,
          relevance_score: 0.9 - index * 0.01,
        })),
        error: "",
        response_id: `${id}-response`,
        timing: null,
        feedback: { helpful: null, citation_inaccurate: null },
        created_at: "2026-08-25T00:00:01Z",
      },
    ],
  };
}

describe("App profile routing", () => {
  it("switches to reports and returns to the same chat state", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    const composer = await screen.findByPlaceholderText("问点什么...");
    await user.type(composer, "尚未发送的问题");
    const reportNav = screen.getByRole("button", { name: "报告中心" });
    await user.click(reportNav);

    expect(screen.getByRole("heading", { name: "报告中心" })).toBeInTheDocument();
    expect(reportNav).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByPlaceholderText("问点什么...")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "个人记忆" })).not.toBeInTheDocument();
    expect(screen.getByText("Obsidian 知识库")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "返回问答" }));

    expect(screen.getByPlaceholderText("问点什么...")).toHaveValue("尚未发送的问题");
    expect(reportNav).toHaveAttribute("aria-pressed", "false");
  });

  it("loading a history session exits report center", async () => {
    const api = fakeApi({
      sessions: [reportSessionSummary],
      details: {
        [reportSessionSummary.id]: {
          ...reportSessionSummary,
          messages: [],
        },
      },
    });
    render(<App api={api} />);
    await userEvent.click(screen.getByRole("button", { name: "报告中心" }));

    await userEvent.click(
      await screen.findByRole("button", { name: reportSessionSummary.title }),
    );

    expect(await screen.findByPlaceholderText("问点什么...")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "报告中心" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "知识库聊天界面", hidden: true })).toBeInTheDocument();
  });

  it("defaults AI research to fast and sends one response mode", async () => {
    const api = fakeApi();
    const user = userEvent.setup();
    render(<App api={api} />);

    expect(screen.getByRole("button", { name: "快速回答" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await send(user, "问题");
    await waitFor(() => expect(api.requests).toHaveLength(1));

    expect(api.requests[0]).toMatchObject({ response_mode: "fast" });
    expect(api.requests[0]).not.toHaveProperty("deep");
    expect(api.requests[0]).not.toHaveProperty("expand_query");
  });

  it("selects deep and removes independent deep and expand switches", async () => {
    const api = fakeApi();
    const user = userEvent.setup();
    render(<App api={api} />);

    expect(screen.queryByRole("switch", { name: "深度推理" })).toBeNull();
    expect(screen.queryByRole("switch", { name: "增强检索" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "深度回答" }));
    await send(user, "复杂问题");
    await waitFor(() => expect(api.requests).toHaveLength(1));

    expect(api.requests[0].response_mode).toBe("deep");
    expect(screen.getByText(/深度回答会额外执行查询扩展/)).toBeInTheDocument();
  });

  it("forces personal memory to fast and hides the mode selector", async () => {
    const api = fakeApi();
    const user = userEvent.setup();
    render(<App api={api} />);

    await user.click(screen.getByRole("button", { name: "深度回答" }));
    await selectProfile(user, "personal_memory");
    expect(screen.queryByRole("button", { name: "深度回答" })).toBeNull();
    await send(user, "个人问题");
    await waitFor(() => expect(api.requests).toHaveLength(1));

    expect(api.requests[0].response_mode).toBe("fast");
  });

  it("forces fast when the local model switch is enabled", async () => {
    const api = fakeApi({
      status: {
        ...status,
        local_llm: {
          enabled: true,
          available: true,
          model_name: "local",
          model_configured: true,
          for_personal: true,
        },
      },
    });
    const user = userEvent.setup();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "深度回答" }));
    await user.click(await screen.findByRole("switch", { name: "本地模型" }));
    await send(user, "本地问题");
    await waitFor(() => expect(api.requests).toHaveLength(1));

    expect(api.requests[0]).toMatchObject({
      response_mode: "fast",
      use_local: true,
    });
  });

  it("renders active cloud provider in the status bar", async () => {
    render(<App api={fakeApi()} />);

    expect(await screen.findByText(/DeepSeek/)).toBeInTheDocument();
    expect(screen.getByText(/deepseek-chat/)).toBeInTheDocument();
  });

  it("shows safe retrieval runtime warming and failure states", async () => {
    const warming = {
      ...status,
      retrieval_runtime: {
        state: "warming" as const,
        started_at: "2026-07-02T00:00:00Z",
        ready_at: null,
        warmup_ms: null,
        error_code: null,
      },
    };
    const { unmount } = render(<App api={fakeApi({ status: warming })} />);

    expect(await screen.findByText("正在预热检索模型")).toBeInTheDocument();
    unmount();

    const failed = {
      ...status,
      retrieval_runtime: {
        state: "failed" as const,
        started_at: "2026-07-02T00:00:00Z",
        ready_at: null,
        warmup_ms: null,
        error_code: "C:\\private\\model-load-secret",
      },
    };
    render(<App api={fakeApi({ status: failed })} />);

    expect(await screen.findByText("检索模型预热失败")).toBeInTheDocument();
    expect(screen.queryByText(/model-load-secret/)).not.toBeInTheDocument();
  });

  it("opens model settings and switches provider", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      registry: {
        active_provider: "deepseek",
        providers: [deepseekProvider, openaiProvider],
        presets: [openaiPreset],
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(within(providerCardByName("OpenAI")).getByRole("button", { name: "切换" }));

    expect(api.setActiveProvider).toHaveBeenCalledWith("openai");
  });

  it("offers max reasoning effort only for DeepSeek", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      registry: {
        active_provider: "deepseek",
        providers: [
          { ...deepseekProvider, supports_reasoning_effort: true },
          openaiProvider,
        ],
        presets: [openaiPreset],
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    const deepseekEffort = within(providerCardByName("DeepSeek")).getByRole("combobox", {
      name: "推理强度",
    });
    const openaiEffort = within(providerCardByName("OpenAI")).getByRole("combobox", {
      name: "推理强度",
    });

    expect(within(deepseekEffort).getByRole("option", { name: "max" })).toBeInTheDocument();
    expect(within(openaiEffort).queryByRole("option", { name: "max" })).not.toBeInTheDocument();
  });

  it("reloads runtime config from the model settings panel", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(screen.getByRole("button", { name: "重载配置" }));

    expect(api.reloadRuntimeConfig).toHaveBeenCalledTimes(1);
    expect(await screen.findByText("配置已重载，下次提问会使用新运行时。")).toBeInTheDocument();
  });

  it("adds a preset provider saves config and stores its key", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(screen.getByRole("button", { name: "添加 OpenAI" }));
    await user.click(screen.getByRole("button", { name: "保存配置" }));

    await waitFor(() => expect(api.saveModelProviders).toHaveBeenCalledTimes(1));
    expect(
      api.saveModelProviders.mock.calls[0][0].providers.map(
        (provider: ModelProviderConfig) => provider.id,
      ),
    ).toEqual([
      "deepseek",
      "openai",
    ]);
    expect(api.saveModelProviders.mock.calls[0][0].providers[1]).toMatchObject({
      supports_model_discovery: true,
    });
    expect(api.saveModelProviders.mock.calls[0][0].providers[1]).not.toHaveProperty(
      "supports_model_listing",
    );

    const openaiCard = providerCardByName("OpenAI");
    await user.type(within(openaiCard).getByPlaceholderText("粘贴 API Key"), "sk-test");
    await user.click(within(openaiCard).getByRole("button", { name: "保存 Key" }));

    expect(api.saveProviderKey).toHaveBeenCalledWith("openai", "sk-test");
    expect(await screen.findByText("Key 已保存到本地配置文件。")).toBeInTheDocument();
  });

  it("auto-saves an unsaved provider before storing its key", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(screen.getByRole("button", { name: "添加 OpenAI" }));

    const openaiCard = providerCardByName("OpenAI");
    await user.type(within(openaiCard).getByPlaceholderText("粘贴 API Key"), "sk-auto");
    await user.click(within(openaiCard).getByRole("button", { name: "保存 Key" }));

    await waitFor(() => expect(api.saveModelProviders).toHaveBeenCalledTimes(1));
    expect(
      api.saveModelProviders.mock.calls[0][0].providers.map(
        (provider: ModelProviderConfig) => provider.id,
      ),
    ).toEqual([
      "deepseek",
      "openai",
    ]);
    await waitFor(() => expect(api.saveProviderKey).toHaveBeenCalledWith("openai", "sk-auto"));
  });

  it("auto-saves an entered key before testing an unsaved provider", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(screen.getByRole("button", { name: "添加 OpenAI" }));

    const openaiCard = providerCardByName("OpenAI");
    await user.type(within(openaiCard).getByPlaceholderText("粘贴 API Key"), "sk-test-first");
    await user.click(within(openaiCard).getByRole("button", { name: "测试连接" }));

    await waitFor(() => expect(api.saveModelProviders).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.saveProviderKey).toHaveBeenCalledWith("openai", "sk-test-first"));
    await waitFor(() => expect(api.testModelProvider).toHaveBeenCalledWith("openai"));
  });

  it("auto-saves an entered key before identifying models for an unsaved provider", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(screen.getByRole("button", { name: "添加 OpenAI" }));

    const openaiCard = providerCardByName("OpenAI");
    await user.type(within(openaiCard).getByPlaceholderText("粘贴 API Key"), "sk-models-first");
    await user.click(within(openaiCard).getByRole("button", { name: "识别模型" }));

    await waitFor(() => expect(api.saveModelProviders).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.saveProviderKey).toHaveBeenCalledWith("openai", "sk-models-first"));
    await waitFor(() => expect(api.fetchProviderModels).toHaveBeenCalledWith("openai"));
  });

  it("identifies provider models and lets the user select one", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      registry: {
        active_provider: "deepseek",
        providers: [{ ...deepseekProvider, supports_model_discovery: true }],
        presets: [openaiPreset],
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    const card = providerCardByName("DeepSeek");
    await user.click(within(card).getByRole("button", { name: "识别模型" }));
    expect(api.fetchProviderModels).toHaveBeenCalledWith("deepseek");
    expect(await screen.findByText("已识别 2 个模型，点击模型名即可选择。")).toBeInTheDocument();

    await user.click(within(card).getByRole("button", { name: "选择 gpt-5.5-mini" }));
    expect(within(card).getByDisplayValue("gpt-5.5-mini")).toBeInTheDocument();

    await user.click(within(providerCardByName("DeepSeek")).getByRole("button", { name: "测试连接" }));
    expect(api.testModelProvider).toHaveBeenCalledWith("deepseek");
    expect(await screen.findByText(/连接正常/)).toBeInTheDocument();
  });

  it("shows backend model discovery failure details", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      registry: {
        active_provider: "deepseek",
        providers: [{ ...deepseekProvider, supports_model_discovery: true }],
        presets: [openaiPreset],
      },
    });
    api.fetchProviderModels.mockRejectedValueOnce(
      new Error("云模型认证失败，请检查当前供应商的 API Key。"),
    );
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(
      within(providerCardByName("DeepSeek")).getByRole("button", { name: "识别模型" }),
    );

    expect(
      await screen.findByText("云模型认证失败，请检查当前供应商的 API Key。"),
    ).toBeInTheDocument();
  });

  it("fetches model options and runs a provider connection test", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      registry: {
        active_provider: "deepseek",
        providers: [{ ...deepseekProvider, supports_model_discovery: true }],
        presets: [openaiPreset],
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    const card = providerCardByName("DeepSeek");
    await user.click(within(card).getByRole("button", { name: "识别模型" }));
    expect(api.fetchProviderModels).toHaveBeenCalledWith("deepseek");
    expect(await screen.findByText("已识别 2 个模型，点击模型名即可选择。")).toBeInTheDocument();

    await user.click(within(providerCardByName("DeepSeek")).getByRole("button", { name: "测试连接" }));
    expect(api.testModelProvider).toHaveBeenCalledWith("deepseek");
    expect(await screen.findByText(/连接正常/)).toBeInTheDocument();
  });

  it("shows backend provider test failure details", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    api.testModelProvider.mockRejectedValueOnce(
      new Error("云模型认证失败，请检查当前供应商的 API Key。"),
    );
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "模型" }));
    await user.click(within(providerCardByName("DeepSeek")).getByRole("button", { name: "测试连接" }));

    expect(await screen.findByText("云模型认证失败，请检查当前供应商的 API Key。")).toBeInTheDocument();
  });

  it("shows context pack status from the backend", async () => {
    render(<App api={fakeApi()} />);

    expect(await screen.findByText("上下文包已启用")).toBeInTheDocument();
  });

  it("sends profile and clears history when switching", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await send(user, "old AI turn");
    await waitFor(() => expect(api.requests).toHaveLength(1));
    await user.click(screen.getByRole("button", { name: "个人记忆" }));
    await send(user, "new personal turn");

    await waitFor(() => expect(api.requests).toHaveLength(2));
    expect(api.requests[0].profile).toBe("ai_research");
    expect(api.requests[1].profile).toBe("personal_memory");
    expect(api.requests[1].history).toEqual([]);
  });

  it("hides cloud controls and shows unavailable for empty personal profile", async () => {
    const user = userEvent.setup();
    render(<App api={fakeApi()} />);

    await user.click(await screen.findByRole("button", { name: "个人记忆" }));

    expect(screen.queryByLabelText("深度推理")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("模拟我的风格")).not.toBeInTheDocument();
    expect(screen.getByText(/尚未建立个人记忆索引/)).toBeInTheDocument();
  });

  it("loads a saved session and renders its messages", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      sessions: [
        {
          id: "s1",
          profile: "ai_research",
          title: "旧的报告选题",
          created_at: "2026-07-02T00:00:00Z",
          updated_at: "2026-07-02T00:00:00Z",
        },
      ],
      details: {
        s1: {
          id: "s1",
          profile: "ai_research",
          title: "旧的报告选题",
          created_at: "2026-07-02T00:00:00Z",
          updated_at: "2026-07-02T00:00:00Z",
          messages: [
            {
              id: 1,
              session_id: "s1",
              role: "user",
              profile: "ai_research",
              content: "之前的问题",
              reasoning: "",
              sources: [],
              error: "",
              response_id: null,
              timing: null,
              feedback: { helpful: null, citation_inaccurate: null },
              created_at: "2026-07-02T00:00:01Z",
            },
            {
              id: 2,
              session_id: "s1",
              role: "assistant",
              profile: "ai_research",
              content: "之前的回答",
              reasoning: "",
              sources: [],
              error: "",
              response_id: "r1",
              timing: {
                response_id: "r1",
                runtime_wait_ms: 10,
                query_expansion_ms: 0,
                vector_search_ms: 80,
                rerank_ms: 0,
                retrieval_ms: 80,
                provider_setup_ms: 0,
                first_token_ms: 4200,
                total_ms: 4900,
                cache_hit: false,
                rerank_applied: false,
                observation_saved: true,
                observation_error_code: null,
                generated: true,
              },
              feedback: { helpful: true, citation_inaccurate: null },
              created_at: "2026-07-02T00:00:02Z",
            },
          ],
        },
      },
    });

    render(<App api={api} />);
    await user.click(await screen.findByRole("button", { name: "旧的报告选题" }));

    expect(api.getSession).toHaveBeenCalledWith("s1");
    expect(screen.getByText("之前的问题")).toBeInTheDocument();
    expect(screen.getByText("之前的回答")).toBeInTheDocument();
    expect(screen.getByText("检索 0.08s · 首字 4.20s · 总计 4.90s")).toBeInTheDocument();
    expect(screen.getByTestId("feedback-value-r1")).toHaveTextContent(
      JSON.stringify({ helpful: true, citation_inaccurate: null }),
    );
  });

  it("loads source previews once and patches only the matching response", async () => {
    const user = userEvent.setup();
    const detail = savedResponseSession();
    const api = fakeApi({ sessions: [detail], details: { s1: detail } });
    render(<App api={api} />);
    await user.click(await screen.findByRole("button", { name: detail.title }));
    await user.click(screen.getByRole("button", { name: "显示检索资料侧边栏" }));

    await user.click(screen.getByText("来源 1"));
    await waitFor(() => expect(screen.getByTestId("preview-count-r2")).toHaveTextContent("1"));
    await user.click(screen.getByText("来源 1"));

    expect(api.getSourcePreviews).toHaveBeenCalledTimes(1);
    expect(api.getSourcePreviews).toHaveBeenCalledWith("r2");
    expect(screen.getByTestId("preview-count-r1")).toHaveTextContent("0");
  });

  it("optimistically saves feedback and rolls back only that response on failure", async () => {
    const user = userEvent.setup();
    const detail = savedResponseSession();
    const api = fakeApi({ sessions: [detail], details: { s1: detail } });
    let rejectFeedback!: (reason?: unknown) => void;
    api.setResponseFeedback.mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectFeedback = reject;
        }),
    );
    render(<App api={api} />);
    await user.click(await screen.findByRole("button", { name: detail.title }));

    await user.click(screen.getByRole("button", { name: "feedback-r1" }));
    expect(screen.getByTestId("feedback-value-r1")).toHaveTextContent(
      JSON.stringify({ helpful: true, citation_inaccurate: null }),
    );
    expect(screen.getByTestId("feedback-value-r2")).toHaveTextContent(
      JSON.stringify({ helpful: null, citation_inaccurate: null }),
    );

    rejectFeedback(new Error("database detail must stay hidden"));
    await waitFor(() =>
      expect(screen.getByTestId("feedback-value-r1")).toHaveTextContent(
        JSON.stringify({ helpful: null, citation_inaccurate: null }),
      ),
    );
    expect(screen.getByText("反馈保存失败，请重试。")).toBeInTheDocument();
    expect(screen.getAllByText("回答正文")).toHaveLength(2);
  });

  it("creates a saved session before sending a new chat", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await send(user, "新的研究问题");

    await waitFor(() => expect(api.createSession).toHaveBeenCalledWith({ profile: "ai_research" }));
    expect(api.requests[0].session_id).toBe("new-session");
  });

  it("sends hybrid answer mode by default for ai research", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await send(user, "新的研究问题");

    await waitFor(() => expect(api.requests[0].answer_mode).toBe("hybrid"));
    expect(screen.getByRole("switch", { name: "混合回答" })).toBeInTheDocument();
  });

  it("patches progress onto the answer and clears it when timing arrives", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    let releaseTiming!: () => void;
    const timingBarrier = new Promise<void>((resolve) => {
      releaseTiming = resolve;
    });
    api.streamChat = async function* (body: ChatBody): AsyncGenerator<ChatEvent> {
      api.requests.push(body);
      yield {
        type: "progress",
        stage: "runtime",
        label: "正在加载检索运行时",
        response_id: "r1",
      };
      await timingBarrier;
      yield {
        type: "timing",
        response_id: "r1",
        runtime_wait_ms: 10,
        query_expansion_ms: 0,
        vector_search_ms: 80,
        rerank_ms: 0,
        retrieval_ms: 80,
        provider_setup_ms: 0,
        first_token_ms: 4200,
        total_ms: 4900,
        cache_hit: false,
        rerank_applied: false,
        observation_saved: false,
        observation_error_code: null,
        generated: true,
      };
      yield { type: "done", generated: true };
    };
    render(<App api={api} />);

    await send(user, "新的研究问题");
    expect(await screen.findByText("正在加载检索运行时")).toBeInTheDocument();

    releaseTiming();
    expect(
      await screen.findByText("检索 0.08s · 首字 4.20s · 总计 4.90s"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("feedback-value-r1")).toHaveTextContent(
      JSON.stringify({ helpful: null, citation_inaccurate: null }),
    );
    expect(screen.queryByText("正在加载检索运行时")).not.toBeInTheDocument();
  });

  it("pauses stream auto-scroll after the reader scrolls up and can resume", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    let releaseToken!: () => void;
    const tokenBarrier = new Promise<void>((resolve) => {
      releaseToken = resolve;
    });
    api.streamChat = async function* (body: ChatBody): AsyncGenerator<ChatEvent> {
      api.requests.push(body);
      yield {
        type: "progress",
        stage: "generation",
        label: "正在等待模型回答",
        response_id: "scroll-response",
      };
      await tokenBarrier;
      yield { type: "token", text: "后台追加" };
      yield { type: "done", generated: true };
    };

    render(<App api={api} />);
    const thread = document.querySelector<HTMLDivElement>(".thread");
    if (!thread) throw new Error("thread not found");
    const scrollTo = vi.fn();
    Object.defineProperties(thread, {
      clientHeight: { configurable: true, value: 400 },
      scrollHeight: { configurable: true, value: 1200 },
      scrollTop: { configurable: true, value: 100, writable: true },
      scrollTo: { configurable: true, value: scrollTo },
    });

    await send(user, "长回答");
    await screen.findByText("正在等待模型回答");
    fireEvent.scroll(thread);

    expect(screen.getByRole("button", { name: "回到底部" })).toBeInTheDocument();
    scrollTo.mockClear();
    act(() => releaseToken());
    await screen.findByText("后台追加");
    expect(scrollTo).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "回到底部" }));
    expect(scrollTo).toHaveBeenCalledWith({ top: 1200, behavior: "auto" });
    expect(screen.queryByRole("button", { name: "回到底部" })).not.toBeInTheDocument();
  });

  it("defaults retrieval sidebar to hidden and toggles it from the toolbar", async () => {
    const user = userEvent.setup();
    const sourced = retrievalSidebarSession("sourced-session", "带资料对话", 2);
    const api = fakeApi({ sessions: [sourced], details: { [sourced.id]: sourced } });

    render(<App api={api} />);
    await user.click(await screen.findByRole("button", { name: sourced.title }));

    const toggle = screen.getByRole("button", { name: "显示检索资料侧边栏" });
    expect(toggle).toHaveAttribute("aria-controls", "retrieval-sidebar");
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    expect(toggle).toHaveTextContent("2");
    expect(screen.queryByRole("complementary", { name: "检索资料" })).not.toBeInTheDocument();

    const thread = document.querySelector<HTMLElement>(".thread");
    if (!thread) throw new Error("thread not found");
    Object.defineProperty(thread, "scrollTop", { configurable: true, value: 100, writable: true });

    await user.click(toggle);
    const panel = screen.getByRole("complementary", { name: "检索资料" });
    const visibleToggle = screen
      .getAllByRole("button", { name: "隐藏检索资料侧边栏" })
      .find((button) => button.classList.contains("retrieval-sidebar-toggle"));
    expect(visibleToggle).toHaveAttribute("aria-pressed", "true");
    expect(panel).toBeInTheDocument();
    expect(thread.scrollTop).toBe(100);

    if (!visibleToggle) throw new Error("visible toolbar toggle not found");
    await user.click(visibleToggle);
    expect(screen.queryByRole("complementary", { name: "检索资料" })).not.toBeInTheDocument();
    expect(thread.scrollTop).toBe(100);
  });

  it("toggles retrieval sidebar with Ctrl Alt B without changing thread scroll", () => {
    const api = fakeApi();
    render(<App api={api} />);

    const thread = document.querySelector<HTMLElement>(".thread");
    if (!thread) throw new Error("thread not found");
    Object.defineProperty(thread, "scrollTop", { configurable: true, value: 100, writable: true });

    fireEvent.keyDown(window, { key: "b", ctrlKey: true, altKey: true });
    expect(screen.getByRole("complementary", { name: "检索资料" })).toBeInTheDocument();
    expect(screen.getByText("当前对话暂无检索资料")).toBeInTheDocument();
    expect(thread.scrollTop).toBe(100);

    fireEvent.keyDown(window, { key: "B", ctrlKey: true, altKey: true });
    expect(screen.queryByRole("complementary", { name: "检索资料" })).not.toBeInTheDocument();
    expect(thread.scrollTop).toBe(100);
  });

  it("keeps hidden sidebar closed when sources arrive and preserves visibility on sessions", async () => {
    const user = userEvent.setup();
    const sourced = retrievalSidebarSession("sourced-history", "带资料旧对话", 2);
    const empty = retrievalSidebarSession("empty-history", "无资料旧对话", 0);
    const api = fakeApi({
      sessions: [sourced, empty],
      details: { [sourced.id]: sourced, [empty.id]: empty },
    });
    let releaseStream!: () => void;
    const streamBarrier = new Promise<void>((resolve) => {
      releaseStream = resolve;
    });
    api.streamChat = async function* (body: ChatBody): AsyncGenerator<ChatEvent> {
      api.requests.push(body);
      yield { type: "progress", stage: "retrieval", label: "检索中", response_id: "live-r" };
      yield {
        type: "sources",
        sources: [
          {
            chunk_id: "live-chunk",
            document_id_hash: "c".repeat(64),
            locator: "实时来源",
            score: 0.9,
            vector_score: 0.8,
            rerank_score: 0.9,
            relevance_score: 0.9,
          },
        ],
      };
      await streamBarrier;
      yield { type: "done", generated: false };
    };

    render(<App api={api} />);
    const emptyButton = await screen.findByRole("button", { name: empty.title });
    const sourcedButton = screen.getByRole("button", { name: sourced.title });
    await send(user, "实时检索");

    const hiddenToggle = await screen.findByRole("button", { name: "显示检索资料侧边栏" });
    expect(hiddenToggle).toHaveTextContent("1");
    expect(screen.queryByRole("complementary", { name: "检索资料" })).not.toBeInTheDocument();

    await user.click(hiddenToggle);
    expect(screen.getByRole("complementary", { name: "检索资料" })).toBeInTheDocument();
    await user.click(emptyButton);
    expect(await screen.findByText("无资料旧对话正文")).toBeInTheDocument();
    expect(screen.getByText("当前对话暂无检索资料")).toBeInTheDocument();
    const emptyPanel = screen.getByRole("complementary", { name: "检索资料" });
    const visibleToggle = screen
      .getAllByRole("button", { name: "隐藏检索资料侧边栏" })
      .find((button) => button.classList.contains("retrieval-sidebar-toggle"));
    expect(visibleToggle).not.toHaveTextContent("1");

    await user.click(within(emptyPanel).getByRole("button", { name: "隐藏检索资料侧边栏" }));
    await user.click(sourcedButton);
    expect(await screen.findByText("带资料旧对话正文")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "显示检索资料侧边栏" })).toHaveTextContent("2");
    expect(screen.queryByRole("complementary", { name: "检索资料" })).not.toBeInTheDocument();

    act(() => releaseStream());
    await waitFor(() => expect(document.querySelector(".sidebar-head .new-chat")).not.toBeDisabled());
    expect(screen.getByRole("button", { name: "显示检索资料侧边栏" })).toHaveTextContent("2");
  });

  it("opens saved history during a stream without redirecting late response updates", async () => {
    const user = userEvent.setup();
    const saved: ChatSessionDetail = {
      id: "saved-session",
      profile: "ai_research",
      title: "可查看的旧对话",
      created_at: "2026-08-25T00:00:00Z",
      updated_at: "2026-08-25T00:00:00Z",
      messages: [
        {
          id: 1,
          session_id: "saved-session",
          role: "assistant",
          profile: "ai_research",
          content: "旧对话正文",
          reasoning: "",
          sources: [],
          error: "",
          response_id: "saved-response",
          timing: null,
          feedback: { helpful: null, citation_inaccurate: null },
          created_at: "2026-08-25T00:00:01Z",
        },
      ],
    };
    const api = fakeApi({ sessions: [saved], details: { [saved.id]: saved } });
    let releaseLateToken!: () => void;
    const lateTokenBarrier = new Promise<void>((resolve) => {
      releaseLateToken = resolve;
    });
    api.streamChat = async function* (body: ChatBody): AsyncGenerator<ChatEvent> {
      api.requests.push(body);
      yield {
        type: "progress",
        stage: "generation",
        label: "原会话仍在回答",
        response_id: "origin-response",
      };
      await lateTokenBarrier;
      yield { type: "token", text: "原会话晚到内容" };
      yield { type: "done", generated: true };
    };

    render(<App api={api} />);
    const savedButton = await screen.findByRole("button", { name: saved.title });
    const thread = document.querySelector<HTMLDivElement>(".thread");
    if (!thread) throw new Error("thread not found");
    const scrollTo = vi.fn();
    Object.defineProperties(thread, {
      clientHeight: { configurable: true, value: 400 },
      scrollHeight: { configurable: true, value: 1200 },
      scrollTop: { configurable: true, value: 800, writable: true },
      scrollTo: { configurable: true, value: scrollTo },
    });

    await send(user, "原会话问题");
    await screen.findByText("原会话仍在回答");

    expect(savedButton).toBeEnabled();
    expect(screen.getByRole("button", { name: `删除 ${saved.title}` })).toBeDisabled();
    const newChatButton = document.querySelector<HTMLButtonElement>(".sidebar-head .new-chat");
    if (!newChatButton) throw new Error("new chat button not found");
    expect(newChatButton).toBeDisabled();

    await user.click(savedButton);
    expect(await screen.findByText("旧对话正文")).toBeInTheDocument();
    expect(api.getSession).toHaveBeenCalledWith(saved.id);

    scrollTo.mockClear();
    act(() => releaseLateToken());
    await waitFor(() => expect(newChatButton).toBeEnabled());
    expect(screen.queryByText("原会话晚到内容")).not.toBeInTheDocument();
    expect(screen.getByText("旧对话正文")).toBeInTheDocument();
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it("keeps interleaved stream updates bound to their response ids", async () => {
    const api = fakeApi();
    let releaseFirst!: () => void;
    const firstBarrier = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    let streamIndex = 0;
    api.streamChat = async function* (body: ChatBody): AsyncGenerator<ChatEvent> {
      api.requests.push(body);
      streamIndex += 1;
      const responseId = `r${streamIndex}`;
      yield {
        type: "progress",
        stage: "runtime",
        label: `loading ${responseId}`,
        response_id: responseId,
      };
      if (responseId === "r1") await firstBarrier;
      yield { type: "token", text: `answer ${responseId}` };
      yield { type: "done", generated: true };
    };
    render(<App api={api} />);
    fireEvent.change(screen.getByPlaceholderText("问点什么..."), {
      target: { value: "interleaved request" },
    });
    const submit = screen.getByRole("button", { name: "发送" });

    await act(async () => {
      submit.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      submit.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    expect(await screen.findByText("answer r2")).toBeInTheDocument();
    releaseFirst();
    expect(await screen.findByText("answer r1")).toBeInTheDocument();
    expect(screen.getByText("answer r2")).toBeInTheDocument();
    expect(screen.getByTestId("message-r1")).toHaveTextContent("answer r1");
    expect(screen.getByTestId("message-r2")).toHaveTextContent("answer r2");
  });

  it("can switch ai research to grounded answer mode", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    await user.click(await screen.findByRole("switch", { name: "混合回答" }));
    await send(user, "只看本地证据");

    await waitFor(() => expect(api.requests[0].answer_mode).toBe("grounded"));
  });

  it("can send ai research through the local model", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      status: {
        ...status,
        local_llm: {
          enabled: true,
          available: true,
          model_name: "qwythos-local",
          model_configured: true,
          for_personal: false,
        },
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("switch", { name: "本地模型" }));
    await send(user, "use local");

    expect(screen.getByText("本地模型可用")).toBeInTheDocument();
    await waitFor(() => expect(api.requests[0].use_local).toBe(true));
    expect(api.requests[0].retrieval_only).toBe(false);
  });

  it("does not show hybrid control for personal memory", async () => {
    const user = userEvent.setup();
    render(<App api={fakeApi()} />);

    await user.click(await screen.findByRole("button", { name: "个人记忆" }));

    expect(screen.queryByRole("switch", { name: "混合回答" })).not.toBeInTheDocument();
  });

  it("allows personal memory generation when local model is enabled for personal data", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      status: {
        ...status,
        local_llm: {
          enabled: true,
          available: true,
          model_name: "qwythos-local",
          model_configured: true,
          for_personal: true,
        },
        profiles: {
          ...status.profiles,
          personal_memory: {
            ...status.profiles.personal_memory,
            state: "ready",
            documents: 1,
            chunks: 1,
          },
        },
      },
    });
    render(<App api={api} />);

    await user.click(await screen.findByRole("button", { name: "个人记忆" }));
    await user.click(await screen.findByRole("switch", { name: "本地模型" }));
    await send(user, "personal local");

    await waitFor(() => expect(api.requests[0].profile).toBe("personal_memory"));
    expect(api.requests[0].use_local).toBe(true);
    expect(api.requests[0].retrieval_only).toBe(false);
  });

  it("deletes the active saved session from the sidebar", async () => {
    const user = userEvent.setup();
    const api = fakeApi({
      sessions: [
        {
          id: "s1",
          profile: "ai_research",
          title: "可删除对话",
          created_at: "2026-07-02T00:00:00Z",
          updated_at: "2026-07-02T00:00:00Z",
        },
      ],
      details: {
        s1: {
          id: "s1",
          profile: "ai_research",
          title: "可删除对话",
          created_at: "2026-07-02T00:00:00Z",
          updated_at: "2026-07-02T00:00:00Z",
          messages: [],
        },
      },
    });

    render(<App api={api} />);
    await user.click(await screen.findByRole("button", { name: "可删除对话" }));
    await user.click(screen.getByRole("button", { name: "删除 可删除对话" }));

    await waitFor(() => expect(screen.queryByRole("button", { name: "可删除对话" })).not.toBeInTheDocument());
  });

  it("renders AI 任务 profile button and hides cloud controls", async () => {
    const user = userEvent.setup();
    const api = fakeApi();
    render(<App api={api} />);

    const activityBtn = await screen.findByRole("button", { name: "AI 任务" });
    expect(activityBtn).toBeVisible();

    await user.click(activityBtn);
    expect(screen.queryByRole("button", { name: "深度回答" })).not.toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "模拟我的风格" })).not.toBeInTheDocument();
  });
});
