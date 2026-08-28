import { describe, expect, it, vi } from "vitest";
import {
  auditReport,
  checkReport,
  completeReport,
  createSession,
  deleteSession,
  deposit,
  fetchProviderModels,
  getSourcePreviews,
  getSession,
  getSessions,
  getStatus,
  getMemories,
  getTriagePreview,
  initializeManagementTokenFromLocation,
  getReports,
  openReport,
  reloadRuntimeConfig,
  saveModelProviders,
  saveProviderKey,
  setActiveProvider,
  setResponseFeedback,
  streamChat,
  testModelProvider,
  type ChatBody,
} from "./api";
import type { ReportRevision } from "./report-types";

function initializeWithToken(token: string): void {
  window.history.replaceState(null, "", `/#management_token=${encodeURIComponent(token)}`);
  initializeManagementTokenFromLocation();
}

function clearToken(): void {
  window.history.replaceState(null, "", "/#management_token=");
  initializeManagementTokenFromLocation();
}

describe("api client", () => {
  it("calls every report endpoint with the management token and no paths", async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ opened: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    initializeWithToken("desktop-token");
    const reportId = "a".repeat(64);
    const revision: ReportRevision = {
      report_id: reportId,
      report_sha256: "b".repeat(64),
      rag_evidence_sha256: "c".repeat(64),
      index_generation: "20260727T141523Z-06590acc38bd",
    };

    await getReports();
    await checkReport(reportId);
    await completeReport(reportId, revision);
    await auditReport(reportId);
    await openReport(reportId);

    expect(fetchMock.mock.calls).toEqual([
      ["/api/reports", { headers: { "X-Personal-RAG-Token": "desktop-token" } }],
      [
        `/api/reports/${reportId}/quality-check`,
        { method: "POST", headers: { "X-Personal-RAG-Token": "desktop-token" } },
      ],
      [
        `/api/reports/${reportId}/complete`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Personal-RAG-Token": "desktop-token",
          },
          body: JSON.stringify({ confirm: true, revision }),
        },
      ],
      [
        `/api/reports/${reportId}/followup-audit`,
        { method: "POST", headers: { "X-Personal-RAG-Token": "desktop-token" } },
      ],
      [
        `/api/reports/${reportId}/open`,
        { method: "POST", headers: { "X-Personal-RAG-Token": "desktop-token" } },
      ],
    ]);
    const serializedCalls = JSON.stringify(fetchMock.mock.calls);
    expect(serializedCalls).not.toContain("report_path");
    expect(serializedCalls).not.toContain("rag_evidence_path");
    clearToken();
    vi.unstubAllGlobals();
  });

  it("preserves a closed report error code and HTTP status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "report_changed" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    await expect(checkReport("a".repeat(64))).rejects.toMatchObject({
      name: "ApiError",
      code: "report_changed",
      status: 409,
    });
    vi.unstubAllGlobals();
  });

  it("uses the report fallback code once when an error body is not JSON", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("unavailable", {
          status: 503,
          headers: { "Content-Type": "text/plain" },
        }),
      ),
    );

    await expect(getReports()).rejects.toMatchObject({
      name: "ApiError",
      code: "report inventory failed",
      status: 503,
    });
    vi.unstubAllGlobals();
  });

  it("adds the management token to private GET requests", async () => {
    const fetchMock = vi.fn().mockImplementation((path: string) => {
      const body = path === "/api/memories" ? { memories: [] } : path === "/api/triage/preview" ? { items: [] } : path === "/api/sessions" ? { sessions: [] } : { messages: [] };
      return Promise.resolve(
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });
    vi.stubGlobal("fetch", fetchMock);
    initializeWithToken("desktop-token");

    await getSessions();
    await getSession("s1");
    await getMemories();
    await getTriagePreview();

    for (const path of [
      "/api/sessions",
      "/api/sessions/s1",
      "/api/memories",
      "/api/triage/preview",
    ]) {
      expect(fetchMock).toHaveBeenCalledWith(path, {
        headers: { "X-Personal-RAG-Token": "desktop-token" },
      });
    }
    clearToken();
    vi.unstubAllGlobals();
  });

  it("loads previews and upserts nullable feedback", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ previews: [] }), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            feedback: { helpful: true, citation_inaccurate: null },
          }),
          { status: 200 },
        ),
      );
    vi.stubGlobal("fetch", fetchMock);
    initializeWithToken("desktop-token");

    await expect(getSourcePreviews("r1")).resolves.toEqual({ previews: [] });
    expect(fetchMock).toHaveBeenCalledWith("/api/responses/r1/source-previews", {
      method: "POST",
      headers: { "X-Personal-RAG-Token": "desktop-token" },
    });
    await expect(
      setResponseFeedback("r1", { helpful: true, citation_inaccurate: null }),
    ).resolves.toEqual({ feedback: { helpful: true, citation_inaccurate: null } });
    expect(fetchMock).toHaveBeenLastCalledWith("/api/responses/r1/feedback", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "X-Personal-RAG-Token": "desktop-token",
      },
      body: JSON.stringify({ helpful: true, citation_inaccurate: null }),
    });
    clearToken();
    vi.unstubAllGlobals();
  });

  it("parses public status without exposing a local model path", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          local_llm: {
            enabled: true,
            available: false,
            model_name: "local",
            model_configured: true,
            for_personal: false,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const result = await getStatus();

    expect(result.local_llm?.model_configured).toBe(true);
    expect(result.local_llm).not.toHaveProperty("model_path");
    expect(fetchMock).toHaveBeenCalledWith("/api/status");
    vi.unstubAllGlobals();
  });
  it("reads the desktop token from the fragment and adds it to mutations", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ active_provider: "openai", providers: [], presets: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    window.history.replaceState(null, "", "/#management_token=management-run-1");

    initializeManagementTokenFromLocation();
    initializeManagementTokenFromLocation();
    await setActiveProvider("openai");

    expect(window.location.hash).toBe("");
    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers/active", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Personal-RAG-Token": "management-run-1",
      },
      body: JSON.stringify({ provider_id: "openai" }),
    });

    window.history.replaceState(null, "", "/#management_token=");
    initializeManagementTokenFromLocation();
    vi.unstubAllGlobals();
  });

  it("requires a profile in the streaming chat request body", async () => {
    const body: ChatBody = {
      profile: "ai_research",
      question: "synthetic",
      session_id: "s1",
      as_me: false,
      retrieval_only: false,
      deep: false,
      answer_mode: "hybrid",
      expand_query: false,
      use_local: false,
      history: [],
    };
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('data: {"type":"done","generated":false}\n\n'));
        controller.close();
      },
    });
    const fetchMock = vi.fn().mockResolvedValue({ body: stream, ok: true });
    vi.stubGlobal("fetch", fetchMock);

    const events = [];
    for await (const event of streamChat(body)) events.push(event);

    const sent = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(sent.profile).toBe("ai_research");
    expect(sent.session_id).toBe("s1");
    expect(sent.answer_mode).toBe("hybrid");
    expect(events).toEqual([{ type: "done", generated: false }]);
    vi.unstubAllGlobals();
  });

  it("yields additive progress and timing events without filtering them", async () => {
    const body: ChatBody = {
      profile: "ai_research",
      question: "synthetic",
      as_me: false,
      retrieval_only: false,
      deep: false,
      answer_mode: "hybrid",
      expand_query: false,
      use_local: false,
      history: [],
    };
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(
          new TextEncoder().encode(
            'data: {"type":"progress","stage":"runtime","label":"正在加载检索运行时","response_id":"r1"}\n\n',
          ),
        );
        controller.enqueue(
          new TextEncoder().encode(
            'data: {"type":"timing","response_id":"r1","runtime_wait_ms":10,"query_expansion_ms":0,"vector_search_ms":80,"rerank_ms":0,"retrieval_ms":80,"provider_setup_ms":0,"first_token_ms":4200,"total_ms":4900,"cache_hit":false,"rerank_applied":false,"observation_saved":false,"observation_error_code":null,"generated":true}\n\n',
          ),
        );
        controller.close();
      },
    });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ body: stream, ok: true }));

    const events = [];
    for await (const event of streamChat(body)) events.push(event);

    expect(events.map((event) => event.type)).toEqual(["progress", "timing"]);
    expect(events[0]).toMatchObject({
      stage: "runtime",
      label: "正在加载检索运行时",
      response_id: "r1",
    });
    expect(events[1]).toMatchObject({
      response_id: "r1",
      retrieval_ms: 80,
      first_token_ms: 4200,
      total_ms: 4900,
    });
    vi.unstubAllGlobals();
  });

  it("calls local chat session endpoints", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ sessions: [] }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ id: "s1" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ id: "s1", messages: [] }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ deleted: true }) });
    vi.stubGlobal("fetch", fetchMock);

    await getSessions();
    await createSession({ profile: "ai_research" });
    await getSession("s1");
    await deleteSession("s1");

    expect(fetchMock.mock.calls[0]).toEqual(["/api/sessions", { headers: {} }]);
    expect(fetchMock.mock.calls[1]).toEqual([
      "/api/sessions",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ profile: "ai_research" }),
      },
    ]);
    expect(fetchMock.mock.calls[2]).toEqual(["/api/sessions/s1", { headers: {} }]);
    expect(fetchMock.mock.calls[3]).toEqual([
      "/api/sessions/s1",
      { method: "DELETE", headers: {} },
    ]);
    vi.unstubAllGlobals();
  });

  it("posts deposit payload to the backend", async () => {
    const result = {
      path: "00_Inbox/AI沉淀/report.md",
      title: "怎么写 AI 报告",
      created: true,
    };
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => result });
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      deposit({
        profile: "ai_research",
        question: "怎么写 AI 报告？",
        answer: "回答",
        reasoning: "",
        sources: [],
        answer_mode: "hybrid",
        session_id: "s1",
      }),
    ).resolves.toEqual(result);

    expect(fetchMock).toHaveBeenCalledWith("/api/deposit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        profile: "ai_research",
        question: "怎么写 AI 报告？",
        answer: "回答",
        reasoning: "",
        sources: [],
        answer_mode: "hybrid",
        session_id: "s1",
      }),
    });
    vi.unstubAllGlobals();
  });

  it("sets active provider", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ active_provider: "openai", providers: [], presets: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await setActiveProvider("openai");

    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers/active", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider_id: "openai" }),
    });
    vi.unstubAllGlobals();
  });

  it("saves model provider configuration", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ active_provider: "openai", providers: [], presets: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const provider = {
      id: "openai",
      name: "OpenAI",
      kind: "openai_responses" as const,
      base_url: "https://api.openai.com/v1",
      api_key_env: "OPENAI_API_KEY",
      default_model: "gpt-5.5",
      reasoning_model: "gpt-5.5",
      reasoning_effort: "low" as const,
      supports_reasoning_effort: true,
      supports_model_discovery: true,
    };
    await saveModelProviders({ active_provider: "openai", providers: [provider] });

    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ active_provider: "openai", providers: [provider] }),
    });
    vi.unstubAllGlobals();
  });

  it("saves provider key without exposing it through query params", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ active_provider: "openai", providers: [], presets: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await saveProviderKey("openai", "sk-test");

    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers/key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider_id: "openai", api_key: "sk-test" }),
    });
    vi.unstubAllGlobals();
  });

  it("requests provider model listing", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ supported: true, models: ["gpt-5.5"] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(fetchProviderModels("openai")).resolves.toEqual({
      supported: true,
      models: ["gpt-5.5"],
    });
    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers/models", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider_id: "openai" }),
    });
    vi.unstubAllGlobals();
  });

  it("runs provider connection test", async () => {
    const result = { ok: true, provider: "openai", model: "gpt-5.5", latency_ms: 42 };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(result), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(testModelProvider("openai")).resolves.toEqual(result);
    expect(fetchMock).toHaveBeenCalledWith("/api/model-providers/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider_id: "openai" }),
    });
    vi.unstubAllGlobals();
  });

  it("reloads runtime configuration", async () => {
    const result = {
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
      status: {},
      model_providers: { active_provider: "deepseek", providers: [], presets: [] },
    };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(result), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(reloadRuntimeConfig()).resolves.toEqual(result);
    expect(fetchMock).toHaveBeenCalledWith("/api/runtime/reload", {
      method: "POST",
      headers: {},
    });
    vi.unstubAllGlobals();
  });

  it("surfaces backend detail when provider connection test fails", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ detail: "云模型认证失败，请检查当前供应商的 API Key。" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(testModelProvider("deepseek")).rejects.toThrow("云模型认证失败");
    vi.unstubAllGlobals();
  });
});
