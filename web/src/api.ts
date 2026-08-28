import type {
  ChatEvent,
  ChatSessionDetail,
  ChatSessionSummary,
  AnswerMode,
  DepositBody,
  DepositResult,
  HistoryTurn,
  ModelProviderConfig,
  ModelProviderRegistry,
  ProviderModelsResult,
  ProviderTestResult,
  ProfileName,
  ResponseMode,
  ResponseFeedback,
  RuntimeReloadResult,
  SourcePreview,
  Status,
} from "./types";
import type {
  ReportCompletionResult,
  ReportFollowupReady,
  ReportInventory,
  ReportQualityResult,
  ReportRevision,
} from "./report-types";

let managementToken: string | null = null;
const MANAGEMENT_TOKEN_STORAGE_KEY = "personal-rag-management-token";

export function initializeManagementTokenFromLocation(): void {
  if (typeof window === "undefined") return;
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const hasFragmentToken = params.has("management_token");
  const token = hasFragmentToken
    ? (params.get("management_token")?.trim() ?? "")
    : (window.sessionStorage.getItem(MANAGEMENT_TOKEN_STORAGE_KEY)?.trim() ?? "");
  managementToken = token || null;
  if (!hasFragmentToken) return;

  if (token) {
    window.sessionStorage.setItem(MANAGEMENT_TOKEN_STORAGE_KEY, token);
  } else {
    window.sessionStorage.removeItem(MANAGEMENT_TOKEN_STORAGE_KEY);
  }

  params.delete("management_token");
  const remaining = params.toString();
  const cleanUrl = `${window.location.pathname}${window.location.search}${remaining ? `#${remaining}` : ""}`;
  window.history.replaceState(window.history.state, "", cleanUrl);
}

function protectedHeaders(json = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (json) headers["Content-Type"] = "application/json";
  if (managementToken) headers["X-Personal-RAG-Token"] = managementToken;
  return headers;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
  ) {
    super(code);
    this.name = "ApiError";
  }
}

async function jsonOrThrow<T>(res: Response, label: string): Promise<T> {
  if (!res.ok) {
    let detail = "";
    try {
      const body = (await res.json()) as { detail?: unknown };
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      // Fall back to the endpoint label when the backend did not return JSON.
    }
    const fallback = label.endsWith(" failed") ? label : `${label} failed`;
    throw new ApiError(res.status, detail || fallback);
  }
  return res.json() as Promise<T>;
}

export async function getReports(): Promise<ReportInventory> {
  const res = await fetch("/api/reports", { headers: protectedHeaders() });
  return jsonOrThrow<ReportInventory>(res, "report inventory failed");
}

export async function checkReport(reportId: string): Promise<ReportQualityResult> {
  const res = await fetch(`/api/reports/${encodeURIComponent(reportId)}/quality-check`, {
    method: "POST",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<ReportQualityResult>(res, "report quality failed");
}

export async function completeReport(
  reportId: string,
  revision: ReportRevision,
): Promise<ReportCompletionResult> {
  const res = await fetch(`/api/reports/${encodeURIComponent(reportId)}/complete`, {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ confirm: true, revision }),
  });
  return jsonOrThrow<ReportCompletionResult>(res, "report completion failed");
}

export async function auditReport(reportId: string): Promise<ReportFollowupReady> {
  const res = await fetch(`/api/reports/${encodeURIComponent(reportId)}/followup-audit`, {
    method: "POST",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<ReportFollowupReady>(res, "report followup failed");
}

export async function openReport(reportId: string): Promise<{ opened: boolean }> {
  const res = await fetch(`/api/reports/${encodeURIComponent(reportId)}/open`, {
    method: "POST",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<{ opened: boolean }>(res, "report open failed");
}

export interface ReportApi {
  getReports: typeof getReports;
  checkReport: typeof checkReport;
  completeReport: typeof completeReport;
  auditReport: typeof auditReport;
  openReport: typeof openReport;
}

export async function getStatus(): Promise<Status> {
  const res = await fetch("/api/status");
  return jsonOrThrow<Status>(res, "status");
}

export async function getModelProviders(): Promise<ModelProviderRegistry> {
  const res = await fetch("/api/model-providers");
  return jsonOrThrow<ModelProviderRegistry>(res, "model providers");
}

export async function setActiveProvider(providerId: string): Promise<ModelProviderRegistry> {
  const res = await fetch("/api/model-providers/active", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ provider_id: providerId }),
  });
  return jsonOrThrow<ModelProviderRegistry>(res, "set active provider");
}

export async function saveModelProviders(body: {
  active_provider: string;
  providers: ModelProviderConfig[];
}): Promise<ModelProviderRegistry> {
  const res = await fetch("/api/model-providers", {
    method: "PUT",
    headers: protectedHeaders(true),
    body: JSON.stringify(body),
  });
  return jsonOrThrow<ModelProviderRegistry>(res, "save model providers");
}

export async function saveProviderKey(
  providerId: string,
  apiKey: string,
): Promise<ModelProviderRegistry> {
  const res = await fetch("/api/model-providers/key", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ provider_id: providerId, api_key: apiKey }),
  });
  return jsonOrThrow<ModelProviderRegistry>(res, "save provider key");
}

export async function fetchProviderModels(providerId: string): Promise<ProviderModelsResult> {
  const res = await fetch("/api/model-providers/models", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ provider_id: providerId }),
  });
  return jsonOrThrow<ProviderModelsResult>(res, "provider models");
}

export async function testModelProvider(providerId: string): Promise<ProviderTestResult> {
  const res = await fetch("/api/model-providers/test", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ provider_id: providerId }),
  });
  return jsonOrThrow<ProviderTestResult>(res, "test model provider");
}

export async function reloadRuntimeConfig(): Promise<RuntimeReloadResult> {
  const res = await fetch("/api/runtime/reload", {
    method: "POST",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<RuntimeReloadResult>(res, "runtime reload");
}

export async function getSessions(): Promise<{ sessions: ChatSessionSummary[] }> {
  const res = await fetch("/api/sessions", { headers: protectedHeaders() });
  return jsonOrThrow<{ sessions: ChatSessionSummary[] }>(res, "sessions");
}

export async function createSession(body: {
  profile: ProfileName;
  title?: string;
}): Promise<ChatSessionSummary> {
  const res = await fetch("/api/sessions", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify(body),
  });
  return jsonOrThrow<ChatSessionSummary>(res, "create session");
}

export async function getSession(id: string): Promise<ChatSessionDetail> {
  const res = await fetch(`/api/sessions/${id}`, { headers: protectedHeaders() });
  return jsonOrThrow<ChatSessionDetail>(res, "session");
}

export async function getSourcePreviews(
  responseId: string,
): Promise<{ previews: SourcePreview[] }> {
  const res = await fetch(`/api/responses/${encodeURIComponent(responseId)}/source-previews`, {
    method: "POST",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<{ previews: SourcePreview[] }>(res, "source previews");
}

export async function setResponseFeedback(
  responseId: string,
  feedback: ResponseFeedback,
): Promise<{ feedback: ResponseFeedback }> {
  const res = await fetch(`/api/responses/${encodeURIComponent(responseId)}/feedback`, {
    method: "PUT",
    headers: protectedHeaders(true),
    body: JSON.stringify(feedback),
  });
  return jsonOrThrow<{ feedback: ResponseFeedback }>(res, "response feedback");
}

export async function deleteSession(id: string): Promise<{ deleted: boolean }> {
  const res = await fetch(`/api/sessions/${id}`, {
    method: "DELETE",
    headers: protectedHeaders(),
  });
  return jsonOrThrow<{ deleted: boolean }>(res, "delete session");
}

export async function deposit(body: DepositBody): Promise<DepositResult> {
  const res = await fetch("/api/deposit", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify(body),
  });
  return jsonOrThrow<DepositResult>(res, "deposit");
}

export interface ChatBody {
  profile: ProfileName;
  question: string;
  session_id?: string;
  as_me: boolean;
  retrieval_only: boolean;
  response_mode?: ResponseMode;
  deep?: boolean;
  expand_query?: boolean;
  use_local: boolean;
  answer_mode: AnswerMode;
  history: HistoryTurn[];
}

/** Stream the backend SSE response, yielding one parsed event at a time. */
export async function* streamChat(
  body: ChatBody,
  signal?: AbortSignal,
): AsyncGenerator<ChatEvent> {
  const res = await fetch("/api/chat", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) throw new Error("chat failed");
  if (!res.body) throw new Error("no response stream");

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split("\n\n");
    buffer = parts.pop() ?? "";
    for (const part of parts) {
      const line = part.trim();
      if (line.startsWith("data:")) {
        yield JSON.parse(line.slice(5).trim()) as ChatEvent;
      }
    }
  }
}

export async function getTriagePreview(): Promise<{
  items: Array<{
    path: string;
    grade: string;
    score: number;
    reason: string;
    target_dir: string;
    error: string;
  }>;
}> {
  const res = await fetch("/api/triage/preview", { headers: protectedHeaders() });
  return jsonOrThrow(res, "triage preview");
}

export async function applyTriage(): Promise<{ moved: number; skipped: number }> {
  const res = await fetch("/api/triage/apply", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ confirm: true }),
  });
  return jsonOrThrow(res, "triage apply");
}

export async function generateDraft(days = 7): Promise<{ path: string; week_label: string }> {
  const res = await fetch("/api/draft", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ days }),
  });
  return jsonOrThrow(res, "generate draft");
}

export interface Memory {
  key: string;
  value: string;
  updated_at: string;
}

export async function getMemories(): Promise<{ memories: Memory[] }> {
  const res = await fetch("/api/memories", { headers: protectedHeaders() });
  return jsonOrThrow(res, "memories");
}

export async function upsertMemory(key: string, value: string): Promise<{ ok: boolean }> {
  const res = await fetch("/api/memories", {
    method: "POST",
    headers: protectedHeaders(true),
    body: JSON.stringify({ key, value }),
  });
  return jsonOrThrow(res, "upsert memory");
}

export async function deleteMemory(key: string): Promise<{ deleted: boolean }> {
  const res = await fetch(`/api/memories/${encodeURIComponent(key)}`, {
    method: "DELETE",
    headers: protectedHeaders(),
  });
  return jsonOrThrow(res, "delete memory");
}
