import { MESSAGES, PluginError } from "./errors.js";

const DEFAULT_TOP_K = 5;
const MIN_TOP_K = 1;
const MAX_TOP_K = 20;

function clampTopK(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) {
    return DEFAULT_TOP_K;
  }
  return Math.min(MAX_TOP_K, Math.max(MIN_TOP_K, Math.trunc(n)));
}

function toRelativePath(sourcePath) {
  if (sourcePath == null) {
    return "";
  }
  const text = String(sourcePath).replace(/\\/g, "/").trim();
  if (!text) {
    return "";
  }
  if (/^[a-zA-Z]:\//.test(text) || text.startsWith("/")) {
    const marker = "/个人知识库/";
    const idx = text.indexOf(marker);
    if (idx >= 0) {
      return text.slice(idx + marker.length);
    }
    const parts = text.split("/");
    const allowed = new Set([
      "00_Inbox",
      "01_Sources",
      "02_Knowledge",
      "03_Topics",
      "04_Outputs",
      "05_Review",
    ]);
    const hit = parts.findIndex((part) => allowed.has(part));
    if (hit >= 0) {
      return parts.slice(hit).join("/");
    }
    return "";
  }
  return text.replace(/^\/+/, "");
}

function isConnectionFailure(error) {
  if (!error || error.name === "AbortError") {
    return false;
  }
  const code = error.cause?.code || error.code;
  if (
    code === "ECONNREFUSED" ||
    code === "ECONNRESET" ||
    code === "ENOTFOUND" ||
    code === "EHOSTUNREACH"
  ) {
    return true;
  }
  const message = String(error.message || "");
  return /fetch failed|ECONNREFUSED|network/i.test(message);
}

export async function searchKnowledge(
  config,
  args,
  signal,
  fetchImpl = globalThis.fetch,
) {
  const query = String(args?.query || "").trim();
  if (!query) {
    throw new PluginError(MESSAGES.emptyQuery);
  }
  const topK = clampTopK(args?.top_k ?? DEFAULT_TOP_K);
  const deep = Boolean(args?.deep);

  const headers = { "Content-Type": "application/json" };
  if (config.token) {
    headers["X-Personal-RAG-Token"] = config.token;
  }

  let response;
  try {
    response = await fetchImpl(`${config.baseUrl}/api/search`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        query,
        profile: "ai_research",
        top_k: topK,
        response_mode: deep ? "deep" : "fast",
      }),
      signal,
    });
  } catch (error) {
    if (error?.name === "AbortError") {
      throw error;
    }
    if (isConnectionFailure(error) || error instanceof TypeError) {
      throw new PluginError(MESSAGES.notRunning);
    }
    throw new PluginError(MESSAGES.notRunning);
  }

  if (response.status === 503) {
    throw new PluginError(MESSAGES.retrievalUnavailable);
  }
  if (!response.ok) {
    throw new PluginError(MESSAGES.searchHttp(response.status));
  }

  const data = await response.json();
  const hits = Array.isArray(data.hits) ? data.hits : [];
  return {
    count: hits.length,
    deep,
    results: hits.map((hit) => ({
      source_path: toRelativePath(hit.source_path),
      locator: String(hit.locator || ""),
      score: Number(hit.relevance_score ?? hit.score ?? 0),
      text: String(hit.text || ""),
    })),
  };
}
