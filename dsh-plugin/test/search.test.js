import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { PluginError } from "../lib/errors.js";
import { searchKnowledge } from "../lib/search.js";

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

describe("searchKnowledge", () => {
  it("posts ai_research search and strips absolute paths", async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      return jsonResponse(200, {
        hits: [
          {
            source_path: "/example-vault/01_Sources/paper.md",
            locator: "01_Sources/paper.md#L1",
            score: 0.8,
            relevance_score: 0.91,
            text: "SWE-bench 方法边界",
          },
        ],
      });
    };

    const result = await searchKnowledge(
      { baseUrl: "http://127.0.0.1:8010", token: "tok" },
      { query: "SWE-bench", top_k: 3, deep: true },
      undefined,
      fetchImpl,
    );

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "http://127.0.0.1:8010/api/search");
    const body = JSON.parse(calls[0].init.body);
    assert.equal(body.profile, "ai_research");
    assert.equal(body.response_mode, "deep");
    assert.equal(body.top_k, 3);
    assert.equal(calls[0].init.headers["X-Personal-RAG-Token"], "tok");
    assert.equal(result.count, 1);
    assert.equal(result.deep, true);
    assert.equal(result.results[0].source_path, "01_Sources/paper.md");
    assert.equal(result.results[0].score, 0.91);
    assert.doesNotMatch(JSON.stringify(result), /tok/);
  });

  it("maps connection failure to start-the-app message", async () => {
    const err = new TypeError("fetch failed");
    err.cause = { code: "ECONNREFUSED" };
    await assert.rejects(
      () =>
        searchKnowledge(
          { baseUrl: "http://127.0.0.1:8010", token: "" },
          { query: "x" },
          undefined,
          async () => {
            throw err;
          },
        ),
      (error) =>
        error instanceof PluginError &&
        error.message.includes("启动知识库.cmd"),
    );
  });

  it("maps HTTP 503 to not-ready message", async () => {
    await assert.rejects(
      () =>
        searchKnowledge(
          { baseUrl: "http://127.0.0.1:8010", token: "" },
          { query: "x" },
          undefined,
          async () => jsonResponse(503, { detail: "retrieval runtime unavailable" }),
        ),
      (error) =>
        error instanceof PluginError && error.message.includes("还没就绪"),
    );
  });

  it("rejects empty query", async () => {
    await assert.rejects(
      () =>
        searchKnowledge(
          { baseUrl: "http://127.0.0.1:8010", token: "" },
          { query: "  " },
        ),
      PluginError,
    );
  });
});
