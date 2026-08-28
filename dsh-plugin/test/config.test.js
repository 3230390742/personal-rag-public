import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";

import {
  DEFAULT_BASE_URL,
  DEFAULT_VAULT_ROOT,
  resolvePluginConfig,
} from "../lib/config.js";
import { PluginError } from "../lib/errors.js";

describe("resolvePluginConfig", () => {
  it("uses loopback defaults", () => {
    const config = resolvePluginConfig({}, {});
    assert.equal(config.baseUrl, DEFAULT_BASE_URL);
    assert.equal(config.vaultRoot, path.resolve(DEFAULT_VAULT_ROOT));
    assert.equal(config.token, "");
  });

  it("reads vault and token from env", () => {
    const config = resolvePluginConfig(
      {},
      {
        RAG_VAULT_ROOT: "C:\\tmp\\vault",
        PERSONAL_RAG_TOKEN: "secret-token",
      },
    );
    assert.equal(config.vaultRoot, path.resolve("C:\\tmp\\vault"));
    assert.equal(config.token, "secret-token");
  });

  it("rejects non-loopback hosts", () => {
    assert.throws(
      () => resolvePluginConfig({ baseUrl: "http://example.com:8010" }, {}),
      (error) =>
        error instanceof PluginError &&
        error.message.includes("本机回环"),
    );
  });

  it("allows localhost", () => {
    const config = resolvePluginConfig(
      { baseUrl: "http://localhost:8010/" },
      {},
    );
    assert.equal(config.baseUrl, "http://localhost:8010");
  });
});
