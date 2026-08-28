import os from "node:os";
import path from "node:path";

import { MESSAGES, PluginError } from "./errors.js";

export const DEFAULT_BASE_URL = "http://127.0.0.1:8010";
export const DEFAULT_VAULT_ROOT = path.join(
  os.homedir(),
  "Documents",
  "PersonalKnowledgeBase",
);
export const TOKEN_ENV = "PERSONAL_RAG_TOKEN";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export function assertLoopbackBaseUrl(baseUrl) {
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new PluginError(MESSAGES.loopbackOnly);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new PluginError(MESSAGES.loopbackOnly);
  }
  const host = parsed.hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new PluginError(MESSAGES.loopbackOnly);
  }
}

export function resolvePluginConfig(raw = {}, env = process.env) {
  const baseUrl = String(raw.baseUrl || env.PKB_BASE_URL || DEFAULT_BASE_URL)
    .trim()
    .replace(/\/+$/, "");
  assertLoopbackBaseUrl(baseUrl);

  const vaultRoot = path.resolve(
    String(raw.vaultRoot || env.RAG_VAULT_ROOT || DEFAULT_VAULT_ROOT).trim(),
  );
  const token = String(env[TOKEN_ENV] || "").trim();

  return { baseUrl, vaultRoot, token };
}
