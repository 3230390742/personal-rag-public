import fs from "node:fs/promises";
import path from "node:path";

import { MESSAGES, PluginError } from "./errors.js";

export const ALLOWED_ROOTS = [
  "00_Inbox",
  "01_Sources",
  "02_Knowledge",
  "03_Topics",
  "04_Outputs",
  "05_Review",
];

export const MAX_DOCUMENT_BYTES = 200 * 1024;

function isAbsolutePath(value) {
  return path.win32.isAbsolute(value) || path.posix.isAbsolute(value);
}

function isInsideRoot(root, candidate) {
  const normalizedRoot = path.resolve(root);
  const normalizedCandidate = path.resolve(candidate);
  const prefix = normalizedRoot.endsWith(path.sep)
    ? normalizedRoot
    : normalizedRoot + path.sep;
  return (
    normalizedCandidate === normalizedRoot ||
    normalizedCandidate.startsWith(prefix)
  );
}

export function resolveVaultMarkdownPath(vaultRoot, relativePath) {
  if (typeof relativePath !== "string" || !relativePath.trim()) {
    throw new PluginError(MESSAGES.emptyPath);
  }
  const cleaned = relativePath.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!cleaned || cleaned.includes("\0")) {
    throw new PluginError(MESSAGES.readDenied);
  }
  if (isAbsolutePath(cleaned) || isAbsolutePath(relativePath.trim())) {
    throw new PluginError(MESSAGES.readDenied);
  }

  const parts = cleaned.split("/");
  if (parts.some((part) => part === "" || part === "." || part === "..")) {
    throw new PluginError(MESSAGES.readDenied);
  }
  if (!ALLOWED_ROOTS.includes(parts[0])) {
    throw new PluginError(MESSAGES.readDenied);
  }
  const last = parts[parts.length - 1];
  if (!last.toLowerCase().endsWith(".md")) {
    throw new PluginError(MESSAGES.readDenied);
  }

  const vault = path.resolve(vaultRoot);
  const target = path.resolve(vault, ...parts);
  if (!isInsideRoot(vault, target)) {
    throw new PluginError(MESSAGES.readDenied);
  }
  return { vaultRelative: parts.join("/"), target, vault };
}

export async function readVaultDocument(vaultRoot, relativePath) {
  const resolved = resolveVaultMarkdownPath(vaultRoot, relativePath);

  let stat;
  try {
    stat = await fs.stat(resolved.target);
  } catch (error) {
    if (error && error.code === "ENOENT") {
      throw new PluginError(MESSAGES.notFound);
    }
    throw new PluginError(MESSAGES.readDenied);
  }
  if (!stat.isFile()) {
    throw new PluginError(MESSAGES.readDenied);
  }

  let realFile;
  let realVault;
  try {
    realFile = await fs.realpath(resolved.target);
    realVault = await fs.realpath(resolved.vault);
  } catch {
    throw new PluginError(MESSAGES.readDenied);
  }
  if (!isInsideRoot(realVault, realFile)) {
    throw new PluginError(MESSAGES.readDenied);
  }

  const buffer = await fs.readFile(realFile);
  const truncated = buffer.length > MAX_DOCUMENT_BYTES;
  const slice = truncated ? buffer.subarray(0, MAX_DOCUMENT_BYTES) : buffer;
  return {
    source_path: resolved.vaultRelative,
    content: slice.toString("utf8"),
    truncated,
  };
}
