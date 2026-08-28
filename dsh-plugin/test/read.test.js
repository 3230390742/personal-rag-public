import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";

import { PluginError } from "../lib/errors.js";
import { MAX_DOCUMENT_BYTES, readVaultDocument } from "../lib/read.js";

describe("readVaultDocument", () => {
  let vault;

  before(() => {
    vault = fs.mkdtempSync(path.join(os.tmpdir(), "pkb-dsh-read-"));
    fs.mkdirSync(path.join(vault, "01_Sources"), { recursive: true });
    fs.mkdirSync(path.join(vault, "06_Skills", "分身"), { recursive: true });
    fs.mkdirSync(path.join(vault, "data"), { recursive: true });
    fs.writeFileSync(
      path.join(vault, "01_Sources", "paper.md"),
      "# Paper\nbody\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(vault, "06_Skills", "分身", "style-profile.md"),
      "secret style",
      "utf8",
    );
    fs.writeFileSync(path.join(vault, "data", "chat_sessions.sqlite"), "db");
    const big = path.join(vault, "01_Sources", "big.md");
    fs.writeFileSync(big, "x".repeat(MAX_DOCUMENT_BYTES + 50));
  });

  after(() => {
    fs.rmSync(vault, { recursive: true, force: true });
  });

  it("reads an allowed markdown note", async () => {
    const result = await readVaultDocument(vault, "01_Sources/paper.md");
    assert.equal(result.source_path, "01_Sources/paper.md");
    assert.match(result.content, /# Paper/);
    assert.equal(result.truncated, false);
  });

  it("rejects path traversal", async () => {
    await assert.rejects(
      () => readVaultDocument(vault, "../outside.md"),
      (error) => error instanceof PluginError && error.message.includes("研究笔记"),
    );
  });

  it("rejects data and skills paths", async () => {
    await assert.rejects(
      () => readVaultDocument(vault, "data/chat_sessions.sqlite"),
      PluginError,
    );
    await assert.rejects(
      () => readVaultDocument(vault, "06_Skills/分身/style-profile.md"),
      PluginError,
    );
  });

  it("rejects missing notes", async () => {
    await assert.rejects(
      () => readVaultDocument(vault, "01_Sources/missing.md"),
      (error) => error instanceof PluginError && error.message.includes("找不到"),
    );
  });

  it("truncates large files", async () => {
    const result = await readVaultDocument(vault, "01_Sources/big.md");
    assert.equal(result.truncated, true);
    assert.equal(Buffer.byteLength(result.content, "utf8"), MAX_DOCUMENT_BYTES);
  });
});
