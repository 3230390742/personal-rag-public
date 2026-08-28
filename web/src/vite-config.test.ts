// @vitest-environment node

import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import config from "../vite.config";

describe("Vite workspace root", () => {
  it("uses the canonical real path so the C-drive junction builds correctly", () => {
    const srcDirectory = dirname(fileURLToPath(import.meta.url));
    const webRoot = realpathSync(resolve(srcDirectory, ".."));

    expect(config.root).toBe(webRoot);
  });

  it("loads the build command from the canonical real path", () => {
    const srcDirectory = dirname(fileURLToPath(import.meta.url));
    const webRoot = resolve(srcDirectory, "..");
    const packageJson = JSON.parse(
      readFileSync(resolve(webRoot, "package.json"), "utf-8"),
    ) as { scripts: { build: string } };
    const runner = readFileSync(resolve(webRoot, "scripts", "run-vite-build.mjs"), "utf-8");

    expect(packageJson.scripts.build).toBe("node ./scripts/run-vite-build.mjs");
    expect(runner).toContain("realpathSync(process.cwd())");
    expect(runner).toContain('resolve(canonicalRoot, "node_modules", "vite", "bin", "vite.js")');
  });
});
