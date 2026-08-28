import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";

const canonicalRoot = realpathSync(process.cwd());
const vitestCli = resolve(canonicalRoot, "node_modules", "vitest", "vitest.mjs");
const result = spawnSync(process.execPath, [vitestCli, ...process.argv.slice(2)], {
  cwd: canonicalRoot,
  env: process.env,
  stdio: "inherit",
});

if (result.error) {
  throw result.error;
}
process.exit(result.status ?? 1);
