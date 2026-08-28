import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { resolve } from "node:path";

const canonicalRoot = realpathSync(process.cwd());
const viteCli = resolve(canonicalRoot, "node_modules", "vite", "bin", "vite.js");
const result = spawnSync(process.execPath, [viteCli, "build", ...process.argv.slice(2)], {
  cwd: canonicalRoot,
  env: process.env,
  stdio: "inherit",
});

if (result.error) {
  throw result.error;
}
process.exit(result.status ?? 1);
