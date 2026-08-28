import react from "@vitejs/plugin-react";
import { realpathSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const webRoot = realpathSync(dirname(fileURLToPath(import.meta.url)));

// Dev: Vite on :5173 proxies /api to the FastAPI backend on :8010.
// Prod: `vite build` emits dist/, which `personal-rag serve` serves directly.
export default defineConfig({
  root: webRoot,
  plugins: [react()],
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8010",
    },
  },
  preview: {
    proxy: {
      "/api": "http://127.0.0.1:8010",
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test-setup.ts",
  },
  build: { outDir: "dist", emptyOutDir: true },
});
