import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5102, strictPort: true, proxy: { "/api": "http://127.0.0.1:8102" } },
  // The Content-Security-Policy forbids data: scripts, so nothing is inlined.
  build: { assetsInlineLimit: 0, sourcemap: false },
  test: { environment: "jsdom", setupFiles: ["src/test/setup.ts"], restoreMocks: true },
});
