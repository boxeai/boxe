import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

declare const process: { env: Record<string, string | undefined> };

// VITE_MOCK=1 swaps every /api call for the in-browser mock (src/mock). The
// flag is defined as a literal so a production build folds the mock branch
// away and never contains the mock's code or data.
const mock = process.env.VITE_MOCK === "1" ? "1" : "";

export default defineConfig({
  base: "/",
  plugins: [react()],
  define: {
    "import.meta.env.VITE_MOCK": JSON.stringify(mock),
  },
  build: {
    outDir: "../../internal/console/ui/dist",
    emptyOutDir: true,
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/__tests__/setup.ts"],
    clearMocks: true,
  },
});
