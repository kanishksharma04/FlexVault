import { defineConfig, configDefaults } from "vitest/config";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    globals: true,
    // e2e/**  holds Playwright specs (run via `npm run test:e2e`), not Vitest ones.
    exclude: [...configDefaults.exclude, "e2e/**"],
    coverage: {
      provider: "v8",
      // Server actions and the library code under them: where the business
      // rules and permission checks live. UI is covered by the e2e suite.
      include: ["src/actions/**/*.ts", "src/lib/**/*.ts"],
      exclude: ["**/__tests__/**", "**/*.d.ts"],
      reporter: ["text-summary", "text", "json-summary"],
      // Just under the measured coverage (Dec 2026: 96.3 / 92.0 / 97.4 / 96.8),
      // so CI fails when new code lands without tests. Raise them as it grows.
      thresholds: {
        statements: 96,
        branches: 91,
        functions: 97,
        lines: 96,
      },
    },
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
});
