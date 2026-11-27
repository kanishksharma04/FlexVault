import path from "node:path";
import dotenv from "dotenv";
import { defineConfig, devices } from "@playwright/test";

// Checkout/bidding E2E tests create real Orders and Bids, so the app under
// test — and e2e/global-setup.ts, which seeds fixtures for it — must both
// point at the disposable local Postgres in `.env`, never the shared Neon
// database in `.env.local` that `next dev`/production normally prefer.
dotenv.config({ path: path.resolve(__dirname, ".env"), override: true });

// A dedicated port so this never collides with (or silently reuses) a
// `next dev` instance you already have running against the real database.
const PORT = 3100;
const baseURL = `http://localhost:${PORT}`;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 1 : undefined,
  // CI also writes the HTML report so the workflow's "Upload Playwright
  // report" step has something to upload when a test fails.
  reporter: process.env.CI ? [["dot"], ["html", { open: "never" }]] : "html",
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL,
    trace: "on-first-retry",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: process.env.CI ? `npm run build && npm run start -- -p ${PORT}` : `npm run dev -- -p ${PORT}`,
    url: baseURL,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    env: {
      ...process.env,
      DATABASE_URL: process.env.DATABASE_URL!,
      NEXTAUTH_URL: baseURL,
    },
  },
});
