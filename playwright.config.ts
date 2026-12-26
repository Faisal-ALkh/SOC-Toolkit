import { defineConfig } from "@playwright/test";
import { baseURL, live } from "./tests/target";
export default defineConfig({
  testDir: "tests",
  testMatch: "**/*.spec.ts",
  workers: 1,
  timeout: live ? 60000 : 30000,
  expect: { timeout: live ? 12000 : 5000 },
  use: {
    baseURL,
    channel: process.platform === "win32" ? "msedge" : undefined,
  },
  webServer: live
    ? undefined
    : {
        command:
          "node node_modules/vite/bin/vite.js preview --host 127.0.0.1 --strictPort",
        url: baseURL,
      },
});
