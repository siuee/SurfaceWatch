import { defineConfig } from "@playwright/test";

// End-to-end tests drive the real dashboard against a real server + the local lab.
// Build the dashboard first (npm run build) and install the Python package (pip install -e ..).
const port = Number(process.env.E2E_PORT ?? 8799);

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    viewport: { width: 1440, height: 900 },
    launchOptions: process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : undefined,
  },
  webServer: {
    command: `surfacewatch serve --lab --port ${port}`,
    cwd: "..",
    url: `http://127.0.0.1:${port}/health`,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      DATABASE_URL: `sqlite:///${process.env.E2E_DB ?? "/tmp/surfacewatch-e2e.db"}`,
      AUTHORIZED_DOMAINS: "example.com",
      ENABLE_LIVE_HTTP: "false",
      LAB_HTTP_PORT: "18188",
      LAB_HTTPS_PORT: "18543",
      ENVIRONMENT: "test",
    },
  },
});
