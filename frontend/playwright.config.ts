import { defineConfig } from "@playwright/test";

const PORT = 17890;
const API_CMD = process.env.JB_API_CMD ?? "cargo run -p jb-local-api";

export default defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    headless: true,
    trace: "off",
  },
  webServer: {
    // seed the resolver directory on first run, then start the API+UI server
    command: `sh -c 'mkdir -p .e2e-data; if [ ! -d .e2e-data/resolvers ]; then cp -r ../data/resolvers .e2e-data/; fi; exec ${API_CMD}'`,
    url: `http://127.0.0.1:${PORT}/api/v1/health`,
    reuseExistingServer: false,
    timeout: 180_000,
    env: {
      JB_DATA_DIR: ".e2e-data",
      RUST_LOG: "warn",
    },
  },
});
