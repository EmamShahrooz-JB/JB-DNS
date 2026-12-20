import { defineConfig } from "vite";

// Dev: proxy API to the local jb-local-api server.
// Prod: the API server serves this build's dist/ itself (same origin).
export default defineConfig({
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:17890",
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
