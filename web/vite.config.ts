import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the UI runs on :5173 and proxies API calls to the Python
// backend on :8000. `npm run build` writes the static bundle into the Python
// package, where FastAPI serves it - so production is a single process.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/ws": { target: "ws://127.0.0.1:8000", ws: true },
    },
  },
  build: {
    outDir: "../nightwatch/api/static",
    emptyOutDir: true,
    chunkSizeWarningLimit: 800,
  },
});
