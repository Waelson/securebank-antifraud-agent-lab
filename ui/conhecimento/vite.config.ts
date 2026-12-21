import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Em desenvolvimento (pnpm dev) o Vite repassa /api e /auth ao BFF do conhecimento em :5175.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5182,
    proxy: {
      "/api": { target: "http://localhost:5175", changeOrigin: false },
      "/auth": { target: "http://localhost:5175", changeOrigin: false },
    },
  },
  build: { outDir: "dist", sourcemap: false },
});
