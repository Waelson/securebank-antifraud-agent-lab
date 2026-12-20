import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Em desenvolvimento (pnpm dev) o Vite repassa /api e /auth ao BFF em :5174.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5180,
    proxy: {
      "/api": { target: "http://localhost:5174", changeOrigin: false },
      "/auth": { target: "http://localhost:5174", changeOrigin: false },
    },
  },
  build: { outDir: "dist", sourcemap: false },
});
