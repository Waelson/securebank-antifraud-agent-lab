import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Em desenvolvimento (pnpm dev) o Vite repassa /api e /auth ao BFF da análise em :5173.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5181,
    proxy: {
      "/api": { target: "http://localhost:5173", changeOrigin: false },
      "/auth": { target: "http://localhost:5173", changeOrigin: false },
    },
  },
  build: { outDir: "dist", sourcemap: false },
});
