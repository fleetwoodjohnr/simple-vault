/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Tauri expects a fixed dev port and handles its own screen output.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1460,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**", "**/crates/**", "**/target/**"] },
  },
  // Two entry pages: the app, and Simple Vault Reader.
  build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 1500, rollupOptions: { input: ["index.html", "reader.html"] } },
  test: { environment: "node", include: ["src/**/*.test.ts"] },
});
