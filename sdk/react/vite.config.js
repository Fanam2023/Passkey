import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

export default defineConfig({
  plugins: [react()],

  // Library build (npm run build) -> dist/ for publishing to npm
  build: {
    lib: {
      entry: fileURLToPath(new URL("./src/index.js", import.meta.url)),
      formats: ["es", "cjs"],
      fileName: (format) => (format === "es" ? "index.js" : "index.cjs"),
    },
    rollupOptions: {
      // use the host app's React, never bundle our own copy
      external: ["react", "react-dom", "react/jsx-runtime"],
      output: { exports: "named" },
    },
    sourcemap: true,
    emptyOutDir: true,
  },
});
