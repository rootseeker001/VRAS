/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Static hosts answer unknown paths (a refresh on /machines, say) with their 404 page.
 * Publishing index.html under that name makes the single-page app load on any URL even when
 * the host has no "rewrite everything to /index.html" rule configured. A proper rewrite rule is
 * still better because it returns status 200.
 */
function spaFallback(): Plugin {
  return {
    name: "spa-404-fallback",
    apply: "build",
    enforce: "post",
    generateBundle(_options, bundle) {
      const index = bundle["index.html"];
      if (index && index.type === "asset") {
        this.emitFile({
          type: "asset",
          fileName: "404.html",
          source: index.source,
        });
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), spaFallback()],
  build: {
    rollupOptions: {
      output: {
        // Split vendor code so the app chunk stays small and browsers can cache libraries between releases.
        manualChunks(id: string) {
          if (!id.includes("node_modules")) return undefined;
          if (
            /[\\/]node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler)[\\/]/.test(
              id,
            )
          )
            return "react";
          if (
            /[\\/]node_modules[\\/](recharts|d3-[^\\/]+|victory-vendor|recharts-scale)[\\/]/.test(
              id,
            )
          )
            return "charts";
          if (/[\\/]node_modules[\\/](@supabase|@tanstack)[\\/]/.test(id))
            return "data";
          return undefined;
        },
      },
    },
  },
  server: { port: 5173 },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
  },
});
