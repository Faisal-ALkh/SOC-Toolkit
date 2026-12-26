import { defineConfig } from "vite";
import tailwind from "@tailwindcss/vite";
export default defineConfig({
  base: "/SOC-Toolkit/",
  plugins: [tailwind()],
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          time: ["@js-temporal/polyfill"],
          react: ["react", "react-dom/client"],
          indicators: ["ipaddr.js", "tldts", "papaparse"],
        },
      },
    },
  },
});
