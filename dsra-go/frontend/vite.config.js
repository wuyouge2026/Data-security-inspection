import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Wails v2 前端构建：产物输出 frontend/dist，由 Go 端 go:embed 嵌入单 exe
export default defineConfig({
  plugins: [vue()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    port: 5178,
  },
});
