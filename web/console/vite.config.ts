import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// 画面は管理のリスナーの /console/ で配る。アセットは相対パスで指す（base: "./"）。
export default defineConfig({
  base: "./",
  plugins: [react()],
  build: {
    outDir: "../../server/app/consoleweb",
    // .gitkeep を残すため、消すのは scripts/clean.mjs に任せる
    emptyOutDir: false,
    assetsDir: "assets",
    // CSP（script-src 'self'）に合わせ、小さなファイルも data: に埋め込まない
    assetsInlineLimit: 0,
    // React と React Aria で 500 kB を少し超える。1 画面なので分けない
    chunkSizeWarningLimit: 800,
  },
});
