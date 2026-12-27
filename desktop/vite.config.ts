import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const at = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// dedupe: components shared from web/src must use this package's single React copy.
export default defineConfig({
  plugins: [react()],
  // Tauri serves the app from the root. Not "./": a page reloaded on an inner address (/settings/account) would look
  // for its script beside that address and stay blank.
  base: "/",
  clearScreen: false,
  resolve: { alias: { "@web": at("../web/src") }, dedupe: ["react", "react-dom"] },
  build: { target: "es2022", sourcemap: false, assetsInlineLimit: 0, rolldownOptions: { input: { main: at("index.html"), panel: at("panel.html") } } },
  // The dev server may serve only the two source trees (and the two license texts About bundles); never anything under Keys/ or a key file.
  server: {
    port: 1420,
    strictPort: true,
    fs: { allow: [at("../web/src"), at("../web/public"), at("."), at("../LICENSE"), at("../THIRD_PARTY_NOTICES.txt")], deny: ["**/Keys/**", "**/*.{p12,jks,p8,key,pem}"] },
  },
});
