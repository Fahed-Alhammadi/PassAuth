// Unit tests (pnpm test): Node, a hand-written fake `chrome` (test/chrome.ts) installed before each file.
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const at = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  // One React, as in build.mjs: the shared web components must use this package's copy.
  // @web-router: the web vault's router, for the test of its pages (web-vault-page.test.ts).
  resolve: {
    alias: { "@web-router": at("../web/node_modules/react-router"), "@web": at("../web/src") },
    dedupe: ["react", "react-dom"],
  },
  test: {
    include: ["test/**/*.test.{ts,tsx}"],
    environment: "node",
    setupFiles: ["test/setup.ts"],
    restoreMocks: true,
    // About reads the licence texts from outside this folder. With only part of the files in Vitest's cache on disk, the
    // file check refuses them ("Denied ID …THIRD_PARTY_NOTICES.txt"), so nothing is cached between runs.
    fsModuleCache: false,
    // That router must use the one React too.
    server: { deps: { inline: [/react-router/] } },
  },
});
