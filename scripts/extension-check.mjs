// Opens the built Chrome extension in a real Chromium: its background starts, and its popup and options draw without an
// error. A last look at the zip users will get, not a test of what the extension does.
//   WORK=<folder with playwright> node scripts/extension-check.mjs <unpacked extension folder>
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const folder = resolve(process.argv[2] ?? "");
const { chromium } = createRequire(join(process.env.WORK ?? process.cwd(), "x.js"))("playwright");
const manifest = JSON.parse(readFileSync(join(folder, "manifest.json"), "utf8"));
const pages = [manifest.action?.default_popup, manifest.options_ui?.page ?? manifest.options_page].filter(Boolean);
const profile = mkdtempSync(join(tmpdir(), "extension-check-"));
const context = await chromium.launchPersistentContext(profile, {
  channel: "chromium",
  args: [`--disable-extensions-except=${folder}`, `--load-extension=${folder}`],
});
try {
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker", { timeout: 20_000 }));
  const origin = worker.url().split("/").slice(0, 3).join("/");
  console.log(`background started: version ${manifest.version}`);
  for (const path of pages) {
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    await page.goto(`${origin}/${path}`);
    await page.waitForFunction(() => document.body.innerText.trim().length > 20, null, { timeout: 15_000 });
    await page.waitForTimeout(1000);
    if (errors.length) throw new Error(`${path}: ${errors.join("; ")}`);
    console.log(`${path} opens: ${(await page.evaluate(() => document.body.innerText)).trim().split("\n")[0]}`);
    await page.close();
  }
} finally {
  await context.close();
  rmSync(profile, { recursive: true, force: true });
}
