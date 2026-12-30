// Takes the pictures of the website in screenshots/web/{desktop,mobile} from the files in website/.
// Run it after the website or a picture on it changes. Needs `npm install playwright` in the folder WORK, and a Chromium.
//   WORK=<folder> node scripts/website-pictures.mjs [output folder]
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const out = process.argv[2] ?? root;
const { chromium } = createRequire(join(process.env.WORK ?? process.cwd(), "x.js"))("playwright");
const desktop = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 };
const mobile = { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true };
const browser = await chromium.launch({ channel: "chromium" });
await Promise.all(
  [
    [desktop, "desktop/01-home-hero-light", "index", "light", false],
    [desktop, "desktop/02-home-hero-dark", "index", "dark", false],
    [desktop, "desktop/03-home-full-light", "index", "light", true],
    [desktop, "desktop/04-home-full-dark", "index", "dark", true],
    [desktop, "desktop/05-privacy-light", "privacy", "light", true],
    [desktop, "desktop/06-support-light", "support", "light", true],
    [mobile, "mobile/01-home-hero-light", "index", "light", false],
    [mobile, "mobile/02-home-hero-dark", "index", "dark", false],
    [mobile, "mobile/03-home-full-light", "index", "light", true],
    [mobile, "mobile/04-support-dark", "support", "dark", true],
  ].map(async ([device, name, file, colorScheme, fullPage]) => {
    const context = await browser.newContext({ ...device, colorScheme, reducedMotion: "reduce" });
    const page = await context.newPage();
    await page.goto(pathToFileURL(join(root, `website/${file}.html`)).href);
    // Load the pictures further down the page too.
    await page.evaluate(async () => {
      for (const i of document.images) i.loading = "eager";
      await Promise.all([document.fonts.ready, ...[...document.images].map((i) => i.decode())]);
    });
    // The colour field stays still behind the page: make the window as tall as the page, or it ends after the first screen.
    if (fullPage) {
      const height = await page.evaluate(() => document.documentElement.scrollHeight);
      await page.setViewportSize({ width: device.viewport.width, height });
    }
    const path = join(out, `screenshots/web/${name}.png`);
    await mkdir(join(path, ".."), { recursive: true });
    await page.screenshot({ path, fullPage });
    await context.close();
    console.log(name);
  }),
);
await browser.close();
