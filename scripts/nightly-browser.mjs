// Two products together: makes an account with one login in the web vault of a server, then signs the browser extension
// in to it and looks for that login. Run every night by .github/workflows/nightly.yml.
//   WORK=<folder with playwright> SERVER=http://localhost:8091 EMAIL=... PASSWORD=... \
//     node scripts/nightly-browser.mjs [unpacked Chrome extension folder]
// Without the folder it only makes the account. Never run it against a real server.
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const { WORK = process.cwd(), SERVER = "http://localhost:8091", EMAIL, PASSWORD } = process.env;
if (!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(SERVER)) throw new Error("SERVER must be a test server on this machine");
if (!EMAIL || !PASSWORD) throw new Error("EMAIL and PASSWORD are needed");
const folder = process.argv[2] && resolve(process.argv[2]);
const { chromium } = createRequire(join(WORK, "x.js"))("playwright");
const items = {
  encrypted: false,
  folders: [],
  items: [
    {
      type: 1,
      name: "Copperleaf",
      favorite: false,
      login: { username: "alex@example.com", password: "Kestrel-41", uris: [{ uri: "https://shop.example", match: null }], totp: null },
    },
  ],
};

const context = await chromium.launchPersistentContext("", {
  channel: "chromium",
  // Without the first flag Chromium waits for a "local network" prompt nobody can answer.
  args: ["--disable-features=LocalNetworkAccessChecks", ...(folder ? [`--disable-extensions-except=${folder}`, `--load-extension=${folder}`] : [])],
});
context.setDefaultTimeout(60_000);
let page;
try {
  page = await context.newPage();
  await page.goto(`${SERVER}/register`);
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Your name").fill("Alex Morgan");
  await page.locator('input[autocomplete="new-password"]').nth(0).fill(PASSWORD);
  await page.locator('input[autocomplete="new-password"]').nth(1).fill(PASSWORD);
  const secretKey = page.getByRole("checkbox", { name: /Add a Secret Key/ });
  if (await secretKey.isChecked()) await secretKey.uncheck();
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "Open my vault" }).click();
  await page.getByRole("link", { name: "Import" }).first().click();
  await page.locator('input[type="file"]').setInputFiles({ name: "items.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(items)) });
  await page.getByRole("button", { name: /^Import \d+/ }).click();
  await page.getByText(/1 item/).first().waitFor();
  console.log("web vault: account made, one login saved");

  if (folder) {
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
    page = await context.newPage();
    await page.goto(`${worker.url().split("/").slice(0, 3).join("/")}/popup.html?popout=1`);
    await page.getByPlaceholder("https://vault.example.com").fill(SERVER);
    await page.locator('button[type="submit"]').click();
    await page.locator('input[type="email"]').fill(EMAIL);
    await page.locator('input[type="password"]').first().fill(PASSWORD);
    await page.locator('button[type="submit"]').click();
    await page.getByPlaceholder("Search vault").fill("Copper");
    await page.getByText("Copperleaf").first().waitFor();
    console.log("extension: signed in, the login is there");
  }
} catch (error) {
  if (process.env.SHOTS) await page?.screenshot({ path: join(process.env.SHOTS, "browser.png") }).catch(() => {});
  throw error;
} finally {
  await context.close();
}
