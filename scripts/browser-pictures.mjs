// Takes the pictures of the web vault and the browser extension from the current code, with made-up logins:
//   website/assets/{page-inline,popup-vault,og-image}.png and screenshots/web/{about-*,extension-about}.png
// Run it again after the extension or the web vault looks different, then run scripts/readme-pictures.mjs.
//
// Needs a throwaway PassAuth server with open sign-ups, the built extension (extension/dist), and in the folder WORK:
//   npm install playwright @fontsource/gelasio @fontsource/arimo   (and a Chromium that Playwright may start)
// Usage: WORK=<folder> SERVER=http://localhost:8091 node scripts/browser-pictures.mjs [output folder]
// Never run it against a real server: it creates an account and imports items.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const work = process.env.WORK ?? process.cwd();
const server = process.env.SERVER ?? "http://localhost:8091";
if (!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(server)) throw new Error("SERVER must be a test server on this machine");
const out = process.argv[2] ?? root;
const { chromium } = createRequire(join(work, "x.js"))("playwright");
await mkdir(join(out, "website/assets"), { recursive: true });
await mkdir(join(out, "screenshots/web"), { recursive: true });

const email = process.env.EMAIL ?? "alex.morgan@example.com";
const password = "harbor violet tandem ladder";
const login = (name, username, uri, more = {}) => ({
  type: 1,
  name,
  favorite: false,
  login: { username, password: `demo-${name.length}-Kestrel!${username.length}`, uris: [{ uri, match: null }], totp: null },
  ...more,
});
const items = {
  encrypted: false,
  folders: [],
  items: [
    login("Copperleaf", "alex@example.com", "https://shop.copperleaf.example", { favorite: true }),
    login("Harbor Bank", "alex.morgan", "https://online.harborbank.example", { favorite: true }),
    login("Acme Cloud", "alex.morgan@work.example", "https://console.acme.example"),
    login("Atlas Travel", "alexmorgan", "https://atlastravel.example"),
    login("Fern Health", "alex@example.com", "https://my.fernhealth.example"),
    login("Lumen Energy", "alex@example.com", "https://lumen.example"),
    login("Northwind Mail", "alex.morgan@example.com", "https://mail.northwind.example"),
    login("Pinecrest Library", "alex.morgan", "https://pinecrest.example"),
    { type: 2, name: "Wi-Fi at home", notes: "Network: Morgan-Home", favorite: false, secureNote: { type: 0 } },
  ],
};

const font = async (name, file) => (await readFile(join(work, "node_modules/@fontsource", name, "files", file))).toString("base64");
const face = (family, weight, data) => `@font-face{font-family:${family};font-weight:${weight};src:url(data:font/woff2;base64,${data})}`;
const fonts = [
  face("ShopSerif", 400, await font("gelasio", "gelasio-latin-400-normal.woff2")),
  face("ShopSans", 400, await font("arimo", "arimo-latin-400-normal.woff2")),
  face("ShopSans", 700, await font("arimo", "arimo-latin-700-normal.woff2")),
].join("");

// A made-up shop, so that no real website is shown.
const shop = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Sign in: Copperleaf</title><style>${fonts}
*{box-sizing:border-box;margin:0}body{background:#f5ece2;color:#2a1f1a;font:16px/1.4 ShopSans,sans-serif;-webkit-font-smoothing:antialiased}
header{display:flex;align-items:center;gap:15px;height:80px;padding:0 48px;border-bottom:1px solid #e2d5c7}
header i{width:26px;height:40px;background:#b8652a;clip-path:polygon(50% 0,100% 50%,50% 100%,0 50%)}
header b{font:400 30px ShopSerif,serif;flex:1}header span{margin-left:32px;font-size:17px}
main{width:380px;margin:82px auto 0;padding:40px 32px 34px;background:#fcf7f1;border:1px solid #e6d9cc;border-radius:14px;box-shadow:0 18px 50px -20px #b9977a88}
h1{font:400 30px ShopSerif,serif;margin-bottom:16px}p{margin-bottom:26px}label{display:block;font-weight:700;font-size:14px;margin-bottom:16px}
input{display:block;width:100%;height:46px;margin-top:8px;border:1px solid #cdb9a6;border-radius:8px;background:#fff;font:16px ShopSans;padding:0 12px}
input:focus{outline:4px solid #f0dfd0;border-color:#b8652a}button{width:100%;height:44px;border:0;border-radius:8px;background:#2a1f1a;color:#fff;font:700 15px ShopSans}
</style><header><i></i><b>Copperleaf</b><span>Shop</span><span>Journal</span><span>Stores</span><span>Basket (0)</span></header>
<main><h1>Sign in</h1><p>Welcome back to Copperleaf.</p><form action="/sign-in" method="post"><label>Email<input type="email" name="email" autocomplete="username"></label>
<label>Password<input type="password" name="password" autocomplete="current-password"></label><button>Sign in</button></form></main></html>`;

const extension = join(root, "extension/dist");
const shopUrl = "https://shop.copperleaf.example/sign-in";
/** A fresh browser profile with the extension. */
async function browser(options, args = []) {
  const context = await chromium.launchPersistentContext("", {
    channel: "chromium",
    headless: true,
    colorScheme: "light",
    ...options,
    // The test server is on this machine: without the flag Chromium waits for a "local network" prompt nobody can answer.
    args: ["--disable-features=LocalNetworkAccessChecks", `--disable-extensions-except=${extension}`, `--load-extension=${extension}`, ...args],
  });
  context.setDefaultTimeout(90_000);
  await context.route("https://shop.copperleaf.example/**", (r) => r.fulfill({ contentType: "text/html", body: shop }));
  return context;
}
/** Signs the extension in, in its own window. */
async function signIn(popup) {
  await popup.goto(popupUrl);
  await popup.getByPlaceholder("https://vault.example.com").fill(server);
  await popup.locator('button[type="submit"]').click();
  await popup.locator('input[type="email"]').fill(email);
  await popup.locator('input[type="password"]').first().fill(password);
  await popup.locator('button[type="submit"]').click();
  await popup.getByPlaceholder("Search vault").waitFor();
  await popup.waitForTimeout(2000);
}
// Chrome makes the id of an unpacked extension from its folder.
const id = [...createHash("sha256").update(extension).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
const popupUrl = `chrome-extension://${id}/popup.html?popout=1`;
const step = (text) => console.log(text);
let context = await browser({ viewport: { width: 1000, height: 640 }, deviceScaleFactor: 2 });
let page;
try {
  step("sign up");
  page = await context.newPage();
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(`${server}/register`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Your name").fill("Alex Morgan");
  await page.locator('input[autocomplete="new-password"]').nth(0).fill(password);
  await page.locator('input[autocomplete="new-password"]').nth(1).fill(password);
  const secretKey = page.getByRole("checkbox", { name: /Add a Secret Key/ });
  if (await secretKey.isChecked()) await secretKey.uncheck();
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "Open my vault" }).click();

  step("import");
  await page.getByRole("link", { name: "Import" }).first().click();
  const file = join(work, "demo-items.json");
  await writeFile(file, JSON.stringify(items));
  await page.locator('input[type="file"]').setInputFiles(file);
  await page.getByRole("button", { name: /^Import \d+/ }).click();
  await page.getByText(/9 items/).first().waitFor();

  step("web vault, About");
  await page.getByRole("link", { name: "Settings" }).first().click();
  await page.getByRole("link", { name: "About PassAuth" }).click();
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.waitForTimeout(600);
    await page.screenshot({ path: join(out, `screenshots/web/about-${scheme}.png`) });
  }
  await page.close();

  step("extension popup");
  const site = await context.newPage();
  await site.goto(shopUrl);
  await site.screenshot({ path: join(work, "shop.png") });
  page = await context.newPage();
  await page.setViewportSize({ width: 380, height: 600 });
  await signIn(page);
  await site.bringToFront();
  await page.reload();
  await page.getByPlaceholder("Search vault").waitFor();
  await page.waitForTimeout(6000);
  const favorites = page.locator("button.disclosure");
  if ((await favorites.getAttribute("aria-expanded")) === "false") await favorites.click();
  await page.evaluate(() => document.activeElement?.blur());
  await page.mouse.move(0, 0);
  await page.waitForTimeout(500);
  await page.screenshot({ path: join(out, "website/assets/popup-vault.png") });
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByText("About PassAuth").click();
  await page.waitForTimeout(800);
  await page.mouse.move(0, 0);
  await page.screenshot({ path: join(out, "screenshots/web/extension-about.png") });

  step("preview picture for shared links");
  const image = async (path) => `data:image/png;base64,${(await readFile(path)).toString("base64")}`;
  const plex = async (w) => (await readFile(join(root, `website/assets/fonts/ibm-plex-sans-latin-${w}-normal.woff2`))).toString("base64");
  const logo = `data:image/svg+xml;base64,${(await readFile(join(root, "website/assets/logo.svg"))).toString("base64")}`;
  const card = await context.newPage();
  await card.setViewportSize({ width: 1280, height: 800 });
  await card.setContent(`<style>${face("Plex", 400, await plex(400))}${face("Plex", 600, await plex(600))}
    *{box-sizing:border-box;margin:0}body{width:1280px;height:800px;overflow:hidden;background:#082052;color:#fff;font-family:Plex;position:relative}
    .b{position:absolute;left:64px;top:72px;display:flex;align-items:center;gap:12px;font-size:23px;font-weight:600}.b span span{color:#5aa7ff}
    h1{position:absolute;left:64px;top:196px;width:330px;font-size:41px;line-height:47px;font-weight:600;letter-spacing:-.01em}
    p{position:absolute;left:64px;top:312px;width:320px;font-size:18px;line-height:28px;color:#c3d0ea}
    .w{position:absolute;left:430px;top:92px;width:800px;height:556px;border-radius:10px;overflow:hidden;background:#eceff4}
    .bar{height:44px;display:flex;align-items:center;gap:8px;padding:0 16px}.bar i{width:12px;height:12px;border-radius:50%;background:#cfd3da}
    .bar b{margin-left:18px;flex:1;height:28px;line-height:28px;border-radius:14px;background:#fff;color:#1c2536;font-weight:400;font-size:14px;padding:0 14px}
    .w img{width:800px;display:block}.p{position:absolute;left:830px;top:128px;width:360px;border-radius:10px;box-shadow:0 14px 44px -8px #0a1430aa}</style>
    <div class="b"><img src="${logo}" height="34"><span>Pass<span>Auth</span></span></div><h1>Your logins, on every site</h1>
    <p>See the logins saved for the site you're on and fill them in one click.</p>
    <div class="w"><div class="bar"><i></i><i></i><i></i><b>shop.copperleaf.example/sign-in</b><img src="${logo}" style="width:auto;height:20px;margin-left:12px"></div><img src="${await image(join(work, "shop.png"))}"></div>
    <img class="p" src="${await image(join(out, "website/assets/popup-vault.png"))}">`);
  await card.evaluate(() => document.fonts.ready);
  await card.screenshot({ path: join(out, "website/assets/og-image.png"), scale: "css" });
  await context.close();

  // The menu is a frame of the extension, which the simulated screen above draws at half size: this browser really is 2x.
  step("inline menu");
  context = await browser({ viewport: null }, ["--force-device-scale-factor=2", "--window-size=1000,900"]);
  page = await context.newPage();
  await signIn(page);
  const field = await context.newPage();
  await field.goto(shopUrl);
  await field.waitForTimeout(1500);
  await field.locator('input[type="email"]').click();
  await field.waitForTimeout(3000);
  await field.screenshot({ path: join(out, "website/assets/page-inline.png"), clip: { x: 0, y: 0, width: 1000, height: 640 } });
  step("done");
} catch (e) {
  await page?.screenshot({ path: join(work, "failed.png") }).catch(() => {});
  console.error((await page?.locator("body").innerText().catch(() => ""))?.slice(0, 600));
  throw e;
} finally {
  await context.close();
}
