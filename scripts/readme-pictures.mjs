// Makes the pictures of the README and the guides in docs/assets/ from the current screenshots: the header, and the
// features cut down to what they show. Run it again after the screenshots change:
//   node scripts/readme-pictures.mjs
// Needs Node.js and Google Chrome, nothing to install. CHROME can name another Chrome or Chromium.
import { execFile } from "node:child_process";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = fileURLToPath(new URL("../", import.meta.url));
const url = (path) => pathToFileURL(root + path).href;
const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const work = await mkdtemp(join(tmpdir(), "passauth-pictures-"));

const font = (family, weight, file) =>
  `@font-face{font-family:"${family}";font-weight:${weight};src:url(${url(`website/assets/fonts/${file}`)})}`;

/** Draws one HTML page in a throwaway Chrome profile and saves it, with see-through corners. */
async function draw(file, width, height, html, scale) {
  const page = join(work, `${file}.html`);
  await writeFile(
    page,
    `<!doctype html><meta charset="utf-8"><style>
    ${font("Plex", 400, "ibm-plex-sans-latin-400-normal.woff2")}
    ${font("Plex", 600, "ibm-plex-sans-latin-600-normal.woff2")}
    ${font("Plex Mono", 400, "ibm-plex-mono-latin-400-normal.woff2")}
    *{box-sizing:border-box;margin:0}html,body{background:transparent;overflow:hidden}
    body{font-family:Plex,sans-serif;-webkit-font-smoothing:antialiased}
    #c{position:relative;width:${width}px;height:${height}px;overflow:hidden}
    </style>${html}`,
  );
  const out = `${root}docs/assets/${file}`;
  await run(chrome, [
    "--headless=new",
    `--user-data-dir=${join(work, "profile")}`,
    "--no-first-run",
    "--hide-scrollbars",
    "--allow-file-access-from-files",
    "--default-background-color=00000000",
    `--force-device-scale-factor=${scale}`,
    `--window-size=${width},${height}`,
    "--virtual-time-budget=4000",
    `--screenshot=${out}`,
    pathToFileURL(page).href,
  ]);
  console.log(file, `${Math.round((await stat(out)).size / 1000)} KB`);
}

/** Text that looks like sealed data, the same on every run. It is an illustration, not a real vault. */
function sealed(length) {
  const pool = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let seed = 20261222;
  let text = "";
  for (let i = 0; i < length; i++) {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    text += pool[(seed >>> 16) % pool.length];
  }
  return text;
}

try {
  // The header shows the one idea of PassAuth: the same login, readable on your phone and sealed on your server.
  // The left half of the phone is the real app; the right half is what is left of it on the other side of the cut.
  await draw(
    "header.png",
    1280,
    560,
    `<style>
    #c{background:#082052;border-radius:22px;color:#fff}
    .server{position:absolute;left:960px;top:0;right:0;bottom:0;background:#051538}
    .brand{position:absolute;left:72px;top:60px;display:flex;align-items:center;gap:15px;font-size:30px;font-weight:600;letter-spacing:-.01em}
    .brand img{width:42px}
    .say{position:absolute;left:72px;top:182px;font-size:72px;line-height:86px;font-weight:600;letter-spacing:-.035em;white-space:nowrap}
    .say span{color:#23d5f4}
    .what{position:absolute;left:74px;top:384px;width:560px;font-size:22px;line-height:33px;color:#c3d0ea}
    .phone{position:absolute;left:762px;top:56px;width:396px;height:860px;border-radius:58px;overflow:hidden}
    .real{border:9px solid #020a1e;background:#f2f2f7;clip-path:inset(0 198px 0 0)}
    .real img{display:block;width:378px}
    .sealed{border:2px solid #2b4c8c;background:#0a2660;clip-path:inset(0 0 0 198px)}
    .sealed code{position:absolute;left:212px;top:34px;width:158px;font:400 17px/30px "Plex Mono";letter-spacing:.04em;color:#5fa8f5;word-break:break-all}
    .cut{position:absolute;left:958.5px;top:0;height:560px;width:3px;background:#23d5f4}
    .where{position:absolute;top:22px;font-size:16px;color:#c3d0ea}
    </style><div id="c">
      <div class="server"></div>
      <div class="brand"><img src="${url("assets/passauth-logo.svg")}">PassAuth</div>
      <div class="say">You can read it.<br><span>Your server can’t.</span></div>
      <p class="what">Passwords, verification codes and passkeys, encrypted on your devices and synced through a server you run.</p>
      <div class="phone real"><img src="${url("screenshots/ios/iphone-6.3/02-login.png")}"></div>
      <div class="phone sealed"><code>${sealed(420)}</code></div>
      <div class="cut"></div>
      <div class="where" style="right:336px">On your phone</div>
      <div class="where" style="left:976px">On your server</div>
    </div>`,
    1.35,
  );

  // Cut to the part that matters. x, y, width, height are in the screenshot's own pixels.
  const cut = (file, shot, x, y, width, height, scale) =>
    draw(
      file,
      width,
      height,
      `<div id="c" style="border-radius:14px"><img src="${url(shot)}" style="position:absolute;left:${-x}px;top:${-y}px"></div>`,
      scale,
    );
  await cut("fill.png", "website/assets/page-inline.png", 400, 560, 1200, 652, 1);
  await cut("vault.png", "screenshots/macos/vault.png", 220, 33, 880, 531, 1.35);
  await cut("health.png", "screenshots/macos/password-health.png", 280, 48, 760, 476, 1.5);

  // Phone screens at reading size (shown about 260 px wide).
  // All are cut to the same height, so that they stand in one row.
  for (const [file, shot] of [
    ["iphone-vault.png", "screenshots/ios/iphone-6.3/01-vault.png"],
    ["iphone-generator.png", "screenshots/ios/iphone-6.3/04-generator.png"],
    ["android-vault.png", "website/assets/android-vault.png"],
  ]) {
    await draw(
      file,
      260,
      460,
      `<div id="c" style="border-radius:26px;border:1px solid #8a8d9666"><img src="${url(shot)}" style="display:block;width:100%"></div>`,
      2,
    );
  }
} finally {
  await rm(work, { recursive: true, force: true });
}
