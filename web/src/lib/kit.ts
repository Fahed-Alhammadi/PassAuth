/** Emergency Kit (what a user needs to sign in on a new device) and the file download helper. */
import { getDesktop } from "./platform";
import { server } from "./server";
import { getState, onVaultChange } from "./vault";

/**
 * Save `content` as a file. True once it is on its way: the desktop app waits for its save dialog and answers false when
 * the user cancels it or the file can't be written (it says "Saved" or what went wrong itself); a browser doesn't tell.
 * The link is attached to the page and revoked later, which every browser needs to start the download.
 */
export async function downloadFile(filename: string, content: string, type = "text/plain;charset=utf-8"): Promise<boolean> {
  const desktop = getDesktop();
  if (desktop) return desktop.saveFile(filename, content).catch(() => false);
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export interface KitInfo {
  email: string;
  secretKey: string | null;
  server?: string;
}

/** A printable page: server, email, Secret Key (if any) and a line to write the master password on. */
export function emergencyKitHtml({ email, secretKey, server: origin = server.origin() }: KitInfo): string {
  const created = new Date().toLocaleDateString(undefined, { dateStyle: "long" });
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PassAuth Emergency Kit</title>
<style>
  :root { color-scheme: light; }
  body { font: 15px/1.5 "IBM Plex Sans", system-ui, sans-serif; color: #0b1a3a; background: #fff; margin: 0; padding: 32px 16px; }
  main { max-width: 640px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
  h1 { margin: 0; font-size: 1.6rem; }
  p { margin: 0; }
  .muted { color: #5a6a85; }
  dl { margin: 0; border: 1px solid #8494ad; border-radius: 10px; }
  dl > div { padding: 14px 16px; border-bottom: 1px solid #d6dfec; }
  dl > div:last-child { border-bottom: 0; }
  dt { font-size: .8rem; color: #646c7c; }
  dd { margin: 4px 0 0; font-size: 1.05rem; overflow-wrap: anywhere; }
  .mono { font-family: "IBM Plex Mono", ui-monospace, monospace; letter-spacing: .04em; }
  .write { height: 40px; border-bottom: 1px solid #0b1a3a; }
  .warn { padding: 12px 14px; border-radius: 8px; background: #fdf0dc; color: #6b4000; }
  button { font: inherit; font-weight: 600; padding: 10px 18px; border-radius: 6px; border: 0; background: #0866ed; color: #fff; cursor: pointer; align-self: flex-start; }
  @media print { button { display: none; } body { padding: 0; } }
</style></head>
<body><main>
  <h1>PassAuth Emergency Kit</h1>
  <p class="muted">Created ${esc(created)}</p>
  <p>Print this page or keep it somewhere safe and offline, such as a drawer or a safe. You need it to sign in on a new device. Nobody, not even your server administrator, can recover your master password${secretKey ? " or Secret Key" : ""} for you.</p>
  <dl>
    <div><dt>Server</dt><dd class="mono">${esc(origin)}</dd></div>
    <div><dt>Email</dt><dd>${esc(email)}</dd></div>
    ${
      secretKey
        ? `<div><dt>Secret Key</dt><dd class="mono">${esc(secretKey)}</dd></div>`
        : `<div><dt>Secret Key</dt><dd>None. Your master password alone opens your vault.</dd></div>`
    }
    <div><dt>Master password</dt><dd class="write"></dd></div>
  </dl>
  <p class="warn">Write your master password by hand only if this kit is stored somewhere nobody else can reach.</p>
  <button type="button" onclick="print()">Print</button>
</main></body></html>`;
}

export function downloadEmergencyKit(info: KitInfo): Promise<boolean> {
  return downloadFile("PassAuth Emergency Kit.html", emergencyKitHtml(info), "text/html;charset=utf-8");
}

/** Open the print dialog for the kit, without leaving the vault (a hidden frame holds the page). The desktop WebView can't print: it saves the kit instead. */
export async function printEmergencyKit(info: KitInfo): Promise<boolean> {
  if (getDesktop()) return downloadEmergencyKit(info);
  const frame = document.createElement("iframe");
  frame.setAttribute("aria-hidden", "true");
  frame.tabIndex = -1;
  frame.style.cssText = "position:fixed;width:0;height:0;border:0;opacity:0;pointer-events:none";
  frame.srcdoc = emergencyKitHtml(info);
  // It holds the Secret Key: gone with the vault, not only a minute later. (While signing up nothing is open yet.)
  const wasOpen = getState().status === "unlocked";
  const stop = onVaultChange(() => {
    const { status } = getState();
    if (status === "locked" || (wasOpen && status !== "unlocked")) drop();
  });
  const drop = () => {
    stop();
    frame.remove();
  };
  frame.onload = () => {
    try {
      frame.contentWindow?.focus();
      frame.contentWindow?.print();
    } finally {
      setTimeout(drop, 60_000);
    }
  };
  document.body.append(frame);
  return true;
}
