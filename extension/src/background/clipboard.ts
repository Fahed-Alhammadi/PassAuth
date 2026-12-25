/**
 * Clipboard writes from the background. Chrome's service worker has no DOM, so copies run in an offscreen document
 * (offscreen.html), which also keeps the timer for the clear. Firefox has no offscreen API, but its background is an
 * event page with a DOM: it writes the clipboard itself, and the clear is an alarm (the page can be unloaded while
 * idle, which drops a plain timer).
 *
 * With the optional `clipboardRead` permission (Settings → Account security; Chrome and Firefox) the clear first looks whether
 * the clipboard still holds what PassAuth copied: something the user copied since stays. Without it, or when reading
 * fails, the clipboard is cleared in any case (the safe side for a password). Chrome's offscreen page keeps the copied
 * value in its memory for that; Firefox's event page only a salted hash in session storage, for a clear after an unload.
 */
import { isSafari } from "../shared/browser";
import { logged } from "../shared/log";
import type { Message, OffscreenApi } from "../shared/protocol";
import { getSettings, scratch } from "./storage";

export const CLIPBOARD_ALARM = "clipboard-clear";

let creating: Promise<void> | null = null;
let clearTimer: ReturnType<typeof setTimeout> | undefined;

/** The few DOM pieces the clipboard needs (the worker's type library has no DOM; Firefox's event page has one). */
interface MiniElement {
  value: string;
  select(): void;
  remove(): void;
}
interface MiniCopyEvent {
  clipboardData: { setData(type: string, text: string): void } | null;
  preventDefault(): void;
}
interface MiniDocument {
  body: { append(el: MiniElement): void } | null;
  createElement(tag: "textarea"): MiniElement;
  addEventListener(type: "copy", fn: (e: MiniCopyEvent) => void, opts?: { once: boolean }): void;
  removeEventListener(type: "copy", fn: (e: MiniCopyEvent) => void): void;
  execCommand(command: "copy"): boolean;
}
const dom = () => (globalThis as unknown as { document?: MiniDocument }).document;

/** Whether the background has a DOM (Firefox's event page) and writes the clipboard itself. */
const hasDom = () => !!dom()?.body;

async function ensureDocument() {
  const url = chrome.runtime.getURL("offscreen.html");
  const existing = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT], documentUrls: [url] });
  if (existing.length) return;
  creating ??= chrome.offscreen.createDocument({ url, reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Copy vault values and clear the clipboard afterwards." }).finally(() => {
    creating = null;
  });
  await creating;
}

/** Writes `text` with the page's own copy command (same as offscreen.html): the copy handler sets the exact text, so "" clears. */
function writeHere(text: string) {
  const document = dom();
  if (!document?.body) return;
  const ta = document.createElement("textarea");
  ta.value = text || " ";
  document.body.append(ta);
  ta.select();
  const onCopy = (e: MiniCopyEvent) => {
    e.clipboardData?.setData("text/plain", text);
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy, { once: true });
  document.execCommand("copy");
  document.removeEventListener("copy", onCopy);
  ta.remove();
}

/** Whether PassAuth may read the clipboard (the user turned it on). Safari has no such permission. */
const mayRead = async (): Promise<boolean> => !isSafari() && (await chrome.permissions.contains({ permissions: ["clipboardRead"] }).catch(() => false));

const COPIED_KEY = "clipboardCopied";
/** Counts the copies made here: a clear that was still reading the clipboard then belongs to an older one. */
let copies = 0;

/** A salted hash of a copied text. Line ends may change on the way through a clipboard, so they don't count. */
async function hashOf(text: string, salt: string): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${salt}\n${text.replace(/\r\n?/g, "\n")}`)));
  return Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The timed clear where the background has a DOM: skipped only when the clipboard surely holds something else by now. */
async function clearHere() {
  const mine = copies;
  const copied = await scratch.get<{ salt: string; hash: string }>(COPIED_KEY).catch(() => undefined);
  if (copied && (await mayRead())) {
    const clipboard = (globalThis as { navigator?: { clipboard?: { readText?(): Promise<string> } } }).navigator?.clipboard;
    const now = await clipboard?.readText?.().catch(() => null);
    if (typeof now === "string" && (await hashOf(now, copied.salt)) !== copied.hash) return mine === copies ? forgetCopied() : undefined;
  }
  if (mine !== copies) return;
  writeHere("");
  await forgetCopied();
}

/** The clear is done: no second one from the alarm (or the timer), which would find something newer. */
async function forgetCopied() {
  clearTimeout(clearTimer);
  await chrome.alarms.clear(CLIPBOARD_ALARM);
  await scratch.remove(COPIED_KEY);
}

/** Copy text and clear it after the user's "Clear clipboard" delay. */
export async function copy(text: string) {
  const { clearClipboard } = await getSettings();
  if (hasDom()) {
    const mine = ++copies;
    writeHere(text);
    clearTimeout(clearTimer);
    await chrome.alarms.clear(CLIPBOARD_ALARM);
    // What an earlier copy left for its clear is out of date now.
    await scratch.remove(COPIED_KEY);
    if (clearClipboard > 0) {
      if (await mayRead()) {
        const salt = crypto.randomUUID();
        const hash = await hashOf(text, salt);
        // Copied again meanwhile: the hash (and the timer) of the newer copy stand, or its clear would be skipped.
        if (mine !== copies) return;
        await scratch.set(COPIED_KEY, { salt, hash });
      }
      if (mine !== copies) return;
      // On time while the page stays loaded; the alarm still clears after an unload.
      clearTimer = setTimeout(() => void clearHere().catch(logged("Clearing the clipboard")), clearClipboard * 1000);
      await chrome.alarms.create(CLIPBOARD_ALARM, { delayInMinutes: clearClipboard / 60 });
    }
    return;
  }
  await ensureDocument();
  await chrome.runtime.sendMessage({ type: "offscreen:copy", text, clearAfter: clearClipboard, check: await mayRead() } satisfies Message<OffscreenApi, "offscreen:copy">);
}

/** The clear alarm (Firefox): empties the clipboard. */
export function onClipboardAlarm(alarm: chrome.alarms.Alarm) {
  if (alarm.name === CLIPBOARD_ALARM && hasDom()) void clearHere().catch(logged("Clearing the clipboard"));
}
