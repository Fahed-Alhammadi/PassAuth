// @vitest-environment happy-dom
// The timed clipboard clear (ext-bg-9): with the clipboardRead permission something the user copied since stays; without
// it, or when the clipboard can't be read, it is cleared as before. The background's own path (Firefox, an event page
// with a DOM) and Chrome's offscreen page.

import { beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome } from "./chrome";

const { CLIPBOARD_ALARM, copy, onClipboardAlarm } = await import("../src/background/clipboard");

let fake: FakeChrome;
/** The system clipboard. */
let board = "";
let readable = true;

beforeEach(async () => {
  fake = installChrome();
  board = "";
  readable = true;
  fake.chrome.permissions.contains = (async () => true) as typeof fake.chrome.permissions.contains;
  document.execCommand = ((command: string) => {
    const data = { setData: (_t: string, v: string) => (board = v), getData: () => board };
    if (command === "paste" && !readable) return false;
    document.dispatchEvent(Object.assign(new Event(command), { clipboardData: data }));
    return true;
  }) as typeof document.execCommand;
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      readText: async () => {
        if (!readable) throw new DOMException("no", "NotAllowedError");
        return board;
      },
    },
  });
  await fake.local.set({ settings: { clearClipboard: 30 } });
});

const alarm = async () => {
  onClipboardAlarm({ name: CLIPBOARD_ALARM } as chrome.alarms.Alarm);
  await new Promise((r) => setTimeout(r, 50));
};

test("Firefox: the copied value is cleared, something copied since stays, and only a hash is kept", async () => {
  await copy("pw-1\nline");
  expect(board).toBe("pw-1\nline");
  expect(JSON.stringify([...fake.session.data])).not.toContain("pw-1");
  // Line ends changed on the way through the clipboard: still what PassAuth copied.
  board = "pw-1\r\nline";
  await alarm();
  expect(board).toBe("");

  await copy("pw-2");
  board = "an address";
  await alarm();
  expect(board).toBe("an address");
  // Done: no later clear.
  expect(fake.alarms.has(CLIPBOARD_ALARM)).toBe(false);
  expect(fake.session.data.has("clipboardCopied")).toBe(false);
});

test("Firefox: without the permission, or when reading fails, the clipboard is cleared in any case", async () => {
  readable = false;
  await copy("pw-1");
  board = "an address";
  await alarm();
  expect(board).toBe("");

  readable = true;
  fake.chrome.permissions.contains = (async () => false) as typeof fake.chrome.permissions.contains;
  await copy("pw-2");
  expect(fake.session.data.has("clipboardCopied")).toBe(false);
  board = "an address";
  await alarm();
  expect(board).toBe("");
});

test("Chrome's offscreen page: the same, with the value in its own memory", async () => {
  await import("../src/offscreen/index");
  const worker = { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/background.js` };
  const listeners = fake.chrome.runtime.onMessage.listeners;
  expect(listeners).toHaveLength(1);
  const run = async (check: boolean, since: string | null) => {
    vi.useFakeTimers();
    try {
      listeners[0]!({ type: "offscreen:copy", text: "pw", clearAfter: 30, check }, worker, () => {});
      expect(board).toBe("pw");
      if (since !== null) board = since;
      vi.advanceTimersByTime(30_000);
      return board;
    } finally {
      vi.useRealTimers();
    }
  };
  expect(await run(true, null)).toBe("");
  expect(await run(true, "an address")).toBe("an address");
  expect(await run(false, "an address")).toBe("");
  readable = false;
  expect(await run(true, "an address")).toBe("");
});

test("Firefox: two copies at the same moment: the clear knows the later one", async () => {
  // The first one's hash takes longer, so it would be stored last.
  await Promise.all([copy("x".repeat(8_000_000)), copy("pw-2")]);
  expect(board).toBe("pw-2");
  await alarm();
  expect(board).toBe("");
});
