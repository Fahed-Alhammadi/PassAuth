// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/save-prompt"}
// The save prompt's own page (save/main.ts): when its pending save is gone (expired, or replaced by a later one),
// every way of closing it takes the frame away (save:gone) instead of failing for ever.

import { expect, test, vi } from "vitest";
import { installedChrome } from "./chrome";

const fake = installedChrome();
const NONCE = "nonce-of-this-prompt";
const EXPIRED = { ok: false, code: "expired", message: "This prompt has expired." };

/** Load the page as a frame of a web page and give it its nonce; `replies` answers its requests by type. */
async function open(replies: Record<string, unknown>, before: unknown[] = []) {
  const sent: string[] = [];
  vi.spyOn(fake.chrome.runtime, "sendMessage").mockImplementation((async (m: { type: string; nonce: string }) => {
    // One the worker doesn't know, made up by the website.
    if (m.nonce !== NONCE) {
      sent.push(`${m.type} ${m.nonce}`);
      return m.type === "save:offer" ? EXPIRED : { ok: true, data: null };
    }
    sent.push(m.type);
    return replies[m.type] ?? { ok: true, data: null };
  }) as unknown as typeof fake.chrome.runtime.sendMessage);
  document.body.innerHTML = `<main id="prompt" tabindex="-1"></main>`;
  const parent = {};
  vi.stubGlobal("top", parent);
  vi.stubGlobal("parent", parent);
  vi.resetModules();
  await import("../src/save/main");
  for (const data of [...before, { passauth: "nonce", nonce: NONCE }]) window.dispatchEvent(new MessageEvent("message", { source: parent as Window, data }));
  await settle();
  return sent;
}
const settle = () => new Promise((r) => setTimeout(r, 10));
const esc = async () => {
  const e = new KeyboardEvent("keydown", { key: "Escape", bubbles: true });
  Object.defineProperty(e, "isTrusted", { value: true });
  document.dispatchEvent(e);
  await settle();
};

test("Esc on an expired prompt takes it away", async () => {
  const offer = { host: "shop.example", username: "alex", targets: [], selected: "new", theme: "system" };
  const sent = await open({ "save:offer": { ok: true, data: offer }, "save:answer": EXPIRED });
  expect(document.getElementById("title")?.textContent).toBe("Save login?");
  await esc();
  expect(sent.filter((t) => t !== "save:resize")).toStrictEqual(["save:offer", "save:answer", "save:gone"]);
  // Again (the frame is still there for a moment): no more answers that can only fail.
  await esc();
  expect(sent.filter((t) => t === "save:answer")).toHaveLength(1);
});

test("a prompt replaced before it could show goes too; one that isn't this frame's is left alone", async () => {
  expect(await open({ "save:offer": EXPIRED })).toStrictEqual(["save:offer", "save:gone"]);
  expect(await open({ "save:offer": { ok: false, code: "not_allowed", message: "Not allowed." } })).toStrictEqual(["save:offer"]);
});

test("a nonce the website made up first doesn't keep the prompt from showing, and never moves the focus into it", async () => {
  const offer = { host: "shop.example", username: "alex", targets: [], selected: "new", theme: "system" };
  const forged = { passauth: "nonce", nonce: "made-up-by-the-page" };
  // The user is still in the page.
  vi.spyOn(document, "hasFocus").mockReturnValue(false);
  const focus = vi.spyOn(HTMLElement.prototype, "focus");
  const sent = await open({ "save:offer": { ok: true, data: offer }, "save:answer": { ok: true, data: { done: true } } }, [forged, { passauth: "focus", nonce: forged.nonce }]);
  expect(document.getElementById("title")?.textContent).toBe("Save login?");
  expect(focus).not.toHaveBeenCalled();
  // (The pages of the tests before, whose prompts were gone, still listen too.)
  expect([...new Set(sent.filter((t) => t.startsWith("save:offer")))]).toStrictEqual([`save:offer ${forged.nonce}`, "save:offer"]);
  // Answered with the right one.
  await esc();
  expect(sent).toContain("save:answer");
});
