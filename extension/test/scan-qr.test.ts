// @vitest-environment happy-dom
// "Scan QR code" in the popup's editor (popup/scan-qr.tsx) and "Read from a picture" in the web vault
// (@web/components/QrRead.tsx), with the reading itself replaced (its own tests: web/src/lib/qr-picture.test.ts):
// nothing is looked at before the click, and every outcome says what to do.

import { readFileSync } from "node:fs";
import type { QrFound } from "@web/lib/qr-picture";
import { act, createElement, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { browserFeatures } from "../src/shared/browser";

const h = vi.hoisted(() => ({ found: "none" as unknown, read: [] as Blob[] }));
vi.mock("@web/lib/qr-picture", async (original) => ({
  ...(await original<object>()),
  readSetupKey: async (picture: Blob) => {
    h.read.push(picture);
    if (h.found instanceof Error) throw h.found;
    return h.found as QrFound;
  },
}));
const { QrFromPicture } = await import("@web/components/QrRead");
const { ScanQr } = await import("../src/popup/scan-qr");

const KEY = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP";
let root: Root;
let capture: ReturnType<typeof vi.fn>;
const keys: string[] = [];
const tab = { id: 1, url: "https://shop.example/two-step", windowId: 7, active: true };

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  document.body.innerHTML = '<div id="root"></div>';
  root = createRoot(document.getElementById("root") as HTMLElement);
  keys.length = h.read.length = 0;
  h.found = "none";
  capture = vi.fn(async () => "data:image/png;base64,AAAA");
  Object.assign(chrome.tabs, { captureVisibleTab: capture });
  vi.spyOn(chrome.tabs, "query").mockImplementation((async () => [tab]) as never);
  tab.url = "https://shop.example/two-step";
});
afterEach(async () => {
  await act(async () => root.unmount());
});

const draw = (node: ReactNode) => act(async () => root.render(node));
const onKey = (key: string) => void keys.push(key);
const said = () => document.querySelector("[role=status]")?.textContent;
async function click() {
  await act(async () => {
    document.querySelector("button")?.click();
    await new Promise((r) => setTimeout(r, 20));
  });
}

test("nothing is looked at before the click; then one picture of the user's window, and the key goes into the field", async () => {
  await draw(createElement(ScanQr, { onKey }));
  expect(capture).not.toHaveBeenCalled();
  h.found = { key: KEY };
  await click();
  expect(capture.mock.calls).toStrictEqual([[7, { format: "png" }]]);
  expect(h.read).toHaveLength(1);
  expect(keys).toStrictEqual([KEY]);
  expect(said()).toBe("Setup key read from the QR code.");
});

test("no code, another code, no permission for this tab, and no website each say what to do; the field stays as it is", async () => {
  await draw(createElement(ScanQr, { onKey }));
  await click();
  expect(said()).toContain("No QR code found on this page.");
  h.found = "other";
  await click();
  expect(said()).toContain("isn't a setup key");
  capture.mockRejectedValue(new Error("Either the '<all_urls>' or 'activeTab' permission is required."));
  await click();
  expect(said()).toContain("Open PassAuth from the toolbar on the page with the QR code");
  capture.mockClear();
  tab.url = "chrome://settings";
  await click();
  expect(said()).toContain("PassAuth can only scan websites.");
  expect(capture).not.toHaveBeenCalled();
  expect(keys).toStrictEqual([]);
});

test("the web vault reads a chosen picture; a file that isn't one is said", async () => {
  await draw(createElement(QrFromPicture, { onKey }));
  const input = document.querySelector("input[type=file]") as HTMLInputElement;
  const choose = async () => {
    Object.defineProperty(input, "files", { value: [new File(["x"], "code.png", { type: "image/png" })], configurable: true });
    await act(async () => {
      input.dispatchEvent(new Event("change", { bubbles: true }));
      await new Promise((r) => setTimeout(r, 20));
    });
  };
  h.found = { key: KEY };
  await choose();
  expect(keys).toStrictEqual([KEY]);
  h.found = new Error("The source image could not be decoded.");
  await choose();
  expect(said()).toContain("can't be read as a picture");
});

test("activeTab is the only new permission, and Safari's build has neither it nor the button", async () => {
  const { safariManifest } = await import("../safari-manifest.mjs");
  const manifest = JSON.parse(readFileSync("public/manifest.json", "utf8"));
  expect(manifest.permissions).toStrictEqual(["activeTab", "storage", "alarms", "idle", "contextMenus", "clipboardWrite", "offscreen"]);
  expect(manifest.host_permissions).toStrictEqual(["http://*/*", "https://*/*"]);
  expect(safariManifest(manifest, "1.0.0").permissions).not.toContain("activeTab");
  expect(browserFeatures().scanPage).toBe(true);
  vi.spyOn(chrome.runtime, "getURL").mockReturnValue("safari-web-extension://x/");
  expect(browserFeatures().scanPage).toBe(false);
});

test("the answer is scrolled into view: the editor's bottom bar could cover it", async () => {
  const scrolled = vi.fn();
  const original = Element.prototype.scrollIntoView;
  Element.prototype.scrollIntoView = function (this: Element, ...a: unknown[]) {
    scrolled(this.getAttribute("role"), this.textContent, ...a);
  };
  try {
    await draw(createElement(ScanQr, { onKey }));
    expect(scrolled).not.toHaveBeenCalled();
    await click();
    expect(scrolled).toHaveBeenCalledWith("status", expect.stringContaining("No QR code found"), { block: "nearest" });
  } finally {
    Element.prototype.scrollIntoView = original;
  }
});
