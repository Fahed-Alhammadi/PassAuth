// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/join"}
// The inline menu, page side, with its listeners installed: a focus move inside one shadow root (which the window never
// hears of) is noticed after the click or Tab that made it, and a generated password's submit reaches the background
// with the user name typed after it.

import { beforeAll, beforeEach, expect, test, vi } from "vitest";
import { installCapture } from "../src/content/capture";
import { installContextField } from "../src/content/context-field";
import { fillGenerated } from "../src/content/fill";
import { inlineMenuOff, installInlineMenu, suppressInlineMenu } from "../src/content/inline";
import { installedChrome } from "./chrome";
import { fakeLayout } from "./dom";

// happy-dom applies no styles from a closed shadow root, so every host would look restyled by the page.
vi.mock("../src/content/guard", async (original) => ({ ...(await original<typeof import("../src/content/guard")>()), tampered: () => false }));

fakeLayout();
const fake = installedChrome();
const sent: { type: string; [k: string]: unknown }[] = [];
/** The menu setting, and how long the background takes to allow a menu (null: it doesn't). */
let menus: { mode: string; opens: number | null } = { mode: "click", opens: null };

beforeAll(() => {
  fake.chrome.runtime.sendMessage = (async (m: { type: string }) => {
    sent.push(m);
    if (m.type === "page:inlineInfo") return { ok: true, data: { mode: menus.mode, status: "unlocked" } };
    if (m.type === "page:submitted") return { ok: true, data: true };
    if (m.type === "page:inlineOpen" && menus.opens !== null) {
      await new Promise((r) => setTimeout(r, menus.opens!));
      return { ok: true, data: "nonce-1234" };
    }
    return { ok: true, data: null };
  }) as unknown as typeof fake.chrome.runtime.sendMessage;
  Object.defineProperty(navigator, "userActivation", { value: { isActive: true }, configurable: true });
  Object.assign(document, { elementFromPoint: () => null });
  installCapture();
  installInlineMenu();
  installContextField();
});
beforeEach(() => {
  inlineMenuOff();
  window.dispatchEvent(new Event("blur"));
  sent.length = 0;
});

function trusted<E extends Event>(e: E): E {
  Object.defineProperty(e, "isTrusted", { value: true });
  return e;
}
const settle = () => new Promise((r) => setTimeout(r, 20));
/** PassAuth's icon host (a plain div it adds to <body>): where it sits. */
const iconTops = () => [...document.body.children].flatMap((el) => ((el as HTMLElement).style.getPropertyValue("--pa-top") ? [(el as HTMLElement).style.getPropertyValue("--pa-top")] : []));

/** A login form inside one custom element. */
function component() {
  document.body.innerHTML = `<login-box></login-box>`;
  const host = document.querySelector("login-box") as HTMLElement;
  const root = host.attachShadow({ mode: "open" });
  root.innerHTML = `<form><input id="u" name="username" data-rect="10,100,200,30"><input id="p" type="password" data-rect="10,200,200,30"></form>`;
  const [user, pw] = ["u", "p"].map((id) => root.getElementById(id) as HTMLInputElement) as [HTMLInputElement, HTMLInputElement];
  /** The focus moves inside the shadow root: browsers keep those focus events in there, happy-dom doesn't. */
  const moveInside = (to: HTMLInputElement) => {
    for (const el of [user, pw]) {
      const dispatch = el.dispatchEvent;
      el.dispatchEvent = (e: Event) => /^(focus|blur)/.test(e.type) || dispatch.call(el, e);
    }
    to.focus();
    for (const el of [user, pw]) delete (el as Partial<HTMLInputElement>).dispatchEvent;
  };
  return { user, pw, moveInside };
}

test("web component: the icon follows a click from the user name to the password", async () => {
  const { user, pw, moveInside } = component();
  user.focus();
  await settle();
  const before = iconTops();
  expect(before).toHaveLength(1);
  moveInside(pw);
  await settle();
  // Nothing heard so far (the browser's rule).
  expect(iconTops()).toStrictEqual(before);
  pw.dispatchEvent(trusted(new PointerEvent("pointerup", { bubbles: true, composed: true })));
  await settle();
  expect(iconTops()).toStrictEqual([`${Number.parseFloat(before[0]!) + 100}px`]);
  // The right-click menu learns that this is a password field.
  expect(sent.filter((m) => m.type === "page:contextField").at(-1)).toMatchObject({ password: true });
});

test("web component: the same after Tab; an untrusted event changes nothing", async () => {
  const { user, pw, moveInside } = component();
  user.focus();
  await settle();
  const before = iconTops();
  moveInside(pw);
  pw.dispatchEvent(new KeyboardEvent("keyup", { key: "Tab", bubbles: true, composed: true }));
  await settle();
  expect(iconTops()).toStrictEqual(before);
  pw.dispatchEvent(trusted(new KeyboardEvent("keyup", { key: "Tab", bubbles: true, composed: true })));
  await settle();
  expect(iconTops()).not.toStrictEqual(before);
  expect(iconTops()).toHaveLength(1);
});

test("an ordinary page: a click into a field asks the background once", async () => {
  document.body.innerHTML = `<form><input id="u" name="username"><input id="p" type="password"></form>`;
  const u = document.getElementById("u") as HTMLInputElement;
  u.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
  u.focus();
  for (const type of ["pointerup", "click"]) u.dispatchEvent(trusted(new PointerEvent(type, { bubbles: true, composed: true })));
  await settle();
  expect(iconTops()).toHaveLength(1);
  expect(sent.filter((m) => m.type === "page:inlineOpen")).toHaveLength(0);
});

test("right after a fill the page moving the focus shows nothing, the user's own click on the next field does", async () => {
  document.body.innerHTML = `<form><input id="u" name="username"><input id="p" type="password" autocomplete="new-password"></form>`;
  const [u, p] = ["u", "p"].map((id) => document.getElementById(id) as HTMLInputElement) as [HTMLInputElement, HTMLInputElement];
  // The click that opened the menu on the user name comes before the fill: it doesn't count.
  u.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
  await settle();
  suppressInlineMenu();
  u.focus();
  await settle();
  expect(iconTops()).toHaveLength(0);
  p.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
  p.focus();
  await settle();
  expect(iconTops()).toHaveLength(1);
});

test("a menu that is slow to open stays away once the user types: it would cover the page's button", async () => {
  menus = { mode: "focus", opens: 60 };
  try {
    for (const typing of [false, true]) {
      inlineMenuOff();
      document.body.innerHTML = `<form><input id="p" type="password"></form>`;
      const p = document.getElementById("p") as HTMLInputElement;
      p.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
      p.focus();
      await settle();
      if (typing) p.dispatchEvent(trusted(new KeyboardEvent("keydown", { key: "s", bubbles: true, composed: true })));
      await new Promise((r) => setTimeout(r, 80));
      // The icon, and the menu under it.
      expect(iconTops()).toHaveLength(typing ? 1 : 2);
    }
  } finally {
    menus = { mode: "click", opens: null };
  }
});

test("the browser's own autofill sends key events without a key: nothing breaks, and the menu still opens", async () => {
  menus = { mode: "focus", opens: 30 };
  const errors: unknown[] = [];
  const onError = (e: Event) => errors.push(e);
  window.addEventListener("error", onError);
  try {
    inlineMenuOff();
    document.body.innerHTML = `<form><input id="p" type="password"></form>`;
    const p = document.getElementById("p") as HTMLInputElement;
    p.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
    p.focus();
    await settle();
    expect(() => p.dispatchEvent(trusted(new Event("keydown", { bubbles: true, composed: true })))).not.toThrow();
    await new Promise((r) => setTimeout(r, 60));
    expect(errors).toHaveLength(0);
    expect(iconTops()).toHaveLength(2);
  } finally {
    window.removeEventListener("error", onError);
    menus = { mode: "click", opens: null };
  }
});

test("a strong password first, the email after it: the submit is sent with both; one the page changed isn't", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    document.body.innerHTML = `<form><input id="u" type="email" name="email" data-rect="10,10,200,30"><input id="p" type="password" autocomplete="new-password" data-rect="10,60,200,30"><input id="pin" type="password" name="pin" data-rect="10,110,200,30"><button id="b" data-rect="10,160,200,30">Join</button></form>`;
    const [u, p, pin, b] = ["u", "p", "pin", "b"].map((id) => document.getElementById(id) as HTMLInputElement) as [HTMLInputElement, HTMLInputElement, HTMLInputElement, HTMLInputElement];
    p.dispatchEvent(trusted(new MouseEvent("contextmenu", { bubbles: true, composed: true })));
    expect(fillGenerated("Gen-erated-1", "https://shop.example", "context")).toStrictEqual({ filled: true, username: "" });
    // The PIN beside it isn't the password's confirmation.
    expect([p.value, pin.value]).toStrictEqual(["Gen-erated-1", ""]);
    u.value = "alex@example.com";
    u.dispatchEvent(trusted(new InputEvent("input", { bubbles: true, composed: true })));
    const click = () => b.dispatchEvent(trusted(new MouseEvent("click", { bubbles: true, composed: true, detail: 1 })));
    p.value = "the-page-chose-this";
    click();
    expect(sent.filter((m) => m.type === "page:submitted")).toStrictEqual([]);
    p.value = "Gen-erated-1";
    click();
    expect(sent.filter((m) => m.type === "page:submitted")).toStrictEqual([{ type: "page:submitted", username: "alex@example.com", password: "Gen-erated-1", keyboard: false }]);
  } finally {
    vi.useRealTimers();
  }
});
