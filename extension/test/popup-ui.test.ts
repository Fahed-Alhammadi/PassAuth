// @vitest-environment happy-dom
// The popup's screens (popup/App.tsx and its pages) in a DOM, against a scripted worker: signing in with two steps,
// the vault list's keys, menus and filters, filling from the toolbar popup and from PassAuth's own window, failures
// that stay on screen, and settings that say why they are off.

import { emptyItem, type Item } from "@web/lib/types";
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { ItemSummary, PopupState } from "../src/shared/types";
import { type FakeChrome, installChrome } from "./chrome";

vi.mock("../src/popup/core", () => ({ popupCore: () => new Promise(() => {}) }));

const { App } = await import("../src/popup/App");
const { defaultSettings } = await import("../src/background/storage");

type Answer = (msg: Record<string, any>) => unknown;
class Refused {
  constructor(
    readonly code: string,
    readonly message: string,
  ) {}
}

let fake: FakeChrome;
let root: Root;
let state: PopupState;
let answers: Record<string, Answer>;
let asked: Record<string, any>[];
let closed: number;

const host = () => document.getElementById("root")!;
const text = () => host().textContent ?? "";
const all = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)];
const button = (name: string | RegExp) => {
  const label = (b: HTMLElement) => b.getAttribute("aria-label") ?? b.textContent?.trim() ?? "";
  return all("button").find((b) => (typeof name === "string" ? label(b) === name : name.test(label(b)))) as HTMLButtonElement | undefined;
};
const wait = (ms = 20) => act(() => new Promise<void>((r) => setTimeout(r, ms)));
const click = async (name: string | RegExp) => {
  const b = button(name);
  expect(b, `button ${name}`).toBeTruthy();
  await act(async () => b!.click());
  await wait();
};
const type = async (input: HTMLInputElement, value: string) => {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
};
const key = async (el: Element, k: string, init: KeyboardEventInit = {}) => {
  await act(async () => void el.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true, ...init })));
  await wait();
};
const sent = (t: string) => asked.filter((m) => m.type === t);
const refuse = (code: string, message: string) => new Refused(code, message);

/** Open the popup (`query`: PassAuth's own window). */
async function open(query = "") {
  (window as unknown as { happyDOM: { setURL(u: string): void } }).happyDOM.setURL(`https://popup.test/popup.html${query}`);
  await act(async () => root.render(createElement(App)));
  await wait();
}

const row = (id: string, more: Partial<ItemSummary> = {}): ItemSummary => ({
  id,
  name: id,
  subtitle: "",
  host: "",
  url: "",
  folder: "",
  kind: "login",
  favorite: false,
  hasPassword: true,
  hasTotp: true,
  username: "alex",
  passkeys: 0,
  vaultName: "Personal",
  canWrite: true,
  ...more,
});
const list = (rows: ItemSummary[], suggested: string[] = [], more: object = {}) => {
  answers.items = () => ({ suggested: rows.filter((r) => suggested.includes(r.id)), all: rows, ...more });
};
const onPage = (url: string, id = 1) => {
  fake.tabs.clear();
  fake.tabs.set(id, { id, url, windowId: 1, active: true });
};

beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  document.body.innerHTML = '<div id="root"></div>';
  fake = installChrome();
  onPage("https://example.com/login");
  state = {
    status: "unlocked",
    activeId: "a1",
    accounts: [],
    name: "Alex",
    avatarEditable: true,
    iconsOffered: true,
    server: "https://vault.test",
    email: "alex@example.com",
    secretKeyRequired: false,
    secretKeyStored: false,
    rememberedDevice: false,
    settings: { ...defaultSettings, showIcons: false },
    lastSync: 0,
    neverSave: [],
    hiddenSites: [],
  };
  asked = [];
  closed = 0;
  vi.spyOn(window, "close").mockImplementation(() => void closed++);
  answers = {
    state: () => state,
    policyNotices: () => ({ key: "", notices: [] }),
    signInRequests: () => ({ requests: [], answered: [] }),
    "addSite:targets": () => [],
    "twoStepKey:status": () => null,
    "signIn:pending": () => null,
    "generated:list": () => [],
    generate: () => "made-by-the-core",
    "files:missing": () => null,
    sharingIdentity: () => ({ fingerprint: null, paused: false }),
    securityKeys: () => ({ keys: [], methods: [] }),
    editorInfo: () => ({ vaults: [{ id: "v1", name: "Personal" }], defaultVault: "v1", folders: [] }),
    afterUnlock: () => ({ filled: false }),
  };
  list([]);
  fake.chrome.runtime.sendMessage = (async (msg: Record<string, any>) => {
    asked.push(msg);
    const r = await answers[msg.type]?.(msg);
    return r instanceof Refused ? { ok: false, code: r.code, message: r.message } : { ok: true, data: r };
  }) as never;
  root = createRoot(host());
});
afterEach(async () => {
  await act(async () => root.unmount());
});

// ------------------------------------------------------------------ signing in

const challenge = { token: "tok-1", providers: ["email", "passkey", "recovery"], keyPage: false };
const signedOut = () => Object.assign(state, { status: "logged-out", deviceSignIn: true, signUps: true });
const signIn = async () => {
  await type(all('input[type="password"]')[0] as HTMLInputElement, "pw");
  await click("Sign in");
};

test("email codes: the mail is the first step, and the toolbar popup goes on in PassAuth's own window", async () => {
  signedOut();
  answers.login = () => ({ twoFactor: challenge });
  await open();
  await signIn();
  expect(document.querySelector('[autocomplete="one-time-code"]')).toBeNull();
  expect(button("Email me a code")!.type).toBe("submit");
  // The account's security key can't be used here: said, not just missing.
  expect(text()).toContain("Your server doesn't offer security keys in the extension.");
  await click("I already have a code");
  expect(document.querySelector('[autocomplete="one-time-code"]')).toBeTruthy();
  expect(sent("email2fa")).toHaveLength(0);
  await click("Email me a code");
  expect(sent("email2fa")).toStrictEqual([{ type: "email2fa", token: "tok-1" }]);
  expect(sent("signIn:window")).toStrictEqual([{ type: "signIn:window", windowId: 1 }]);
  expect(closed).toBe(1);
});

test("the window goes on with the code step; Back forgets it and keeps the email", async () => {
  signedOut();
  answers["signIn:pending"] = () => ({ email: "sam@example.com", challenge, emailed: true });
  await open("?popout=1&step=1");
  expect(text()).toContain("Code sent to sam@example.com.");
  expect(button("Send again")).toBeTruthy();
  await click("Back to sign-in");
  expect(sent("signIn:cancel")).toHaveLength(1);
  expect((document.querySelector('input[type="email"]') as HTMLInputElement).value).toBe("sam@example.com");
  expect((document.querySelector('input[type="password"]') as HTMLInputElement).value).toBe("");
});

test("a sign-in that is gone falls back to the form with the reason", async () => {
  signedOut();
  await open("?popout=1&step=1");
  expect(text()).toContain("Sign-in expired. Start again.");
  expect(location.search).toBe("?popout=1");
  answers.login = () => ({ twoFactor: { ...challenge, providers: ["totp"] } });
  answers.verify2fa = () => refuse("expired", "Sign-in expired. Start again.");
  await signIn();
  await type(document.querySelector('[autocomplete="one-time-code"]') as HTMLInputElement, "123456");
  await click("Verify and sign in");
  expect(button("Sign in")).toBeTruthy();
  expect(text()).toContain("Sign-in expired. Start again.");
});

test("a lock while the security key window waits: the open popup goes back to the form with the reason", async () => {
  signedOut();
  const withKey = { ...challenge, providers: ["passkey"], keyPage: true };
  let now: unknown = null;
  answers["twoStepKey:status"] = () => now;
  answers.login = () => ({ twoFactor: withKey });
  await open();
  await signIn();
  now = { status: "waiting", email: "alex@example.com", challenge: withKey };
  await click("Use security key");
  expect(text()).toContain("Waiting for your security key");
  now = { status: "failed", email: "alex@example.com", error: "Sign-in expired. Start again." };
  await vi.waitFor(() => expect(text()).toContain("Sign-in expired. Start again."), { timeout: 3000 });
  expect(button("Use security key")).toBeFalsy();
  expect(button("Sign in")).toBeTruthy();
  expect((document.querySelector('input[type="password"]') as HTMLInputElement).value).toBe("");
});

test("Open in a window takes the email along, never the password", async () => {
  signedOut();
  const create = vi.spyOn(fake.chrome.windows, "create");
  await open();
  await type(all('input[type="password"]')[0] as HTMLInputElement, "hunter2");
  await click("Open in a window");
  const url = String(create.mock.calls[0]?.[0]?.url);
  expect(url).toContain("popup.html?popout=1&email=alex%40example.com");
  expect(url).not.toContain("hunter2");
});

test("an old Secret Key kept here: a field for the new one appears and may stay empty", async () => {
  signedOut();
  answers.login = () => refuse("stored_secret_key_rejected", "Wrong email, master password or Secret Key.");
  await open();
  await signIn();
  const field = document.querySelector('input[placeholder^="PA1-"]') as HTMLInputElement;
  expect(field.required).toBe(false);
  expect(text()).toContain("If you changed your Secret Key, enter the new one.");
  await type(field, "PA1-NEW");
  await click("Sign in");
  expect(sent("login").at(-1)).toMatchObject({ secretKey: "PA1-NEW" });
});

test("signed out by the server: the sign-in form says why it is there, whoever noticed it; not after the user's own sign-out", async () => {
  Object.assign(state, { status: "unlocked" });
  answers.state = () => ({ ...state });
  list([]);
  await open();
  // Noticed by the background (its sync was refused), not by a request of this window.
  Object.assign(state, { status: "logged-out", sessionEnded: true });
  await fake.session.set({ stateChanged: Date.now() });
  await wait();
  expect(button("Sign in")).toBeTruthy();
  expect(text()).toContain("You were signed out of PassAuth. Sign in again.");
  // Signed in again, then out by the user: nothing to explain.
  answers.login = () => {
    Object.assign(state, { status: "unlocked", sessionEnded: undefined });
    return { done: true };
  };
  await signIn();
  expect(text()).not.toContain("You were signed out");
  Object.assign(state, { status: "logged-out" });
  await fake.session.set({ stateChanged: Date.now() + 1 });
  await wait();
  expect(button("Sign in")).toBeTruthy();
  expect(text()).not.toContain("You were signed out");
});

test("the Secret Key is asked for: its field has the focus, and one that can't be read is explained in plain words", async () => {
  signedOut();
  answers.login = () => refuse("secret_key_required", "This account uses a Secret Key. Enter it from your Emergency Kit.");
  await open();
  await signIn();
  const field = document.querySelector('input[placeholder^="PA1-"]') as HTMLInputElement;
  expect(document.activeElement).toBe(field);
  // The core's own words, as the background passes them on.
  answers.login = () => refuse("error", "invalid secret key");
  await type(field, "PA1-TOO-SHORT");
  await click("Sign in");
  expect(text()).toContain("That Secret Key isn't valid. Secret Keys start with PA1");
  expect(text()).not.toContain("invalid secret key");
});

test("what the server doesn't offer stays visible, off, with the reason; not known stays usable", async () => {
  signedOut();
  await open();
  await click("Create an account");
  expect(fake.createdTabs).toStrictEqual(["https://vault.test/register"]);
  await act(async () => root.unmount());
  root = createRoot(host());
  Object.assign(state, { deviceSignIn: false, signUps: false });
  await open();
  expect(button("Sign in with another device")!.disabled).toBe(true);
  expect(button("Create an account")!.disabled).toBe(true);
  expect(text()).toContain("turned off signing in with another device");
  expect(text()).toContain("isn't taking new accounts");
  await act(async () => root.unmount());
  root = createRoot(host());
  delete state.deviceSignIn;
  delete state.signUps;
  await open();
  expect(button("Sign in with another device")!.disabled).toBe(false);
  expect(button("Create an account")!.disabled).toBe(false);
});

test("Change server: a way back, and no warning about lost changes while the address is the same", async () => {
  signedOut();
  state.offlineChanges = 2;
  state.secretKeyStored = true;
  const forgets = "This browser then forgets your Secret Key for the old server.";
  await open();
  await click("Change server");
  expect(document.querySelector(".alert-warn")).toBeNull();
  expect(text()).not.toContain(forgets);
  await type(document.querySelector("input")!, "https://other.test");
  expect(document.querySelector(".alert-warn")).toBeTruthy();
  expect(text()).toContain(forgets);
  await click("Back to sign-in");
  expect(button("Sign in")).toBeTruthy();
  expect(sent("setServer")).toHaveLength(0);
});

test("Change server moved into a window keeps the typed address", async () => {
  signedOut();
  const create = vi.spyOn(fake.chrome.windows, "create");
  await open();
  await click("Change server");
  await type(document.querySelector("input")!, "https://other.test");
  await click("Open in a window");
  const url = new URL(String(create.mock.calls[0]?.[0]?.url));
  await act(async () => root.unmount());
  root = createRoot(host());
  await open(url.search);
  expect(document.querySelector("input")!.value).toBe("https://other.test");
  expect(location.search).toBe("?popout=1");
  await click("Back to sign-in");
  await click("Change server");
  expect(document.querySelector("input")!.value).toBe("https://vault.test");
});

test("after a master-password unlock a hint leads to the PIN, once", async () => {
  state.status = "locked";
  answers.unlock = () => {
    state = { ...state, status: "unlocked" };
  };
  await open();
  await type(document.querySelector('input[type="password"]') as HTMLInputElement, "pw");
  await click("Unlock");
  expect(text()).toContain("Unlock faster next time with a PIN.");
  await click("Dismiss");
  expect(text()).not.toContain("Unlock faster next time");
  await wait();
  expect(fake.local.data.get("pinHintDone")).toBe(true);
});

// ------------------------------------------------------------------ the list

test("arrow keys move through a row's open menu instead of leaving it", async () => {
  list([row("GitHub"), row("GitLab")], ["GitHub", "GitLab"]);
  await open();
  await click("Copy from GitHub (alex)");
  const focused = () => document.activeElement?.textContent;
  expect(focused()).toBe("Copy username");
  await key(document.activeElement!, "ArrowDown");
  expect(focused()).toBe("Copy password");
  await key(document.activeElement!, "ArrowDown");
  expect(focused()).toBe("Copy verification code");
});

test("Enter in the search field fills or opens the first result, but not while a word is being composed", async () => {
  list([row("Bank"), row("Bankcard", { username: "sam" })], ["Bank"]);
  answers.fill = () => undefined;
  answers.item = () => ({ item: emptyItem("login"), vaultName: "Personal", vaultId: "v1", canWrite: true, weakPassword: false });
  await open();
  const search = document.querySelector('input[type="search"]') as HTMLInputElement;
  await key(search, "Enter");
  await type(search, "bank");
  await key(search, "Enter", { isComposing: true });
  expect(sent("fill")).toHaveLength(0);
  await key(search, "Enter");
  expect(sent("fill")).toStrictEqual([{ type: "fill", id: "Bank", tabId: 1 }]);
  expect(closed).toBe(1);
  await type(search, "bankcard");
  await key(search, "Enter");
  expect(sent("item")).toHaveLength(1);
});

test("a view-only item offers no Edit and no favorite, and its editor says why", async () => {
  list([row("Shared", { canWrite: false }), row("Own")]);
  await open();
  await click("More options for Shared (alex)");
  expect(all('[role="menuitem"]').map((b) => b.textContent)).toStrictEqual(["View"]);
  await click("More options for Own (alex)");
  expect(all('[role="menuitem"]').map((b) => b.textContent)).toContain("Edit");
  // Another way in (the role changed since the list was drawn).
  answers.item = () => ({ item: { ...emptyItem("login"), name: "Own" }, vaultName: "Team", vaultId: "v2", canWrite: false, weakPassword: false });
  await click("Edit");
  expect(text()).toContain("You can only view items in Team.");
  expect(document.querySelector(".pop-editor")).toBeNull();
});

test("cards fill on secure pages and identities on any website, from the list and the item page", async () => {
  const rows = [
    row("Visa", { kind: "card", username: "", hasPassword: false, hasTotp: false, hasCardNumber: true, hasCardCode: true }),
    row("Home", { kind: "identity", username: "", hasPassword: false, hasTotp: false }),
  ];
  list(rows);
  answers.fill = () => undefined;
  answers.copyField = () => undefined;
  const card: Item = { ...emptyItem("card"), name: "Visa" };
  card.card = { ...card.card!, cardholder_name: "Alex Morgan", number: "4242", exp_month: "09", exp_year: "28" };
  answers.item = () => ({ item: card, vaultName: "Personal", vaultId: "v1", canWrite: true, weakPassword: false });
  await open();
  await click("Fill Home");
  expect(sent("fill")).toStrictEqual([{ type: "fill", id: "Home", tabId: 1 }]);
  await click("Copy from Visa");
  await click("Copy card number");
  expect(sent("copyField")).toStrictEqual([{ type: "copyField", id: "Visa", field: "cardNumber" }]);
  await click("More options for Visa");
  await click("View");
  expect(button("Copy cardholder name")).toBeTruthy();
  expect(button("Copy expiry date")).toBeTruthy();
  await click("Fill on this page");
  expect(sent("fill").at(-1)).toStrictEqual({ type: "fill", id: "Visa", tabId: 1 });
  await act(async () => root.unmount());
  root = createRoot(host());
  fake.session.data.clear();
  onPage("http://example.com/pay");
  await open();
  expect(button("Fill Visa")).toBeUndefined();
  expect(button("Fill Home")).toBeTruthy();
});

test("PassAuth's own window follows the tab, stays open after a fill, and never fills a page the user left", async () => {
  answers.items = (m) => ({ suggested: m.url?.includes("example.com") ? [row("One")] : m.url?.includes("other.test") ? [row("Two")] : [], all: [row("One"), row("Two")] });
  answers.fill = () => undefined;
  await open("?popout=1");
  await click("Fill One (alex)");
  expect(closed).toBe(0);
  expect(document.querySelector('[role="status"].pop-note')?.textContent).toBe("Filled.");
  // Another tab, before the window heard of it: refused.
  onPage("https://other.test/", 2);
  await click("Fill One (alex)");
  expect(sent("fill")).toHaveLength(1);
  expect(text()).toContain("You're on another page now.");
  await act(async () => void fake.chrome.tabs.onActivated.dispatch());
  await wait(200);
  expect(button("Fill One (alex)")).toBeUndefined();
  await click("Fill Two (alex)");
  expect(sent("fill").at(-1)).toMatchObject({ id: "Two", tabId: 2 });
  // Not a website: nothing to fill.
  onPage("chrome://settings", 3);
  await act(async () => void fake.chrome.tabs.onActivated.dispatch());
  await wait(200);
  expect(button(/^Fill /)).toBeUndefined();
});

test("adding a site asks about the page it was asked for, also when the tab moves on meanwhile", async () => {
  list([row("Bank")]);
  answers["addSite:targets"] = () => [{ id: "Bank" }];
  answers.addSite = () => true;
  await open("?popout=1");
  await type(document.querySelector('input[type="search"]') as HTMLInputElement, "bank");
  await wait();
  await click("Fill Bank (alex) and add this site to it");
  onPage("https://evil.test/", 1);
  await act(async () => void fake.chrome.tabs.onActivated.dispatch());
  await wait(200);
  expect(text()).toContain("Add example.com to Bank?");
  await act(async () => all("dialog .btn-primary")[0]!.click());
  await wait();
  expect(sent("addSite")).toStrictEqual([{ type: "addSite", id: "Bank", url: "https://example.com/login" }]);
  expect(sent("fill")).toHaveLength(0);
  expect(text()).toContain("couldn't be filled");
});

test("a set filter shows on the button, and All and Clear filters also reset the folder but keep the search", async () => {
  list([row("Bank", { folder: "Work" }), row("Game")]);
  await open();
  expect(button("Filters")).toBeTruthy();
  await click("Filters");
  const folder = document.querySelector("select") as HTMLSelectElement;
  const pick = async () => {
    await act(async () => {
      folder.value = "Work";
      folder.dispatchEvent(new Event("change", { bubbles: true }));
    });
  };
  await pick();
  expect(button("Filters, 1 active")).toBeTruthy();
  expect(button("All")!.getAttribute("aria-pressed")).toBe("false");
  await type(document.querySelector('input[type="search"]') as HTMLInputElement, "a");
  await click("All");
  expect(button("Filters")).toBeTruthy();
  expect(all(".item-row")).toHaveLength(2);
  expect((document.querySelector('input[type="search"]') as HTMLInputElement).value).toBe("a");
  await pick();
  expect(all(".item-row")).toHaveLength(1);
  await click("Clear filters");
  expect(all(".item-row")).toHaveLength(2);
});

test("a site that was hidden or never asks to save says so above the list, with the way back", async () => {
  list([row("One")], [], { siteOff: { domain: "example.com", hidden: true, neverSave: true } });
  answers["hiddenSites:remove"] = () => list([row("One")]);
  await open();
  expect(text()).toContain("PassAuth is hidden on example.com.");
  expect(text()).toContain("PassAuth doesn't ask to save logins on example.com.");
  await click("Show again");
  expect(sent("hiddenSites:remove")).toStrictEqual([{ type: "hiddenSites:remove", domain: "example.com" }]);
  expect(text()).not.toContain("PassAuth is hidden");
});

test("why something failed stays until it is closed or the next page; a confirmation goes by itself", async () => {
  list([row("One")], ["One"]);
  answers.fill = () => refuse("not_for_site", "This login is saved for a.example, not for this site.");
  await open();
  const alert = () => document.querySelector('.pop-failure [role="alert"]')!.textContent;
  vi.useFakeTimers({ shouldAdvanceTime: true });
  await click("Fill One (alex)");
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  vi.useRealTimers();
  expect(alert()).toBe("This login is saved for a.example, not for this site.");
  await click("Dismiss");
  expect(alert()).toBe("");
  await click("Fill One (alex)");
  expect(alert()).not.toBe("");
  await click("Generator");
  expect(alert()).toBe("");
});

// ------------------------------------------------------------------ generator and settings

test("the generator: copying goes under Recent, and a password can start a new login", async () => {
  await open();
  await click("Generator");
  await wait(200);
  answers.copyGenerated = (m) => {
    answers["generated:list"] = () => [{ value: m.text, at: Date.now(), url: "https://example.com" }];
  };
  await click("Copy password");
  expect(sent("copyGenerated")).toStrictEqual([{ type: "copyGenerated", text: "made-by-the-core", url: "https://example.com/login" }]);
  expect(text()).toContain("Recent");
  expect(text()).toContain("example.com ·");
  await click("Save as new login");
  const values = all("input").map((i) => (i as HTMLInputElement).value);
  expect(values).toContain("made-by-the-core");
  expect(values).toContain("https://example.com");
  await wait(350);
  // The password is kept with the draft only, never in the stored route.
  const view = fake.session.data.get("popupView") as { route: unknown; draft: { item: Item } };
  expect(JSON.stringify(view.route)).not.toContain("made-by-the-core");
  expect(view.draft.item.login?.password).toBe("made-by-the-core");
});

test("an editor left before it was loaded keeps no draft", async () => {
  await open();
  await click("Generator");
  await wait(200);
  let loaded = (_: unknown) => {};
  answers.editorInfo = () => new Promise((r) => (loaded = r));
  await click("Save as new login");
  await click("Back");
  await click("Discard changes");
  await act(async () => loaded({ vaults: [], defaultVault: "v1", folders: [] }));
  await wait(350);
  expect(fake.session.data.get("popupView")).not.toHaveProperty("draft");
});

const settingsPage = async (title: string) => {
  await click("Settings");
  await click(new RegExp(`^${title}`));
};
const toggle = (label: string) => all("label.setting").find((l) => l.textContent?.startsWith(label))!;

test("a setting that couldn't be saved goes back to what is in force", async () => {
  answers.settings = () => refuse("error", "Storage is full.");
  await open();
  await settingsPage("Appearance");
  const theme = document.querySelector("select") as HTMLSelectElement;
  await act(async () => {
    theme.value = "dark";
    theme.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await wait();
  expect(theme.value).toBe("system");
  expect(document.documentElement.dataset.theme).toBeUndefined();
  expect(text()).toContain("Your change wasn't saved. Storage is full.");
});

test("website icons: off with the reason when the server has none, and the popup follows the switch", async () => {
  answers.settings = (m) => ({ ...state.settings, ...m.patch });
  await open();
  await settingsPage("Appearance");
  const loads = sent("state").length;
  await act(async () => toggle("Show website icons").querySelector("input")!.click());
  await wait();
  expect(sent("state").length).toBeGreaterThan(loads);
  await act(async () => root.unmount());
  root = createRoot(host());
  fake.session.data.clear();
  state = { ...state, iconsOffered: false, settings: { ...state.settings, showIcons: true } };
  await open();
  await settingsPage("Appearance");
  const box = toggle("Show website icons").querySelector("input")!;
  expect([box.disabled, box.checked]).toStrictEqual([true, false]);
  expect(text()).toContain("Your server doesn't offer website icons.");
});

test("profile picture and fingerprint: always there, with the reason or a way to try again", async () => {
  state.avatarEditable = false;
  answers.sharingIdentity = () => refuse("unreachable", "Can't reach your PassAuth server.");
  await open();
  await settingsPage("Account security");
  expect(button("Choose picture")!.disabled).toBe(true);
  expect(text()).toContain("Your server doesn't offer profile pictures.");
  expect(text()).toContain("PassAuth couldn't load it.");
  expect(text()).toContain("Counts from the last time you used PassAuth, not from browsing.");
  expect(text().indexOf("Clear clipboard")).toBeLessThan(text().indexOf("Signed in as"));
  answers.sharingIdentity = () => ({ fingerprint: "AAAA BBBB", paused: false });
  await click("Try again");
  expect(text()).toContain("AAAA BBBB");
  delete state.avatarEditable;
  await click("Back");
  await settingsPage("Account security");
});

test("changing the email address: the web vault's link, or what to do when the server can't do it", async () => {
  state.emailChangeable = false;
  await open();
  await settingsPage("Account security");
  expect(text()).toContain("Update your PassAuth server to change your email address.");
  expect(text()).not.toContain("To change your email address, use the web vault.");
  await act(async () => root.unmount());
  root = createRoot(host());
  fake.session.data.clear();
  state.emailChangeable = true;
  await open();
  await settingsPage("Account security");
  expect(text()).toContain("To change your email address, use the web vault.");
});

test("Ask again on a never-save site confirms it, or says why it failed", async () => {
  state.neverSave = ["a.test", "b.test"];
  await open();
  await settingsPage("Autofill");
  expect(text()).toContain("Ask to save and update logins");
  answers["neverSave:remove"] = () => refuse("error", "Storage is full.");
  await click("Ask again on a.test");
  expect(text()).toContain("Storage is full.");
  expect(button("Ask again on a.test")).toBeTruthy();
  answers["neverSave:remove"] = () => undefined;
  await click("Ask again on a.test");
  expect(button("Ask again on a.test")).toBeUndefined();
  expect(text()).toContain("PassAuth asks again on a.test.");
});

test("the settings every app has carry the same names, and keep their stored values", async () => {
  state = { ...state, timeoutLimit: 60, settings: { ...state.settings, vaultTimeout: 15, timeoutAction: "lock" } };
  answers.settings = (m) => ({ ...state.settings, ...m.patch });
  const names = () => [...document.querySelectorAll("label.field > span:first-child")].map((s) => s.textContent);
  const choose = async (name: string, value: string) => {
    const select = [...document.querySelectorAll("label.field")].find((l) => l.firstElementChild?.textContent === name)!.querySelector("select")!;
    await act(async () => {
      select.value = value;
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await wait();
    return sent("settings").at(-1);
  };
  await open();
  await settingsPage("Account security");
  expect(names()).toEqual(expect.arrayContaining(["Lock after", "When time is up"]));
  expect(text()).toContain("Your server's admin allows at most 1 hour.");
  expect(await choose("Lock after", "5")).toMatchObject({ patch: { vaultTimeout: 5 } });
  expect(await choose("When time is up", "logout")).toMatchObject({ patch: { timeoutAction: "logout" } });
  await click("Back");
  await settingsPage("Autofill");
  expect(names()).toContain("Website matching");
  expect(toggle("Copy verification code after filling")).toBeTruthy();
  expect(await choose("Website matching", "host")).toMatchObject({ patch: { defaultMatch: "host" } });
  expect(text()).toContain("login.example.com doesn't match www.example.com");
  expect(text()).not.toMatch(/vault timeout|timeout action|URI match|authenticator key/i);
});
