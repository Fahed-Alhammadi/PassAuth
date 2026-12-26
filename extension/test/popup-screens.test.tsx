// @vitest-environment happy-dom
// The popup's new screens drawn for real (React in happy-dom), with the background's answers scripted: the loading text
// instead of an empty popup, the offer of a login typed while locked, the choice after a refused save, and the passkey
// window's unlock step going on to the confirmation in the same window.

import { emptyItem } from "@web/lib/types";
import type { ReactNode } from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "../src/popup/App";
import type { Ctx } from "../src/popup/ctx";
import { EditPage } from "../src/popup/editor";
import { HistoryPage, ItemPage } from "../src/popup/item";
import { ChangesPage, ConflictPage, OfflineBox } from "../src/popup/offline";
import { PasskeyConfirm } from "../src/popup/Passkey";
import { SaveOffer } from "../src/popup/save-offer";
import { type FakeChrome, installChrome } from "./chrome";

const device = vi.hoisted(() => ({ off: null as string | null, unlock: async (): Promise<unknown> => true, setUp: async (_password: string) => {}, asked: 0 }));
vi.mock("../src/popup/device-unlock", async (original) => ({
  ...(await original<typeof import("../src/popup/device-unlock")>()),
  deviceUnlockOff: async () => device.off,
  unlockByDevice: () => {
    device.asked++;
    return device.unlock();
  },
  setUpDeviceUnlock: (password: string) => device.setUp(password),
}));
vi.mock("../src/popup/core", () => ({ popupCore: () => new Promise(() => {}) }));
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let fake: FakeChrome;
let root: Root;
let answers: Record<string, (msg: any) => unknown>;
let sent: any[];

const pause = (ms = 20) => act(() => new Promise<void>((r) => setTimeout(r, ms)));
const draw = async (node: ReactNode) => {
  act(() => root.render(node));
  await pause();
};
const text = () => document.body.textContent ?? "";
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => (b.getAttribute("aria-label") ?? b.textContent)?.trim() === name)!;
const click = async (name: string) => {
  act(() => button(name).click());
  await pause();
};
const type = (selector: string, value: string) =>
  act(() => {
    const el = document.querySelector<HTMLInputElement>(selector)!;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  });

beforeEach(() => {
  fake = installChrome();
  document.body.innerHTML = '<div id="root"></div>';
  root = createRoot(document.getElementById("root")!);
  sent = [];
  answers = {};
  fake.chrome.runtime.sendMessage = (async (msg: any) => {
    sent.push(msg);
    const answer = answers[msg.type];
    if (!answer) return { ok: false, code: "error", message: `no answer for ${msg.type}` };
    try {
      return { ok: true, data: await answer(msg) };
    } catch (e) {
      return { ok: false, code: (e as { code?: string }).code ?? "error", message: (e as Error).message };
    }
  }) as never;
});
afterEach(() => act(() => root.unmount()));

test("the popup says it is opening while its state takes a moment, not at once", async () => {
  answers.state = () => new Promise(() => {});
  await draw(<App />);
  expect(text()).toBe("");
  await pause(350);
  expect(text()).toBe("Opening PassAuth…");
});

test("a login typed while PassAuth was locked: offered by its site, saved where the user says", async () => {
  let left = true;
  answers["saves:offer"] = () => (left ? { id: "s1", whileLocked: true, host: "www.example.com", username: "alex", targets: [{ id: "t1", name: "Example", username: "alex" }], selected: "t1" } : null);
  answers["saves:answer"] = () => {
    left = false;
    return { done: "updated" };
  };
  const notes: string[] = [];
  await draw(<SaveOffer tabId={1} notify={(t) => void notes.push(t)} onNever={() => {}} />);
  expect(text()).toContain("You signed in on example.com while PassAuth was locked. Save the login?");
  await click("Save…");
  expect(text()).toContain("Updates the password for alex.");
  await click("Update login");
  expect(sent.at(-2)).toStrictEqual({ type: "saves:answer", id: "s1", accept: "save", target: "t1" });
  expect(notes).toStrictEqual(["Login updated for example.com."]);
  expect(text()).toBe("");
});

test("the question where to save stays about its own login when PassAuth's window follows the user to another tab", async () => {
  const offerOf = (id: string, host: string) => ({ id, host, username: "alex", targets: [{ id: `t-${id}`, name: host, username: "alex" }], selected: `t-${id}` });
  answers["saves:offer"] = (m) => (m.tabId === 1 ? offerOf("s1", "one.example") : offerOf("s2", "two.example"));
  answers["saves:answer"] = () => ({ done: "none" });
  let never = 0;
  const at = (tabId: number) => draw(<SaveOffer tabId={tabId} notify={() => {}} onNever={() => never++} />);
  await at(1);
  await click("Save…");
  await at(2);
  expect(text()).toContain("one.example");
  expect(text()).not.toContain("two.example");
  await click("Update login");
  expect(sent.find((m) => m.type === "saves:answer")).toStrictEqual({ type: "saves:answer", id: "s1", accept: "save", target: "t-s1" });
  // Answered: now the other tab's login is offered, and "Never" tells the list.
  expect(text()).toContain("two.example");
  await click("Never for this site");
  expect(never).toBe(1);
});

test("a refused save keeps the editor open and asks: the newer version, or the user's own over exactly that one", async () => {
  const item = { ...emptyItem("login"), name: "Bank", notes: "old" };
  const newer = { ...item, notes: "from the phone" };
  let now = { item, stamp: "v1" };
  answers.editorInfo = () => ({ vaults: [], defaultVault: "v", folders: [] });
  answers.item = () => ({ ...now, vaultName: "Personal", vaultId: "v", canWrite: true, weakPassword: false });
  answers.updateItem = (m) => {
    if (m.base !== now.stamp) throw Object.assign(new Error("changed"), { code: "revision_conflict" });
  };
  const notes: string[] = [];
  const routes: unknown[] = [];
  const ctx = { state: { settings: { defaultMatch: "domain" } }, notify: (t: string) => notes.push(t), go: (r: unknown) => routes.push(r) } as unknown as Ctx;
  await draw(<EditPage id="i1" ctx={ctx} />);
  now = { item: newer, stamp: "v2" };
  const save = async () => {
    act(() => document.querySelector("form")!.requestSubmit());
    await pause();
  };
  await save();
  expect(text()).toContain("This item was changed meanwhile");
  expect(text()).toContain("The two versions differ in: notes.");
  expect(routes).toHaveLength(0);
  await click("Keep editing");
  expect(button("Save changes").disabled).toBe(false);
  expect(text()).toContain("Not saved: this item was changed meanwhile.");
  await save();
  // Loading the newer version: the editor has it, and its save is an ordinary one.
  await click("Load the newer version");
  expect([...document.querySelectorAll("textarea")].map((t) => t.value)).toContain("from the phone");
  now = { item, stamp: "v3" };
  await save();
  await click("Save mine as the newest");
  expect(sent.filter((m) => m.type === "updateItem").map((m) => m.base)).toStrictEqual(["v1", "v1", "v2", "v3"]);
  expect(notes).toStrictEqual(["Changes saved."]);
  expect(routes).toStrictEqual([{ tab: "vault", page: "item", id: "i1" }]);
});

test("an item that is gone when its form is saved, or when the popup comes back with the draft: what was typed becomes a new item, once", async () => {
  const item = { ...emptyItem("login"), name: "Bank", notes: "typed", login: { username: "a", password: "old", urls: [], totp: null, passkeys: [] } };
  answers.editorInfo = () => ({ vaults: [{ id: "v", name: "Personal" }], defaultVault: "v", folders: [] });
  answers.item = () => ({ item, stamp: "v1", vaultName: "Personal", vaultId: "v", canWrite: true, weakPassword: false });
  answers.updateItem = () => {
    throw Object.assign(new Error("gone"), { code: "item_gone" });
  };
  let fail = true;
  answers.createItem = (m) => {
    if (fail) throw new Error("The server failed.");
    return m.id;
  };
  const routes: unknown[] = [];
  const ctx = { state: { settings: { defaultMatch: "domain" } }, notify: () => {}, go: (r: unknown) => routes.push(r) } as unknown as Ctx;
  await draw(<EditPage id="i1" ctx={ctx} />);
  act(() => document.querySelector("form")!.requestSubmit());
  await pause();
  expect(text()).toContain("This item is gone");
  // A failure keeps the question, and the next try sends the same new id.
  await click("Save mine as a new item");
  expect(text()).toContain("The server failed.");
  fail = false;
  await click("Save mine as a new item");
  const created = sent.filter((m) => m.type === "createItem");
  expect(created).toHaveLength(2);
  expect(created[0].id).toBe(created[1].id);
  expect(created[1]).toMatchObject({ vaultId: "v", item: { notes: "typed" } });
  expect(routes).toStrictEqual([{ tab: "vault", page: "item", id: created[1].id }]);

  // The popup closed with a draft; the item went meanwhile.
  act(() => root.unmount());
  root = createRoot(document.getElementById("root")!);
  answers.item = () => {
    throw Object.assign(new Error("Item not found."), { code: "not_found" });
  };
  await draw(<EditPage id="i2" draft={{ key: "edit:i2", item, base: "v1" }} ctx={ctx} />);
  expect(text()).toContain("This item is gone");
  await click("Keep editing");
  expect([...document.querySelectorAll("textarea")].map((t) => t.value)).toContain("typed");
  // Without a draft there is nothing to keep: back to the list.
  act(() => root.unmount());
  root = createRoot(document.getElementById("root")!);
  await draw(<EditPage id="i3" ctx={ctx} />);
  expect(routes.at(-1)).toStrictEqual({ tab: "vault", page: "list" });
});

test("a waiting trash is taken back without a question; the item's page offers it too", async () => {
  answers["offline:discard"] = () => undefined;
  const notes: string[] = [];
  const ctx = { notify: (t: string) => notes.push(t), go: () => {} } as unknown as Ctx;
  answers["offline:list"] = () => ({
    text: "1 change waiting to sync",
    changes: [{ itemId: "i1", name: "Bank", vaultName: "Personal", shown: false, state: "waiting", kind: "trash", text: "Waiting to sync" }],
  });
  await draw(<ChangesPage ctx={{ ...ctx, state: { activeId: "a1" } } as unknown as Ctx} />);
  // The list follows what the background sends or can't send meanwhile.
  const asked = () => sent.filter((m) => m.type === "offline:list").length;
  const before = asked();
  await fake.local.set({ "offlineChanges:a1": { sealed: "x", count: 1 } });
  await pause();
  expect(asked()).toBe(before + 1);
  await click("Don't move Bank to the trash");
  await draw(<OfflineBox itemId="i2" name="Shop" mark={{ state: "conflict", kind: "trash", text: "Changed on another device" }} ctx={ctx} onDiscarded={() => {}} />);
  expect(button("Decide…")).toBeTruthy();
  await click("Don't move to trash");
  expect(sent.filter((m) => m.type === "offline:discard")).toStrictEqual([
    { type: "offline:discard", itemId: "i1", trash: true },
    { type: "offline:discard", itemId: "i2", trash: true },
  ]);
  expect(notes).toStrictEqual(["The item stays in your vault.", "The item stays in your vault."]);
});

test("the passkey window: unlock first, then the confirmation in the same window; the browser instead is one click", async () => {
  const base = { kind: "get", origin: "https://example.com", rpId: "example.com", userName: "", candidates: [], needsPassword: false, server: "", showIcons: false };
  answers["passkey:pending"] = () => ({ ...base, unlock: { email: "alex@example.com", pin: true, secretKey: false } });
  answers["pin:unlock"] = (m) => (m.pin === "123456" ? { unlocked: true } : { unlocked: false, triesLeft: 4 });
  answers["passkey:unlocked"] = () => ({ ...base, candidates: [{ credentialId: "c1", userName: "alex", itemName: "Example" }] });
  answers["passkey:decide"] = () => undefined;
  await draw(<PasskeyConfirm requestId="r1" />);
  expect(text()).toContain("example.com asks for a passkey.");
  expect(text()).not.toContain("Sign in with a passkey");
  type("input", "999999");
  await click("Unlock");
  expect(text()).toContain("Wrong PIN. 4 tries left.");
  type("input", "123456");
  await click("Unlock");
  expect(text()).toContain("Sign in with a passkey");
  expect(text()).toContain("alex");
  // A click that was on its way when the confirmation appeared doesn't confirm it.
  await click("Sign in");
  expect(sent.some((m) => m.type === "passkey:decide")).toBe(false);

  await draw(<PasskeyConfirm key="again" requestId="r2" />);
  await click("Use the browser instead");
  expect(sent.at(-1)).toStrictEqual({ type: "passkey:decide", requestId: "r2", accept: false, fallback: true });
});

test("the passkey window for a passkey chosen in the inline menu has nothing to hand over to the browser", async () => {
  const info = {
    kind: "get",
    origin: "https://example.com",
    rpId: "example.com",
    userName: "",
    candidates: [{ credentialId: "c1", userName: "alex", itemName: "Example" }],
    needsPassword: true,
    server: "",
    showIcons: false,
  };
  answers["passkey:pending"] = () => info;
  await draw(<PasskeyConfirm requestId="r1" />);
  expect(button("Use a security key or another device")).toBeDefined();
  answers["passkey:pending"] = () => ({ ...info, fromMenu: true });
  await draw(<PasskeyConfirm key="menu" requestId="r2" />);
  expect(button("Use a security key or another device")).toBeUndefined();
  expect(button("Cancel")).toBeDefined();
});

test("the passkey window asks for the Secret Key when the unlock turns out to need it", async () => {
  answers["passkey:pending"] = () => ({
    ...{ kind: "get", origin: "https://example.com", rpId: "example.com", userName: "", candidates: [], needsPassword: false, server: "", showIcons: false },
    unlock: { email: "alex@example.com", pin: false, secretKey: false },
  });
  answers.unlock = () => {
    throw Object.assign(new Error("This account uses a Secret Key."), { code: "secret_key_required" });
  };
  await draw(<PasskeyConfirm requestId="r1" />);
  expect(text()).not.toContain("Secret Key");
  type("input", "pw");
  await click("Unlock");
  expect([...document.querySelectorAll("label > span")].map((s) => s.textContent)).toContain("Secret Key");
});

test("the passkey window offers a field for the current Secret Key when the one kept here is refused", async () => {
  answers["passkey:pending"] = () => ({
    ...{ kind: "get", origin: "https://example.com", rpId: "example.com", userName: "", candidates: [], needsPassword: false, server: "", showIcons: false },
    unlock: { email: "alex@example.com", pin: false, secretKey: false },
  });
  answers.unlock = () => {
    throw Object.assign(new Error("Wrong master password or Secret Key."), { code: "stored_secret_key_rejected" });
  };
  await draw(<PasskeyConfirm requestId="r1" />);
  type("input", "pw");
  await click("Unlock");
  expect(text()).toContain("Secret Key (only if it changed)");
  type("input.mono:not([type=password])", "PA1-NEW");
  await click("Unlock");
  expect(sent.at(-1)).toStrictEqual({ type: "unlock", password: "pw", secretKey: "PA1-NEW" });
});

// ------------------------------------------------------------------ quick unlock

const DEVICE = "Unlock with fingerprint, face or device PIN";
const popupState = (over: Record<string, unknown> = {}, settings: Record<string, unknown> = {}) => ({
  status: "unlocked",
  activeId: "a1",
  accounts: [{ id: "a1", email: "alex@example.com", name: "", server: "https://vault.test", status: "unlocked" }],
  name: "",
  server: "https://vault.test",
  email: "alex@example.com",
  secretKeyRequired: false,
  secretKeyStored: false,
  rememberedDevice: false,
  settings: { vaultTimeout: 15, timeoutAction: "lock", clearClipboard: 0, density: "comfortable", theme: "system", defaultMatch: "domain", ...settings },
  lastSync: 0,
  neverSave: [],
  hiddenSites: [],
  ...over,
});
const row = () => [...document.querySelectorAll<HTMLLabelElement>("label.setting")].find((l) => l.textContent?.includes(DEVICE));
const settingsPage = async (over: Record<string, unknown> = {}, settings: Record<string, unknown> = {}) => {
  const { SettingsPage } = await import("../src/popup/settings");
  const notes: string[] = [];
  const ctx = { state: popupState(over, settings), notify: (t: string) => notes.push(t), reload: () => {}, go: () => {}, signOut: () => {} } as unknown as Ctx;
  await draw(<SettingsPage key={JSON.stringify([over, settings, device.off])} ctx={ctx} section="security" />);
  return notes;
};
const locked = (over: Record<string, unknown> = {}) => popupState({ status: "locked", deviceUnlock: { accountId: "a1", credentialId: "AQID" }, ...over });

beforeEach(() => {
  Object.assign(device, { off: null, unlock: async () => true, setUp: async () => {}, asked: 0 });
  history.replaceState(null, "", "?");
});

test("Settings, quick unlock: off by default, off with its reason, hidden with Never, and one that is on can be turned off", async () => {
  await settingsPage();
  const box = () => row()!.querySelector("input")!;
  expect([box().checked, box().disabled]).toStrictEqual([false, false]);
  expect(row()!.textContent).toContain("Anyone who can pass that check can open your vault.");
  device.off = "Firefox doesn't offer this to extensions. You can set a PIN instead.";
  await settingsPage();
  expect([box().checked, box().disabled, row()!.textContent]).toStrictEqual([false, true, DEVICE + device.off]);
  await settingsPage({}, { timeoutAction: "logout" });
  expect(box().disabled).toBe(true);
  expect(row()!.textContent).toContain('Not used when "When time is up" is set to "Sign out", because signing out removes your keys.');
  await settingsPage({}, { vaultTimeout: "never" });
  expect(row()).toBeUndefined();
  answers["device:remove"] = () => undefined;
  const notes = await settingsPage({ deviceUnlock: { accountId: "a1", credentialId: "AQID" } });
  expect([box().checked, box().disabled]).toStrictEqual([true, false]);
  act(() => box().click());
  await pause();
  expect(sent.at(-1)).toStrictEqual({ type: "device:remove" });
  expect(notes).toStrictEqual(['Quick unlock is off. You can also delete the passkey "PassAuth quick unlock" where you saved it.']);
});

test("turning it on from the toolbar popup goes to PassAuth's own window; there the dialog asks for the master password", async () => {
  const closed = vi.spyOn(window, "close").mockImplementation(() => {});
  answers["device:window"] = () => undefined;
  await settingsPage();
  act(() => row()!.querySelector("input")!.click());
  await pause();
  expect(sent.at(-1)).toStrictEqual({ type: "device:window", quick: "setup", windowId: 1 });
  expect(closed).toHaveBeenCalledTimes(1);

  history.replaceState(null, "", "?popout=1");
  const notes = await settingsPage({ name: "Alex" });
  act(() => row()!.querySelector("input")!.click());
  await pause();
  expect(text()).toContain("Your computer then asks you twice: once to create a passkey for PassAuth, and once to test it.");
  const tried: string[] = [];
  device.setUp = async (p) => {
    tried.push(p);
    if (tried.length === 1) throw new Error("Nothing was turned on.");
  };
  type("#quick-master", "pw");
  await click("Turn on");
  expect(text()).toContain("Nothing was turned on.");
  expect(notes).toStrictEqual([]);
  await click("Turn on");
  expect(tried).toStrictEqual(["pw", "pw"]);
  expect(notes).toStrictEqual(["Quick unlock is on."]);
  expect(document.querySelector("#quick-master")).toBe(null);
});

test("the window opened for the setup starts at the dialog, once", async () => {
  history.replaceState(null, "", "?popout=1&quick=setup");
  answers.state = () => popupState();
  await draw(<App />);
  await pause();
  expect(document.querySelector("#quick-master")).not.toBe(null);
  await click("Cancel");
  await click("Back");
  await click("Account security");
  expect(row()).toBeDefined();
  expect(document.querySelector("#quick-master")).toBe(null);
});

test("lock screen: quick unlock first, the other ways beside it; from the toolbar popup its own window asks", async () => {
  vi.spyOn(window, "close").mockImplementation(() => {});
  answers.state = () => locked({ pinUnlock: true });
  answers["device:window"] = () => undefined;
  await draw(<App />);
  expect(button("Use PIN")).toBeDefined();
  await click("Use master password");
  expect(document.querySelector('input[type="password"]')).not.toBe(null);
  await click("Use fingerprint, face or device PIN");
  await click(DEVICE);
  expect(sent.at(-1)).toStrictEqual({ type: "device:window", quick: "unlock", windowId: 1 });
  expect(device.asked).toBe(0);
});

test("the unlock window asks once by itself; a cancel keeps the button, a removed copy leaves the master password", async () => {
  history.replaceState(null, "", "?popout=1&quick=unlock");
  answers.state = () => locked();
  device.unlock = async () => ({ text: "Not unlocked. Try again or use your master password.", gone: false });
  await draw(<App />);
  await pause();
  expect(device.asked).toBe(1);
  expect(text()).toContain("Not unlocked. Try again");
  // Reloaded: the prompt doesn't come back by itself.
  await draw(<App key="reload" />);
  await pause();
  expect(device.asked).toBe(1);
  device.unlock = async () => ({ text: "Quick unlock is off because your keys changed.", gone: true });
  await click(DEVICE);
  expect(text()).toContain("Quick unlock is off because your keys changed.");
  expect(button(DEVICE)).toBeUndefined();
  expect(button("Use fingerprint, face or device PIN")).toBeUndefined();
  expect(document.querySelector('input[type="password"]')).not.toBe(null);
});

test("the unlock window finishes a fill that waited, and closes", async () => {
  history.replaceState(null, "", "?popout=1&quick=unlock");
  const closed = vi.spyOn(window, "close").mockImplementation(() => {});
  answers.state = () => locked();
  answers.afterUnlock = () => ({ filled: true });
  await draw(<App />);
  await pause();
  expect(sent.map((m) => m.type)).toContain("afterUnlock");
  expect(closed).toHaveBeenCalledTimes(1);
});

test("the passkey window's unlock step offers it, but only a click asks", async () => {
  const base = { kind: "get", origin: "https://example.com", rpId: "example.com", userName: "", candidates: [], needsPassword: false, server: "", showIcons: false };
  answers["passkey:pending"] = () => ({ ...base, unlock: { email: "alex@example.com", pin: false, secretKey: false, deviceUnlock: { accountId: "a1", credentialId: "AQID" } } });
  answers["passkey:unlocked"] = () => ({ ...base, candidates: [{ credentialId: "c1", userName: "alex", itemName: "Example" }] });
  await draw(<PasskeyConfirm requestId="r1" />);
  await pause();
  expect(device.asked).toBe(0);
  expect(button("Use master password")).toBeDefined();
  await click(DEVICE);
  expect(device.asked).toBe(1);
  expect(text()).toContain("Sign in with a passkey");
});

// ------------------------------------------------------------------ PIN

const pinRow = () => [...document.querySelectorAll<HTMLLabelElement>("label.setting")].find((l) => l.textContent?.includes("Unlock with a PIN"));

test("Settings, PIN: the text says how long it lasts, and why when it ends with the browser", async () => {
  const kept = "also after you restart the browser. After 5 wrong PINs";
  const session = "until you close the browser. After 5 wrong PINs";
  for (const [over, settings, has] of [
    [{ pinKeepable: true }, {}, [kept]],
    [{ pinUnlock: true, pinKept: true, pinKeepable: true }, {}, [kept]],
    [{}, {}, [session]],
    [{ pinKeepable: false }, {}, [session, "your PassAuth server needs an update"]],
    [{ pinUnlock: true, pinKeepable: true }, {}, [session, "turn it off and set it again"]],
    [{ pinKeepable: true }, { timeoutAction: "logout" }, [session, 'because "When time is up" is set to "Sign out"']],
  ] as const) {
    await settingsPage(over, settings);
    for (const t of has) expect(pinRow()!.textContent).toContain(t);
    expect(pinRow()!.textContent!.includes(kept)).toBe((has as readonly string[]).includes(kept));
  }
  await settingsPage({ pinKeepable: true }, { vaultTimeout: "never" });
  expect(pinRow()).toBeUndefined();
});

test("Settings, PIN: the dialog says what a new PIN does, the note what came of it", async () => {
  for (const keeps of [true, false]) {
    answers["pin:set"] = () => ({ kept: keeps });
    const notes = await settingsPage({ pinKeepable: keeps });
    act(() => pinRow()!.querySelector("input")!.click());
    await pause();
    expect(text()).toContain(keeps ? "your server counts the wrong tries" : "in this browser until it closes");
    type("#pin-new", "246810");
    type("#pin-again", "246810");
    type("#pin-master", "pw");
    await click("Turn on PIN unlock");
    expect(sent.at(-1)).toStrictEqual({ type: "pin:set", pin: "246810", password: "pw" });
    expect(notes).toStrictEqual([keeps ? "PIN unlock is on, also after you restart the browser." : "PIN unlock is on until you close the browser."]);
  }
});

test("lock screen: an unreachable server keeps the PIN and points to the master password; the last wrong PIN ends it", async () => {
  answers.state = () => popupState({ status: "locked", pinUnlock: true, pinKept: true });
  answers["pin:unlock"] = () => {
    throw Object.assign(new Error("PassAuth can't reach your server. Use your master password."), { code: "unreachable" });
  };
  await draw(<App />);
  await pause();
  expect(text()).toContain("The PIN you set for this browser.");
  type(".pin-input", "246810");
  await click("Unlock with PIN");
  expect(text()).toContain("PassAuth can't reach your server. Use your master password.");
  expect(button("Use master password")).toBeDefined();
  answers["pin:unlock"] = () => ({ unlocked: false, triesLeft: 2 });
  await click("Unlock with PIN");
  expect(text()).toContain("Wrong PIN. 2 tries left.");
  answers["pin:unlock"] = () => ({ unlocked: false, triesLeft: 0 });
  type(".pin-input", "246811");
  await click("Unlock with PIN");
  expect(text()).toContain("Too many wrong PINs, so PIN unlock is off.");
  expect(button("Use PIN")).toBeUndefined();
});

test("an earlier password without a date never shows 1 January 1970", async () => {
  const item = { ...emptyItem("login"), name: "Bank", password_history: [{ password: "old", changed_at: 0 }] };
  answers.item = () => ({ item, stamp: "v1", vaultName: "Personal", vaultId: "v", canWrite: true, weakPassword: false });
  const ctx = { state: { settings: { defaultMatch: "domain" }, features: [] }, notify: () => {}, go: () => {} } as unknown as Ctx;
  await draw(<ItemPage id="i1" ctx={ctx} />);
  expect(text()).toContain("Item history");
  expect(text()).not.toContain("Password changed");
  await draw(<HistoryPage id="i1" ctx={ctx} />);
  expect(text()).toContain("Previous password");
  expect(text()).not.toContain("1970");
});

test("a conflict opens from the item and from the list, and each answer reaches the background", async () => {
  const routes: { page?: string; id?: string }[] = [];
  const notes: string[] = [];
  const ctx = { state: { server: "https://vault.test", settings: {} }, notify: (t: string) => notes.push(t), go: (r: { page?: string }) => routes.push(r) } as unknown as Ctx;
  const { RESOLUTIONS } = await import("../src/background/offline-rules");
  const mark = { state: "conflict", kind: "edit", text: "Changed on another device" } as const;
  await draw(<OfflineBox itemId="i1" name="Bank" mark={mark} ctx={ctx} onDiscarded={() => {}} />);
  await click("Decide…");
  answers["offline:list"] = () => ({ changes: [{ itemId: "i1", name: "Bank", vaultName: "Personal", ...mark }], text: "1 change needs your decision" });
  await draw(<ChangesPage ctx={ctx} />);
  await click("Decide");
  expect(routes).toStrictEqual([1, 2].map(() => ({ tab: "vault", page: "conflict", id: "i1" })));
  answers["offline:resolve"] = () => null;
  for (const kind of ["edit", "deleted", "trash"] as const) {
    answers["offline:conflict"] = () => ({ itemId: "i1", kind, name: "Bank", vaultName: "Personal", host: "", fields: [], hasMine: true, hasTheirs: true, choices: RESOLUTIONS[kind] });
    for (const choice of RESOLUTIONS[kind]) {
      act(() => root.render(null));
      await draw(<ConflictPage id="i1" ctx={ctx} />);
      const row = [...document.querySelectorAll("label, [role=radio]")].find((l) => l.textContent?.includes(choice.title)) as HTMLElement;
      act(() => (row.querySelector("input") ?? row).click());
      act(() => document.querySelector("form")!.requestSubmit());
      await pause();
      expect(sent.at(-1)).toMatchObject({ type: "offline:resolve", itemId: "i1", choice: choice.id });
      expect(routes.at(-1)).toMatchObject({ page: "list" });
    }
  }
});

test("Discard this change asks first, then does it", async () => {
  let discarded = 0;
  const ctx = { state: { settings: {} }, notify: () => {}, go: () => {} } as unknown as Ctx;
  answers["offline:discard"] = () => null;
  await draw(<OfflineBox itemId="i1" name="Bank" mark={{ state: "waiting", kind: "edit", text: "Waiting to sync" }} ctx={ctx} onDiscarded={() => discarded++} />);
  await click("Discard this change");
  expect(document.querySelector("dialog")?.open).toBe(true);
  expect(sent).toHaveLength(0);
  await click("Discard change");
  expect(sent).toMatchObject([{ type: "offline:discard", itemId: "i1" }]);
  expect(discarded).toBe(1);
});
