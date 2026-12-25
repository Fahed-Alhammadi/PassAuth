// Logins no prompt in a page can offer: typed while PassAuth was locked (ext-bg-5, ux-ext-7), or in a tab that went on to
// another site (ext-bg-10). The page learns nothing, the typed login stays in the worker's memory for at most 2 minutes
// and only for its account, the toolbar icon shows a dot, and the popup offers it after the unlock, naming the site.

import { emptyItem, type Item } from "@web/lib/types";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { dispatch } = await import("../src/background/router");
const { forgetServerFeatures } = await import("../src/background/api");
const { dropSaves, dropSavesLogged, onTabUpdated, saveWaiting, setSavesChangedHandler } = await import("../src/background/save-prompt");
const { refreshBadge } = await import("../src/background/badge");

const TAB = { id: 1, url: "https://www.example.com/signup", windowId: 1, active: true };
let fake: FakeChrome;
let server: FakeServer;
const popup = () => ({ id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }) as chrome.runtime.MessageSender;
const page = (url = TAB.url) => ({ id: EXTENSION_ID, url, origin: new URL(url).origin, frameId: 0, documentId: "d", tab: { id: TAB.id, url } }) as chrome.runtime.MessageSender;
const ask = async (msg: Record<string, unknown>, sender = popup()) => (await dispatch(msg, sender)) as { ok: boolean; code?: string; data: any };
const submit = (username = "alex", password = "typed-secret", url?: string) => ask({ type: "page:submitted", username, password }, page(url));
const saved = (username: string, password: string): Item => ({
  ...emptyItem("login"),
  name: "Example",
  login: { username, password, urls: [{ url: "https://example.com", match: "domain" }], totp: null, passkeys: [] },
});
const everything = () => JSON.stringify([...fake.local.data, ...fake.session.data, ...fake.sentToTabs]);

vault.setKeysDroppedHandler((_id, why) => dropSavesLogged(why));
setSavesChangedHandler(refreshBadge);

beforeEach(async () => {
  vi.unstubAllGlobals();
  await vault.lockAll().catch(() => {});
  await dropSaves();
  fake = installChrome();
  server = fakeServer();
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  fake.tabs.set(TAB.id, TAB);
  await fake.local.set({ accounts: { a1: accountRecord(), a2: accountRecord("https://vault.test", "sam@example.com") }, active: "a1" });
});
afterEach(() => vi.useRealTimers());

test("typed while locked: the page gets the usual 'nothing to offer', nothing is stored, and the popup offers it after the unlock", async () => {
  expect((await submit()).data).toBe(false);
  expect(everything()).not.toContain("typed-secret");
  expect(fake.sentToTabs).toHaveLength(0);
  expect(await ask({ type: "saves:offer", tabId: 1 })).toMatchObject({ ok: false, code: "locked" });
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(" "));
  expect(fake.action.title).toBe("PassAuth is locked. Unlock it to save the login you just used");

  await vault.unlock("pw");
  const offer = (await ask({ type: "saves:offer" })).data;
  expect(offer).toMatchObject({ whileLocked: true, host: "www.example.com", username: "alex", targets: [], selected: "new" });
  // The popup never needs the password, so it doesn't get it.
  expect(JSON.stringify(offer)).not.toContain("typed-secret");
  // Not in the page either, now that PassAuth is open.
  await onTabUpdated(1, { status: "complete" }, { url: TAB.url });
  expect(fake.sentToTabs).toHaveLength(0);

  expect((await ask({ type: "saves:answer", id: offer.id, accept: "save", target: "new" })).data).toStrictEqual({ done: "saved" });
  expect(vault.allEntries().map((e) => [e.item.name, e.item.login?.username, e.item.login?.password])).toStrictEqual([["example.com", "alex", "typed-secret"]]);
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).not.toBe(" "));
});

test("after the unlock the save rule decides: an update is offered, a login the vault has already isn't", async () => {
  server.items = [{ id: "i1", vault_id: "v-own", item_key: "own-1:1", data: JSON.stringify(saved("alex", "old")), revision: 1, deleted_at: null }];
  await submit("alex", "old");
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  await vault.lockAll();
  await submit("alex", "changed");
  await vault.unlock("pw");
  const offer = (await ask({ type: "saves:offer" })).data;
  expect(offer.selected).toBe("i1");
  // Only what was offered can be answered.
  expect(await ask({ type: "saves:answer", id: "nope", accept: "save", target: "i1" })).toMatchObject({ ok: false, code: "expired" });
  expect((await ask({ type: "saves:answer", id: offer.id, accept: "save", target: "i1" })).data).toStrictEqual({ done: "updated" });
  expect(vault.getEntry("i1")?.item.login?.password).toBe("changed");
});

test("'Ask to save' off and 'Never for this site' apply while locked; 'Never' from the popup is remembered", async () => {
  await fake.local.set({ settings: { askToSave: false } });
  await submit();
  expect(await saveWaiting("a1")).toBe(false);
  await fake.local.set({ settings: {}, neverSave: ["example.com"] });
  await submit();
  expect(await saveWaiting("a1")).toBe(false);
  await submit("alex", "pw", "https://shop.test/login");
  await vault.unlock("pw");
  const offer = (await ask({ type: "saves:offer" })).data;
  expect((await ask({ type: "saves:answer", id: offer.id, accept: "never" })).data).toStrictEqual({ done: "none" });
  expect(fake.local.data.get("neverSave")).toStrictEqual(["example.com", "shop.test"]);
});

test("at most 2 minutes; another lock keeps it, sign-out and an account switch drop it; never another account's", async () => {
  await submit();
  await vault.lockAll();
  expect(await saveWaiting("a1")).toBe(true);
  expect(await saveWaiting("a2")).toBe(false);
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(Date.now() + 2 * 60_000 + 1);
  expect(await saveWaiting("a1")).toBe(false);
  vi.useRealTimers();

  await submit();
  await vault.switchAccount("a2");
  await vault.switchAccount("a1");
  expect(await saveWaiting("a1")).toBe(false);
  await submit();
  await vault.logoutAll();
  expect(await saveWaiting("a1")).toBe(false);
  // Signed out: nothing is kept at all.
  await submit();
  expect(await saveWaiting("a1")).toBe(false);
});

test("a login whose tab went on to another site: no prompt there, the popup offers it for the site it was typed on", async () => {
  await vault.unlock("pw");
  expect((await submit()).data).toBe(true);
  const elsewhere = "https://service.test/welcome";
  fake.tabs.set(1, { ...TAB, url: elsewhere });
  await onTabUpdated(1, { status: "complete" }, { url: elsewhere });
  expect(fake.sentToTabs).toHaveLength(0);
  refreshBadge();
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(" "));
  // Another tab has nothing to offer.
  expect((await ask({ type: "saves:offer", tabId: 2 })).data).toBe(null);
  const offer = (await ask({ type: "saves:offer", tabId: 1 })).data;
  expect(offer).toMatchObject({ host: "www.example.com", username: "alex", selected: "new" });
  expect(offer.whileLocked).toBeUndefined();
  expect((await ask({ type: "saves:answer", id: offer.id, accept: "save", target: "new" })).data).toStrictEqual({ done: "saved" });
  expect(vault.allEntries()[0]?.item.login?.urls).toStrictEqual([{ url: "https://www.example.com", match: "default" }]);
  // The page the tab shows now learns nothing about it.
  expect(fake.sentToTabs.filter((s) => s.message.type === "toast")).toHaveLength(0);
});

test("a login submitted while the one before is still being saved stays, and is offered next", async () => {
  await vault.unlock("pw");
  await submit("alex", "first");
  const offer = (await ask({ type: "saves:offer", tabId: 1 })).data;
  let go = () => {};
  const slow = new Promise<void>((r) => (go = r));
  let sending = false;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (init?.method === "POST" && String(url).endsWith("/items")) {
      sending = true;
      await slow;
    }
    return server.fetch(url, init);
  });
  const saving = ask({ type: "saves:answer", id: offer.id, accept: "save", target: "new" });
  await vi.waitFor(() => expect(sending).toBe(true));
  await submit("sam", "second");
  fake.sentToTabs.length = 0;
  go();
  expect((await saving).data).toStrictEqual({ done: "saved" });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ username: "sam" });
  // Only the answered one's own prompt is closed.
  const next = (fake.session.data.get("save:1") as { nonce: string }).nonce;
  const closed = fake.sentToTabs.filter((s) => s.message.type === "save:close").map((s) => s.message.nonce);
  expect(closed).toHaveLength(1);
  expect(closed[0]).toBeTruthy();
  expect(closed[0]).not.toBe(next);
});

test("typed in a private window while locked: the dot and the offer only on private tabs, and the other way round", async () => {
  fake.tabs.set(1, { ...TAB, active: true, incognito: true });
  fake.tabs.set(2, { ...TAB, id: 2, windowId: 2, active: true });
  const from = (id: number, incognito: boolean) => ({ ...page(), tab: { id, url: TAB.url, incognito } }) as chrome.runtime.MessageSender;
  await ask({ type: "page:submitted", username: "hidden", password: "pw-1" }, from(1, true));
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(" "));
  expect(fake.action.badges.get(2)?.text).not.toBe(" ");
  expect(fake.action.title).not.toContain("login you just used");
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer", tabId: 2 })).data).toBe(null);
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ whileLocked: true, username: "hidden" });

  await vault.lockAll();
  await ask({ type: "page:submitted", username: "open", password: "pw-2" }, from(2, false));
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer", tabId: 2 })).data).toMatchObject({ username: "open" });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ username: "hidden" });
});

test("only the popup may ask for these offers", async () => {
  await vault.unlock("pw");
  for (const msg of [{ type: "saves:offer" }, { type: "saves:answer", id: "x", accept: "save" }]) expect(await ask(msg, page())).toMatchObject({ ok: false, code: "not_allowed" });
});

test("the dot of a pending save goes when the save runs out", async () => {
  await vault.unlock("pw");
  expect((await submit()).data).toBe(true);
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(" "));
  // Almost over: the timer is set from what is stored.
  await fake.session.set({ "save:1": { ...(fake.session.data.get("save:1") as object), expires: Date.now() + 600 } });
  refreshBadge();
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(""), { timeout: 3000 });
});
