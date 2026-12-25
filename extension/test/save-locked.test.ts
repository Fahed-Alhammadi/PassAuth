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
const { dropSaves, dropSavesLogged, forgetTab, onTabUpdated, rememberGenerated, saveWaiting, setSavesChangedHandler } = await import("../src/background/save-prompt");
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
  // Its content script was only asked whether the page wants a password again; nothing is shown there.
  expect(fake.sentToTabs.map((s) => s.message)).toStrictEqual([{ type: "save:asksAgain" }]);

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
  // Offered in the popup because the tab went on to another site.
  fake.tabs.set(1, { ...TAB, url: "https://service.test/welcome" });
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
  const next = (fake.session.data.get("save:1:example.com") as { nonce: string }).nonce;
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
  fake.tabs.set(1, { ...TAB, url: "https://service.test/welcome" });
  refreshBadge();
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(" "));
  // Almost over: the timer is set from what is stored.
  await fake.session.set({ "save:1:example.com": { ...(fake.session.data.get("save:1:example.com") as object), expires: Date.now() + 600 } });
  refreshBadge();
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe(""), { timeout: 3000 });
});

// ------------------------------------------------------------------ a sign-in that failed

test("a sign-in that failed (the tab still shows the site): neither the popup nor the dot offers the mistyped password", async () => {
  server.items = [{ id: "i1", vault_id: "v-own", item_key: "own-1:1", data: JSON.stringify(saved("alex", "right")), revision: 1, deleted_at: null }];
  await vault.unlock("pw");
  expect((await submit("alex", "mistyped")).data).toBe(true);
  // The server draws the same sign-in page again.
  await onTabUpdated(1, { status: "complete" }, { url: TAB.url });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
  expect(await saveWaiting("a1", { id: 1, url: TAB.url, open: true })).toBe(false);
  refreshBadge();
  // The number of matching logins stays on the icon.
  await vi.waitFor(() => expect(fake.action.badges.get(1)?.text).toBe("1"));
  // On another site it is offered, there and on the icon.
  fake.tabs.set(1, { ...TAB, url: "https://service.test/welcome" });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ host: "www.example.com", selected: "i1" });
  expect(await saveWaiting("a1", { id: 1, url: "https://service.test/welcome", open: true })).toBe(true);
});

test("the same for one typed while locked: not offered while its page asks for a password again", async () => {
  let again = true;
  fake.setTabResponder((s) => (s.message.type === "save:asksAgain" ? again : null));
  await submit("alex", "mistyped");
  // The page is asked nothing before the unlock.
  expect(await saveWaiting("a1")).toBe(true);
  expect(fake.sentToTabs).toHaveLength(0);
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
  expect(await saveWaiting("a1", { id: 1, url: TAB.url, open: true })).toBe(false);
  again = false;
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ whileLocked: true, username: "alex" });
  expect(await saveWaiting("a1", { id: 1, url: TAB.url, open: true })).toBe(true);
  // The right one typed after the unlock counts instead.
  await submit("alex", "right");
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
});

test("typed wrong, then filled by PassAuth: the mistyped password is offered nowhere, not even once the sign-in worked", async () => {
  server.items = [{ id: "i1", vault_id: "v-own", item_key: "own-1:1", data: JSON.stringify(saved("alex", "right")), revision: 1, deleted_at: null }];
  let asks = true;
  fake.setTabResponder((s) => (s.message.type === "save:asksAgain" ? asks : s.message.type === "fill" ? { filled: true } : null));
  // Once while locked, once more after the unlock with a user name in other letters.
  await submit("alex", "mistyped");
  await vault.unlock("pw");
  expect((await ask({ type: "fill", id: "i1", tabId: 1 })).ok).toBe(true);
  asks = false;
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
  asks = true;
  await submit("Alex", "mistyped");
  expect(fake.session.data.has("save:1:example.com")).toBe(true);
  expect((await ask({ type: "fill", id: "i1", tabId: 1 })).ok).toBe(true);
  asks = false;
  fake.sentToTabs.length = 0;
  await onTabUpdated(1, { status: "complete" }, { url: "https://www.example.com/home" });
  expect(fake.sentToTabs.filter((s) => s.message.type === "showSave")).toHaveLength(0);

  // A page that only wants a code: the password typed before it was right, so it stays on offer. So does another user's.
  await submit("alex", "changed");
  await ask({ type: "fill", id: "i1", tabId: 1 });
  expect(fake.session.data.has("save:1:example.com")).toBe(true);
  await submit("kim", "kims");
  asks = true;
  await ask({ type: "fill", id: "i1", tabId: 1 });
  expect(fake.session.data.has("save:1:example.com")).toBe(true);
  // And a generated password, which nobody has otherwise.
  await rememberGenerated(1, TAB.url, "alex", "generated-pw");
  await ask({ type: "fill", id: "i1", tabId: 1 });
  expect(fake.session.data.get("save:1:example.com")).toMatchObject({ password: "generated-pw" });
});

test("a page that doesn't answer (its own dialog is open) or still loads: not offered yet, and the popup doesn't wait for it", async () => {
  let answer: () => unknown = () => new Promise(() => {});
  fake.setTabResponder((s) => (s.message.type === "save:asksAgain" ? answer() : null));
  await submit("alex", "mistyped");
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
  answer = () => {
    throw new Error("Could not establish connection. Receiving end does not exist.");
  };
  fake.tabs.set(1, { ...TAB, status: "loading" });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toBe(null);
  // Loaded, and no content script there: nothing says that the sign-in failed.
  fake.tabs.set(1, { ...TAB, status: "complete" });
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ whileLocked: true, username: "alex" });
});

// ------------------------------------------------------------------ several sites in one tab

const SHOP = "https://shop.test/signup";
/** The tab goes to `url`, and a login is typed there. */
const typeOn = (url: string, username: string, password: string) => {
  fake.tabs.set(1, { ...TAB, url });
  return submit(username, password, url);
};

test("a login that is saved already, typed on another site in the same tab, leaves the waiting one alone (ext-1)", async () => {
  server.items = [{ id: "i1", vault_id: "v-own", item_key: "own-1:1", data: JSON.stringify(saved("alex", "mail-pw")), revision: 1, deleted_at: null }];
  await vault.unlock("pw");
  expect((await typeOn(SHOP, "alex", "new-shop")).data).toBe(true);
  expect((await typeOn(TAB.url, "alex", "mail-pw")).data).toBe(false);
  expect((await ask({ type: "saves:offer", tabId: 1 })).data).toMatchObject({ host: "shop.test", username: "alex" });
});

test("a new login on another site doesn't push out a generated password: the popup offers one after the other (ext-1)", async () => {
  await vault.unlock("pw");
  await rememberGenerated(1, SHOP, "alex", "generated-pw");
  expect((await typeOn(TAB.url, "sam", "typed")).data).toBe(true);
  fake.tabs.set(1, { ...TAB, url: "https://service.test/welcome" });
  const first = (await ask({ type: "saves:offer", tabId: 1 })).data;
  expect(first).toMatchObject({ host: "www.example.com", username: "sam" });
  await ask({ type: "saves:answer", id: first.id, accept: "dismiss" });
  const second = (await ask({ type: "saves:offer", tabId: 1 })).data;
  expect(second).toMatchObject({ host: "shop.test", username: "alex", generated: true });
  expect((await ask({ type: "saves:answer", id: second.id, accept: "save", target: "new" })).data).toStrictEqual({ done: "saved" });
  expect(vault.allEntries().map((e) => e.item.login?.password)).toStrictEqual(["generated-pw"]);
  // The tab goes back to a site with a login still waiting: its own page shows that one.
  await typeOn(SHOP, "kim", "shop-2");
  await typeOn(TAB.url, "sam", "typed");
  fake.sentToTabs.length = 0;
  fake.setTabResponder(() => null);
  await onTabUpdated(1, { status: "complete" }, { url: "https://shop.test/home" });
  expect(fake.sentToTabs.filter((s) => s.message.type === "showSave").map((s) => s.message.nonce)).toStrictEqual([(fake.session.data.get("save:1:shop.test") as { nonce: string }).nonce]);
});

test("at most five sites wait per tab, the oldest goes first; all go with the tab", async () => {
  await vault.unlock("pw");
  await rememberGenerated(1, SHOP, "alex", "generated-pw");
  vi.useFakeTimers({ toFake: ["Date"] });
  for (let n = 1; n <= 6; n++) {
    vi.setSystemTime(Date.now() + 1000);
    await typeOn(`https://site${n}.test/login`, "alex", `pw-${n}`);
  }
  vi.useRealTimers();
  const kept = () => [...fake.session.data.keys()].filter((k) => k.startsWith("save:")).sort();
  expect(kept()).toStrictEqual(["save:1:shop.test", "save:1:site3.test", "save:1:site4.test", "save:1:site5.test", "save:1:site6.test"]);
  await fake.session.set({ "save:12:site1.test": { ...(fake.session.data.get("save:1:shop.test") as object) } });
  await forgetTab(1);
  expect(kept()).toStrictEqual(["save:12:site1.test"]);
});

// ------------------------------------------------------------------ "Never for this site"

test("'Never for this site' in the popup ends every question about it, also in other tabs; generated passwords stay (ext-3)", async () => {
  await submit("alex@x", "pw", SHOP);
  await submit("alex", "pw", SHOP);
  await submit("sam", "pw");
  await vault.unlock("pw");
  // Another tab has one for the same site waiting too, and a third one a generated password.
  const other = (id: number) => ({ ...page(SHOP), tab: { id, url: SHOP } }) as chrome.runtime.MessageSender;
  await ask({ type: "page:submitted", username: "kim", password: "pw" }, other(2));
  await rememberGenerated(3, SHOP, "alex", "generated-pw");
  const offer = (await ask({ type: "saves:offer" })).data;
  expect(offer).toMatchObject({ host: "www.example.com" });
  await ask({ type: "saves:answer", id: offer.id, accept: "dismiss" });
  const shop = (await ask({ type: "saves:offer" })).data;
  expect(shop).toMatchObject({ host: "shop.test", username: "alex" });
  const nonce = (fake.session.data.get("save:2:shop.test") as { nonce: string }).nonce;
  fake.sentToTabs.length = 0;
  await ask({ type: "saves:answer", id: shop.id, accept: "never" });
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  expect(await saveWaiting("a1")).toBe(false);
  expect([...fake.session.data.keys()].filter((k) => k.startsWith("save:"))).toStrictEqual(["save:3:shop.test"]);
  expect(fake.sentToTabs.map((s) => [s.tabId, s.message.type, s.message.nonce])).toStrictEqual([[2, "save:close", nonce]]);
});

test("'Never' in the page's own prompt clears what was typed there while locked; a site on the list is skipped (ext-3)", async () => {
  await submit("alex@x", "pw", SHOP);
  await vault.unlock("pw");
  await typeOn(SHOP, "alex", "pw");
  const nonce = (fake.session.data.get("save:1:shop.test") as { nonce: string }).nonce;
  const frame = { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/save-prompt.html`, frameId: 5, documentId: "p", tab: { id: 1, url: SHOP } } as chrome.runtime.MessageSender;
  expect((await ask({ type: "save:answer", nonce, accept: "never" }, frame)).ok).toBe(true);
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  expect(await saveWaiting("a1")).toBe(false);

  // Put on the list in some other way meanwhile: neither the popup nor the dot asks about it.
  await fake.local.set({ neverSave: [] });
  await vault.lockAll();
  await submit("alex", "pw", SHOP);
  await vault.unlock("pw");
  await fake.local.set({ neverSave: ["shop.test"] });
  expect(await saveWaiting("a1")).toBe(false);
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
});

test("the web vault of the account's own server: the master password typed there is never kept, open or locked", async () => {
  const own = "https://vault.test/";
  fake.tabs.set(TAB.id, { ...TAB, url: own });
  expect((await submit("alex@example.com", "master-pw", own)).data).toBe(false);
  await vault.unlock("pw");
  expect((await ask({ type: "saves:offer" })).data).toBe(null);
  expect((await submit("alex@example.com", "master-pw", own)).data).toBe(false);
  expect((await submit("alex@example.com", "master-pw", "https://vault.test/register")).data).toBe(false);
  expect(everything()).not.toContain("master-pw");
  // Its administration page has a login of its own, and so has another port of the same computer.
  expect((await submit("admin", "admin-pw", "https://vault.test/admin")).data).toBe(true);
  expect((await submit("alex", "nas-pw", "https://vault.test:5001/")).data).toBe(true);
});
