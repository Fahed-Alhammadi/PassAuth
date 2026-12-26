// Saving again after a save that seemed to fail, wherever a save comes from (ARCHITECTURE "Lost answers"): the popup's
// forms, the save prompt and passkeys. An own try is saved over without a question and loses no password; another
// device's change is always asked about; nothing is there twice. The table of every pair is lost-answers.test.ts.

import { emptyItem, type Item } from "@web/lib/types";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { b64uEncode } from "../src/background/passkeys";
import type { CreateRequest } from "../src/shared/passkey-types";
import { EXTENSION_ID, type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());
const w = vi.hoisted(() => ({ opened: [] as string[] }));
vi.mock("../src/shared/windows", () => ({
  openUnderToolbar: async (url: string) => {
    w.opened.push(url);
    return { id: 77 };
  },
}));

const vault = await import("../src/background/vault");
const { dispatch } = await import("../src/background/router");
const { forgetServerFeatures, setReachHandler } = await import("../src/background/api");
const { dropSaves } = await import("../src/background/save-prompt");
const { handlePasskey, decide } = await import("../src/background/passkey-handler");
const { covered } = await import("../src/background/own-tries");
const { contentStamp } = await import("../src/background/item-stamp");

let fake: FakeChrome;
let server: FakeServer;
const popup = () => ({ id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }) as chrome.runtime.MessageSender;
const ask = async (msg: Record<string, unknown>) => (await dispatch(msg, popup())) as { ok: boolean; code?: string; message?: string; data: any };
const login = (password: string, over: Partial<Item> = {}): Item => ({ ...emptyItem("login"), name: "Bank", login: { username: "alex", password, urls: [], totp: null, passkeys: [] }, ...over });
const stored = (id: string): Item => JSON.parse(server.items.find((i) => i.id === id)!.data);
const history = (i: Item) => i.password_history.map((h) => h.password);

/** The next write arrives, but the server answers with an error, and the look at the vault after it fails too. */
function failBlind() {
  let failing = false;
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const write = (init.method ?? "GET") !== "GET";
    const reply = await server.fetch(input, init);
    if (write) failing = true;
    return failing && (write || String(input).includes("/sync")) ? new Response(JSON.stringify({ error: "internal", message: "no" }), { status: 500 }) : reply;
  });
}
const up = () => vi.stubGlobal("fetch", server.fetch);
const down = () => vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));

beforeEach(async () => {
  vi.unstubAllGlobals();
  await vault.lockAll().catch(() => {});
  await dropSaves();
  fake = installChrome();
  server = fakeServer();
  server.features.push("delta_sync");
  up();
  forgetServerFeatures();
  setReachHandler(() => {});
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
});
afterEach(() => vi.unstubAllGlobals());

test("a new item's form saved again: over its own try, with that password in the history; a stopped worker forgets nothing", async () => {
  const id = crypto.randomUUID();
  failBlind();
  expect((await ask({ type: "createItem", item: login("first"), id })).ok).toBe(false);
  expect(server.items).toHaveLength(1);
  // The worker stops in between: what it sent is in the session, next to the keys.
  expect(JSON.stringify(fake.session.data.get("tries:a1"))).toContain(id);
  vi.resetModules();
  const fresh = await import("../src/background/vault");
  up();
  expect(await fresh.ensureUnlocked()).toBe(true);
  await fresh.createItem(login("second"), undefined, id);
  expect(server.items).toHaveLength(1);
  expect(stored(id).login?.password).toBe("second");
  expect(history(stored(id))).toStrictEqual(["first"]);
  expect(fake.session.data.has("tries:a1"), "saved: forgotten").toBe(false);
  await fresh.lockAll();
});

test("a new item's form, and another device changed the item since: asked; 'mine' goes over it with both passwords kept", async () => {
  const id = crypto.randomUUID();
  failBlind();
  await ask({ type: "createItem", item: login("first"), id });
  up();
  server.editElsewhere(id, { rev: 2, notes: "from the phone", login: { ...login("phone").login }, password_history: [{ password: "first", changed_at: 5 }] });
  expect(await ask({ type: "createItem", item: login("second"), id })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(stored(id).login?.password).toBe("phone");
  const theirs = (await ask({ type: "item", id })).data;
  expect(theirs.item.notes).toBe("from the phone");
  expect((await ask({ type: "updateItem", id, item: login("second"), base: theirs.stamp })).ok).toBe(true);
  expect(stored(id)).toMatchObject({ notes: "", login: { password: "second" }, created_at: theirs.item.created_at });
  expect(history(stored(id))).toStrictEqual(["phone", "first"]);
  expect(server.items).toHaveLength(1);
});

test("a new item's form, and the item is in the trash by now: said so, so the form can offer a new item", async () => {
  const id = crypto.randomUUID();
  failBlind();
  await ask({ type: "createItem", item: login("first"), id });
  up();
  server.trashElsewhere(id);
  expect(await ask({ type: "createItem", item: login("second"), id })).toMatchObject({ ok: false, code: "item_gone" });
  expect(await ask({ type: "updateItem", id, item: login("second"), base: "x" })).toMatchObject({ ok: false, code: "item_gone" });
});

test("an edit whose answer was an error although it arrived is looked up, and counts as saved", async () => {
  const id = await vault.createItem(login("old"));
  const { item, stamp } = (await ask({ type: "item", id })).data;
  let fail = true;
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const reply = await server.fetch(input, init);
    if (init.method !== "PUT" || !fail) return reply;
    fail = false;
    return new Response("<html>", { status: 524 });
  });
  expect((await ask({ type: "updateItem", id, item: { ...item, notes: "typed" }, base: stamp })).ok).toBe(true);
  expect(server.requests.filter((r) => r.method === "PUT")).toHaveLength(1);
  expect(vault.getEntry(id)?.item.notes).toBe("typed");
});

test("the form saved again over its own try; a star set on what the page still showed takes nothing of it back", async () => {
  const id = await vault.createItem(login("old"));
  const { item, stamp } = (await ask({ type: "item", id })).data;
  const next = (password: string) => ({ ...item, login: { ...item.login, password } });
  failBlind();
  expect((await ask({ type: "updateItem", id, item: next("first"), base: stamp })).ok).toBe(false);
  up();
  // The page still shows the item as it was; only the star changes, on the item as it really is.
  expect((await ask({ type: "favorite", id, favorite: true })).ok).toBe(true);
  expect(stored(id)).toMatchObject({ favorite: true, login: { password: "first" } });
  // The form's own save changed since (the star): asked, and nothing is lost either way.
  expect(await ask({ type: "updateItem", id, item: next("second"), base: stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  failBlind();
  const again = (await ask({ type: "item", id })).data;
  await ask({ type: "updateItem", id, item: { ...again.item, login: { ...again.item.login, password: "third" } }, base: again.stamp });
  up();
  await vault.sync();
  expect((await ask({ type: "updateItem", id, item: { ...again.item, login: { ...again.item.login, password: "fourth" } }, base: again.stamp })).ok).toBe(true);
  expect(history(stored(id)).sort()).toStrictEqual(["first", "old", "third"]);
});

test("a password that a save prompt stored while the form was open is never replaced unseen, waiting here or sent", async () => {
  const id = await vault.createItem(login("old"));
  const open = (await ask({ type: "item", id })).data;
  const prompt = (password: string) => {
    const e = vault.getEntry(id)!;
    return vault.updateItem(e, { ...e.item, login: { ...e.item.login!, password } });
  };
  down();
  await prompt("from the prompt");
  const typed = { ...open.item, notes: "typed" };
  expect(await ask({ type: "updateItem", id, item: typed, base: open.stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  up();
  await vault.sync();
  await vault.sendOfflineChanges();
  expect(await ask({ type: "updateItem", id, item: typed, base: open.stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(stored(id).login?.password).toBe("from the prompt");
  // An entry read before the change joined isn't good for a save either.
  down();
  const stale = vault.getEntry(id)!;
  await prompt("again");
  await expect(vault.updateItem(stale, { ...stale.item, notes: "stale" })).rejects.toMatchObject({ code: "revision_conflict" });
  await expect(vault.trashItem(stale)).rejects.toMatchObject({ code: "revision_conflict" });
});

test("Move to trash: only what the page showed; a file that came since counts too", async () => {
  const id = await vault.createItem(login("old"));
  const page = (await ask({ type: "item", id })).data;
  server.editElsewhere(id, { rev: 2, attachments: [{ id: "11111111-1111-4111-8111-111111111111", name: "a.pdf", size: 1, key: "k" }] });
  // Not known here yet: the server refuses the revision.
  expect(await ask({ type: "trashItem", id, shown: page.shown })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(server.requests.filter((r) => r.method === "DELETE").map((r) => Number(r.query.revision))).toHaveLength(1);
  // Known by now: refused before anything is sent.
  expect(await ask({ type: "trashItem", id, shown: page.shown })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(server.items[0]?.deleted_at).toBeNull();
  const now = (await ask({ type: "item", id })).data;
  expect((await ask({ type: "trashItem", id, shown: now.shown })).ok).toBe(true);
  expect(server.items[0]?.deleted_at).toBeTruthy();
});

test("a decision is about what the sheet showed: changed again meanwhile, nothing is done", async () => {
  const id = await vault.createItem(login("old"));
  const e = vault.getEntry(id)!;
  down();
  await vault.updateItem(e, { ...e.item, notes: "mine" });
  server.editElsewhere(id, { rev: 2, notes: "theirs" });
  up();
  await vault.sync();
  await vault.sendOfflineChanges();
  const sheet = (await ask({ type: "offline:conflict", itemId: id })).data;
  server.editElsewhere(id, { rev: 3, notes: "theirs again" });
  await vault.sync();
  expect(await ask({ type: "offline:resolve", itemId: id, choice: "mine", seen: sheet.seen })).toMatchObject({ ok: false, code: "revision_conflict" });
  const now = (await ask({ type: "offline:conflict", itemId: id })).data;
  expect(now.fields.find((f: { label: string }) => f.label === "Notes")).toMatchObject({ theirs: "theirs again" });
  expect((await ask({ type: "offline:resolve", itemId: id, choice: "mine", seen: now.seen })).ok).toBe(true);
  await vault.sync();
  await vault.sendOfflineChanges();
  expect(stored(id).notes).toBe("mine");
});

test("the save prompt: saved again over its own try; changed elsewhere since, it asks where to save, and 'New login' is another one", async () => {
  const page = {
    id: EXTENSION_ID,
    url: "https://www.example.com/login",
    origin: "https://www.example.com",
    frameId: 0,
    documentId: "d",
    tab: { id: 1, url: "https://www.example.com/login" },
  } as chrome.runtime.MessageSender;
  fake.tabs.set(1, { id: 1, url: "https://elsewhere.test/", windowId: 1, active: true });
  const offer = async (password: string) => {
    await dispatch({ type: "page:submitted", username: "alex", password }, page);
    return (await ask({ type: "saves:offer", tabId: 1 })).data;
  };
  const first = await offer("typed");
  failBlind();
  expect((await ask({ type: "saves:answer", id: first.id, accept: "save", target: "new" })).data).toMatchObject({ retry: true });
  up();
  expect((await ask({ type: "saves:answer", id: first.id, accept: "save", target: "new" })).data).toStrictEqual({ done: "saved" });
  expect(server.items).toHaveLength(1);

  // Another login of the site; the phone changes it before Save is pressed again.
  server.deleteElsewhere(server.items[0]!.id);
  await vault.sync();
  const second = await offer("typed 2");
  failBlind();
  await ask({ type: "saves:answer", id: second.id, accept: "save", target: "new" });
  up();
  server.editElsewhere(server.items[0]!.id, { rev: 2, login: { ...stored(server.items[0]!.id).login, password: "phone" } });
  const asked = (await ask({ type: "saves:answer", id: second.id, accept: "save", target: "new" })).data;
  expect(asked.notice).toContain("changed meanwhile");
  expect(asked.again.selected).toBe(server.items[0]!.id);
  expect(stored(server.items[0]!.id).login?.password).toBe("phone");
  // The popup answers under the id it was given, and the update keeps the phone's password in the history.
  expect((await ask({ type: "saves:answer", id: asked.again.id, accept: "save", target: asked.again.selected })).data).toStrictEqual({ done: "updated" });
  expect(server.items).toHaveLength(1);
  expect(stored(server.items[0]!.id).login?.password).toBe("typed 2");
  expect(history(stored(server.items[0]!.id))).toContain("phone");
});

test("a passkey asked for again after a save that failed: the same passkey, in the same login, once", async () => {
  const options = {
    rp: { id: "example.com", name: "Example" },
    user: { id: b64uEncode(new TextEncoder().encode("user-1")), name: "alex", displayName: "Alex" },
    challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { userVerification: "discouraged" },
  };
  let tab = 10;
  const create = async (target = "new") => {
    const before = w.opened.length;
    const reply = handlePasskey({
      type: "passkey:create",
      options: options as unknown as CreateRequest,
      origin: "https://example.com",
      topLevel: true,
      tabId: ++tab,
      frameId: 0,
      bridgeId: "b",
      activated: true,
    });
    await vi.waitFor(() => expect(w.opened.length).toBe(before + 1));
    await decide(/#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]!, true, target);
    return (await reply) as { result?: { id: string; response: { publicKey: string } }; error?: unknown };
  };
  failBlind();
  expect((await create()).error).toBeTruthy();
  expect(server.items).toHaveLength(1);
  up();
  const again = await create();
  expect(server.items, "no second login").toHaveLength(1);
  const passkeys = stored(server.items[0]!.id).login!.passkeys;
  expect(passkeys.map((p) => p.credential_id)).toStrictEqual([again.result?.id]);
  // The website got the public key that belongs to the stored private key.
  const key = await crypto.subtle.importKey(
    "pkcs8",
    Uint8Array.from(atob(passkeys[0]!.private_key.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign"],
  );
  const pub = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(atob(again.result!.response.publicKey.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const data = new Uint8Array([1, 2, 3]);
  const sign = { name: "ECDSA", hash: "SHA-256" };
  expect(await crypto.subtle.verify(sign, pub, await crypto.subtle.sign(sign, key, data), data)).toBe(true);
  // Saved: the next one is a new passkey. Added to a login that another device changes at that moment, nothing is lost.
  const id = server.items[0]!.id;
  server.editElsewhere(id, { rev: 9, notes: "from the phone" });
  const other = await create(id);
  expect(other.result?.id).not.toBe(again.result?.id);
  expect(stored(id)).toMatchObject({ notes: "from the phone" });
  expect(stored(id).login!.passkeys).toHaveLength(2);
});

test("covered: only tries made from the same item, or from such a try, and nothing they changed taken back unknowingly", async () => {
  const s = login("s");
  const a = login("a");
  const b = { ...a, notes: "b" };
  const tries = [
    { hash: "a", from: s, to: a },
    { hash: "b", from: a, to: b },
    { hash: "x", from: login("x"), to: login("y") },
    { hash: "n", from: null, to: a },
  ];
  const over = async (next: Item | null, from = s) => [...(await covered(tries, await contentStamp(from), next))];
  expect(await over({ ...s, login: { ...s.login!, password: "c" }, notes: "c" })).toStrictEqual(["a", "b", "n"]);
  // To the trash: everything made from it.
  expect(await over(null)).toStrictEqual(["a", "b", "n"]);
  // A star on the item as it was: the old password would come back.
  expect(await over({ ...s, favorite: true })).toStrictEqual(["n"]);
  // The new password again, but without the note.
  expect(await over({ ...s, login: { ...s.login!, password: "c" } })).toStrictEqual(["a", "n"]);
  expect(await over(null, login("other"))).toStrictEqual(["n"]);
});
