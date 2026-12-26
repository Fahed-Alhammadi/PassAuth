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

// ------------------------------------------------------------------ several of them at once (found by random-changes.test.ts)

const turn = () => new Promise((r) => setTimeout(r, 0));
const writes = (method: string) => server.requests.filter((r) => r.method === method);
/** Everything that waits, straight from the storage. */
const list = (): any[] => {
  const sealed = (fake.local.data.get("offlineChanges:a1") as { sealed: string } | undefined)?.sealed;
  return sealed ? JSON.parse(sealed.slice(sealed.indexOf(":", "offline:".length) + 1)).changes : [];
};
const send = async () => {
  await vault.sync();
  await vault.sendOfflineChanges();
};
const PAGE = { id: EXTENSION_ID, url: "https://www.example.com/login", origin: "https://www.example.com", frameId: 0, documentId: "d", tab: { id: 1, url: "https://www.example.com/login" } };
/** A login typed on the page, as the popup offers it. */
async function typedOnPage(password: string) {
  fake.tabs.set(1, { id: 1, url: "https://elsewhere.test/", windowId: 1, active: true });
  await dispatch({ type: "page:submitted", username: "alex", password }, PAGE as chrome.runtime.MessageSender);
  return (await ask({ type: "saves:offer", tabId: 1 })).data;
}
const onPage = (password: string) => login(password, { login: { ...login(password).login!, urls: [{ url: "https://www.example.com", match: "default" }] } });

test("a save prompt whose login got another password meanwhile, brought in by a sync: asked again, not gone over", async () => {
  const id = await vault.createItem(onPage("old"));
  const offer = await typedOnPage("typed");
  expect(offer.selected).toBe(id);
  server.editElsewhere(id, { rev: 2, login: { ...stored(id).login, password: "phone" } });
  await vault.sync();
  const asked = (await ask({ type: "saves:answer", id: offer.id, accept: "save", target: id })).data;
  expect(asked.notice).toContain("changed meanwhile");
  expect(stored(id).login?.password).toBe("phone");
  expect((await ask({ type: "saves:answer", id: asked.again.id, accept: "save", target: id })).data).toStrictEqual({ done: "updated" });
  expect(stored(id).login?.password).toBe("typed");
  expect(history(stored(id))).toStrictEqual(["phone"]);
  // Another change of that login (its notes) is no reason to ask: it stays.
  const next = await typedOnPage("typed 2");
  server.editElsewhere(id, { rev: 9, notes: "from the phone" });
  await vault.sync();
  expect((await ask({ type: "saves:answer", id: next.id, accept: "save", target: id })).data).toStrictEqual({ done: "updated" });
  expect(stored(id)).toMatchObject({ notes: "from the phone", login: { password: "typed 2" } });
});

test("a new item that arrived, was changed from a save prompt, and its form is saved again offline: asked, never a second item", async () => {
  const id = crypto.randomUUID();
  failBlind();
  expect((await ask({ type: "createItem", item: onPage("form"), id })).ok).toBe(false);
  up();
  await vault.sync();
  // That save works, so nothing before it is remembered.
  const offer = await typedOnPage("prompt");
  expect((await ask({ type: "saves:answer", id: offer.id, accept: "save", target: id })).data).toStrictEqual({ done: "updated" });
  // Known to be offline: nothing goes out that would be remembered.
  down();
  vault.noteReach("a1", false);
  expect((await ask({ type: "createItem", item: onPage("form again"), id })).ok).toBe(true);
  up();
  vault.noteReach("a1", true);
  await send();
  expect(server.items).toHaveLength(1);
  expect(stored(id).login?.password).toBe("prompt");
  const sheet = (await ask({ type: "offline:conflict", itemId: id })).data;
  expect(sheet.kind).toBe("edit");
  expect((await ask({ type: "offline:resolve", itemId: id, choice: "mine", seen: sheet.seen })).ok).toBe(true);
  await send();
  expect(server.items).toHaveLength(1);
  expect(stored(id).login?.password).toBe("form again");
  expect(history(stored(id)).sort()).toStrictEqual(["form", "prompt"]);
});

test("Move to trash: a file another device added is never trashed unseen, whenever the sync brings it", async () => {
  const id = await vault.createItem(login("old"));
  const attachments = (name: string) => [{ id: crypto.randomUUID(), name, size: 1, key: "k" }];
  const shown = vault.getEntry(id)!;
  server.editElsewhere(id, { rev: 2, attachments: attachments("a.pdf") });
  await vault.sync();
  await expect(vault.trashItem(shown)).rejects.toMatchObject({ code: "revision_conflict" });
  // No answer to the request, and a sync before it waits: the file came with it.
  const page = vault.getEntry(id)!;
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    if (init.method !== "DELETE") return server.fetch(input, init);
    server.editElsewhere(id, { rev: 3, attachments: attachments("b.pdf") });
    await vault.sync();
    throw new TypeError("Failed to fetch");
  });
  await vault.trashItem(page);
  up();
  await send();
  expect(server.items[0]?.deleted_at).toBeNull();
  expect(list()).toMatchObject([{ kind: "trash", state: "conflict" }]);
});

test("a change taken back while another window moves the item to the trash: a newer version under it is asked about", async () => {
  const id = await vault.createItem(login("old"));
  down();
  const e = vault.getEntry(id)!;
  await vault.updateItem(e, { ...e.item, notes: "mine" });
  server.editElsewhere(id, { rev: 2, notes: "from the phone" });
  up();
  await send();
  expect(list()).toMatchObject([{ kind: "edit", state: "conflict" }]);
  // The page shows "mine"; nobody here has seen the phone's version yet.
  const page = (await ask({ type: "item", id })).data;
  expect(page.item.notes).toBe("mine");
  for (let n = 0; n < 12; n++) {
    const trashed = ask({ type: "trashItem", id, shown: page.shown });
    for (let k = 0; k < n; k++) await turn();
    await ask({ type: "offline:discard", itemId: id });
    await trashed;
    await send();
    expect(server.items[0]?.deleted_at, `after ${n} turns`).toBeNull();
    for (const c of list()) await ask({ type: "offline:discard", itemId: c.item_id, trash: c.kind === "trash" });
    await send();
    for (const c of list()) await ask({ type: "offline:discard", itemId: c.item_id });
    // The same again, for the next moment.
    down();
    const now = vault.getEntry(id)!;
    await vault.updateItem(now, { ...now.item, notes: "mine" });
    server.editElsewhere(id, { rev: 3 + n, notes: `from the phone ${n}` });
    up();
    await send();
    page.shown = (await ask({ type: "item", id })).data.shown;
  }
});

test("a trash or an edit taken back while it is about to be sent doesn't go out any more (at every moment)", async () => {
  const id = await vault.createItem(login("old"));
  let kept = 0;
  let goesOut = false;
  fake.local.onChanged.addListener((changes: Record<string, { newValue?: unknown }>) => {
    if (/"sent":\{|"trash_sent":true/.test(JSON.stringify(changes["offlineChanges:a1"]?.newValue ?? "").replace(/\\/g, ""))) goesOut = true;
  });
  for (const kind of ["trash", "edit"] as const)
    for (let n = 0; n < 30; n++) {
      if (server.items[0]!.deleted_at) server.restoreElsewhere(id);
      await vault.sync();
      vault.noteReach("a1", false);
      const e = vault.getEntry(id)!;
      if (kind === "trash") await vault.trashItem(e);
      else await vault.updateItem(e, { ...e.item, notes: `typed ${n}` });
      const method = kind === "trash" ? "DELETE" : "PUT";
      const before = writes(method).length;
      goesOut = false;
      vault.noteReach("a1", true);
      const sent = send();
      for (let k = 0; k < n; k++) await turn();
      // What goes out is stored first: a change without that note hasn't gone out.
      const { ok } = await ask({ type: "offline:discard", itemId: id, trash: kind === "trash" });
      const after = list()[0];
      const noted = goesOut;
      await sent;
      await send();
      if (ok && !noted && !after) {
        kept++;
        expect(writes(method).length, `${kind}, taken back after ${n} turns`).toBe(before);
      }
    }
  expect(kept).toBeGreaterThan(5);
}, 60_000);

test("a passkey saved over an own try that added another one: both stay", async () => {
  const s = login("s");
  const withKeys = (...ids: string[]): Item => ({ ...s, login: { ...s.login!, passkeys: ids.map((credential_id) => ({ credential_id })) as never } });
  const over = async (next: Item) => [...(await covered([{ hash: "a", from: s, to: withKeys("one") }], await contentStamp(s), next))];
  expect(await over(withKeys("two"))).toStrictEqual([]);
  expect(await over(withKeys("one", "two"))).toStrictEqual(["a"]);
});

test("a trash taken back that may have arrived goes over no own save that seemed to fail: asked", async () => {
  const id = await vault.createItem(login("old"));
  const e = vault.getEntry(id)!;
  failBlind();
  await expect(vault.updateItem(e, { ...e.item, favorite: true })).rejects.toBeTruthy();
  down();
  await vault.trashItem(vault.getEntry(id)!);
  // Known to be offline: that one never went out. One whose answer got lost may have.
  await ask({ type: "offline:discard", itemId: id, trash: true });
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    if (init.method === "DELETE") throw new TypeError("Failed to fetch");
    return server.fetch(input, init);
  });
  const page = vault.getEntry(id)!;
  expect(page.item.favorite).toBe(false);
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
  await vault.trashItem(page);
  expect((await ask({ type: "offline:discard", itemId: id, trash: true })).ok).toBe(true);
  up();
  await send();
  expect(stored(id).favorite).toBe(true);
});

test("the vault gets a new key while a save is prepared: saved with the new one, no raw error", async () => {
  const id = await vault.createItem(login("old"));
  for (let n = 0; n < 25; n++) {
    server.rotate("v-own");
    for (const i of server.items) i.data += " ";
    const synced = vault.sync();
    for (let k = 0; k < n; k++) await turn();
    const e = vault.getEntry(id)!;
    await vault.updateItem(e, { ...e.item, notes: `n${n}` });
    await synced;
    expect(stored(id).notes).toBe(`n${n}`);
  }
});

const createOptions = (user: string) => ({
  rp: { id: "example.com", name: "Example" },
  user: { id: b64uEncode(new TextEncoder().encode(user)), name: user, displayName: user },
  challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))),
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  authenticatorSelection: { userVerification: "discouraged" },
});
let nextTab = 500;
async function createIn(handler: Pick<typeof import("../src/background/passkey-handler"), "handlePasskey" | "decide">, user: string, target = "new") {
  const before = w.opened.length;
  const reply = handler.handlePasskey({
    type: "passkey:create",
    options: createOptions(user) as unknown as CreateRequest,
    origin: "https://example.com",
    topLevel: true,
    tabId: ++nextTab,
    frameId: 0,
    bridgeId: "b",
    activated: true,
  });
  await vi.waitFor(() => expect(w.opened.length).toBe(before + 1));
  await handler.decide(/#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]!, true, target);
  return reply as Promise<{ result?: { id: string }; error?: unknown }>;
}

test("passkeys of two accounts whose saves failed: each one asked for again is still the same", async () => {
  failBlind();
  for (const user of ["one", "two"]) expect((await createIn({ handlePasskey, decide }, user)).error).toBeTruthy();
  expect(server.items).toHaveLength(2);
  up();
  for (const user of ["one", "two"]) expect((await createIn({ handlePasskey, decide }, user)).result).toBeTruthy();
  expect(server.items).toHaveLength(2);
  expect(fake.session.data.has("passkeyTry:a1")).toBe(false);
});

test("the worker stops while a passkey is being saved: asked for again, it is the same one, once", async () => {
  // The save arrives; the worker never hears of it.
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const reply = await server.fetch(input, init);
    return init.method === "POST" ? new Promise<Response>(() => {}) : reply;
  });
  void createIn({ handlePasskey, decide }, "one");
  await vi.waitFor(() => expect(server.items).toHaveLength(1));
  vi.resetModules();
  up();
  const fresh = await import("../src/background/passkey-handler");
  const again = await askAgainIn(fresh);
  expect(server.items).toHaveLength(1);
  expect(stored(server.items[0]!.id).login!.passkeys.map((p) => p.credential_id)).toStrictEqual([again.result?.id]);
});
async function askAgainIn(fresh: typeof import("../src/background/passkey-handler")) {
  const v = await import("../src/background/vault");
  expect(await v.ensureUnlocked()).toBe(true);
  const reply = await createIn(fresh, "one");
  await v.lockAll();
  return reply;
}

// ------------------------------------------------------------------ changes stored by the released version 0.20.4

/** As 0.20.4 stored a change: no `earlier`, no `trash_sent`, and a trash without the item. */
const old = (over: Record<string, unknown>) => ({
  id: crypto.randomUUID(),
  kind: "edit",
  vault_id: "v-own",
  item_id: "",
  base_revision: null,
  item: null,
  sent: null,
  created_at: 1,
  state: "waiting",
  reason: null,
  ...over,
});
/** The browser starts with the new version and this list. */
async function updatedWith(...changes: Record<string, unknown>[]) {
  await vault.lockAll();
  await fake.local.set({ "offlineChanges:a1": { sealed: `offline:u-1:${JSON.stringify({ version: 1, changes })}`, count: changes.length } });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  await send();
  await send();
}
const body = (item: Item) => ({ key: "own-1:sent", data: JSON.stringify({ ...item, rev: 1 }), key_epoch: 1 });

test("0.20.4: a new item that never went out, that arrived, that arrived and changed, and one the list knows nothing about", async () => {
  const [never, arrived, changed, unknown] = ["never", "arrived", "changed", "unknown"].map((n) => ({ item_id: crypto.randomUUID(), kind: "create", item: login(n, { name: n }) })) as any[];
  server.addElsewhere(arrived.item_id, "v-own", body(arrived.item).data);
  server.addElsewhere(changed.item_id, "v-own", JSON.stringify({ ...changed.item, rev: 2, notes: "from the phone" }));
  // 0.20.4 told the user that this save had failed, and forgot it.
  server.addElsewhere(unknown.item_id, "v-own", body(login("first try", { name: "unknown" })).data);
  await updatedWith(old(never), old({ ...arrived, sent: body(arrived.item) }), old({ ...changed, sent: body(changed.item) }), old(unknown));
  expect(server.items).toHaveLength(4);
  expect(stored(never.item_id).login?.password).toBe("never");
  expect(list().map((c) => [c.item.name, c.state])).toStrictEqual([
    ["changed", "conflict"],
    ["unknown", "conflict"],
  ]);
  expect(stored(changed.item_id).notes).toBe("from the phone");
  expect(stored(unknown.item_id).login?.password).toBe("first try");
});

test("0.20.4: edits and trashes, waiting, arrived, in conflict; every question it left open can be answered", async () => {
  const add = (name: string, item = login(name, { name })) => {
    const id = crypto.randomUUID();
    server.addElsewhere(id, "v-own", JSON.stringify({ ...item, rev: 1 }));
    return { item_id: id, base_revision: server.items.at(-1)!.revision, item };
  };
  const plain = add("plain");
  const landed = add("landed");
  const bin = add("bin");
  const newBin = add("new, then trashed");
  const newBinChanged = add("new, trashed, changed");
  const asked = add("asked");
  const askedBin = add("asked about a trash");
  const typed = (x: { item: Item }, password: string): Item => ({ ...x.item, login: { ...x.item.login!, password } });
  // Its edit arrived, and the user typed another one after that.
  const first = body(typed(landed, "first"));
  server.editElsewhere(landed.item_id, JSON.parse(first.data));
  const newSent = body(newBin.item);
  const changedSent = body(newBinChanged.item);
  server.editElsewhere(newBinChanged.item_id, { rev: 2, notes: "from the phone" });
  server.editElsewhere(asked.item_id, { rev: 2, notes: "from the phone" });
  server.editElsewhere(askedBin.item_id, { rev: 2, notes: "from the phone" });
  await updatedWith(
    old({ ...plain, item: typed(plain, "typed") }),
    old({ ...landed, item: typed(landed, "second"), sent: { ...first, data: server.items.find((i) => i.id === landed.item_id)!.data } }),
    old({ ...bin, kind: "trash", item: null }),
    old({ ...newBin, kind: "trash", item: null, base_revision: null, sent: { ...newSent, data: server.items.find((i) => i.id === newBin.item_id)!.data } }),
    old({ ...newBinChanged, kind: "trash", item: null, base_revision: null, sent: changedSent }),
    old({ ...asked, item: typed(asked, "typed"), state: "conflict", reason: "This item was changed on another device." }),
    old({ ...askedBin, kind: "trash", item: null, state: "conflict", reason: "This item was changed on another device." }),
  );
  expect(stored(plain.item_id).login?.password).toBe("typed");
  expect(stored(landed.item_id).login?.password).toBe("second");
  expect(history(stored(landed.item_id))).toContain("first");
  const inTrash = (x: { item_id: string }) => !!server.items.find((i) => i.id === x.item_id)?.deleted_at;
  expect([bin, newBin, newBinChanged, askedBin].map(inTrash)).toStrictEqual([true, true, false, false]);
  expect(list().map((c) => [c.item_id, c.state])).toStrictEqual([newBinChanged, asked, askedBin].map((x) => [x.item_id, "conflict"]));
  for (const [x, choice] of [
    [newBinChanged, "other"],
    [asked, "mine"],
    [askedBin, "trash"],
  ] as const) {
    const sheet = (await ask({ type: "offline:conflict", itemId: x.item_id })).data;
    expect((await ask({ type: "offline:resolve", itemId: x.item_id, choice, seen: sheet.seen })).ok).toBe(true);
  }
  await send();
  expect(list()).toStrictEqual([]);
  expect(stored(asked.item_id).login?.password).toBe("typed");
  expect([newBinChanged, askedBin].map(inTrash)).toStrictEqual([false, true]);
  expect(server.items).toHaveLength(7);
});

test("two windows save the same item at the same moment: the second one asks, the first is no failed try of it", async () => {
  const id = await vault.createItem(login("old"));
  for (const slow of [0, 1, 3, 10, 30]) {
    const { item, stamp } = (await ask({ type: "item", id })).data;
    const save = (password: string) => ask({ type: "updateItem", id, item: { ...item, login: { ...item.login, password } }, base: stamp });
    // The server takes the first one; its answer comes late.
    let first = true;
    vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
      const reply = await server.fetch(input, init);
      if (init.method === "PUT" && first) {
        first = false;
        for (let k = 0; k < slow; k++) await turn();
      }
      return reply;
    });
    const [a, b] = await Promise.all([save(`one ${slow}`), save(`two ${slow}`)]);
    expect([a, b].map((r) => r.ok).sort(), `answer after ${slow} turns`).toStrictEqual([false, true]);
    expect([a, b].find((r) => !r.ok)?.code).toBe("revision_conflict");
    expect(stored(id).login?.password).toBe(a.ok ? `one ${slow}` : `two ${slow}`);
  }
});

test("a save whose answer got lost waits and counts as saved: another window's form never takes it for a failed try", async () => {
  const id = await vault.createItem(login("old"));
  const { item, stamp } = (await ask({ type: "item", id })).data;
  const save = (password: string) => ask({ type: "updateItem", id, item: { ...item, login: { ...item.login, password } }, base: stamp });
  server.dropReply.add("PUT /items/:id");
  expect((await save("one")).ok).toBe(true);
  await send();
  expect(list()).toStrictEqual([]);
  expect(await save("two")).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(stored(id).login?.password).toBe("one");
});

test("a new item's save arrived although it failed; trashed offline, and trashed and restored on another device: asked", async () => {
  const id = crypto.randomUUID();
  failBlind();
  expect((await ask({ type: "createItem", item: login("first"), id })).ok).toBe(false);
  up();
  await vault.sync();
  vault.noteReach("a1", false);
  await vault.trashItem(vault.getEntry(id)!);
  server.trashElsewhere(id);
  server.restoreElsewhere(id);
  vault.noteReach("a1", true);
  await send();
  expect(server.items[0]?.deleted_at).toBeNull();
  expect(list()).toMatchObject([{ kind: "trash", state: "conflict" }]);
});
