// A save from the popup's editor never overwrites a change that arrived since the editor loaded the item (ext-bg-3): the
// background compares the content the editor started from (`stamp`), online and with offline changes; the star changes
// only its flag.

import { emptyItem, type Item } from "@web/lib/types";
import { beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { dispatch } = await import("../src/background/router");
const { forgetServerFeatures } = await import("../src/background/api");
const { contentStamp } = await import("../src/background/item-stamp");
const { differing } = await import("../src/popup/editor");

let fake: FakeChrome;
let server: FakeServer;
const popup = () => ({ id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }) as chrome.runtime.MessageSender;
const ask = async (msg: Record<string, unknown>) => (await dispatch(msg, popup())) as { ok: boolean; code?: string; data: any };
const login = (over: Partial<Item> = {}): Item => ({ ...emptyItem("login"), name: "Bank", login: { username: "alex", password: "old", urls: [], totp: null, passkeys: [] }, ...over });
const puts = () => server.requests.filter((r) => r.method === "PUT" && r.path === "/items/i1");
const now = () => vault.getEntry("i1")!.item;

beforeEach(async () => {
  vi.unstubAllGlobals();
  await vault.lockAll().catch(() => {});
  fake = installChrome();
  server = fakeServer();
  server.items = [{ id: "i1", vault_id: "v-own", item_key: "own-1:1", data: JSON.stringify(login()), revision: 1, deleted_at: null }];
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
});

test("changed on another device while the editor was open: refused, nothing is sent; saving over the newer version is a choice", async () => {
  const { item, stamp } = (await ask({ type: "item", id: "i1" })).data;
  server.editElsewhere("i1", { login: { ...login().login, password: "new-from-phone" } });
  await vault.sync();
  const draft = { ...item, notes: "typed here" };
  expect(await ask({ type: "updateItem", id: "i1", item: draft, base: stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  // Pressing Save again doesn't slip through either.
  expect(await ask({ type: "updateItem", id: "i1", item: draft, base: stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(puts()).toHaveLength(0);
  expect(now().login?.password).toBe("new-from-phone");
  // "Save mine as the newest": over exactly the version shown; the password it replaces is in the history.
  const theirs = (await ask({ type: "item", id: "i1" })).data;
  expect(differing(draft, theirs.item)).toBe("password, notes");
  expect(await ask({ type: "updateItem", id: "i1", item: draft, base: theirs.stamp })).toMatchObject({ ok: true });
  expect(now()).toMatchObject({ notes: "typed here", login: { password: "old" } });
  expect(now().password_history[0]?.password).toBe("new-from-phone");
});

test("nothing else changed: saved, also when only the revision, the files or the time of the change moved", async () => {
  const { item, stamp } = (await ask({ type: "item", id: "i1" })).data;
  server.editElsewhere("i1", { updated_at: 99, attachments: [{ id: "11111111-1111-4111-8111-111111111111", name: "a.pdf", size: 1, key: "k" }] } as Partial<Item>);
  await vault.sync();
  expect(await ask({ type: "updateItem", id: "i1", item: { ...item, notes: "mine" }, base: stamp })).toMatchObject({ ok: true });
  expect(now().notes).toBe("mine");
});

test("an item with an offline change waiting: its revision doesn't move, its content does", async () => {
  const { item, stamp } = (await ask({ type: "item", id: "i1" })).data;
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
  // Saved offline from another PassAuth window of this browser.
  expect(await ask({ type: "updateItem", id: "i1", item: { ...item, notes: "first" }, base: stamp })).toMatchObject({ ok: true });
  expect(await ask({ type: "updateItem", id: "i1", item: { ...item, folder: "Work" }, base: stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(now()).toMatchObject({ notes: "first", folder: null });
});

test("a save without the version it started from (an old draft) is asked about, never applied", async () => {
  expect(await ask({ type: "updateItem", id: "i1", item: login({ notes: "x" }), base: "" })).toMatchObject({ ok: false, code: "revision_conflict" });
  expect(await ask({ type: "updateItem", id: "i1", item: login({ notes: "x" }) })).toMatchObject({ ok: false, code: "revision_conflict" });
});

test("the star changes only its flag, on the item as it is now", async () => {
  await ask({ type: "item", id: "i1" });
  server.editElsewhere("i1", { notes: "from the phone", login: { ...login().login, password: "new-from-phone" } });
  await vault.sync();
  expect(await ask({ type: "favorite", id: "i1", favorite: true })).toMatchObject({ ok: true });
  expect(now()).toMatchObject({ favorite: true, notes: "from the phone", login: { password: "new-from-phone" } });
});

test("the stamp doesn't depend on the order of the fields", async () => {
  const a = login();
  const b = Object.fromEntries(Object.entries(a).reverse()) as unknown as Item;
  expect(await contentStamp(b)).toBe(await contentStamp(a));
  expect(await contentStamp({ ...a, notes: "x" })).not.toBe(await contentStamp(a));
});

test("a save repeated because its answer got lost is no conflict, and isn't sent again", async () => {
  const { item, stamp } = (await ask({ type: "item", id: "i1" })).data;
  const draft = { ...item, login: { ...item.login, password: "new" } };
  expect(await ask({ type: "updateItem", id: "i1", item: draft, base: stamp })).toMatchObject({ ok: true });
  expect(await ask({ type: "updateItem", id: "i1", item: draft, base: stamp })).toMatchObject({ ok: true });
  expect(puts()).toHaveLength(1);
  expect(now().password_history.map((p) => p.password)).toStrictEqual(["old"]);
  // With more typed meanwhile it is asked about.
  expect(await ask({ type: "updateItem", id: "i1", item: { ...draft, notes: "more" }, base: stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
});

test("only the file list changed on another device, unknown here: saved at once, with that file", async () => {
  const { item, stamp } = (await ask({ type: "item", id: "i1" })).data;
  const file = { id: "11111111-1111-4111-8111-111111111111", name: "a.pdf", size: 1, key: "k" };
  server.editElsewhere("i1", { updated_at: 99, attachments: [file] } as Partial<Item>);
  expect(await ask({ type: "updateItem", id: "i1", item: { ...item, notes: "mine" }, base: stamp })).toMatchObject({ ok: true });
  expect(now()).toMatchObject({ notes: "mine", attachments: [file] });
  // A person's change is still one.
  const again = (await ask({ type: "item", id: "i1" })).data;
  server.editElsewhere("i1", { notes: "from the phone" });
  expect(await ask({ type: "updateItem", id: "i1", item: { ...again.item, notes: "mine 2" }, base: again.stamp })).toMatchObject({ ok: false, code: "revision_conflict" });
});
