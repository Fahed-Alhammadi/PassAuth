// A lock, or a closed browser, while a save, a save prompt or a trash is on its way (vault.ts `overLock`): the page that
// would say that it failed is gone, so nothing typed may be lost. Tried at every moment of the save, with every end of
// its request. And a new vault key while something waits, which is no other device's change.

import { emptyItem, type Item } from "@web/lib/types";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome, storageQuiet } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";
import { loadManifests } from "./manifest-key";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

type Vault = typeof import("../src/background/vault");
type Router = typeof import("../src/background/router");
let vault: Vault;
let router: Router;
let fake: FakeChrome;
let server: FakeServer;
/** What becomes of the next writes: null = answered; the request hangs until `let go`, and arrives or not. */
let hang: null | { arrives: boolean; end: Promise<void>; go: () => void; asked: number } = null;

const tick = () => new Promise<void>((r) => setTimeout(r, 0));
const loginOf = (password: string): Item => ({ ...emptyItem("login"), name: "Bank", login: { username: "alex", password, urls: [], totp: null, passkeys: [] } });
const ask = async (msg: Record<string, unknown>) =>
  (await router.dispatch(msg, { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` } as chrome.runtime.MessageSender)) as { ok: boolean; code?: string; data: any };
const there = () => server.items.filter((i) => !i.deleted_at).map((i) => JSON.parse(i.data) as Item);
const passwords = (items: Item[]) => items.map((i) => i.login?.password);

async function wire(input: string | URL | Request, init: RequestInit = {}): Promise<Response> {
  const h = hang;
  if (!h || (init.method ?? "GET") === "GET") return server.fetch(input, init);
  h.asked++;
  if (h.arrives) await server.fetch(input, init);
  await h.end;
  throw new TypeError("Failed to fetch");
}
function hangs(arrives: boolean) {
  let go = () => {};
  const end = new Promise<void>((r) => {
    go = r;
  });
  hang = { arrives, end, go, asked: 0 };
  return hang;
}

async function worker() {
  vi.resetModules();
  vault = await import("../src/background/vault");
  router = await import("../src/background/router");
}
async function unlock() {
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
}
async function send() {
  hang = null;
  await vault.sync();
  await vault.sendOfflineChanges();
  await storageQuiet();
}

beforeEach(async () => {
  await loadManifests();
  vi.unstubAllGlobals();
  for (const m of ["warn", "error", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  hang = null;
  fake = installChrome();
  server = fakeServer();
  server.features.push("delta_sync", "vault_manifest");
  server.startManifestElsewhere("v-own");
  server.addElsewhere("0b0e7f7e-0000-4000-8000-000000000001", "v-own", JSON.stringify({ ...loginOf("old"), created_at: 5, updated_at: 5, rev: 1 }));
  vi.stubGlobal("fetch", wire);
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await worker();
  await unlock();
  await vault.sync();
});
afterEach(() => vi.restoreAllMocks());

const ID = "0b0e7f7e-0000-4000-8000-000000000001";
const NEW = "0b0e7f7e-0000-4000-8000-000000000002";
const edit = async (password: string) => {
  const { item, stamp } = (await ask({ type: "item", id: ID })).data;
  return { type: "updateItem", id: ID, base: stamp, item: { ...item, login: { ...item.login, password } } };
};

test.each([
  ["a new item", false],
  ["a new item that arrives", true],
  ["an edit", false],
  ["an edit that arrives", true],
  ["a trash", false],
  ["a trash that arrives", true],
])(
  "locked at every moment of %s",
  async (what, arrives) => {
    let sawRequest = false;
    for (let moment = 0; moment < 200 && !sawRequest; moment += 1) {
      if (server.items.some((i) => i.id === ID && i.deleted_at)) {
        server.restoreElsewhere(ID);
        await vault.sync();
      }
      const typed = `typed-${moment}`;
      const page = (await ask({ type: "item", id: ID })).data;
      const msg = what.startsWith("a new")
        ? { type: "createItem", item: loginOf(typed), id: crypto.randomUUID() }
        : what.startsWith("an edit")
          ? await edit(typed)
          : { type: "trashItem", id: ID, shown: page.shown };
      const h = hangs(arrives);
      const reply = ask(msg);
      for (let i = 0; i < moment; i++) await tick();
      sawRequest = h.asked > 0;
      await vault.lockAll();
      expect((await vault.lockStatus()) === "locked").toBe(true);
      if (moment % 2) h.go();
      await unlock();
      await send();
      h.go();
      await reply;
      await storageQuiet();
      await send();
      expect((await vault.offlineList()).changes, `moment ${moment}`).toEqual([]);
      if (what.startsWith("a trash")) {
        if (sawRequest) expect(there().some((i) => i.login?.password === "old")).toBe(false);
      } else
        expect(
          passwords(there()).filter((p) => p === typed),
          `moment ${moment}`,
        ).toEqual([typed]);
      if (what.startsWith("an edit")) expect(there()).toHaveLength(1);
      expect(server.manifestErrors).toEqual([]);
    }
    expect(sawRequest).toBe(true);
  },
  60_000,
);

test("the browser is closed while a save hangs: it waits after the next unlock, and a sign-out names it while locked", async () => {
  const h = hangs(false);
  void ask({ type: "createItem", item: loginOf("typed"), id: NEW });
  while (!h.asked) await tick();
  // Everything stops at once; nothing of the session stays.
  fake.session.data.clear();
  await worker();
  expect((await vault.state()).offlineChanges).toBe(1);
  await unlock();
  expect((await vault.offlineList()).changes.map((c) => [c.itemId, c.state])).toEqual([[NEW, "waiting"]]);
  await send();
  expect(passwords(there())).toEqual(["old", "typed"]);
});

test("after the unlock it is sent at once, although the server has no news", async () => {
  const h = hangs(false);
  const reply = ask(await edit("typed"));
  while (!h.asked) await tick();
  await vault.lockAll();
  h.go();
  await reply;
  hang = null;
  await unlock();
  await vi.waitFor(() => expect(passwords(there())).toEqual(["typed"]));
});

test("only the worker stops: the popup still has its form, nothing waits by itself", async () => {
  const h = hangs(false);
  void edit("typed").then(ask);
  while (!h.asked) await tick();
  await worker();
  expect(await vault.ensureUnlocked()).toBe(true);
  expect((await vault.offlineList()).changes).toEqual([]);
  await send();
  expect(passwords(there())).toEqual(["old"]);
});

test.each([true, false])(
  "the worker was asleep: locked at every moment from when the vault is open (a new item: %s)",
  async (fresh) => {
    let sawRequest = false;
    let kept = 0;
    for (let moment = 0; moment < 300 && !sawRequest; moment++) {
      const typed = `typed-${moment}`;
      const msg = fresh ? { type: "createItem", item: loginOf(typed), id: crypto.randomUUID() } : await edit(typed);
      await storageQuiet();
      await worker();
      const h = hangs(false);
      const reply = ask(msg);
      for (let i = 0; i < moment; i++) await tick();
      sawRequest = h.asked > 0;
      const open = vault.allEntries().length > 0;
      await vault.lockAll();
      h.go();
      expect((await reply).ok).toBe(false);
      await unlock();
      await send();
      const conflict = (await vault.offlineList()).changes.filter((c) => c.state === "conflict");
      // An edit cut off before it was compared with the item asks; nothing is lost.
      for (const c of conflict) {
        const { seen } = (await ask({ type: "offline:conflict", itemId: c.itemId })).data;
        expect((await ask({ type: "offline:resolve", itemId: c.itemId, choice: "mine", seen })).ok).toBe(true);
        await send();
      }
      expect(passwords(there()).includes(typed), `moment ${moment}`).toBe(open);
      if (open) kept++;
    }
    expect(sawRequest).toBe(true);
    expect(kept).toBeGreaterThan(3);
  },
  60_000,
);

test.each(["lock", "close"])("the worker was asleep when the form was saved, then %s: it is kept all the same", async (how) => {
  const msg = await edit("typed");
  // The popup stayed open longer than the worker: this save is the first thing the new one hears.
  await storageQuiet();
  await worker();
  const h = hangs(false);
  const reply = ask(msg);
  while (!h.asked) await tick();
  if (how === "lock") await vault.lockAll();
  else {
    fake.session.data.clear();
    await worker();
  }
  if (how === "lock") {
    h.go();
    await reply;
  }
  await unlock();
  await send();
  expect(passwords(there())).toEqual(["typed"]);
});

test.each([true, false])("the worker was asleep when the form was saved: nothing stays noted after the answer (saved: %s)", async (works) => {
  const msg = await edit("typed");
  await storageQuiet();
  await worker();
  if (!works) server.handlers["PUT /items/:id"] = () => ({ status: 507, body: { error: "quota_exceeded", message: "full" } });
  expect((await ask(msg)).ok).toBe(works);
  await storageQuiet();
  expect(fake.local.data.has("offlineChanges:a1")).toBe(false);
});

test("a save that fails before the lock was said to have failed: it doesn't come back", async () => {
  server.handlers["PUT /items/:id"] = () => ({ status: 507, body: { error: "quota_exceeded", message: "full" } });
  expect((await ask(await edit("typed"))).ok).toBe(false);
  await vault.lockAll();
  server.handlers = {};
  await unlock();
  await send();
  expect(passwords(there())).toEqual(["old"]);
});

test("cut off, and changed on another device meanwhile: the user is asked", async () => {
  const h = hangs(false);
  const reply = ask(await edit("typed"));
  while (!h.asked) await tick();
  await vault.lockAll();
  h.go();
  await reply;
  server.editElsewhere(ID, { notes: "theirs", rev: 2 });
  await unlock();
  await send();
  expect((await vault.offlineList()).changes.map((c) => c.state)).toEqual(["conflict"]);
  expect(there()[0]?.notes).toBe("theirs");
});

test("a sign-out while a save hangs deletes it with the list", async () => {
  const h = hangs(false);
  const reply = ask(await edit("typed"));
  while (!h.asked) await tick();
  hang = null;
  await vault.logout();
  h.go();
  await reply;
  await storageQuiet();
  expect(fake.local.data.has("offlineChanges:a1")).toBe(false);
});

const rekey = () => {
  server.rotate("v-own");
  for (const i of server.items) i.data = JSON.stringify({ ...JSON.parse(i.data), rev: JSON.parse(i.data).rev + 1 });
  server.bump("v-own");
  server.follow("v-own");
};
const offline = async (msg: Record<string, unknown>) => {
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
  expect((await ask(msg)).ok).toBe(true);
  await storageQuiet();
  vi.stubGlobal("fetch", wire);
};

test("a new vault key while an edit waits, also over a lock: sent without a question", async () => {
  await offline(await edit("typed"));
  rekey();
  await vault.lockAll();
  rekey();
  await unlock();
  await send();
  expect((await vault.offlineList()).changes).toEqual([]);
  expect(passwords(there())).toEqual(["typed"]);
});

test("a new vault key and a real change: asked as always; the open sheet takes another new key", async () => {
  await offline(await edit("typed"));
  server.editElsewhere(ID, { notes: "theirs", rev: 2 });
  rekey();
  await send();
  const sheet = (await ask({ type: "offline:conflict", itemId: ID })).data;
  rekey();
  await vault.sync();
  expect((await ask({ type: "offline:resolve", itemId: ID, choice: "mine", seen: sheet.seen })).ok).toBe(true);
  await send();
  expect(passwords(there())).toEqual(["typed"]);
});

test("the same content at another revision without a new key: asked (another device restored it, or changed it back)", async () => {
  await offline(await edit("typed"));
  server.trashElsewhere(ID);
  server.restoreElsewhere(ID);
  await send();
  expect((await vault.offlineList()).changes.map((c) => c.state)).toEqual(["conflict"]);
});

test("a trash that may have arrived asks after a new vault key; one that never went out doesn't", async () => {
  const page = (await ask({ type: "item", id: ID })).data;
  await offline({ type: "trashItem", id: ID, shown: page.shown });
  rekey();
  // The first request failed without an answer, so it may have arrived.
  await send();
  expect((await vault.offlineList()).changes.map((c) => c.state)).toEqual(["conflict"]);
  const { seen } = (await ask({ type: "offline:conflict", itemId: ID })).data;
  expect((await ask({ type: "offline:resolve", itemId: ID, choice: "other", seen })).ok).toBe(true);
  // The sync that the answer started is through.
  await send();
  vi.stubGlobal("navigator", { onLine: false });
  const now = (await ask({ type: "item", id: ID })).data;
  await offline({ type: "trashItem", id: ID, shown: now.shown });
  vi.stubGlobal("navigator", { onLine: true });
  rekey();
  await send();
  expect((await vault.offlineList()).changes).toEqual([]);
  expect(there()).toEqual([]);
});

const cut = async (...msgs: Record<string, unknown>[]) => {
  const h = hangs(false);
  const replies = msgs.map(ask);
  while (h.asked < msgs.length) await tick();
  await vault.lockAll();
  h.go();
  await Promise.all(replies);
};

test("an edit cut off by a lock, and a new vault key before the unlock: sent without a question", async () => {
  await cut(await edit("typed"));
  rekey();
  await unlock();
  await send();
  expect((await vault.offlineList()).changes).toEqual([]);
  expect(passwords(there())).toEqual(["typed"]);
});

test("a new vault key and a real change while a cut-off edit waits: asked", async () => {
  await cut(await edit("typed"));
  server.editElsewhere(ID, { notes: "theirs", rev: 2 });
  rekey();
  await unlock();
  await send();
  expect((await vault.offlineList()).changes.map((c) => c.state)).toEqual(["conflict"]);
  expect(there()[0]?.notes).toBe("theirs");
});

test("two windows save the same item and both are cut off: both versions are kept", async () => {
  await cut(await edit("one"), await edit("two"));
  await unlock();
  await send();
  expect((await vault.offlineList()).changes).toEqual([]);
  expect(passwords(there()).sort()).toEqual(["one", "two"]);
  expect(there().map((i) => i.name)).toEqual(["Bank", "Bank (offline copy)"]);
});

test("cut off, unlocked without a connection, edited again: only the last version, no question", async () => {
  await cut(await edit("one"));
  vi.stubGlobal("navigator", { onLine: false });
  await unlock();
  await offline(await edit("two"));
  await vault.lockAll();
  vi.stubGlobal("navigator", { onLine: true });
  await unlock();
  await send();
  expect((await vault.offlineList()).changes).toEqual([]);
  expect(passwords(there())).toEqual(["two"]);
});

test("the timeout signs out while a save hangs: it waits for the next sign-in", async () => {
  const h = hangs(false);
  const reply = ask(await edit("typed"));
  while (!h.asked) await tick();
  hang = null;
  await vault.logoutAll();
  h.go();
  await reply;
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await unlock();
  await send();
  expect(passwords(there())).toEqual(["typed"]);
});

test("a form open since before a new vault key saves without a question, also after the worker slept", async () => {
  const msg = await edit("typed");
  rekey();
  await vault.sync();
  await storageQuiet();
  await worker();
  expect((await ask(msg)).ok).toBe(true);
  expect(passwords(there())).toEqual(["typed"]);
});
