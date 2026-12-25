// A lock, a sign-out or a switch while a sign-in or an unlock with the master password is still on its way
// (background/vault.ts): it always wins, whatever the unlock is waiting for (each storage access, each request). A lock
// leaves the new session signed in and locked; a sign-out or a switch ends it on the server. And what goes with the keys:
// inline menus, a security key window of the sign-in before, the alarm of changes that waited.

import { beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer } from "./fake-server";
import { deferred, expectReject } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { forgetServerFeatures } = await import("../src/background/api");
const { onConnect } = await import("../src/background/timeout");

let fake: FakeChrome;
let server: FakeServer;
const EMAIL = "alex@example.com";
const settle = (ms = 15) => new Promise((r) => setTimeout(r, ms));
const keysHeld = () => [...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:"));
const tokens = (id = "a1") => (fake.local.data.get("accounts") as Record<string, { tokens: unknown }>)[id]?.tokens;
const endedSessions = () => server.requests.filter((r) => r.path === "/auth/logout").length;

/** `signedOut`: the active account has no session yet. */
async function start(signedOut: boolean, over: Record<string, unknown> = {}) {
  await vault.lockAll().catch(() => {});
  fake = installChrome();
  server = fakeServer();
  server.handlers["POST /auth/prelogin"] = () => ({ body: { account_id: "acc-1", kdf: {}, secret_key_required: false } });
  server.handlers["POST /auth/login/start"] = () => ({ body: { login_id: "l1", message: "m" } });
  server.handlers["POST /auth/login/finish"] = () => ({ body: { access_token: "a", refresh_token: "r-new", email: EMAIL, bundle: server.bundle } });
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  const a1 = { ...accountRecord(), ...(signedOut ? { tokens: null } : {}) };
  await fake.local.set({ accounts: { a1, a2: accountRecord("https://vault.test", "sam@example.com") }, active: "a1", ...over });
}
const nothingOpen = async (at: string) => {
  expect(vault.owner().id, at).toBe("");
  expect(keysHeld(), at).toStrictEqual([]);
  expect(await vault.anyUnlocked(), at).toBe(false);
};
/** The next request to `path` answers once the returned function is called. */
function holdAnswer(path: string) {
  const held = deferred();
  const { fetch } = server;
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    const answer = await fetch(input, init);
    if (String(input).includes(path)) await held.promise;
    return answer;
  });
  return () => held.resolve();
}

beforeEach(() => {
  vi.unstubAllGlobals();
});

/**
 * Run `work` and, right when its `k`-th storage access answers (the moment it waits), start `event` and give it time.
 * Resolves with what came of the work and whether the event was reached.
 */
async function interrupted<T>(k: number, work: () => Promise<T>, event: () => Promise<unknown>): Promise<{ result: T | "refused"; reached: boolean }> {
  let calls = 0;
  let over = false;
  let ending: Promise<unknown> | undefined;
  const areas = [fake.local, fake.session].map((area) => ({ area, was: { get: area.get, set: area.set, remove: area.remove } }));
  for (const { area, was } of areas) {
    for (const name of ["get", "set", "remove"] as const) {
      area[name] = (async (arg: never) => {
        const answer = await (was[name] as (this: unknown, arg: never) => Promise<unknown>).call(area, arg);
        if (++calls === k && !over) {
          for (const a of areas) Object.assign(a.area, a.was);
          ending = event().catch(() => {});
          // (Not until it is done: it may wait for the storage queue the work is holding.)
          await Promise.race([ending, settle(20)]);
        }
        return answer;
      }) as never;
    }
  }
  const result = await work().catch(() => "refused" as const);
  over = true;
  for (const a of areas) Object.assign(a.area, a.was);
  await ending;
  await settle(5);
  return { result, reached: !!ending };
}

const ENDS = {
  lock: () => vault.lockAll(),
  "the timeout's sign-out": () => vault.logoutAll(),
  "a switch": () => vault.switchAccount("a2"),
};
const WAYS = {
  "an unlock": { signedOut: false, run: () => vault.unlock("pw").then(() => "open" as const) },
  "a sign-in": { signedOut: true, run: () => vault.login(EMAIL, "pw").then(() => "open" as const) },
};

for (const [way, { signedOut, run }] of Object.entries(WAYS)) {
  test.each(Object.keys(ENDS) as (keyof typeof ENDS)[])(
    `%s at every moment of ${way}: it wins`,
    async (what) => {
      let k = 1;
      for (; ; k++) {
        await start(signedOut);
        const { result, reached } = await interrupted(k, run, ENDS[what]);
        if (!reached) break;
        // A switch leaves an account that was open already as it is.
        if (result !== "open" || what !== "a switch") await nothingOpen(`${way}, ${what}, ${k}`);
        if (what === "the timeout's sign-out") expect(tokens(), `${way}, ${what}, ${k}`).toBeNull();
      }
      expect(k).toBeGreaterThan(5);
    },
    60_000,
  );
}

test("locked while the server checks the sign-in: signed in, locked, and the master password opens it", async () => {
  await start(true);
  const go = holdAnswer("/auth/login/finish");
  const done = expectReject(vault.login(EMAIL, "pw"), (e) => e.code === "locked");
  await settle();
  await vault.lockAll();
  go();
  await done;
  await nothingOpen("locked");
  expect((await vault.state()).status).toBe("locked");
  expect(endedSessions()).toBe(0);
  await vault.unlock("pw");
  expect(await vault.lockStatus()).toBe("unlocked");
});

test("switched while the server checks the sign-in: its session is ended, and no account gets it", async () => {
  await start(true);
  const go = holdAnswer("/auth/login/finish");
  const done = expectReject(vault.login(EMAIL, "pw"), (e) => e.code === "expired");
  await settle();
  await vault.switchAccount("a2");
  go();
  await done;
  await settle();
  expect(tokens()).toBeNull();
  expect(tokens("a2")).toStrictEqual(accountRecord().tokens);
  expect(endedSessions()).toBe(1);
});

test("adding an account, then switching back while its sign-in is checked: the other account keeps its own session", async () => {
  await start(true);
  // As "Add account" leaves it: a record that names no account yet.
  const accounts = fake.local.data.get("accounts") as Record<string, object>;
  await fake.local.set({ accounts: { ...accounts, a1: { ...accounts.a1, email: "", userId: undefined } } });
  const go = holdAnswer("/auth/login/finish");
  const done = expectReject(vault.login(EMAIL, "pw"), (e) => e.code === "expired");
  await settle();
  await vault.switchAccount("a2");
  go();
  await done;
  await settle();
  expect(tokens("a2")).toStrictEqual(accountRecord().tokens);
  expect(tokens()).toBeNull();
});

test('"Immediately": the popup closed during a sign-in or an unlock leaves nothing open', async () => {
  for (const { signedOut, run } of Object.values(WAYS)) {
    await start(signedOut, { settings: { vaultTimeout: "immediately" } });
    let gone = () => {};
    onConnect({
      name: "popup",
      sender: { id: fake.chrome.runtime.id, url: fake.chrome.runtime.getURL("popup.html") },
      onMessage: { addListener: () => {} },
      onDisconnect: { addListener: (fn: () => void) => (gone = fn) },
    } as never);
    const go = holdAnswer(signedOut ? "/auth/login/finish" : "/sync");
    const done = run().catch(() => "refused");
    await settle();
    gone();
    await settle();
    go();
    expect(await done).toBe("refused");
    await nothingOpen("immediately");
  }
});

test("a lock closes the inline menu open in a page; its nonce is used up", async () => {
  await start(false);
  const { closeMenus, openInline, items } = await import("../src/background/inline-menu");
  await vault.unlock("pw");
  const sender = (frameId: number, url: string) =>
    ({ id: fake.chrome.runtime.id, tab: { id: 5, url: "https://shop.example/" }, frameId, documentId: `d${frameId}`, url, origin: new URL(url).origin }) as never;
  const nonce = (await openInline(sender(0, "https://shop.example/"), { kind: "login" })) as string;
  expect(nonce).toBeTruthy();
  const told: unknown[] = [];
  fake.chrome.tabs.sendMessage = (async (_tab: number, message: unknown) => void told.push(message)) as never;
  await closeMenus();
  expect(told).toStrictEqual([{ type: "inline:close" }]);
  await expectReject(items(sender(3, "https://shop.example/"), nonce), (e) => e.code === "expired");
});

test("the alarm for waiting changes goes once there is nothing to send, or nobody to send it for", async () => {
  await start(false);
  await vault.unlock("pw");
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
  const { emptyItem } = await import("@web/lib/types");
  await vault.createItem({ ...emptyItem("login"), name: "Later" });
  await settle();
  const alarm = () => fake.chrome.alarms.get("offlineChanges");
  expect(await alarm()).toBeTruthy();
  await vault.lockAll();
  await vault.connectionBack();
  await settle();
  expect(await alarm()).toBeFalsy();
  // Unlocked again: the change still waits, and is tried again.
  await vault.unlock("pw");
  await settle();
  expect(await alarm()).toBeTruthy();
  vi.stubGlobal("fetch", server.fetch);
  await vault.logout();
  await vault.connectionBack();
  await settle();
  expect(await alarm()).toBeFalsy();
});
