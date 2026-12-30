// PIN unlock (background/pin.ts, vault.ts, storage.ts). First on a server without the feature `pin_unlock`, where a PIN
// lasts for the browser session: set only with the master password, kept only in session storage, kept through a lock, 5 wrong PINs delete it, every way out (sign-out, the timeout's sign-out, account
// switch and removal, a new master password or Secret Key, the timeout "Never", turning it off) deletes it, and a
// PIN unlock never counts as a master-password entry for passkey user verification. Then with it: the record on disk,
// what the server counts, and everything that ends either.

import { beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, installChrome, interruptedAt } from "./chrome";
import { control } from "./fake-core";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";
import { deferred, expectReject } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { MAX_PIN_TRIES, removePin, setPin, trivialPin, unlockWithPin } = await import("../src/background/pin");
const { local, pinRecords, syncCache } = await import("../src/background/storage");
const { popupHandlers } = await import("../src/background/handlers/popup");
const { forgetServerFeatures, setSessionLostHandler } = await import("../src/background/api");
// As main.ts wires it.
setSessionLostHandler((id) => void vault.clearUnlocked(id));

let fake: FakeChrome;
let server: FakeServer;
let inFlight = 0;
const PIN = "246810";

/**
 * What an earlier round left in the background is over. Its late "signed out" answer would otherwise reach the next
 * round, whose account has the same id and tokens, and lock it while it is being set up.
 */
async function quiet() {
  for (let calm = 0; calm < 12; calm = inFlight ? 0 : calm + 1) await new Promise((r) => setTimeout(r, 1));
}

async function signedIn(accounts: Record<string, ReturnType<typeof accountRecord>> = { a1: accountRecord() }) {
  await vault.lockAll().catch(() => {});
  await quiet();
  fake = installChrome();
  server = fakeServer();
  const { fetch } = server;
  server.fetch = async (...request) => {
    inFlight++;
    try {
      return await fetch(...request);
    } finally {
      inFlight--;
    }
  };
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await fake.local.set({ accounts, active: "a1" });
  // A first unlock with the master password (the offline copy then exists).
  await vault.unlock("pw");
}

const copyIn = (area: FakeChrome["session"] | FakeChrome["local"], id = "a1") => area.data.get(`pin:${id}`) as { failures: number } | undefined;

beforeEach(() => {
  vi.unstubAllGlobals();
});

test("setting a PIN needs the vault unlocked and the right master password; the copy is in session storage only", async () => {
  await signedIn();
  await expectReject(setPin(PIN, "wrong"), (e) => /Wrong master password/.test(e.message));
  await expectReject(setPin("12345", "pw"), (e) => e.code === "bad_pin");
  await expectReject(setPin("12a456", "pw"), (e) => e.code === "bad_pin");
  expect(copyIn(fake.session)).toBeUndefined();
  await setPin(PIN, "pw");
  expect(copyIn(fake.session)?.failures).toBe(0);
  // Nothing about it on disk.
  expect([...fake.local.data.keys()].filter((k) => k.startsWith("pin"))).toStrictEqual([]);
  expect(JSON.stringify([...fake.local.data.values()])).not.toContain(PIN);
  expect((await vault.state()).pinUnlock).toBe(true);

  await vault.lockAll();
  await expectReject(setPin(PIN, "pw"), (e) => e.code === "locked");
});

test("a lock keeps the PIN copy; the PIN unlocks, without counting as a master-password entry", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.lockAll();
  expect(copyIn(fake.session)).toBeDefined();
  expect(await vault.lockStatus()).toBe("locked");
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  expect(await vault.lockStatus()).toBe("unlocked");
  expect(vault.owner().id).toBe("a1");
  // Passkey user verification still asks for the master password.
  expect(await vault.recentlyVerified()).toBe(false);
  expect(fake.session.data.has("verified:a1")).toBe(false);
});

test(`wrong PINs: counted before the check, ${MAX_PIN_TRIES} delete the copy; a right one resets the count`, async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.lockAll();
  expect(await unlockWithPin("000000")).toStrictEqual({ unlocked: false, triesLeft: MAX_PIN_TRIES - 1 });
  expect(copyIn(fake.session)?.failures).toBe(1);
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  expect(copyIn(fake.session)?.failures).toBe(0);

  await vault.lockAll();
  const answers = [];
  for (let n = 0; n < MAX_PIN_TRIES; n++) answers.push(await unlockWithPin(`11111${n}`));
  expect(answers.map((a) => (a.unlocked ? "unlocked" : a.triesLeft))).toStrictEqual([4, 3, 2, 1, 0]);
  expect(copyIn(fake.session)).toBeUndefined();
  // Now only the master password opens it.
  await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  expect(await vault.lockStatus()).toBe("locked");
});

test("five PINs sent at once are checked one at a time and all counted", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.lockAll();
  const answers = await Promise.all(["1", "2", "3", "4", "5"].map((d) => unlockWithPin(d.repeat(6))));
  expect(answers.map((a) => (a.unlocked ? "unlocked" : a.triesLeft)).sort()).toStrictEqual([0, 1, 2, 3, 4]);
  expect(copyIn(fake.session)).toBeUndefined();
});

test("signing out, and the timeout's sign-out, delete the PIN copy", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.logout();
  expect(copyIn(fake.session)).toBeUndefined();

  await signedIn();
  await setPin(PIN, "pw");
  await vault.logoutAll();
  expect(copyIn(fake.session)).toBeUndefined();
  await expectReject(unlockWithPin(PIN), (e) => e.code === "signed_out");
});

test("switching or removing accounts deletes the PIN copy", async () => {
  await signedIn({ a1: accountRecord(), a2: accountRecord("https://other.test", "sam@example.com") });
  await setPin(PIN, "pw");
  await vault.switchAccount("a2");
  expect(copyIn(fake.session)).toBeUndefined();

  await signedIn({ a1: accountRecord(), a2: accountRecord("https://other.test", "sam@example.com") });
  await setPin(PIN, "pw");
  // Signing out of one of several accounts removes it from the list.
  await vault.logout();
  expect(copyIn(fake.session)).toBeUndefined();
  expect(Object.keys(fake.local.data.get("accounts") as object)).toStrictEqual(["a2"]);
});

test("a new master password or Secret Key (a different bundle from the server) deletes the PIN copy", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.sync();
  expect(copyIn(fake.session), "the same bundle keeps it").toBeDefined();
  server.bundle = { ...server.bundle, password: "new-pw", kdf: { salt: "new" } };
  server.revision++;
  await vault.sync();
  await new Promise((r) => setTimeout(r, 10));
  expect(copyIn(fake.session)).toBeUndefined();
});

test('the timeout "Never" deletes the PIN copy, and a PIN can\'t be set with it', async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await fake.local.set({ settings: { vaultTimeout: "never" } });
  await vault.persistForNever();
  expect(copyIn(fake.session)).toBeUndefined();
  await expectReject(setPin(PIN, "pw"), (e) => e.code === "bad_pin");
  expect((await vault.state()).pinUnlock).toBe(false);
});

test("turning PIN unlock off deletes the copy", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await removePin();
  expect(copyIn(fake.session)).toBeUndefined();
  expect((await vault.state()).pinUnlock).toBe(false);
});

test("the PIN copy can't be used for another account, and is gone with the browser session", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  await vault.lockAll();
  // A browser restart empties session storage.
  fake.session.data.clear();
  await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  expect(await vault.ensureUnlocked()).toBe(false);
});

test("the stored copy: the core's re-wrapped bundle (no Secret Key) and the account bundle it came from", async () => {
  await signedIn();
  await setPin(PIN, "pw");
  const stored = fake.session.data.get("pin:a1") as { wrapped: Record<string, unknown>; base: Record<string, unknown> };
  expect(stored.base).toStrictEqual(sessionKeys().bundle);
  expect(stored.wrapped.secret_key_enabled).toBe(false);
  expect(stored.wrapped.kdf, "a new salt").not.toStrictEqual(stored.base.kdf);
  await vault.lockAll();
  expect(await unlockWithPin("123456")).toMatchObject({ unlocked: false });
});

// ------------------------------------------------- after a browser restart (servers with `pin_unlock`)

const UNREACHABLE_PIN = "PassAuth can't reach your server. Use your master password.";
const SCHEMES = { Chromium: "chrome-extension", Firefox: "moz-extension", Safari: "safari-web-extension" };
const settle = (ms = 15) => new Promise((r) => setTimeout(r, ms));
/** What is still on its way when the answer is there: waited for, however slow the computer is. */
const eventually = (check: () => void) => vi.waitFor(check, 5000);
const record = (id = "a1") => fake.local.data.get(`pinUnlock:${id}`) as Record<string, unknown> | undefined;
const keysHeld = () => [...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:"));
const asked = (route: string) => server.requests.filter((r) => `${r.method} ${r.path}` === route).length;
const OPEN = "POST /account/pin-unlock/open";
const PUT = "PUT /account/pin-unlock";
const second = () => ({ ...accountRecord("https://vault.test", "sam@example.com"), tokens: { access: "access-2", refresh: "refresh-2" } });

/** Signed in to a server that guards PINs. */
async function guarded(accounts?: Parameters<typeof signedIn>[0], scheme = "chrome-extension") {
  await signedIn(accounts);
  fake.chrome.runtime.getURL = (p: string) => `${scheme}://ABC/${p}`;
  server.features.push("pin_unlock");
  server.bundle = { ...server.bundle, wrapped_account_key: "wrap-1" };
  server.revision++;
  forgetServerFeatures();
  await vault.sync();
  await settle();
}
/** The same with a PIN set. */
async function kept(accounts?: Parameters<typeof signedIn>[0], scheme?: string) {
  await guarded(accounts, scheme);
  expect(await setPin(PIN, "pw")).toStrictEqual({ kept: true });
  expect(record()).toBeDefined();
}
/** The browser closes and opens again: nothing in memory, session storage empty. */
async function restart() {
  await vault.lockAll();
  fake.session.data.clear();
}
const offlineNow = () =>
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("no network");
  });
/** The server gets `route` and applies it, but its answer waits for `go`. */
function hold(route: string) {
  const reached = deferred();
  const go = deferred();
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const answer = await server.fetch(input, init);
    if (`${init.method ?? "GET"} ${new URL(input).pathname.replace(/^\/api/, "")}` === route) {
      reached.resolve();
      await go.promise;
    }
    return answer;
  });
  return { reached: reached.promise, go: () => go.resolve() };
}
const nothingOpen = async () => {
  expect(vault.owner().id).toBe("");
  expect(keysHeld()).toStrictEqual([]);
};

test("the record has exactly the known fields; the PIN, its value for the server and the share are nowhere in storage", async () => {
  await kept();
  const row = server.pins[0]!;
  expect(server.pins).toHaveLength(1);
  expect(Object.keys(record()!).sort()).toStrictEqual(["id", "salt", "sealed", "secret", "v", "wrappedAccountKey"]);
  expect(record()).toMatchObject({ v: 1, id: row.id, wrappedAccountKey: "wrap-1" });
  const all = JSON.stringify([...fake.local.data.entries()]);
  for (const secret of [PIN, row.auth, row.share]) expect(all).not.toContain(secret);
  // The server gets those two and nothing else.
  expect(server.requests.find((r) => r.method === "PUT")!.body).toStrictEqual({ auth: row.auth, share: row.share });
  expect(await vault.state()).toMatchObject({ pinUnlock: true, pinKept: true, pinKeepable: true });
});

test.each(Object.entries(SCHEMES))("%s: after a restart the PIN unlocks, is no user verification, and later locks need no server", async (_name, scheme) => {
  await kept(undefined, scheme);
  await restart();
  expect(await vault.state()).toMatchObject({ status: "locked", pinUnlock: true, pinKept: true });
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  expect(vault.owner().id).toBe("a1");
  expect(keysHeld()).toStrictEqual(["unlocked:a1"]);
  expect(await vault.recentlyVerified()).toBe(false);
  expect(fake.session.data.has("verified:a1")).toBe(false);
  expect(record()).toBeDefined();
  // A copy for this browser session was made again.
  expect(copyIn(fake.session)?.failures).toBe(0);
  await vault.lockAll();
  offlineNow();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  expect(asked(OPEN)).toBe(1);
});

test("wrong PINs after a restart: the server counts, a right one resets it, the fifth in a row ends PIN unlock", async () => {
  await kept();
  await restart();
  expect(await unlockWithPin("111111")).toStrictEqual({ unlocked: false, triesLeft: 4 });
  expect(await unlockWithPin("135791")).toStrictEqual({ unlocked: false, triesLeft: 3 });
  await nothingOpen();
  expect(record()).toBeDefined();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  await restart();
  const answers = [];
  for (let n = 0; n < 5; n++) answers.push(await unlockWithPin(`13579${n}`));
  expect(answers.map((a) => (a.unlocked ? "unlocked" : a.triesLeft))).toStrictEqual([4, 3, 2, 1, 0]);
  expect(record()).toBeUndefined();
  expect(copyIn(fake.session)).toBeUndefined();
  expect(server.pins).toHaveLength(0);
  await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  expect(await vault.state()).toMatchObject({ status: "locked", pinUnlock: false });
});

test("five wrong PINs on the copy of this browser session end both copies, and the server's row", async () => {
  await kept();
  await vault.lockAll();
  for (let n = 0; n < MAX_PIN_TRIES; n++) await unlockWithPin(`13579${n}`);
  expect(copyIn(fake.session)).toBeUndefined();
  expect(record()).toBeUndefined();
  await eventually(() => expect(server.pins).toHaveLength(0));
  expect(asked(OPEN)).toBe(0);
});

test("a PIN that can't be one isn't sent to the server", async () => {
  await kept();
  await restart();
  for (const bad of ["", "12345", "12a456"]) await expectReject(unlockWithPin(bad), (e) => e.code === "bad_pin");
  expect(asked(OPEN)).toBe(0);
});

test("the server can't be reached after a restart: the master password is asked for and the record stays", async () => {
  for (const withCopy of [true, false]) {
    await kept();
    await restart();
    if (!withCopy) await syncCache.clear("a1");
    offlineNow();
    await expectReject(unlockWithPin(PIN), (e) => e.code === "unreachable" && e.message === UNREACHABLE_PIN);
    expect(record()).toBeDefined();
    await nothingOpen();
    vi.stubGlobal("fetch", server.fetch);
    expect(await unlockWithPin(PIN), `offline copy: ${withCopy}`).toStrictEqual({ unlocked: true });
  }
});

test("any other error of the server keeps the record", async () => {
  await kept();
  await restart();
  for (const [status, error] of [
    [429, "rate_limited"],
    [500, "internal"],
    [503, "busy"],
    [400, "bad_request"],
    [404, "not_found"],
  ] as const) {
    server.handlers[OPEN] = () => ({ status, body: { error, message: "no" } });
    await expectReject(unlockWithPin(PIN), (e) => e.code === error);
    expect(record(), error).toBeDefined();
  }
  await nothingOpen();
});

test("pin_off, a share that isn't one and a wrong share end it: the master password is needed", async () => {
  const wrongShare = "A".repeat(43);
  const answers: Record<string, { status?: number; body?: unknown }> = {
    pin_off: { status: 404, body: { error: "pin_off", message: "off" } },
    "a short share": { body: { share: "AAAA" } },
    "no share": { body: {} },
    "a share that is no text": { body: { share: 5 } },
    "another share": { body: { share: wrongShare } },
  };
  for (const [what, answer] of Object.entries(answers)) {
    await kept();
    await restart();
    server.handlers[OPEN] = () => answer;
    await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
    expect(record(), what).toBeUndefined();
    await nothingOpen();
  }
});

test("a bundle that isn't the account's is never installed", async () => {
  await kept();
  await restart();
  const was = control.foreignAccountId;
  control.foreignAccountId = control.accountId;
  try {
    await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  } finally {
    control.foreignAccountId = was;
  }
  expect(record()).toBeUndefined();
  await nothingOpen();
});

test("a malformed record counts as none", async () => {
  await kept();
  const good = record()!;
  await restart();
  for (const bad of [
    "x",
    null,
    [],
    {},
    { ...good, v: 2 },
    { ...good, id: "" },
    { ...good, salt: "AA" },
    { ...good, secret: `${"A".repeat(42)}=` },
    { ...good, sealed: 5 },
    { ...good, wrappedAccountKey: undefined },
  ]) {
    fake.local.data.set("pinUnlock:a1", bad);
    expect((await vault.state()).pinUnlock).toBe(false);
    await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  }
  expect(asked(OPEN)).toBe(0);
});

test("a server without the feature: the PIN lasts for the browser session, and a record from before goes", async () => {
  await kept();
  server.features = server.features.filter((f) => f !== "pin_unlock");
  forgetServerFeatures();
  expect(await setPin("975310", "pw")).toStrictEqual({ kept: false });
  expect(record()).toBeUndefined();
  const state = await vault.state();
  expect(state).toMatchObject({ pinUnlock: true, pinKeepable: false });
  expect(state.pinKept).toBeUndefined();
  await restart();
  await expectReject(unlockWithPin("975310"), (e) => e.code === "pin_unavailable");
});

test('the action "Sign out": the PIN lasts for the browser session and the server is told nothing', async () => {
  await guarded();
  await fake.local.set({ settings: { timeoutAction: "logout" } });
  expect(await setPin(PIN, "pw")).toStrictEqual({ kept: false });
  expect(asked(PUT)).toBe(0);
  expect(record()).toBeUndefined();
  await vault.lockAll();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
});

test("setting a PIN while the server can't be reached changes nothing", async () => {
  await kept();
  const before = { ...record() };
  const copy = copyIn(fake.session);
  offlineNow();
  await expectReject(setPin("975310", "pw"), (e) => e.code === "unreachable");
  expect(record()).toStrictEqual(before);
  expect(copyIn(fake.session)).toStrictEqual(copy);
  // The same when this browser doesn't know what the server can do.
  forgetServerFeatures();
  await fake.local.remove("serverFeatures");
  await expectReject(setPin("975310", "pw"), (e) => e.code === "unreachable");
  expect(record()).toStrictEqual(before);
});

test("an answer without an id sets no PIN", async () => {
  await guarded();
  server.handlers[PUT] = () => ({ body: {} });
  await expectReject(setPin(PIN, "pw"), (e) => /unexpected answer/.test(e.message));
  expect(record()).toBeUndefined();
  expect(copyIn(fake.session)).toBeUndefined();
});

test("a record that can't be written: neither the old PIN nor the new one is left, here or at the server", async () => {
  await kept();
  const set = fake.local.set.bind(fake.local);
  fake.local.set = async (items) => {
    if (Object.keys(items).some((k) => k.startsWith("pinUnlock:"))) throw new Error("Resource::kQuotaBytes quota exceeded");
    return set(items);
  };
  await expectReject(setPin("975310", "pw"), (e) => /couldn't store the PIN/.test(e.message));
  await eventually(() => expect(server.pins).toHaveLength(0));
  expect(asked(PUT)).toBe(2);
  expect(record()).toBeUndefined();
  expect(copyIn(fake.session)).toBeUndefined();
  const state = await vault.state();
  expect(state.pinUnlock).toBe(false);
  expect(state.pinKept).toBeUndefined();
});

test("a server updated since its features were read keeps the PIN set right after", async () => {
  await guarded();
  server.features = server.features.filter((f) => f !== "pin_unlock");
  forgetServerFeatures();
  await vault.sync();
  expect((await vault.state()).pinKeepable).toBe(false);
  // Updated while the vault stays open: this worker still has the answer from before.
  server.features.push("pin_unlock");
  expect(await setPin(PIN, "pw")).toStrictEqual({ kept: true });
  expect(record()?.id).toBe(server.pins[0]!.id);
});

test("a new PIN replaces the old one everywhere", async () => {
  await kept();
  const first = record()!.id;
  await setPin("975310", "pw");
  expect(record()!.id).not.toBe(first);
  expect(server.pins.map((p) => p.id)).toStrictEqual([record()!.id]);
  await restart();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: false, triesLeft: 4 });
  expect(await unlockWithPin("975310")).toStrictEqual({ unlocked: true });
});

test("PINs anyone tries first are refused when they are set, not when they unlock", async () => {
  for (const pin of ["000000", "121212", "123123", "1212121", "123456", "654321", "789012", "321098", "4567890123"]) expect(trivialPin(pin), pin).toBe(true);
  for (const pin of [PIN, "112233", "123457", "135790", "100000", "12341234"]) expect(trivialPin(pin), pin).toBe(false);
  await kept();
  const before = record()!.id;
  await expectReject(setPin("123456", "pw"), (e) => e.code === "bad_pin");
  expect(record()!.id).toBe(before);
  await restart();
  expect(await unlockWithPin("123456")).toStrictEqual({ unlocked: false, triesLeft: 4 });
});

// What ends the record, in each browser: `tells` when the session goes on and the server is told to delete its row.
const REMOVES: [string, boolean, () => Promise<unknown>][] = [
  ["sign out", false, () => vault.logout()],
  ["the timeout's sign-out", false, () => vault.logoutAll()],
  ["change server", false, () => vault.setServer("https://vault.test")],
  ["remove the account", false, () => local.removeAccount("a1")],
  ["forget this browser", true, () => vault.forgetBrowser()],
  ['the timeout "Never"', true, () => popupHandlers.settings.run({ type: "settings", patch: { vaultTimeout: "never" } } as never)],
  ['the action "Sign out"', true, () => popupHandlers.settings.run({ type: "settings", patch: { timeoutAction: "logout" } } as never)],
  ["turning it off", true, () => removePin()],
];
test.each(Object.entries(SCHEMES).flatMap(([browser, scheme]) => REMOVES.map(([what, tells, act]) => ({ browser, what, scheme, tells, act }))))(
  "$browser: $what removes the record",
  async ({ scheme, tells, act }) => {
    await kept(undefined, scheme);
    const row = server.pins[0]!.id;
    await act();
    expect(record()).toBeUndefined();
    if (tells) await eventually(() => expect(server.pins).toHaveLength(0));
    else await settle();
    expect(asked(`DELETE /account/pin-unlock/${row}`)).toBe(tells ? 1 : 0);
    // After a restart nothing is left for a PIN.
    await restart();
    expect((await vault.state()).pinUnlock).toBe(false);
    await expectReject(unlockWithPin(PIN), (e) => ["pin_unavailable", "signed_out"].includes(e.code));
  },
);

test("turning it off works without the server", async () => {
  await kept();
  offlineNow();
  await removePin();
  expect(record()).toBeUndefined();
  expect(copyIn(fake.session)).toBeUndefined();
});

test("a session the server refused ends the record", async () => {
  await kept();
  await restart();
  server.handlers[OPEN] = () => ({ status: 401, body: { error: "unauthorized" } });
  await expectReject(unlockWithPin(PIN), (e) => e.code === "signed_out");
  await eventually(() => expect(record()).toBeUndefined());
  await nothingOpen();
});

test.each(Object.entries(SCHEMES))("%s: new account keys end the record at the next sync; another change of the bundle doesn't", async (_name, scheme) => {
  await kept(undefined, scheme);
  server.bundle = { ...server.bundle, note: "something else" };
  server.revision++;
  await vault.sync();
  await settle();
  expect(record()).toBeDefined();
  server.bundle = { ...server.bundle, wrapped_account_key: "wrap-2" };
  server.revision++;
  await vault.sync();
  await eventually(() => expect(record()).toBeUndefined());
  expect(copyIn(fake.session)).toBeUndefined();
  expect(vault.owner().id, "this session goes on").toBe("a1");
});

test("new account keys found at the unlock: nothing of the PIN is sent, the record goes", async () => {
  await kept();
  await restart();
  await syncCache.clear("a1");
  server.bundle = { ...server.bundle, wrapped_account_key: "wrap-2" };
  await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  expect(asked(OPEN)).toBe(0);
  expect(record()).toBeUndefined();
  await nothingOpen();
});

test("the unlock's own sync brings new account keys: the vault stays open, the record goes", async () => {
  await kept();
  await restart();
  server.bundle = { ...server.bundle, wrapped_account_key: "wrap-2" };
  server.revision++;
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  await vault.sync();
  await eventually(() => expect(record()).toBeUndefined());
  expect(copyIn(fake.session)).toBeUndefined();
  expect(vault.owner().id).toBe("a1");
});

test("two accounts: a switch keeps the record, each opens only with its own PIN and session", async () => {
  await kept({ a1: accountRecord(), a2: second() });
  await vault.switchAccount("a2");
  expect(record()).toBeDefined();
  expect(copyIn(fake.session)).toBeUndefined();
  expect((await vault.state()).pinUnlock).toBe(false);
  await expectReject(unlockWithPin(PIN), (e) => e.code === "pin_unavailable");
  await vault.unlock("pw");
  await setPin("975310", "pw");
  expect(server.pins.map((p) => p.session)).toStrictEqual(["access-1", "access-2"]);
  await restart();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: false, triesLeft: 4 });
  await vault.switchAccount("a1");
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
  expect(vault.owner().id).toBe("a1");
  // Turning it off here leaves the other account's.
  await removePin();
  await eventually(() => expect(server.pins.map((p) => p.session)).toStrictEqual(["access-2"]));
  expect(record("a2")).toBeDefined();
});

test("adding an account keeps the record", async () => {
  await kept();
  await vault.addAccount();
  await vault.cancelAddAccount();
  expect(record()).toBeDefined();
  await restart();
  expect(await unlockWithPin(PIN)).toStrictEqual({ unlocked: true });
});

test("a new session stored for the account ends its record", async () => {
  const signIn = { accountId: "acc-1", keys: "AQID", bundle: {}, email: "alex@example.com", accessToken: "access-9", refreshToken: "refresh-9" };
  await kept();
  // Added again: the sign-in goes into the record the account already has, with another session.
  await vault.addAccount();
  const added = (await local.get()).activeId;
  await local.setServer("https://vault.test");
  await vault.finishDeviceSignIn(added, { ...signIn, bundle: server.bundle } as never);
  expect((await local.get()).activeId).toBe("a1");
  expect((await local.account("a1")).data?.tokens?.access).toBe("access-9");
  expect(record()).toBeUndefined();
});

const never = () => popupHandlers.settings.run({ type: "settings", patch: { vaultTimeout: "never" } } as never) as Promise<unknown>;
/** What can come while the server is asked, with whether the account can still be opened by a PIN afterwards. */
const ENDS = {
  lock: () => vault.lockAll(),
  "sign out": () => vault.logout(),
  "the timeout's sign-out": () => vault.logoutAll(),
  "a switch": () => vault.switchAccount("a2"),
};

test.each(Object.entries(ENDS))("%s while the PIN is being set: it wins, both copies are taken back", async (what, end) => {
  await guarded({ a1: accountRecord(), a2: second() });
  const put = hold(PUT);
  const setting = setPin(PIN, "pw").catch((e) => e.code);
  await put.reached;
  await end();
  put.go();
  expect(await setting).toBe("locked");
  await settle();
  expect(record()).toBeUndefined();
  expect(copyIn(fake.session)).toBeUndefined();
  // Still signed in: the server's row is deleted too. Signed out: it went with the session.
  if (what === "lock" || what === "a switch") await eventually(() => expect(server.pins).toHaveLength(0));
});

test.each(Object.entries(ENDS))("%s while the server checks the PIN: it wins, nothing is left open", async (what, end) => {
  await kept({ a1: accountRecord(), a2: second() });
  await restart();
  const post = hold(OPEN);
  const unlocking = unlockWithPin(PIN).then(
    () => "open",
    (e) => e.code,
  );
  await post.reached;
  await end();
  post.go();
  expect(await unlocking).toBe("locked");
  await settle();
  await nothingOpen();
  expect(copyIn(fake.session)).toBeUndefined();
  // A lock and a switch are no reason to give the PIN up.
  expect(!!record()).toBe(what === "lock" || what === "a switch");
});

test.each(Object.entries({ ...ENDS, "turning it off": () => removePin(), "forget this browser": () => vault.forgetBrowser(), 'the timeout "Never"': never }))(
  "%s at every moment of an unlock with the record: it wins, unless the unlock was through first",
  async (what, end) => {
    const signedOut = what === "sign out" || what === "the timeout's sign-out";
    let k = 1;
    for (; ; k++) {
      await kept({ a1: accountRecord(), a2: second() });
      await restart();
      const { result, reached } = await interruptedAt(fake, k, () => unlockWithPin(PIN), end);
      if (!reached) break;
      // A switch leaves an account that was open already as it is, and so does the record's end.
      if (result === "refused" || signedOut || what === "lock") await nothingOpen();
      if (signedOut) {
        expect(record(), `${what}, ${k}`).toBeUndefined();
        expect(copyIn(fake.session), `${what}, ${k}`).toBeUndefined();
      }
      if (what === "turning it off" || what === "forget this browser" || end === never) expect(record(), `${what}, ${k}`).toBeUndefined();
      if (what === "turning it off" || end === never) expect(copyIn(fake.session), `${what}, ${k}`).toBeUndefined();
    }
    expect(k).toBeGreaterThan(8);
  },
  60_000,
);

test("a PIN unlock with the record that begins at any moment of a sign-out leaves nothing open", async () => {
  for (const end of [ENDS["sign out"], ENDS["the timeout's sign-out"]]) {
    let k = 1;
    for (; ; k++) {
      await kept();
      await restart();
      const { reached } = await interruptedAt(fake, k, end, () => unlockWithPin(PIN));
      if (!reached) break;
      await nothingOpen();
      expect(record(), `${k}`).toBeUndefined();
      expect(copyIn(fake.session), `${k}`).toBeUndefined();
    }
    expect(k).toBeGreaterThan(5);
  }
}, 60_000);

test("signing out, or a setting that ends the record, at every moment of its setup leaves no record", async () => {
  const set = (patch: object) => popupHandlers.settings.run({ type: "settings", patch } as never) as Promise<unknown>;
  const ends = { "sign out": ENDS["sign out"], never: () => set({ vaultTimeout: "never" }), action: () => set({ timeoutAction: "logout" }) };
  for (const [what, end] of Object.entries(ends)) {
    let k = 1;
    for (; ; k++) {
      await guarded();
      const { reached } = await interruptedAt(fake, k, () => setPin(PIN, "pw"), end);
      if (!reached) break;
      // What the setup kept or sent is taken back after its own answer.
      await eventually(() => {
        expect(record(), `${what}, ${k}`).toBeUndefined();
        expect(server.pins, `${what}, ${k}`).toHaveLength(0);
      });
      if (what !== "action") expect(copyIn(fake.session), `${what}, ${k}`).toBeUndefined();
    }
    expect(k).toBeGreaterThan(8);
  }
}, 60_000);

test("choosing Never or Sign out while the PIN is being set: no record is left", async () => {
  for (const patch of [{ vaultTimeout: "never" }, { timeoutAction: "logout" }]) {
    await guarded();
    const put = hold(PUT);
    const setting = setPin(PIN, "pw").then(
      () => "set",
      () => "refused",
    );
    await put.reached;
    await popupHandlers.settings.run({ type: "settings", patch } as never);
    put.go();
    expect(await setting).toBe("refused");
    await eventually(() => expect(server.pins).toHaveLength(0));
    expect(record()).toBeUndefined();
    expect(copyIn(fake.session)).toBeUndefined();
  }
});

test.each(Object.entries(SCHEMES))("%s: at worker start, records of accounts that are gone or signed out go, and all with a setting that ends them", async (_name, scheme) => {
  await kept({ a1: accountRecord(), a2: { ...second(), tokens: null as never } }, scheme);
  const good = record()!;
  await fake.local.set({ "pinUnlock:a2": good, "pinUnlock:gone": good });
  await pinRecords.prune();
  expect([...fake.local.data.keys()].filter((k) => k.startsWith("pinUnlock:"))).toStrictEqual(["pinUnlock:a1"]);
  for (const settings of [{ vaultTimeout: "never" }, { timeoutAction: "logout" }]) {
    await fake.local.set({ settings, "pinUnlock:a1": good });
    await pinRecords.prune();
    expect(record()).toBeUndefined();
  }
});

test("the passkey window's unlock step offers a kept PIN after a restart", async () => {
  const { pinWays } = await import("../src/background/storage");
  await kept();
  await restart();
  const { settings } = await local.get();
  expect(await pinWays("a1", settings)).toStrictEqual({ usable: true, kept: true });
  expect(await pinWays("a1", { ...settings, vaultTimeout: "never" })).toStrictEqual({ usable: false, kept: false });
  expect(await pinWays("a1", { ...settings, timeoutAction: "logout" })).toStrictEqual({ usable: false, kept: false });
});
