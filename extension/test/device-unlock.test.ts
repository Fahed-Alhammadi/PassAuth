// Quick unlock (background/device-unlock.ts, vault.ts, storage.ts): set up only with the master password, a sealed copy
// on disk that holds no secret, kept through a lock, a browser restart and an account switch, removed by everything that
// ends the session or makes new account keys, and never winning over a lock or sign-out that happens meanwhile.

import { beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, FakeEvent, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer } from "./fake-server";
import { deferred, expectReject } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { checkDevice, removeDevice, setDevice, unlockWithDevice } = await import("../src/background/device-unlock");
const { setPin, unlockWithPin } = await import("../src/background/pin");
const { deviceUnlocks, local, serial } = await import("../src/background/storage");
const { popupHandlers } = await import("../src/background/handlers/popup");
const { forgetServerFeatures, setSessionLostHandler } = await import("../src/background/api");
// As main.ts wires it.
setSessionLostHandler((id) => void vault.clearUnlocked(id));

let fake: FakeChrome;
let server: FakeServer;
const CRED = "Y3JlZGVudGlhbA";
const secret = (n = 7) => btoa(String.fromCharCode(...new Uint8Array(32).fill(n)));
const PRF = secret();
const KEY = "deviceUnlock:a1";
const settle = (ms = 15) => new Promise((r) => setTimeout(r, ms));
const copy = (id = "a1") => fake.local.data.get(`deviceUnlock:${id}`) as Record<string, unknown> | undefined;
const keysHeld = () => [...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:"));
const unlock = (prf = PRF, id = "a1", cred = CRED) => unlockWithDevice(id, cred, prf);

async function signedIn(accounts: Record<string, ReturnType<typeof accountRecord>> = { a1: accountRecord() }) {
  await vault.lockAll().catch(() => {});
  fake = installChrome();
  server = fakeServer();
  server.bundle = { ...server.bundle, wrapped_account_key: "wrap-1" };
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await fake.local.set({ accounts, active: "a1" });
  await vault.unlock("pw");
}
/** Signed in with quick unlock on. */
async function on(accounts?: Record<string, ReturnType<typeof accountRecord>>) {
  await signedIn(accounts);
  await setDevice("pw", CRED, PRF);
  expect(copy()).toBeDefined();
}
const twoAccounts = () => ({ a1: accountRecord(), a2: accountRecord("https://vault.test", "sam@example.com") });
/** New account keys on the server (a new master password or Secret Key made elsewhere). */
function rekey(change: Record<string, unknown> = { wrapped_account_key: "wrap-2" }) {
  server.bundle = { ...server.bundle, ...change };
  server.revision++;
}

beforeEach(() => {
  vi.unstubAllGlobals();
});

test("setup needs the vault unlocked and the right master password, twice; otherwise nothing is written", async () => {
  await signedIn();
  await expectReject(checkDevice("wrong"), (e) => /Wrong master password/.test(e.message));
  await expectReject(setDevice("wrong", CRED, PRF), (e) => /Wrong master password/.test(e.message));
  for (const bad of ["", "AQID", btoa("x".repeat(31)), btoa("x".repeat(33)), secret(0), 5, null])
    await expectReject(setDevice("pw", CRED, bad), (e) => e.code === "not_allowed" && !e.message.includes("eHh4"));
  for (const bad of ["", "a b", "a".repeat(1365), 5]) await expectReject(setDevice("pw", bad, PRF), (e) => e.code === "not_allowed");
  await vault.lockAll();
  await expectReject(checkDevice("pw"), (e) => e.code === "locked");
  await expectReject(setDevice("pw", CRED, PRF), (e) => e.code === "locked");
  expect(copy()).toBeUndefined();
  expect((await vault.state()).deviceUnlock).toBeUndefined();
});

test("the user handle is a digest of this browser's own id for the account: the same each time, another per account", async () => {
  await signedIn(twoAccounts());
  const { userHandle } = await checkDevice("pw");
  expect(atob(userHandle)).toHaveLength(32);
  expect(await checkDevice("pw")).toStrictEqual({ userHandle });
  await vault.switchAccount("a2");
  await vault.unlock("pw");
  expect((await checkDevice("pw")).userHandle).not.toBe(userHandle);
});

test("the record has exactly the known fields; the secret, the keys and the master password are nowhere in storage", async () => {
  await on();
  expect(copy()).toStrictEqual({ v: 1, credentialId: CRED, sealed: `device:u-1:${PRF}`, wrappedAccountKey: "wrap-1" });
  // (The fake core's "sealed" text shows the secret it was sealed under; everything else must not.)
  await fake.local.remove(KEY);
  const all = JSON.stringify([...fake.local.data.entries(), ...fake.session.data.entries()]);
  expect(all).not.toContain(PRF);
  expect(fake.local.data.get("accounts")).toMatchObject({ a1: { persistedKeys: null } });
});

test("a lock and a browser restart keep it; it unlocks and counts as user verification", async () => {
  await on();
  expect((await vault.state()).deviceUnlock).toStrictEqual({ accountId: "a1", credentialId: CRED });
  await vault.lockAll();
  // A browser restart empties session storage.
  fake.session.data.clear();
  expect((await vault.state()).status).toBe("locked");
  expect((await vault.state()).deviceUnlock).toBeDefined();
  expect(await unlock()).toStrictEqual({ unlocked: true });
  expect(await vault.lockStatus()).toBe("unlocked");
  expect(vault.owner().id).toBe("a1");
  expect(keysHeld()).toStrictEqual(["unlocked:a1"]);
  expect(await vault.recentlyVerified()).toBe(true);
  expect(copy()).toBeDefined();
});

test("an account switch keeps it, and each account opens only with its own", async () => {
  await on(twoAccounts());
  await vault.switchAccount("a2");
  expect(copy()).toBeDefined();
  expect((await vault.state()).deviceUnlock).toBeUndefined();
  // Not the active account, and the active one has none.
  expect(await unlock()).toStrictEqual({ unlocked: false });
  expect(await unlock(PRF, "a2")).toStrictEqual({ unlocked: false });
  await vault.unlock("pw");
  await setDevice("pw", "c2Vjb25k", secret(9));
  await vault.lockAll();
  expect(await unlock(PRF, "a2")).toStrictEqual({ unlocked: false });
  expect(await vault.lockStatus()).toBe("locked");
  expect(await unlock(secret(9), "a2", "c2Vjb25k")).toStrictEqual({ unlocked: true });
  expect(vault.owner().id).toBe("a2");
  await vault.lockAll();
  await vault.switchAccount("a1");
  expect(await unlock()).toStrictEqual({ unlocked: true });
});

test.each<[string, () => Promise<unknown>]>([
  ["sign out", () => vault.logout()],
  ["sign out while locked", () => vault.lockAll().then(() => vault.logout())],
  ["the timeout's sign-out", () => vault.logoutAll()],
  ["change server", () => vault.setServer("https://vault.test")],
  ["remove the account", () => local.removeAccount("a1")],
  ["forget this browser", () => vault.forgetBrowser()],
  ['the timeout "Never"', () => popupHandlers.settings.run({ type: "settings", patch: { vaultTimeout: "never" } } as never)],
  ['the action "Sign out"', () => popupHandlers.settings.run({ type: "settings", patch: { timeoutAction: "logout" } } as never)],
  ["turning it off", () => removeDevice()],
])("%s removes it", async (_what, act) => {
  await on();
  await act();
  expect(copy()).toBeUndefined();
  expect((await vault.state()).deviceUnlock).toBeUndefined();
  expect(await unlock()).toStrictEqual({ unlocked: false });
});

test("a session the server refused removes it, while unlocked and while locked", async () => {
  for (const locked of [false, true]) {
    await on();
    if (locked) await vault.lockAll();
    server.handlers["GET /sync/revision"] = () => ({ status: 401, body: { error: "unauthorized" } });
    server.handlers["GET /sync"] = () => ({ status: 401, body: { error: "unauthorized" } });
    server.handlers["POST /auth/refresh"] = () => ({ status: 401, body: { error: "unauthorized" } });
    await (locked ? vault.unlock("nope") : vault.sync()).catch(() => {});
    await settle();
    expect(copy(), `locked: ${locked}`).toBeUndefined();
  }
});

test('"Never" and "Sign out" as the action: not offered, and setup is refused', async () => {
  for (const settings of [{ vaultTimeout: "never" }, { timeoutAction: "logout" }]) {
    await on();
    // As if the copy had survived the change of the setting.
    await fake.local.set({ settings });
    expect((await vault.state()).deviceUnlock).toBeUndefined();
    await expectReject(checkDevice("pw"), (e) => e.code === "not_allowed");
    await expectReject(setDevice("pw", CRED, PRF), (e) => e.code === "not_allowed");
    await vault.lockAll();
    expect(await unlock()).toStrictEqual({ unlocked: false });
    expect(vault.owner().id).toBe("");
  }
});

test("Firefox and Safari: refused in the worker too", async () => {
  for (const scheme of ["moz-extension", "safari-web-extension"]) {
    await on();
    fake.chrome.runtime.getURL = (p: string) => `${scheme}://ABC/${p}`;
    await expectReject(setDevice("pw", CRED, PRF), (e) => e.code === "not_allowed");
    expect(await unlock()).toStrictEqual({ unlocked: false });
    expect((await vault.state()).deviceUnlock).toBeUndefined();
  }
});

test("new account keys remove it at the next sync; any other change of the bundle doesn't", async () => {
  await on();
  rekey({ note: "something else" });
  await vault.sync();
  await settle();
  expect(copy()).toBeDefined();
  rekey();
  await vault.sync();
  await settle();
  expect(copy()).toBeUndefined();
  expect(vault.owner().id, "this session goes on").toBe("a1");
});

test("new account keys found at the unlock: the copy goes, nothing opens", async () => {
  await on();
  await vault.lockAll();
  // The offline copy went (another browser session): the bundle comes from the server.
  const { syncCache } = await import("../src/background/storage");
  await syncCache.clear("a1");
  rekey();
  expect(await unlock()).toStrictEqual({ unlocked: false });
  expect(copy()).toBeUndefined();
  expect(keysHeld()).toStrictEqual([]);
});

test("the unlock's own sync brings new account keys: the vault stays open, the copy goes", async () => {
  await on();
  await vault.lockAll();
  rekey();
  expect(await unlock()).toStrictEqual({ unlocked: true });
  await vault.sync();
  await settle();
  expect(copy()).toBeUndefined();
  expect(vault.owner().id).toBe("a1");
});

test("a secret that doesn't open it removes it; a bundle that isn't the account's too", async () => {
  await on();
  await vault.lockAll();
  expect(await unlock(secret(8))).toStrictEqual({ unlocked: false });
  expect(copy()).toBeUndefined();

  await on();
  await vault.lockAll();
  const { syncCache } = await import("../src/background/storage");
  const stored = (await syncCache.get("a1"))!;
  await syncCache.set("a1", { ...stored, bundle: { ...stored.bundle, account_id: "acc-foreign" } });
  expect(await unlock()).toStrictEqual({ unlocked: false });
  expect(copy()).toBeUndefined();
  expect(keysHeld()).toStrictEqual([]);
});

test("no offline copy: the bundle is fetched, and a server that can't be reached keeps the record", async () => {
  await on();
  await vault.lockAll();
  const { syncCache } = await import("../src/background/storage");
  await syncCache.clear("a1");
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("no network");
  });
  await expectReject(unlock(), (e) => e.code === "unreachable");
  expect(copy()).toBeDefined();
  expect(vault.owner().id).toBe("");
  vi.stubGlobal("fetch", server.fetch);
  expect(await unlock()).toStrictEqual({ unlocked: true });
});

test("another account or another passkey than the stored one is refused, and the copy stays", async () => {
  await on();
  await vault.lockAll();
  expect(await unlock(PRF, "a2")).toStrictEqual({ unlocked: false });
  expect(await unlock(PRF, "a1", "b3RoZXI")).toStrictEqual({ unlocked: false });
  await expectReject(unlock("AQID"), (e) => e.code === "not_allowed");
  expect(copy()).toBeDefined();
  expect(vault.owner().id).toBe("");
});

test("a malformed record counts as none", async () => {
  await on();
  const good = copy()!;
  await vault.lockAll();
  for (const bad of ["x", null, [], {}, { ...good, v: 2 }, { ...good, sealed: 5 }, { ...good, credentialId: "" }, { ...good, wrappedAccountKey: undefined }]) {
    fake.local.data.set(KEY, bad);
    expect((await vault.state()).deviceUnlock).toBeUndefined();
    expect(await unlock()).toStrictEqual({ unlocked: false });
  }
});

/** What can end an unlock on its way, as it happens in the worker. */
const ENDS = {
  lock: () => vault.lockAll(),
  "sign out": () => vault.logout(),
  "the timeout's sign-out": () => vault.logoutAll(),
  // As api.ts does it.
  "a refused session": async () => {
    await local.set({ tokens: null }, "a1");
    await vault.clearUnlocked("a1");
  },
  "a switch": () => vault.switchAccount("a2"),
  "turning it off": () => removeDevice(),
};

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
const nothingOpen = async (at: string) => {
  expect(vault.owner().id, at).toBe("");
  expect(keysHeld(), at).toStrictEqual([]);
  expect(await vault.anyUnlocked(), at).toBe(false);
};
const opens = () => unlock().then((r) => (r.unlocked ? ("open" as const) : ("refused" as const)));

test.each(Object.keys(ENDS) as (keyof typeof ENDS)[])(
  "%s at every moment of an unlock: it wins, unless the unlock was through first",
  async (what) => {
    let k = 1;
    for (; ; k++) {
      await on(twoAccounts());
      await vault.lockAll();
      const { result, reached } = await interrupted(k, opens, ENDS[what]);
      if (!reached) break;
      // A switch and turning it off leave an account that was open already as it is.
      if (result !== "open" || (what !== "turning it off" && what !== "a switch")) await nothingOpen(`${what}, ${k}`);
      if (what !== "lock" && what !== "a switch") expect(copy(), `${what}, ${k}`).toBeUndefined();
    }
    expect(k).toBeGreaterThan(8);
  },
  30_000,
);

test("a sign-out that began before the unlock, its removals still waiting in the storage queue: it wins", async () => {
  for (const what of ["a refused session", "sign out", "the timeout's sign-out"] as const) {
    await on();
    await vault.lockAll();
    const held = deferred();
    void serial(() => held.promise);
    // The keys' part of it (the server and the queued writes come around it).
    const ending = what === "the timeout's sign-out" ? vault.logoutAll() : vault.clearUnlocked("a1");
    await settle();
    const opening = opens().catch(() => "refused");
    await settle();
    held.resolve();
    expect(await opening, what).toBe("refused");
    await ending;
    await nothingOpen(what);
  }
});

test("the same when the server has new account keys too: that is no reason to stay open", async () => {
  await on();
  await vault.lockAll();
  rekey();
  const held = deferred();
  void serial(() => held.promise);
  const ending = vault.clearUnlocked("a1");
  await settle();
  const opening = opens().catch(() => "refused");
  // Long enough for the unlock's own sync to bring the new keys.
  await settle(60);
  held.resolve();
  expect(await opening).toBe("refused");
  await ending;
  await nothingOpen("rekeyed");
});

test("a quick unlock or a PIN unlock that begins at any moment of a sign-out leaves nothing open", async () => {
  const unlocks = { quick: opens, pin: () => unlockWithPin("246810") };
  for (const [name, begin] of Object.entries(unlocks)) {
    for (const [what, end] of Object.entries({ "sign out": () => vault.logout(), "the timeout's sign-out": () => vault.logoutAll() })) {
      let k = 1;
      for (; ; k++) {
        await on();
        await setPin("246810", "pw");
        await vault.lockAll();
        const { reached } = await interrupted(k, end, begin);
        if (!reached) break;
        await nothingOpen(`${name}, ${what}, ${k}`);
        expect(copy(), `${name}, ${what}, ${k}`).toBeUndefined();
      }
      expect(k).toBeGreaterThan(5);
    }
  }
}, 60_000);

test("a PIN is only ever set for the account whose master password was checked", async () => {
  await signedIn(twoAccounts());
  const set = fake.session.set;
  fake.session.set = (async (v: Record<string, unknown>) => {
    await set.call(fake.session, v);
    if (!("verified:a1" in v)) return;
    // Right after a1's password was right: another account is opened.
    fake.session.set = set;
    await vault.switchAccount("a2");
    await vault.unlock("pw");
  }) as never;
  await expectReject(setPin("246810", "pw"), (e) => e.code === "locked");
  expect(vault.owner().id).toBe("a2");
  expect([...fake.session.data.keys()].filter((k) => k.startsWith("pin:"))).toStrictEqual([]);
});

test("signing out, or a setting that ends quick unlock, at every moment of its setup leaves no copy", async () => {
  const set = (patch: object) => popupHandlers.settings.run({ type: "settings", patch } as never) as Promise<unknown>;
  const ends = { ...ENDS, never: () => set({ vaultTimeout: "never" }), action: () => set({ timeoutAction: "logout" }) };
  for (const what of ["sign out", "a refused session", "never", "action"] as const) {
    let k = 1;
    for (; ; k++) {
      await signedIn();
      const { reached } = await interrupted(k, () => setDevice("pw", CRED, PRF), ends[what]);
      if (!reached) break;
      expect(copy(), `${what}, ${k}`).toBeUndefined();
    }
    expect(k).toBeGreaterThan(5);
  }
}, 30_000);

test("a PIN unlock notices a sign-out too, at every moment, although nothing was loaded when it came", async () => {
  let k = 1;
  for (; ; k++) {
    await signedIn();
    await setPin("246810", "pw");
    await vault.lockAll();
    const { reached } = await interrupted(k, () => unlockWithPin("246810"), ENDS["a refused session"]);
    if (!reached) break;
    await nothingOpen(`${k}`);
  }
  expect(k).toBeGreaterThan(4);
}, 30_000);

test("clearUnlocked raises the generation also while nothing is loaded", async () => {
  await signedIn();
  await vault.lockAll();
  const before = vault.owner().generation;
  const clearing = vault.clearUnlocked("a1");
  expect(vault.owner().generation).toBe(before + 1);
  await clearing;
});

test("worker start: copies of accounts that are gone or signed out are removed, the others stay", async () => {
  await on(twoAccounts());
  const good = copy();
  await fake.local.set({ "deviceUnlock:a2": good, "deviceUnlock:gone": good, other: 1 });
  await local.set({ tokens: null }, "a2");
  await deviceUnlocks.prune();
  expect([...fake.local.data.keys()].filter((k) => k.startsWith("deviceUnlock:"))).toStrictEqual([KEY]);
  expect(fake.local.data.get("other")).toBe(1);
  // Stopped after the setting was written and before the copies went: they must not come back with another setting.
  for (const settings of [{ timeoutAction: "logout" }, { vaultTimeout: "never" }]) {
    await on();
    await fake.local.set({ settings });
    await deviceUnlocks.prune();
    expect(copy()).toBeUndefined();
  }
});

test('"Immediately": the toolbar popup may close for the quick unlock window without locking the vault first', async () => {
  const { onConnect } = await import("../src/background/timeout");
  await on();
  await fake.local.set({ settings: { vaultTimeout: "immediately" } });
  const opened: string[] = [];
  const create = fake.chrome.windows.create;
  fake.chrome.windows.create = async (p) => {
    opened.push(String(p.url));
    return create(p);
  };
  const connect = () => {
    const port = { name: "popup", sender: { id: fake.chrome.runtime.id, url: fake.chrome.runtime.getURL("popup.html") }, onMessage: new FakeEvent(), onDisconnect: new FakeEvent() };
    onConnect(port as never);
    return port;
  };
  const open = (quick: "setup" | "unlock") => popupHandlers["device:window"].run({ type: "device:window", quick, windowId: 1 } as never);
  const popup = connect();
  await open("unlock");
  expect(opened.at(-1)).toBe(fake.chrome.runtime.getURL("popup.html?popout=1&quick=unlock"));
  await open("setup");
  expect(opened.at(-1)).toBe(fake.chrome.runtime.getURL("popup.html?popout=1&quick=setup"));
  const closing = popup.onDisconnect.dispatch();
  await settle();
  const own = connect();
  await Promise.all(closing);
  expect(await vault.anyUnlocked()).toBe(true);
  // Closing the window itself locks at once.
  await Promise.all(own.onDisconnect.dispatch());
  expect(await vault.anyUnlocked()).toBe(false);
}, 30_000);

test("403 two_step_required after a quick unlock shows the existing screen, as after any unlock", async () => {
  const { noteTwoStepRequired } = await import("../src/background/policies");
  const { setTwoStepHandler } = await import("../src/background/api");
  setTwoStepHandler(noteTwoStepRequired);
  await on();
  await vault.lockAll();
  for (const route of ["GET /sync", "GET /sync/revision"]) server.handlers[route] = () => ({ status: 403, body: { error: "two_step_required", message: "set up two-step login" } });
  expect(await unlock()).toStrictEqual({ unlocked: true });
  await vault.sync().catch(() => {});
  expect(await vault.state()).toMatchObject({ status: "unlocked", twoStepRequired: true });
});

test("a lowered longest timeout: the copy stays and the timer starts at the unlock", async () => {
  await on();
  await vault.lockAll();
  await fake.local.set({ settings: { vaultTimeout: 5 } });
  const { dispatch } = await import("../src/background/router");
  const reply = await dispatch({ type: "device:unlock", accountId: "a1", credentialId: CRED, prf: PRF }, {
    id: fake.chrome.runtime.id,
    url: fake.chrome.runtime.getURL("popup.html?popout=1"),
  } as never);
  expect(reply).toStrictEqual({ ok: true, data: { unlocked: true } });
  expect(fake.alarms.get("autolock")?.delayInMinutes).toBe(5);
  expect(copy()).toBeDefined();
});
