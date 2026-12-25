// Locking and restoring keys (background/vault.ts): S9 (a lock during a restore sticks), S11 (Lock locks every
// account) and S4's "recently verified" (only a master password typed in this browser session counts).

import { beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, installChrome } from "./chrome";
import { accountRecord, fakeServer, sessionKeys } from "./fake-server";
import { deferred } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const { control } = await import("./fake-core");
const vault = await import("../src/background/vault");

let fake: FakeChrome;
const pause = () => new Promise((r) => setTimeout(r, 10));

beforeEach(async () => {
  vi.unstubAllGlobals();
  fake = installChrome();
  vi.stubGlobal("fetch", fakeServer().fetch);
});

// Must run first: it holds the core's one-time initialisation open.
test("S9: a lock while a restore is still waiting can't be undone by that restore", async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  const init = deferred();
  control.init = () => init.promise;
  const restoring = vault.ensureUnlocked();
  await pause(); // the restore read the session keys and now waits for the core
  await vault.lockAll();
  init.resolve();
  expect(await restoring).toBe(false);
  expect(control.restored, "keys never installed").toBe(0);
  expect(vault.owner().id).toBe("");
  expect(fake.session.data.has("unlocked:a1")).toBe(false);
  // A later request finds the vault locked, as the user left it.
  expect(await vault.ensureUnlocked()).toBe(false);
});

test('S9: with the timeout "never", a lock during the restore from disk doesn\'t bring the keys back', async () => {
  await fake.local.set({ accounts: { a1: { ...accountRecord(), persistedKeys: sessionKeys() } }, active: "a1", settings: { vaultTimeout: "never" } });
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  // Hold the restore after it copied the keys from disk into the session.
  const realSet = fake.chrome.storage.session.set;
  fake.chrome.storage.session.set = async (items: Record<string, unknown>) => {
    await realSet(items);
    if ("unlocked:a1" in items) await held;
  };
  const restoring = vault.ensureUnlocked();
  await pause();
  fake.chrome.storage.session.set = realSet;
  await vault.lockAll();
  release();
  expect(await restoring).toBe(false);
  expect(fake.session.data.has("unlocked:a1")).toBe(false);
  expect((fake.local.data.get("accounts") as Record<string, { persistedKeys: unknown }>).a1?.persistedKeys).toBe(null);
  expect(vault.owner().id).toBe("");
});

test("S11: Lock locks every account, not just the active one", async () => {
  await fake.local.set({ accounts: { a1: accountRecord(), a2: accountRecord("https://other.test") }, active: "a1", settings: { vaultTimeout: "never" } });
  await fake.session.set({ "unlocked:a1": sessionKeys(), "unlocked:a2": sessionKeys() });
  await fake.local.set({ accounts: { a1: { ...accountRecord(), persistedKeys: sessionKeys() }, a2: { ...accountRecord("https://other.test"), persistedKeys: sessionKeys() } } });
  expect(await vault.ensureUnlocked()).toBe(true);
  await vault.lock();
  expect([...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:"))).toStrictEqual([]);
  const accounts = fake.local.data.get("accounts") as Record<string, { persistedKeys: unknown }>;
  expect([accounts.a1?.persistedKeys, accounts.a2?.persistedKeys]).toStrictEqual([null, null]);
  expect(await vault.ensureUnlocked()).toBe(false);
});

test("S4: restored keys are not a recent master-password entry; unlocking is, for 5 minutes", async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  expect(await vault.recentlyVerified()).toBe(false);

  await vault.unlock("pw");
  expect(await vault.recentlyVerified()).toBe(true);
  const at = Date.now();
  const now = vi.spyOn(Date, "now");
  now.mockReturnValue(at + vault.VERIFIED_MS - 1000);
  expect(await vault.recentlyVerified()).toBe(true);
  now.mockReturnValue(at + vault.VERIFIED_MS + 1000);
  expect(await vault.recentlyVerified()).toBe(false);
  now.mockRestore();
});

test('S4: a lock forgets the entry; keys from disk (timeout "never") after a browser restart never count', async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1", settings: { vaultTimeout: "never" } });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  await vault.unlock("pw");
  expect(await vault.recentlyVerified()).toBe(true);
  // "never": the keys are on disk too.
  expect((fake.local.data.get("accounts") as Record<string, { persistedKeys: unknown }>).a1?.persistedKeys).not.toBe(null);

  // Browser restart: session storage is empty, the worker starts again.
  fake.session.data.clear();
  await vault.lockAll().catch(() => {});
  await fake.local.set({ accounts: { a1: { ...accountRecord(), persistedKeys: sessionKeys() } } });
  expect(await vault.ensureUnlocked()).toBe(true);
  expect(await vault.recentlyVerified()).toBe(false);

  // Unlock, then lock: the entry goes with the keys.
  await vault.unlock("pw");
  expect(await vault.recentlyVerified()).toBe(true);
  await vault.lockAll();
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  expect(await vault.recentlyVerified()).toBe(false);
});

test('passkey verification: with timeout "never" the unlocked vault counts, also keys from disk after a restart', async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1", settings: { vaultTimeout: "never" } });
  await fake.local.set({ accounts: { a1: { ...accountRecord(), persistedKeys: sessionKeys() } } });
  // Browser restart: nothing in session storage, the keys come from disk.
  expect(await vault.ensureUnlocked()).toBe(true);
  expect(await vault.recentlyVerified()).toBe(false);
  expect(await vault.passkeyVerified()).toBe(true);
  // Locked: nothing counts.
  await vault.lockAll();
  expect(await vault.passkeyVerified()).toBe(false);
});

test("passkey verification: any other timeout needs a recent master-password entry", async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1", settings: { vaultTimeout: 15 } });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  expect(await vault.passkeyVerified()).toBe(false);
  await vault.unlock("pw");
  expect(await vault.passkeyVerified()).toBe(true);
});

test("S4: checking the master password in the passkey window counts as an entry; a wrong one doesn't", async () => {
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  await expect(vault.verifyMasterPassword("wrong")).rejects.toThrow("Wrong master password or Secret Key.");
  expect(await vault.recentlyVerified()).toBe(false);
  await vault.verifyMasterPassword("pw");
  expect(await vault.recentlyVerified()).toBe(true);
});

test("C18: owner() / stillOwner() see a lock or an account switch", async () => {
  await fake.local.set({ accounts: { a1: accountRecord(), a2: accountRecord("https://other.test") }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  const o = vault.owner();
  expect(o.id).toBe("a1");
  expect(vault.stillOwner(o)).toBe(true);
  await vault.switchAccount("a2");
  expect(vault.stillOwner(o)).toBe(false);
  await vault.switchAccount("a1");
  expect(await vault.ensureUnlocked()).toBe(true);
  // Same account again, but loaded anew: a request from before still doesn't count.
  expect(vault.stillOwner(o)).toBe(false);
});

test("logout: switching accounts while the server answers signs out only the account it started on", async () => {
  const { offlineChanges } = await import("../src/background/storage");
  const server = fakeServer();
  await fake.local.set({
    accounts: { a1: accountRecord(), b1: { ...accountRecord(server.base, "sam@example.com"), tokens: { access: "access-b", refresh: "refresh-b" } } },
    active: "a1",
    secretKeys: { [`${server.base}|sam@example.com`]: "sk-b" },
  });
  await offlineChanges.update("b1", () => ({ sealed: "b-edit", count: 1 }));
  const reached = deferred();
  const answer = deferred();
  vi.stubGlobal("fetch", async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.endsWith("/api/auth/logout")) {
      reached.resolve();
      await answer.promise;
    }
    return server.fetch(input, init);
  });
  const done = vault.logout();
  await reached.promise;
  await fake.local.set({ active: "b1" }); // the user switched to B while A's sign-out waits for the server
  answer.resolve();
  await done;
  const logoutCall = server.requests.find((r) => r.path === "/auth/logout");
  expect(logoutCall?.headers.authorization, "the server is told about A").toBe("Bearer access-1");
  const accounts = fake.local.data.get("accounts") as Record<string, { tokens: unknown }>;
  expect(Object.keys(accounts)).toStrictEqual(["b1"]);
  expect(accounts.b1?.tokens).toStrictEqual({ access: "access-b", refresh: "refresh-b" });
  expect(fake.local.data.get("active")).toBe("b1");
  expect(await offlineChanges.get("b1"), "B's unsent edit stays").toStrictEqual({ sealed: "b-edit", count: 1 });
  expect((fake.local.data.get("secretKeys") as Record<string, string>)[`${server.base}|sam@example.com`]).toBe("sk-b");
});

test("a lock wins over a restore that starts while it runs, whatever the moment, also with several accounts and the timeout 'never' (ext-bg-13)", async () => {
  for (const vaultTimeout of [15, "never"]) {
    for (let ticks = 0; ticks < 14; ticks++) {
      fake = installChrome();
      vi.stubGlobal("fetch", fakeServer().fetch);
      const record = (email: string) => ({ ...accountRecord("https://vault.test", email), ...(vaultTimeout === "never" ? { persistedKeys: sessionKeys() } : {}) });
      // The active account is the last in the list.
      await fake.local.set({ accounts: { a1: record("a@example.com"), a2: record("b@example.com"), a3: record("c@example.com") }, active: "a3", settings: { vaultTimeout } });
      await fake.session.set({ "unlocked:a1": sessionKeys(), "unlocked:a2": sessionKeys(), "unlocked:a3": sessionKeys() });
      const locking = vault.lockAll();
      for (let i = 0; i < ticks; i++) await new Promise((r) => setTimeout(r, 0));
      const restoring = vault.ensureUnlocked().catch(() => false);
      await locking;
      await restoring;
      const at = `${vaultTimeout}, ${ticks} ticks`;
      expect(vault.owner().id, at).toBe("");
      expect(await vault.lockStatus(), at).toBe("locked");
      expect(
        [...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:")),
        at,
      ).toStrictEqual([]);
    }
  }
});
