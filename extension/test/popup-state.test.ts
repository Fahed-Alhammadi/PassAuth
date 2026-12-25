// The popup's state never waits for a server (ext-bg-1): with a server that drops every packet it is answered from what
// this browser knows, the servers are asked afterwards, and an open popup is told when that changed something. And the
// vault timeout "On system lock" where the browser can't do it (ext-bg-2: Firefox and Safari).

import { beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { dispatch } = await import("../src/background/router");
const { FAILED_MS, forgetFailure, forgetServerFeatures, knownServerInfo, serverInfo } = await import("../src/background/api");
const { replaceSystemLock } = await import("../src/background/policies");

let fake: FakeChrome;
let server: FakeServer;
const popup = () => ({ id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }) as chrome.runtime.MessageSender;
const ask = async (msg: Record<string, unknown>) => (await dispatch(msg, popup())) as { ok: boolean; code?: string; message?: string; data: any };

/** Packets are dropped: nothing answers until the request's own timeout. Returns the addresses asked. */
function dropped() {
  const asked: string[] = [];
  vi.stubGlobal("fetch", (input: string) => {
    asked.push(String(input));
    return new Promise(() => {});
  });
  return asked;
}
const refused = () => {
  const asked: string[] = [];
  vi.stubGlobal("fetch", async (input: string) => {
    asked.push(String(input));
    throw new TypeError("Failed to fetch");
  });
  return asked;
};
const within = <T>(p: Promise<T>, ms = 1000) => Promise.race([p, new Promise<"waited">((r) => setTimeout(() => r("waited"), ms))]);
const policies = (max: number) => {
  server.handlers["GET /config"] = () => ({
    body: { name: "PassAuth", api: 2, features: [...server.features, "signed_sharing", "policies", "avatar", "icons"], policies: { max_vault_timeout_minutes: max } },
  });
};

beforeEach(async () => {
  vi.unstubAllGlobals();
  await vault.lockAll().catch(() => {});
  fake = installChrome();
  server = fakeServer();
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
});

test("a server that drops every packet: the locked and the unlocked popup show at once, from what was known", async () => {
  policies(60);
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
  // A new worker, the server out of reach.
  await vault.lockAll();
  forgetServerFeatures();
  dropped();
  const locked = await within(ask({ type: "state" }));
  expect(locked).toMatchObject({ ok: true, data: { status: "locked", timeoutLimit: 60, iconsShown: true } });

  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await within(ask({ type: "state" }))).toMatchObject({ ok: true, data: { status: "unlocked", timeoutLimit: 60, avatarEditable: true } });
  // The list opens from the offline copy, too.
  expect(await within(ask({ type: "items", url: "https://example.com/" }))).toMatchObject({ ok: true });
});

test("the last known longest timeout applies without the server; a lower one found out afterwards is told to the open popup", async () => {
  policies(60);
  await serverInfo(server.base);
  forgetServerFeatures();
  await fake.local.set({ settings: { vaultTimeout: "never" } });
  dropped();
  expect((await within(ask({ type: "state" }))) as object).toMatchObject({ data: { timeoutLimit: 60, timeoutLowered: "never", settings: { vaultTimeout: 60 } } });
  // (What was asked of the unreachable server after that answer is on its way by now.)
  await new Promise((r) => setTimeout(r, 50));

  forgetServerFeatures();
  policies(30);
  vi.stubGlobal("fetch", server.fetch);
  expect((await ask({ type: "state" })).data.timeoutLimit).toBe(60);
  await vi.waitFor(() => expect(fake.session.data.has("stateChanged")).toBe(true));
  expect((await ask({ type: "state", check: "none" })).data).toMatchObject({ timeoutLimit: 30, settings: { vaultTimeout: 30 } });
});

test("nothing changed: the popup isn't told; check 'none' asks no server, 'wait' asks first", async () => {
  policies(30);
  expect((await ask({ type: "state", check: "wait" })).data.timeoutLimit).toBe(30);
  await ask({ type: "state" });
  await new Promise((r) => setTimeout(r, 100));
  expect(fake.session.data.has("stateChanged")).toBe(false);
  forgetServerFeatures();
  const before = server.requests.length;
  await ask({ type: "state", check: "none" });
  await new Promise((r) => setTimeout(r, 50));
  expect(server.requests.length).toBe(before);
});

test("a server that didn't answer is asked once in a while, sooner after `forgetFailure` or any answer from it", async () => {
  await serverInfo(server.base);
  forgetServerFeatures();
  const asked = refused();
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime(1_000_000);
    for (let i = 0; i < 4; i++) expect(await serverInfo(server.base)).toBe(null);
    expect(asked).toHaveLength(1);
    // What was known stays known.
    expect((await knownServerInfo(server.base))?.features.has("signed_sharing")).toBe(true);
    vi.setSystemTime(1_000_000 + FAILED_MS + 1);
    await serverInfo(server.base);
    expect(asked).toHaveLength(2);
    forgetFailure();
    await serverInfo(server.base);
    expect(asked).toHaveLength(3);
    // It answers a request (known features let it through): its config is asked for again.
    vi.stubGlobal("fetch", server.fetch);
    const { api } = await import("../src/background/api");
    await api("/sync/revision");
    expect(await serverInfo(server.base)).not.toBe(null);
  } finally {
    vi.useRealTimers();
  }
});

test("a server never known to sign is still refused while its config can't be read, also from the remembered failure", async () => {
  refused();
  const { api } = await import("../src/background/api");
  for (let i = 0; i < 2; i++) await expect(api("/sync")).rejects.toMatchObject({ code: "unreachable" });
});

test("sign-in and unlock ask a server again that didn't answer a moment ago", async () => {
  refused();
  expect(await serverInfo(server.base)).toBe(null);
  vi.stubGlobal("fetch", server.fetch);
  // No feature list is known: with the failure remembered this would say "can't reach".
  await vault.unlock("pw");
  expect(await vault.lockStatus()).toBe("unlocked");
});

test.each(["moz-extension:", "safari-web-extension:"])("%s 'On system lock' becomes 15 minutes, or the server's lower limit, with a note; the choice is refused", async (scheme) => {
  const real = fake.chrome.runtime.getURL;
  fake.chrome.runtime.getURL = (p: string) => (p ? real(p) : `${scheme}//x/`);
  await fake.local.set({ settings: { vaultTimeout: "system-lock" } });
  expect(await replaceSystemLock()).toBe(true);
  expect((await ask({ type: "state", check: "none" })).data).toMatchObject({ timeoutReplaced: true, settings: { vaultTimeout: 15 } });
  expect(await replaceSystemLock()).toBe(false);

  const r = await ask({ type: "settings", patch: { vaultTimeout: "system-lock" } });
  expect(r).toMatchObject({ ok: false, code: "not_allowed" });
  expect((fake.local.data.get("settings") as { vaultTimeout: unknown }).vaultTimeout).toBe(15);
  // The user chooses again: the note goes, and the timer runs with the new time.
  expect(await ask({ type: "settings", patch: { vaultTimeout: 5 } })).toMatchObject({ ok: true });
  expect((await ask({ type: "state", check: "none" })).data.timeoutReplaced).toBeUndefined();
  expect(fake.alarms.get("autolock")?.delayInMinutes).toBe(5);

  policies(10);
  forgetServerFeatures();
  await serverInfo(server.base);
  await fake.local.set({ settings: { vaultTimeout: "system-lock" } });
  expect(await replaceSystemLock()).toBe(true);
  expect((fake.local.data.get("settings") as { vaultTimeout: unknown }).vaultTimeout).toBe(10);
});

test("Chrome keeps 'On system lock'", async () => {
  await fake.local.set({ settings: { vaultTimeout: "system-lock" } });
  expect(await replaceSystemLock()).toBe(false);
  expect(await ask({ type: "settings", patch: { vaultTimeout: "system-lock" } })).toMatchObject({ ok: true, data: { vaultTimeout: "system-lock" } });
});

test("the timeout 'Never' after a browser start (the keys are on disk only): the popup shows the vault, not the lock screen", async () => {
  await fake.local.set({ accounts: { a1: { ...accountRecord(), persistedKeys: sessionKeys() } }, active: "a1", settings: { vaultTimeout: "never" } });
  expect((await ask({ type: "state", check: "none" })).data.status).toBe("unlocked");
  expect(await ask({ type: "items" })).toMatchObject({ ok: true });
});
