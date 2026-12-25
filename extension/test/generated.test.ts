// Generated passwords kept under "Recent" (background/generated.ts): per account, newest first, at most MAX_RECENT, only
// in session storage and only while unlocked; a lock, a switch or a sign-out removes them. And the "Immediately" timeout
// while a two-step sign-in moves into its own window (background/sign-in-window.ts).

import { beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, FakeEvent, installedChrome, resetChrome } from "./chrome";
import { accountRecord, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
await import("../src/background/main");
const { forgetGenerated, MAX_RECENT, noteGenerated, recentPasswords } = await import("../src/background/generated");
const fake = installedChrome();
const kept = () => [...fake.session.data.keys()].filter((k) => k.startsWith("generated:"));

beforeEach(async () => {
  vi.useRealTimers();
  await vault.lockAll();
  await forgetGenerated();
  resetChrome(fake);
  vi.stubGlobal("fetch", fakeServer().fetch);
  await fake.local.set({ accounts: { a1: accountRecord(), a2: accountRecord("https://vault.test", "sam@example.com") }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys(), "unlocked:a2": sessionKeys() });
});

test("the newest come first, once each, at most MAX_RECENT, with the site only", async () => {
  for (let n = 0; n < MAX_RECENT + 2; n++) await noteGenerated(`pw-${n}`, "https://shop.example.com/sign-up?token=1");
  await noteGenerated("pw-5", "chrome://settings");
  const list = await recentPasswords();
  expect(list).toHaveLength(MAX_RECENT);
  expect(list[0]).toStrictEqual({ value: "pw-5", at: expect.any(Number) });
  expect(list[1]).toMatchObject({ value: `pw-${MAX_RECENT + 1}`, url: "https://shop.example.com" });
  expect(list.filter((r) => r.value === "pw-5")).toHaveLength(1);
  expect(JSON.stringify([...fake.local.data])).not.toContain("pw-5");
});

test("the site of a private window isn't kept with a password copied there", async () => {
  const { copyStrongPassword } = await import("../src/background/commands");
  fake.tabs.set(8, { id: 8, url: "https://private.example/join", windowId: 1, incognito: true });
  fake.tabs.set(9, { id: 9, url: "https://shop.example.com/join", windowId: 2 });
  // The password itself is kept (the fake core always makes the same one).
  await copyStrongPassword(8);
  expect((await recentPasswords()).map((r) => r.url)).toStrictEqual([undefined]);
  await copyStrongPassword(9);
  expect((await recentPasswords()).map((r) => r.url)).toStrictEqual(["https://shop.example.com"]);
});

test("a lock and an account switch remove them; while locked nothing is kept", async () => {
  await noteGenerated("pw-a");
  expect(kept()).toStrictEqual(["generated:a1"]);
  await vault.switchAccount("a2");
  await forgetGenerated("none");
  expect(kept()).toStrictEqual([]);
  await noteGenerated("pw-b");
  expect((await recentPasswords()).map((r) => r.value)).toStrictEqual(["pw-b"]);
  // One noted while PassAuth locks doesn't come back afterwards.
  const late = noteGenerated("pw-c");
  await vault.lockAll();
  await late;
  await noteGenerated("pw-d");
  await forgetGenerated("none");
  expect(kept()).toStrictEqual([]);
});

test('"Immediately": closing the popup locks, but not while a two-step sign-in moves into its own window', async () => {
  const { onConnect } = await import("../src/background/timeout");
  const { moveSignIn } = await import("../src/background/sign-in-window");
  await fake.local.set({ settings: { vaultTimeout: "immediately" } });
  const lock = vi.spyOn(fake.session, "remove");
  const connect = () => {
    const port = { name: "popup", sender: { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }, onMessage: new FakeEvent(), onDisconnect: new FakeEvent() };
    onConnect(port as never);
    return port;
  };
  const locked = () => lock.mock.calls.flat(2).some((k) => String(k).startsWith("unlocked:"));
  const popup = connect();
  await moveSignIn(1);
  vi.useFakeTimers({ toFake: ["Date"] });
  const closing = popup.onDisconnect.dispatch();
  const window = connect();
  await Promise.all(closing);
  expect(locked()).toBe(false);
  // Closing the window itself locks at once.
  await Promise.all(window.onDisconnect.dispatch());
  expect(locked()).toBe(true);
}, 15_000);
