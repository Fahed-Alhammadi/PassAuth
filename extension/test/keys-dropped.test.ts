// What main.ts ends together with the keys: inline menus open in a page close at a lock, a sign-out and a switch; the
// security key window of an unfinished sign-in closes with them. (That the popup closing for it is no lock:
// key-sign-in.test.ts.)

import { beforeEach, expect, test, vi } from "vitest";
import { EXTENSION_ID, installedChrome, resetChrome } from "./chrome";
import { accountRecord, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
await import("../src/background/main");
const { openInline } = await import("../src/background/inline-menu");
const { KEY_WAIT_KEY } = await import("../src/background/two-step-key");
const fake = installedChrome();
const settle = () => new Promise((r) => setTimeout(r, 15));
const menus = () => [...fake.session.data.keys()].filter((k) => k.startsWith("menu:"));

beforeEach(async () => {
  await vault.lockAll();
  await settle();
  resetChrome(fake);
  vi.stubGlobal("fetch", fakeServer().fetch);
  await fake.local.set({ accounts: { a1: accountRecord(), a2: accountRecord("https://vault.test", "sam@example.com") }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys(), "unlocked:a2": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
});

const ENDS = { lock: () => vault.lockAll(), "sign-out": () => vault.logout(), switch: () => vault.switchAccount("a2") };

test.each(Object.keys(ENDS) as (keyof typeof ENDS)[])("%s: a menu listing this account's logins doesn't stay", async (what) => {
  const url = "https://shop.example.com/";
  await openInline({ id: EXTENSION_ID, tab: { id: 5, url }, frameId: 0, documentId: "d", url, origin: "https://shop.example.com" } as never, { kind: "login" });
  expect(menus()).toHaveLength(1);
  await ENDS[what]();
  await settle();
  expect(menus()).toHaveLength(0);
});

const waiting = (purpose: string) => ({ [KEY_WAIT_KEY]: { id: "h", tabId: 7, windowId: 70, done: "https://vault.test/two-step/key/done", challenge: "AQ", state: "s", purpose } });
const waits = () => fake.session.data.has(KEY_WAIT_KEY);

test.each(["lock", "switch"] as const)("%s: the security key window of a sign-in goes (its keys are gone)", async (what) => {
  await fake.session.set(waiting("login"));
  await ENDS[what]();
  await settle();
  expect(waits()).toBe(false);
});

test("the security key window for an approval from another device stays at a lock, and goes when the user switches accounts", async () => {
  await fake.session.set(waiting("device"));
  await vault.lockAll();
  await settle();
  expect(waits()).toBe(true);
  await vault.switchAccount("a2");
  await settle();
  expect(waits()).toBe(false);
});
