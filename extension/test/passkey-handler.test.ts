// Passkey requests (background/passkey-handler.ts) with the vault mocked: S4 (user verification is real), C18
// (a request belongs to the account unlocked when it came, at most 4 minutes), S16 (new logins are named after
// the host, not the page's rp.name), S12 (page-supplied names are capped), L-3 (a tab whose user cancelled gets no
// window again without a fresh user gesture, for a while).

import { beforeEach, expect, test, vi } from "vitest";
import type { MenuPage } from "../src/background/passkey-handler";
import { b64uEncode } from "../src/background/passkeys";
import { codeOf, PASSWORD_REQUIRED } from "../src/shared/errors";
import type { CreateRequest, GetRequest, PasskeyRuntimeReply } from "../src/shared/passkey-types";
import { installedChrome } from "./chrome";
import { fromB64u } from "./helpers";

const v = vi.hoisted(() => {
  const data = { open: true, status: "locked", verified: false, generation: 1, created: [] as any[], quota: false, entries: [] as any[] };
  return {
    data,
    ensureUnlocked: async () => data.open,
    lockStatus: async () => (data.open ? "unlocked" : data.status),
    allEntries: () => data.entries,
    getEntry: () => undefined,
    canWrite: () => true,
    isPersonal: () => true,
    vaultName: () => "Personal",
    owner: () => ({ id: "a1", generation: data.generation }),
    stillOwner: (o: { generation: number }) => o.generation === data.generation,
    recentlyVerified: async () => data.verified,
    passkeyVerified: async () => data.verified,
    verifyMasterPassword: async (password: string) => {
      if (password !== "pw") throw new Error("Wrong master password or Secret Key.");
      data.verified = true;
    },
    createItem: async (item: any) => {
      // The server's storage limit (403 quota_exceeded), as api.ts words it.
      if (data.quota) throw Object.assign(new Error("You've reached this server's storage limit. Delete items or ask the server's admin."), { code: "quota_exceeded" });
      data.created.push(item);
      return "id";
    },
    changeItem: async () => {},
    sync: async () => {},
  };
});
vi.mock("../src/background/vault", () => v);
const w = vi.hoisted(() => ({ opened: [] as string[] }));
vi.mock("../src/shared/windows", () => ({
  openUnderToolbar: async (url: string) => {
    w.opened.push(url);
    return { id: 77 };
  },
}));

const { BACKOFF_MS, backedOff, cancelPasskey, cancelPasskeysInTab, decide, handlePasskey, menuPasskeys, pendingRequest, signInFromMenu, timeoutOf, unlockedRequest, MAX_TIMEOUT_MS } = await import(
  "../src/background/passkey-handler"
);

const ORIGIN = "https://login.example.com";
const createOptions = (uv?: string, extra: Record<string, unknown> = {}) => ({
  rp: { id: "example.com", name: "Example Corp" },
  user: { id: b64uEncode(new TextEncoder().encode("user-1")), name: "alex@example.com", displayName: "Alex" },
  challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))),
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  ...(uv ? { authenticatorSelection: { userVerification: uv } } : {}),
  ...extra,
});

let tab = 100;
/** Start a creation request; resolves once its window "opened" with the request id. */
async function start(options: Record<string, unknown>, origin = ORIGIN) {
  const before = w.opened.length;
  // Whatever a page sends: the handler checks it.
  const reply = handlePasskey({ type: "passkey:create", options: options as unknown as CreateRequest, origin, topLevel: true, tabId: ++tab, frameId: 0, bridgeId: "b", activated: true });
  for (let i = 0; i < 50 && w.opened.length === before; i++) await new Promise((r) => setTimeout(r, 1));
  const id = /#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]!;
  return { id, reply };
}

const flags = (reply: PasskeyRuntimeReply) => {
  if (!("result" in reply)) throw new Error(`no result: ${JSON.stringify(reply)}`);
  return fromB64u(reply.result.response.authenticatorData)[32] ?? 0;
};
const UV = 0x04;

beforeEach(() => {
  v.data.open = true;
  v.data.verified = false;
  v.data.generation = 1;
  v.data.created = [];
  v.data.quota = false;
  v.data.entries = [];
});

test("a passkey the server's storage limit refuses: the site gets an error, the page a plain note naming no vault data", async () => {
  const fake = installedChrome();
  fake.sentToTabs.length = 0;
  v.data.quota = true;
  const { id, reply } = await start(createOptions());
  await decide(id, true, "new");
  expect("error" in (await reply)).toBe(true);
  expect(v.data.created).toHaveLength(0);
  expect(fake.sentToTabs.filter((s) => s.message.type === "toast").map((s) => [s.tabId, s.message.text])).toStrictEqual([
    [tab, "PassAuth couldn't save the passkey. You've reached this server's storage limit. Delete items or ask the server's admin."],
  ]);
});

test("S4 required, master password not entered recently: the window asks, it is checked, UV is set", async () => {
  const { id, reply } = await start(createOptions("required"));
  expect((await pendingRequest(id))?.needsPassword).toBe(true);
  // Accepting without the password: asked for it.
  const e = await decide(id, true, "new").catch((err) => err);
  expect(codeOf(e)).toBe(PASSWORD_REQUIRED);
  await expect(decide(id, true, "new", false, "wrong")).rejects.toThrow("Wrong master password or Secret Key.");
  await decide(id, true, "new", false, "pw");
  expect(flags(await reply) & UV).toBe(UV);
});

test("S4 required, entered recently: no prompt, UV set", async () => {
  v.data.verified = true;
  const { id, reply } = await start(createOptions("required"));
  expect((await pendingRequest(id))?.needsPassword).toBe(false);
  await decide(id, true, "new");
  expect(flags(await reply) & UV).toBe(UV);
});

test("S4 required, the few minutes run out while the window is open: asked then", async () => {
  v.data.verified = true;
  const { id, reply } = await start(createOptions("required"));
  v.data.verified = false;
  expect(codeOf(await decide(id, true, "new").catch((err) => err))).toBe(PASSWORD_REQUIRED);
  expect((await pendingRequest(id))?.needsPassword).toBe(true);
  await decide(id, true, "new", false, "pw");
  expect(flags(await reply) & UV).toBe(UV);
});

test("S4 preferred (and missing): UV only when the password was entered recently", async () => {
  for (const uv of ["preferred", undefined]) {
    v.data.verified = false;
    let { id, reply } = await start(createOptions(uv));
    expect((await pendingRequest(id))?.needsPassword).toBe(false);
    await decide(id, true, "new");
    expect(flags(await reply) & UV, `${uv} not verified`).toBe(0);
    v.data.verified = true;
    ({ id, reply } = await start(createOptions(uv)));
    await decide(id, true, "new");
    expect(flags(await reply) & UV, `${uv} verified`).toBe(UV);
  }
});

test("S4 discouraged: never UV", async () => {
  v.data.verified = true;
  const { id, reply } = await start(createOptions("discouraged"));
  await decide(id, true, "new");
  expect(flags(await reply) & UV).toBe(0);
});

test("C18: locked or switched while the window was open → nothing is created or saved", async () => {
  const { id, reply } = await start(createOptions());
  v.data.generation = 2; // lock / account switch
  await decide(id, true, "new");
  expect(await reply).toMatchObject({ error: { name: "NotAllowedError" } });
  expect(v.data.created).toHaveLength(0);
});

test("C18: the window waits for the page's timeout, at most 4 minutes", () => {
  expect(MAX_TIMEOUT_MS).toBe(240_000);
  expect(timeoutOf({ timeout: 600_000 })).toBe(240_000);
  expect(timeoutOf({ timeout: 60_000 })).toBe(60_000);
  expect(timeoutOf({ timeout: 1 })).toBe(10_000);
  expect(timeoutOf({})).toBe(120_000);
});

test("S16: a new login for a passkey is named after the host, never after the page's rp.name", async () => {
  for (const [origin, name] of [
    ["https://login.example.com", "login.example.com"],
    ["https://www.example.com", "example.com"],
  ]) {
    const { id, reply } = await start(createOptions(undefined, { rp: { id: "example.com", name: "Your Bank — sign in" } }), origin);
    await decide(id, true, "new");
    await reply;
    expect(v.data.created.at(-1).name).toBe(name);
    expect(v.data.created.at(-1).login.urls).toStrictEqual([{ url: origin, match: "default" }]);
  }
});

test("S12: page-supplied passkey names are cut to 256 characters before they are stored", async () => {
  const long = "x".repeat(5000);
  const { id, reply } = await start(createOptions(undefined, { rp: { id: "example.com", name: long }, user: { id: b64uEncode(new Uint8Array([1])), name: long, displayName: long } }));
  expect((await pendingRequest(id))?.userName.length).toBeLessThanOrEqual(64);
  await decide(id, true, "new");
  await reply;
  const passkey = v.data.created.at(-1).login.passkeys[0];
  expect([passkey.rp_name.length, passkey.user_name.length, passkey.user_display_name.length]).toStrictEqual([256, 256, 256]);
});

test("a request left by a page that has gone (reload, navigation) doesn't block its tab; closing the tab ends its request", async () => {
  // Found in a real browser: after a reload, "Another passkey request is already open in this tab" until the old
  // window (hidden behind the browser) timed out.
  const t = ++tab;
  const ask = (documentId: string) =>
    handlePasskey({ type: "passkey:create", options: createOptions() as unknown as CreateRequest, origin: ORIGIN, topLevel: true, tabId: t, frameId: 0, bridgeId: "b", documentId, activated: true });
  const opened = async (before: number) => {
    for (let i = 0; i < 50 && w.opened.length === before; i++) await new Promise((r) => setTimeout(r, 1));
    return /#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]!;
  };
  let before = w.opened.length;
  const first = ask("doc-1");
  const firstId = await opened(before);
  // The same page asking again while its window is open: refused.
  expect(await ask("doc-1")).toStrictEqual({ error: { name: "NotAllowedError", message: "Another passkey request is already open in this tab." } });
  // The tab now shows another document: the old request ends (its window closes) and the new one opens.
  before = w.opened.length;
  const second = ask("doc-2");
  expect(await first).toStrictEqual({ error: { name: "NotAllowedError", message: "The request was cancelled." } });
  expect(await pendingRequest(firstId)).toBeNull();
  const secondId = await opened(before);
  expect(await pendingRequest(secondId)).not.toBeNull();
  cancelPasskeysInTab(t);
  expect(await second).toStrictEqual({ error: { name: "NotAllowedError", message: "The request was cancelled." } });
  expect(await pendingRequest(secondId)).toBeNull();
});

// ------------------------------------------------------------------ L-3: no window again and again

/** A sign-in request from tab `t` (with or without a user gesture just before); resolves with the window's id, or null when none opened. */
async function signIn(t: number, activated: boolean, bridgeId = "g") {
  const before = w.opened.length;
  const options = { challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))), rpId: "example.com" } as unknown as GetRequest;
  const reply = handlePasskey({ type: "passkey:get", options, origin: ORIGIN, topLevel: true, tabId: t, frameId: 0, bridgeId, activated });
  let settled = false;
  void reply.then(() => (settled = true));
  for (let i = 0; i < 50 && w.opened.length === before && !settled; i++) await new Promise((r) => setTimeout(r, 1));
  return { reply, id: w.opened.length > before ? /#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]! : null };
}

/** A passkey for example.com, created the normal way, in the vault. */
async function withPasskey() {
  const { id, reply } = await start(createOptions());
  await decide(id, true, "new");
  await reply;
  v.data.entries = [{ id: "e1", item: v.data.created.at(-1), vaultId: "v-own", revision: 1, enc: {} }];
}

const CANCELLED = { error: { name: "NotAllowedError", message: "The request was cancelled." } };

test("L-3: after the user cancels, the tab's sign-in requests without a fresh gesture are refused at once, for a while", async () => {
  await withPasskey();
  const t = ++tab;
  // A two-step page asks as it loads (no gesture): the window opens; the user cancels.
  let r = await signIn(t, false);
  expect(r.id).not.toBeNull();
  await decide(r.id!, false);
  expect(await r.reply).toStrictEqual(CANCELLED);
  expect(backedOff(t)).toBe(true);
  // The page asks again at once, and again: no window.
  for (const _ of [1, 2]) {
    r = await signIn(t, false);
    expect(r.id).toBeNull();
    expect(await r.reply).toStrictEqual(CANCELLED);
  }
  // Another tab isn't held back.
  expect(backedOff(t + 1)).toBe(false);
  // With a click or key press just before (the user asked again), the window opens; this time the user signs in.
  r = await signIn(t, true);
  expect(r.id).not.toBeNull();
  await decide(r.id!, true, "e1");
  expect("result" in (await r.reply)).toBe(true);
  // That clears the hold.
  expect(backedOff(t)).toBe(false);
});

test("L-3: the hold doubles with every cancel (30 s, 60 s, …, at most 10 minutes) and ends by itself", async () => {
  await withPasskey();
  const t = ++tab;
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime(1_000_000);
    let r = await signIn(t, true);
    await decide(r.id!, false);
    await r.reply;
    vi.setSystemTime(1_000_000 + BACKOFF_MS - 1);
    expect(backedOff(t)).toBe(true);
    vi.setSystemTime(1_000_000 + BACKOFF_MS + 1);
    expect(backedOff(t)).toBe(false);
    // Asked again after the hold (no gesture), cancelled again: twice as long.
    r = await signIn(t, false);
    expect(r.id).not.toBeNull();
    await decide(r.id!, false);
    await r.reply;
    const second = Date.now();
    vi.setSystemTime(second + 2 * BACKOFF_MS - 1);
    expect(backedOff(t)).toBe(true);
    vi.setSystemTime(second + 2 * BACKOFF_MS + 1);
    expect(backedOff(t)).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

test("L-3: a page that aborts its own request is held back like a cancel; a page that went away isn't; closing the tab forgets it", async () => {
  await withPasskey();
  const t = ++tab;
  let r = await signIn(t, false, "g1");
  cancelPasskey(t, 0, "g1");
  expect(await r.reply).toStrictEqual(CANCELLED);
  expect(backedOff(t)).toBe(true);
  // A page can't open, abort and reopen the window in a loop.
  expect((await signIn(t, false, "g2")).id).toBeNull();
  cancelPasskeysInTab(t);
  expect(backedOff(t)).toBe(false);
  // The page navigated (pagehide): no hold.
  r = await signIn(t, false, "g3");
  expect(r.id).not.toBeNull();
  cancelPasskey(t, 0, "g3", true);
  await r.reply;
  expect(backedOff(t)).toBe(false);
});

test("the server's key page in PassAuth's security-key window: the browser's own authenticators answer, no PassAuth window", async () => {
  const fake = installedChrome();
  const keyTab = ++tab;
  await fake.session.set({
    twoStepKeyWait: { id: "h1", tabId: keyTab, windowId: 9, done: `${ORIGIN}/two-step/key/done`, challenge: "AAAA", state: "s".repeat(22), purpose: "login" },
  });
  const before = w.opened.length;
  const get = { rpId: "login.example.com", challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))), allowCredentials: [] } as unknown as GetRequest;
  expect(await handlePasskey({ type: "passkey:get", options: get, origin: ORIGIN, topLevel: true, tabId: keyTab, frameId: 0, bridgeId: "k", activated: true })).toStrictEqual({ fallback: true });
  expect(
    await handlePasskey({ type: "passkey:create", options: createOptions() as unknown as CreateRequest, origin: ORIGIN, topLevel: true, tabId: keyTab, frameId: 0, bridgeId: "k2", activated: true }),
  ).toStrictEqual({ fallback: true });
  expect(w.opened.length).toBe(before);
  await fake.session.remove("twoStepKeyWait");
});

test("sign-in lists every passkey for the site, the one used last first and marked; signing in marks it used", async () => {
  // Two logins with a passkey each for example.com, and a second passkey in alex's login.
  for (const name of ["alex@example.com", "sam@example.com", "alex.work@example.com"]) {
    const opts = createOptions();
    (opts.user as { name: string }).name = name;
    const { id, reply } = await start(opts);
    await decide(id, true, "new");
    await reply;
  }
  const [a, b, c] = v.data.created.slice(-3);
  a.login.passkeys.push(...c.login.passkeys);
  v.data.entries = [
    { id: "e-alex", item: a, vaultId: "v-own", revision: 1, enc: {} },
    { id: "e-sam", item: b, vaultId: "v-own", revision: 1, enc: {} },
  ];
  // sam's login was filled last: its passkey first.
  await chrome.storage.local.set({ "lastUsed:a1": { "e-sam": 1000 } });
  const names = async (r: { id: string | null }) => (await pendingRequest(r.id!))!.candidates.map((x) => [x.userName, x.lastUsed ?? false]);

  const first = await signIn(++tab, true);
  expect(await names(first)).toStrictEqual([
    ["sam@example.com", true],
    ["alex@example.com", false],
    ["alex.work@example.com", false],
  ]);
  // The user picks the second passkey in alex's login: that passkey (not just the login) is now the last used.
  const work = (await pendingRequest(first.id!))!.candidates[2]!.credentialId;
  await decide(first.id!, true, work);
  expect("result" in (await first.reply)).toBe(true);
  // The handler notes the use in the background (the site's reply doesn't wait for it): wait for both writes, not a
  // fixed time, which was too short on a busy machine.
  const used = await vi.waitFor(async () => {
    const map = (await chrome.storage.local.get("lastUsed:a1"))["lastUsed:a1"] as Record<string, number>;
    expect(map[`passkey:${work}`]).toBeTypeOf("number");
    expect(map["e-alex"]).toBeTypeOf("number");
    return map;
  });
  expect(used[`passkey:${work}`]).toBeGreaterThan(used["e-sam"]!);
  expect(used["e-alex"]).toBe(used[`passkey:${work}`]);

  const again = await signIn(++tab, true);
  expect(await names(again)).toStrictEqual([
    ["alex.work@example.com", true],
    ["alex@example.com", false],
    ["sam@example.com", false],
  ]);
  await decide(again.id!, false);
  await again.reply;
});

test("sign-in with one passkey: never marked last used (nothing to choose)", async () => {
  await withPasskey();
  await chrome.storage.local.set({ "lastUsed:a1": { e1: 1000 } });
  const r = await signIn(++tab, true);
  expect((await pendingRequest(r.id!))?.candidates.map((c) => c.lastUsed ?? false)).toStrictEqual([false]);
  await decide(r.id!, false);
  await r.reply;
});

// ------------------------------------------------------------------ one window per tab, from the first moment (ext-bg-12)

const getOptions = (extra: Record<string, unknown> = {}) => ({ challenge: b64uEncode(crypto.getRandomValues(new Uint8Array(32))), rpId: "example.com", ...extra }) as unknown as GetRequest;
const get = (t: number, over: Partial<Parameters<typeof handlePasskey>[0]> = {}) =>
  handlePasskey({ type: "passkey:get", options: getOptions(), origin: ORIGIN, topLevel: true, tabId: t, frameId: 0, bridgeId: "g", activated: true, documentId: "doc-1", ...over });
const BUSY = { error: { name: "NotAllowedError", message: "Another passkey request is already open in this tab." } };
const settle = () => new Promise((r) => setTimeout(r, 40));
const idOf = (url: string | undefined) => /#passkey=(.+)$/.exec(url ?? "")![1]!;

test("sign-in requests that arrive together open one window; the others are refused", async () => {
  await withPasskey();
  const t = ++tab;
  const before = w.opened.length;
  const all = [1, 2, 3, 4, 5].map((n) => get(t, { bridgeId: `g${n}` }));
  await settle();
  expect(w.opened.length).toBe(before + 1);
  await decide(idOf(w.opened.at(-1)), false);
  const replies = await Promise.all(all);
  expect(replies.filter((r) => JSON.stringify(r) === JSON.stringify(BUSY))).toHaveLength(4);
  // The tab is free again.
  const again = await signIn(t, true);
  expect(again.id).not.toBeNull();
  await decide(again.id!, false);
  await again.reply;
});

test("a new page's request replaces one that hasn't opened its window yet: only the new one opens", async () => {
  await withPasskey();
  const t = ++tab;
  const before = w.opened.length;
  const [first, second] = [get(t, { documentId: "doc-1" }), get(t, { documentId: "doc-2", bridgeId: "g2" })];
  expect(await first).toStrictEqual(CANCELLED);
  await settle();
  expect(w.opened.length).toBe(before + 1);
  // The first one's end didn't free the tab for a third.
  expect(await get(t, { documentId: "doc-2", bridgeId: "g3" })).toStrictEqual(BUSY);
  await decide(idOf(w.opened.at(-1)), true);
  expect("result" in (await second)).toBe(true);
});

test("a page that aborts before the window opened gets no window", async () => {
  await withPasskey();
  const t = ++tab;
  const before = w.opened.length;
  const reply = get(t);
  let answered = false;
  void reply.then(() => (answered = true));
  // At every moment before the window: the one that counts is after the request was taken up.
  for (let i = 0; i < 200 && !answered && w.opened.length === before; i++) {
    cancelPasskey(t, 0, "g");
    await new Promise((r) => setTimeout(r, 0));
  }
  expect(await reply).toStrictEqual(CANCELLED);
  expect(w.opened.length).toBe(before);
});

test("an abort while the worker is still starting counts: the dead request never takes the tab, the page's next one does", async () => {
  await withPasskey();
  const open = v.ensureUnlocked;
  let ready = () => {};
  const started = new Promise<void>((r) => (ready = r));
  let asked = 0;
  v.ensureUnlocked = async () => {
    asked++;
    await started;
    return true;
  };
  try {
    const t = ++tab;
    const before = w.opened.length;
    // Aborted at once, and aborted while the vault opens.
    const first = get(t, { bridgeId: "g1" });
    cancelPasskey(t, 0, "g1");
    const second = get(t, { bridgeId: "g2" });
    await vi.waitFor(() => expect(asked).toBe(2));
    cancelPasskey(t, 0, "g2");
    const live = get(t, { bridgeId: "g3" });
    await vi.waitFor(() => expect(asked).toBe(3));
    ready();
    expect(await first).toStrictEqual(CANCELLED);
    expect(await second).toStrictEqual(CANCELLED);
    await vi.waitFor(() => expect(w.opened.length).toBe(before + 1));
    await decide(idOf(w.opened.at(-1)), true);
    expect("result" in (await live)).toBe(true);
    expect(w.opened.length).toBe(before + 1);
  } finally {
    v.ensureUnlocked = open;
  }
});

test("closing the tab while the worker is still starting ends its requests too", async () => {
  await withPasskey();
  const t = ++tab;
  const before = w.opened.length;
  const reply = get(t);
  cancelPasskeysInTab(t);
  expect(await reply).toStrictEqual(CANCELLED);
  expect(w.opened.length).toBe(before);
});

// ------------------------------------------------------------------ locked: an unlock step first (ext-bg-6)

/** PassAuth is locked, with an account signed in. */
async function lock(status: "locked" | "signed-out" = "locked") {
  v.data.open = false;
  v.data.status = status;
  await chrome.storage.local.set({
    accounts: { a1: { server: "https://vault.test", email: "alex@example.com", name: "", tokens: { access: "a", refresh: "r" }, lastSync: 0, persistedKeys: null } },
    active: "a1",
  });
}
const unlock = () => (v.data.open = true);

test("locked, with a user gesture: the unlock step says nothing about the vault, then the same window goes on", async () => {
  await withPasskey();
  await lock();
  const { id, reply } = await signIn(++tab, true);
  const opened = w.opened.length;
  const info = await pendingRequest(id!);
  expect(info).toStrictEqual({
    kind: "get",
    origin: ORIGIN,
    rpId: "example.com",
    userName: "",
    candidates: [],
    needsPassword: false,
    server: "https://vault.test",
    showIcons: false,
    unlock: { email: "alex@example.com", pin: false, secretKey: false },
  });
  // Agreeing isn't possible before the unlock.
  expect(codeOf(await decide(id!, true).catch((e) => e))).toBe("locked");
  unlock();
  const next = await unlockedRequest(id!);
  expect(next).toMatchObject({ kind: "get", candidates: [{ userName: "alex@example.com" }] });
  expect(next?.unlock).toBeUndefined();
  expect(w.opened.length, "no second window").toBe(opened);
  await decide(id!, true);
  expect("result" in (await reply)).toBe(true);
});

test("locked, with quick unlock set up: the unlock step carries it, and not with a setting that ends it", async () => {
  await withPasskey();
  await lock();
  await chrome.storage.local.set({ "deviceUnlock:a1": { v: 1, credentialId: "AQID", sealed: "s", wrappedAccountKey: "w" } });
  const { id } = await signIn(++tab, true);
  expect((await pendingRequest(id!))?.unlock).toStrictEqual({ email: "alex@example.com", pin: false, secretKey: false, deviceUnlock: { accountId: "a1", credentialId: "AQID" } });
  await chrome.storage.local.set({ settings: { timeoutAction: "logout" } });
  expect((await pendingRequest(id!))?.unlock).toStrictEqual({ email: "alex@example.com", pin: false, secretKey: false });
  await chrome.storage.local.remove(["settings", "deviceUnlock:a1"]);
  await decide(id!, false);
});

test("locked, with a PIN kept on disk only (after a browser restart): the unlock step offers it, and not with a setting that ends it", async () => {
  await withPasskey();
  await lock();
  await chrome.storage.local.set({ "pinUnlock:a1": { v: 1, id: "row-1", salt: "A".repeat(22), secret: "A".repeat(43), sealed: "s", wrappedAccountKey: "w" } });
  expect(await chrome.storage.session.get("pin:a1")).toStrictEqual({});
  const { id } = await signIn(++tab, true);
  expect((await pendingRequest(id!))?.unlock).toStrictEqual({ email: "alex@example.com", pin: true, secretKey: false });
  await chrome.storage.local.set({ settings: { timeoutAction: "logout" } });
  expect((await pendingRequest(id!))?.unlock).toStrictEqual({ email: "alex@example.com", pin: false, secretKey: false });
  await chrome.storage.local.remove(["settings", "pinUnlock:a1"]);
  await decide(id!, false);
});

test("locked: without a passkey for the site the unlock step is the same, and the browser takes over after it", async () => {
  await withPasskey();
  await lock();
  const withOne = await signIn(++tab, true);
  const a = await pendingRequest(withOne.id!);
  v.data.entries = [];
  const without = await signIn(++tab, true);
  expect(await pendingRequest(without.id!)).toStrictEqual(a);
  await decide(withOne.id!, false);
  unlock();
  expect(await unlockedRequest(without.id!)).toBe(null);
  expect(await without.reply).toStrictEqual({ fallback: true });
});

test("locked: 'Use the browser instead' hands it over, Cancel refuses and holds the tab; no window without a gesture or an account", async () => {
  await lock();
  let r = await signIn(++tab, true);
  await decide(r.id!, false, undefined, true);
  expect(await r.reply).toStrictEqual({ fallback: true });
  expect(backedOff(tab)).toBe(false);
  r = await signIn(++tab, true);
  await decide(r.id!, false);
  expect(await r.reply).toStrictEqual(CANCELLED);
  expect(backedOff(tab)).toBe(true);
  r = await signIn(++tab, false);
  expect([r.id, await r.reply]).toStrictEqual([null, { fallback: true }]);
  await lock("signed-out");
  r = await signIn(++tab, true);
  expect([r.id, await r.reply]).toStrictEqual([null, { fallback: true }]);
});

test("locked: creating goes on to 'Save in'; a PIN unlock is no user verification, so a site that requires it asks for the master password", async () => {
  await lock();
  const { id, reply } = await start(createOptions("required"));
  expect(await pendingRequest(id)).toMatchObject({ kind: "create", userName: "", unlock: {} });
  unlock(); // with a PIN: `passkeyVerified` stays false
  expect(await unlockedRequest(id)).toMatchObject({ kind: "create", userName: "alex@example.com", needsPassword: true });
  expect(codeOf(await decide(id, true, "new").catch((e) => e))).toBe(PASSWORD_REQUIRED);
  await decide(id, true, "new", undefined, "pw");
  expect(flags(await reply) & UV).toBe(UV);
});

test("a window that unlocked PassAuth stays open until the passkey is saved (closing it locks again with the timeout 'Immediately')", async () => {
  await lock();
  const removed = vi.spyOn(chrome.windows, "remove");
  const { id, reply } = await start(createOptions());
  unlock();
  await unlockedRequest(id);
  const create = v.createItem;
  let closedBefore = -1;
  v.createItem = async (item: any) => {
    closedBefore = removed.mock.calls.length;
    return create(item);
  };
  try {
    await decide(id, true, "new");
    expect("result" in (await reply)).toBe(true);
  } finally {
    v.createItem = create;
  }
  expect(closedBefore).toBe(0);
  expect(removed).toHaveBeenCalledTimes(1);
});

// ------------------------------------------------------------------ conditional sign-in, chosen in the inline menu (ext-bg-7)

const page = (t: number, over: Partial<MenuPage> = {}): MenuPage => ({ tabId: t, frameId: 0, documentId: "doc-1", origin: ORIGIN, ...over });
/** The page's bridge: keeps `options` open (null: nothing) and collects the answers. */
function bridge(options: Record<string, unknown> | null, takes = true) {
  const fake = installedChrome();
  fake.sentToTabs.length = 0;
  const answers: any[] = [];
  fake.setTabResponder(({ message }) => {
    if (message.type === "passkey:waiting") return options && { bridgeId: "c1", options };
    if (message.type !== "passkey:answer") return null;
    if (takes) answers.push(message);
    return takes;
  });
  return { answers, fake };
}
const only = async (t: number) => (await menuPasskeys(page(t)))[0]!.id;

test("the menu lists the passkeys the open request takes, and asks only the document it was opened in", async () => {
  await withPasskey();
  const { fake } = bridge(getOptions() as any);
  const t = ++tab;
  expect((await menuPasskeys(page(t))).map((p) => [p.userName, p.entry.id])).toStrictEqual([["alex@example.com", "e1"]]);
  expect(fake.sentToTabs).toStrictEqual([{ tabId: t, message: { type: "passkey:waiting", origin: ORIGIN }, options: { documentId: "doc-1" } }]);
  // Another passkey allowed, another site's RP ID, an odd request, no request: nothing, and no error.
  for (const o of [getOptions({ allowCredentials: [{ type: "public-key", id: "AAAA" }] }), getOptions({ rpId: "other.example" }), getOptions({ rpId: "com" }), { challenge: 5 }, null]) {
    bridge(o as any);
    expect(await menuPasskeys(page(t))).toStrictEqual([]);
  }
  // Frames aren't asked at all.
  const inFrame = bridge(getOptions() as any);
  expect(await menuPasskeys(page(t, { frameId: 3 }))).toStrictEqual([]);
  expect(inFrame.fake.sentToTabs).toStrictEqual([]);
});

test("choosing one signs in without another window; UV only when the user was verified recently", async () => {
  await withPasskey();
  const opened = w.opened.length;
  for (const [uv, verified, expected] of [
    ["preferred", false, 0],
    ["preferred", true, UV],
    ["required", true, UV],
    ["discouraged", true, 0],
  ] as const) {
    v.data.verified = verified;
    const { answers } = bridge(getOptions({ userVerification: uv }) as any);
    const t = ++tab;
    await signInFromMenu(page(t), await only(t));
    expect(answers).toHaveLength(1);
    expect(answers[0]).toMatchObject({ origin: ORIGIN, bridgeId: "c1" });
    expect(flags(answers[0]) & UV, `${uv} ${verified}`).toBe(expected);
  }
  expect(w.opened.length).toBe(opened);
});

test("required and not verified: the window asks for the master password; Cancel leaves the site's request open", async () => {
  await withPasskey();
  const { answers } = bridge(getOptions({ userVerification: "required" }) as any);
  const t = ++tab;
  const choose = async () => {
    const before = w.opened.length;
    const done = signInFromMenu(page(t), await only(t));
    await vi.waitFor(() => expect(w.opened.length).toBe(before + 1));
    return { id: idOf(w.opened.at(-1)), done };
  };
  const first = await choose();
  expect(await pendingRequest(first.id)).toMatchObject({ kind: "get", needsPassword: true, fromMenu: true, candidates: [{ userName: "alex@example.com" }] });
  expect(codeOf(await decide(first.id, true).catch((e) => e))).toBe(PASSWORD_REQUIRED);
  await decide(first.id, false);
  await first.done;
  expect(answers).toHaveLength(0);

  const second = await choose();
  await decide(second.id, true, undefined, false, "pw");
  await second.done;
  expect(flags(answers[0]) & UV).toBe(UV);

  // The page aborts its request while the window is open: nothing is signed.
  v.data.verified = false;
  const third = await choose();
  cancelPasskey(t, 0, "c1");
  await third.done;
  expect(await pendingRequest(third.id)).toBe(null);
  expect(answers).toHaveLength(1);
});

test("nothing is signed while locked, for a passkey the request doesn't take, or after a lock in between", async () => {
  await withPasskey();
  const { answers } = bridge(getOptions({ userVerification: "required" }) as any);
  const t = ++tab;
  const id = await only(t);
  v.data.open = false;
  expect(codeOf(await signInFromMenu(page(t), id).catch((e) => e))).toBe("locked");
  v.data.open = true;
  await expect(signInFromMenu(page(t), "AAAA")).rejects.toThrow("isn't waiting");
  const before = w.opened.length;
  const done = signInFromMenu(page(t), id).catch((e) => e);
  await vi.waitFor(() => expect(w.opened.length).toBe(before + 1));
  v.data.generation++;
  await decide(idOf(w.opened.at(-1)), true, undefined, false, "pw");
  expect(await done).toBeInstanceOf(Error);
  expect(answers).toHaveLength(0);
  // The site stopped waiting: said, and the tab is free for the next request.
  bridge(getOptions() as any, false);
  await expect(signInFromMenu(page(t), id)).rejects.toThrow("isn't waiting");
  bridge(null);
  await expect(signInFromMenu(page(t), id)).rejects.toThrow("isn't waiting");
  const r = await signIn(t, true);
  await decide(r.id!, false);
  await r.reply;
});
