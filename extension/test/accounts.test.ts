// C9 + S10: what the browser remembers per account (Secret Key, "remember this device" token) is keyed by
// server|email, migrated from the old email-only keys, and forgotten on sign-out, account removal and
// "Forget this browser"; two-step sign-in keeps a remember token only when asked to.

import { beforeEach, expect, test, vi } from "vitest";
import { codeOf, SECRET_KEY_REQUIRED } from "../src/shared/errors";
import { type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { accountKey, adoptEmail, deviceMemory, local, syncCache, trustMemory } = await import("../src/background/storage");
const { migrate, migrateSecretKeys } = await import("../src/background/migrations");

let fake: FakeChrome;
const A = "https://vault.test";
const B = "https://other.test";
const EMAIL = "alex@example.com";

/** Two servers on one fetch; each answers sign-in for EMAIL with a Secret Key. */
function servers(opts: { twoFactor?: boolean } = {}) {
  const make = (base: string, sk: string) => {
    const s = fakeServer(base);
    s.bundle = { account_id: "acc-1", password: "pw", secret_key_enabled: true, secret_key: sk };
    s.handlers["POST /auth/prelogin"] = () => ({ body: { account_id: "acc-1", kdf: {}, secret_key_required: true } });
    s.handlers["POST /auth/login/start"] = () => ({ body: { login_id: "l1", message: "m" } });
    s.handlers["POST /auth/login/finish"] = (req) =>
      opts.twoFactor && !req.body.remember_token
        ? { body: { two_factor_required: true, two_factor_token: "tf", providers: ["totp"] } }
        : { body: { access_token: "a", refresh_token: "r", email: EMAIL, bundle: s.bundle } };
    s.handlers["POST /auth/2fa/verify"] = (req) => ({
      body: { access_token: "a", refresh_token: "r", email: EMAIL, bundle: s.bundle, ...(req.body.remember ? { remember_token: `rt-${base}` } : {}) },
    });
    return s;
  };
  const a = make(A, "SK-A");
  const b = make(B, "SK-B");
  vi.stubGlobal("fetch", (input: string, init?: RequestInit) => (String(input).startsWith(B) ? b.fetch(input, init) : a.fetch(input, init)));
  return { a, b };
}

const stored = (field: "secretKeys" | "rememberTokens") => (fake.local.data.get(field) ?? {}) as Record<string, string>;

beforeEach(async () => {
  vi.unstubAllGlobals();
  fake = installChrome();
  await vault.lockAll().catch(() => {});
});

test("accountKey: server address as stored, email trimmed and lower-cased", () => {
  expect(accountKey("https://vault.test", " Alex@Example.COM ")).toBe("https://vault.test|alex@example.com");
  expect(accountKey("https://host/passauth", "a@b.c")).toBe("https://host/passauth|a@b.c");
});

test("migrateSecretKeys: email-only entries move to server|email when exactly one account has that email", () => {
  const accounts = {
    a1: { server: A, email: "Alex@Example.com" },
    a2: { server: B, email: "sam@example.com" },
    a3: { server: B, email: "kim@example.com" },
    a4: { server: A, email: "kim@example.com" },
    a5: { server: "", email: "pat@example.com" },
  };
  const out = migrateSecretKeys(
    { "alex@example.com": "SK-ALEX", "sam@example.com": "SK-SAM", "kim@example.com": "SK-KIM", "pat@example.com": "SK-PAT", "nobody@example.com": "SK-X", [`${B}|sam@example.com`]: "SK-SAM-NEW" },
    accounts,
  );
  expect(out).toStrictEqual({
    [`${A}|alex@example.com`]: "SK-ALEX",
    // An entry already in the new form wins over the old one.
    [`${B}|sam@example.com`]: "SK-SAM-NEW",
    // kim is on two servers: whose key it was can't be known, so it's dropped (asked for again); pat has no server; nobody has no account.
  });
});

test("the migration moves old entries once, behind schemaVersion", async () => {
  await fake.local.set({ accounts: { a1: accountRecord(A, EMAIL) }, active: "a1", secretKeys: { [EMAIL]: "SK-OLD" } });
  await migrate();
  expect((await local.get()).secretKeys).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-OLD" });
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-OLD" });
  expect(fake.local.data.get("schemaVersion")).toBe(4);
});

test("the same email on two servers keeps two Secret Keys", async () => {
  servers();
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null }, a2: { ...accountRecord(B, EMAIL), tokens: null } }, active: "a1" });
  await vault.login(EMAIL, "pw", "SK-A");
  await local.setActive("a2");
  await vault.login(EMAIL, "pw", "SK-B");
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-A", [`${B}|${EMAIL}`]: "SK-B" });
  // Each account finds its own: signing in again needs no Secret Key typed.
  await vault.login(EMAIL, "pw");
  await local.setActive("a1");
  await vault.login(EMAIL, "pw");
  expect((await vault.state()).secretKeyStored).toBe(true);
});

test("without a stored Secret Key, sign-in says so with a code (not a message text)", async () => {
  servers();
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  const e = await vault.login(EMAIL, "pw").catch((err) => err);
  expect(codeOf(e)).toBe(SECRET_KEY_REQUIRED);
  expect(stored("secretKeys")).toStrictEqual({});
});

test("two-step sign-in: a remember token is kept only when asked; the Secret Key once the sign-in worked", async () => {
  servers({ twoFactor: true });
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  const r = await vault.login(EMAIL, "pw", "SK-A");
  expect("twoFactor" in r).toBe(true);
  // Not remembered before the second step is done.
  expect(stored("secretKeys")).toStrictEqual({});
  await vault.verifyTwoFactor("tf", "totp", "123456", false);
  expect(stored("rememberTokens")).toStrictEqual({});
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-A" });

  await vault.login(EMAIL, "pw");
  await vault.verifyTwoFactor("tf", "totp", "123456", true);
  expect(stored("rememberTokens")).toStrictEqual({ [`${A}|${EMAIL}`]: `rt-${A}` });
  expect((await vault.state()).rememberedDevice).toBe(true);
});

test("L3: a two-step finish is refused unless its token is the waiting sign-in's; a new sign-in closes an open key window", async () => {
  const { a } = servers({ twoFactor: true });
  a.handlers["POST /auth/2fa/passkey/finish"] = () => ({ body: { access_token: "a", refresh_token: "r", email: EMAIL, bundle: a.bundle } });
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  // A key window of an earlier sign-in is still open.
  await fake.session.set({ twoStepKeyWait: { id: "h0", tabId: 41, windowId: 40, done: `${A}/two-step/key/done`, challenge: "AAAA", state: "s".repeat(22), purpose: "login" } });
  const removed: number[] = [];
  vi.spyOn(fake.chrome.windows, "remove").mockImplementation((async (id: number) => {
    removed.push(id);
  }) as never);
  await vault.login(EMAIL, "pw", "SK-A");
  expect(removed).toEqual([40]);
  expect(fake.session.data.has("twoStepKeyWait")).toBe(false);

  const finishes = () => a.requests.filter((r) => r.path.startsWith("/auth/2fa/")).length;
  for (const run of [() => vault.verifyTwoFactorPasskey("other", { id: "x" }, false), () => vault.verifyTwoFactor("other", "totp", "123456", false)]) {
    const e = await run().catch((err) => err);
    expect(e?.message).toBe("Sign-in expired. Start again.");
  }
  expect(finishes()).toBe(0);
  await vault.verifyTwoFactorPasskey("tf", { id: "x" }, false);
  expect(finishes()).toBe(1);
  // Used up: the same token can't finish again.
  expect((await vault.verifyTwoFactorPasskey("tf", { id: "x" }, false).catch((err) => err))?.message).toBe("Sign-in expired. Start again.");
});

// ------------------------------------------- the account's email address changed

const NEW = "alex@new.example";
/** Sign-in as the server does it after a change: any of the account's addresses, answered as typed. */
function renamed(s: FakeServer) {
  let typed = "";
  s.handlers["POST /auth/login/start"] = (req) => {
    typed = req.body.email;
    return { body: { login_id: "l1", message: "m" } };
  };
  s.handlers["POST /auth/login/finish"] = () => ({ body: { access_token: "a", refresh_token: "r", email: typed, bundle: s.bundle } });
  s.user.email = NEW;
  s.revision++;
}

test("an email change moves the Secret Key and remember token with the address, and unlocking still finds them", async () => {
  const { a } = servers();
  await fake.local.set({
    accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null }, a2: accountRecord(B, EMAIL) },
    active: "a1",
    rememberTokens: { [`${A}|${EMAIL}`]: "rt" },
    secretKeys: { [`${B}|${EMAIL}`]: "SK-B", [`${A}|${NEW}`]: "SK-STALE" },
  });
  await vault.login(EMAIL, "pw", "SK-A");
  expect(stored("secretKeys")[`${A}|${EMAIL}`]).toBe("SK-A");
  renamed(a);
  await vault.sync();
  expect((await local.get()).email).toBe(NEW);
  // The other server's account with the same address keeps its own.
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${NEW}`]: "SK-A", [`${B}|${EMAIL}`]: "SK-B" });
  expect(stored("rememberTokens")).toStrictEqual({ [`${A}|${NEW}`]: "rt" });
  await vault.lock();
  await vault.unlock("pw");
  expect((await vault.state()).secretKeyStored).toBe(true);
});

test("signing in with the old address keeps the Secret Key through a lock; one typed at unlock follows the move", async () => {
  const { a } = servers();
  renamed(a);
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  await vault.login(EMAIL, "pw", "SK-A");
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${NEW}`]: "SK-A" });
  await vault.lock();
  await vault.unlock("pw");

  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: { access: "a", refresh: "r" } } }, secretKeys: {} });
  await vault.lock();
  await vault.unlock("pw", "SK-A");
  await vault.sync();
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${NEW}`]: "SK-A" });
});

test("signing in with the new address takes what the record kept under the old one along, except a newer remember token", async () => {
  const { a } = servers();
  renamed(a);
  const record = { ...accountRecord(A, EMAIL), userId: "u-1", tokens: null };
  const kept = { secretKeys: { [`${A}|${EMAIL}`]: "SK-A" }, rememberTokens: { [`${A}|${EMAIL}`]: "rt" } };
  await fake.local.set({ accounts: { a1: record }, active: "a1", ...kept });
  await vault.login(NEW, "pw", "SK-A");
  // Nothing is left under the old address, where signing out wouldn't find it.
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${NEW}`]: "SK-A" });
  expect(stored("rememberTokens")).toStrictEqual({ [`${A}|${NEW}`]: "rt" });

  await vault.lock();
  await fake.local.set({ accounts: { a1: record }, active: "a1", ...kept });
  a.handlers["POST /auth/login/finish"] = () => ({ body: { two_factor_required: true, two_factor_token: "tf", providers: ["totp"] } });
  a.handlers["POST /auth/2fa/verify"] = () => ({ body: { access_token: "a", refresh_token: "r", email: NEW, bundle: a.bundle, remember_token: "rt-new" } });
  await vault.login(NEW, "pw", "SK-A");
  await vault.verifyTwoFactor("tf", "totp", "123456", true);
  expect(stored("rememberTokens")).toStrictEqual({ [`${A}|${NEW}`]: "rt-new" });
});

test("a sign-in to another account from the record moves nothing of the one before", async () => {
  const { a } = servers();
  renamed(a);
  const kept = { secretKeys: { [`${A}|kim@example.com`]: "SK-KIM" }, rememberTokens: { [`${A}|kim@example.com`]: "rt-kim" } };
  await fake.local.set({ accounts: { k1: { ...accountRecord(A, "kim@example.com"), userId: "u-9", tokens: null } }, active: "k1", ...kept });
  await vault.login(NEW, "pw", "SK-A");
  expect(stored("secretKeys")).toStrictEqual({ ...kept.secretKeys, [`${A}|${NEW}`]: "SK-A" });
  expect(stored("rememberTokens")).toStrictEqual(kept.rememberTokens);
});

test("nothing moves for a locked account or an answer about another one", async () => {
  const { a } = servers();
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  await vault.login(EMAIL, "pw", "SK-A");
  renamed(a);
  a.user.id = "someone-else";
  await vault.sync().catch(() => {});
  expect((await local.get()).email).toBe(EMAIL);
  a.user.id = "u-1";
  await vault.lock();
  await vault.sync().catch(() => {});
  expect((await local.get()).email).toBe(EMAIL);
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-A" });
});

test("adoptEmail: other records on the server decide what moves and what stays", () => {
  const maps = { secretKeys: { [`${A}|${EMAIL}`]: "SK" }, rememberTokens: {} };
  const one = accountRecord(A, EMAIL);
  const moved = { email: NEW, secretKeys: { [`${A}|${NEW}`]: "SK" }, rememberTokens: {} };
  expect(adoptEmail({ accounts: { a1: one }, ...maps }, "a1", NEW)).toStrictEqual(moved);
  // The same address on another server is another account.
  expect(adoptEmail({ accounts: { a1: one, a2: accountRecord(B, NEW) }, ...maps }, "a1", NEW)).toStrictEqual(moved);
  // Another record here uses the new address: nothing is touched.
  expect(adoptEmail({ accounts: { a1: one, a2: accountRecord(A, NEW) }, ...maps }, "a1", NEW)).toBeNull();
  // Another record still uses the old one: its entry stays.
  expect(adoptEmail({ accounts: { a1: one, a2: accountRecord(A, EMAIL) }, ...maps }, "a1", NEW)).toStrictEqual({ ...moved, secretKeys: { [`${A}|${EMAIL}`]: "SK", [`${A}|${NEW}`]: "SK" } });
  // Without an old entry the one under the new address stays.
  const there = { secretKeys: { [`${A}|${NEW}`]: "SK-NEW" }, rememberTokens: {} };
  expect(adoptEmail({ accounts: { a1: one }, ...there }, "a1", NEW)).toStrictEqual({ email: NEW, ...there });
  for (const email of ["", EMAIL, " Alex@Example.com "]) expect(adoptEmail({ accounts: { a1: one }, ...maps }, "a1", email)).toBeNull();
  expect(adoptEmail({ accounts: {}, ...maps }, "a1", NEW)).toBeNull();
});

test("S10: signing out forgets this account's Secret Key and remember token, and only this account's", async () => {
  servers();
  await fake.local.set({
    accounts: { a1: accountRecord(A, EMAIL), a2: accountRecord(B, EMAIL) },
    active: "a1",
    secretKeys: { [`${A}|${EMAIL}`]: "SK-A", [`${B}|${EMAIL}`]: "SK-B" },
    rememberTokens: { [`${A}|${EMAIL}`]: "rt-A", [`${B}|${EMAIL}`]: "rt-B" },
  });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  await vault.logout();
  expect(stored("secretKeys")).toStrictEqual({ [`${B}|${EMAIL}`]: "SK-B" });
  expect(stored("rememberTokens")).toStrictEqual({ [`${B}|${EMAIL}`]: "rt-B" });
  // With another account present, the signed-out one is removed from the list.
  expect(Object.keys(fake.local.data.get("accounts") as object)).toStrictEqual(["a2"]);
});

/** Everything this browser keeps for record a1 on server A. */
async function kept() {
  const { avatars } = await import("../src/background/avatar");
  await fake.local.set({
    secretKeys: { [`${A}|${EMAIL}`]: "SK-A", [`${B}|sam@example.com`]: "SK-SAM" },
    rememberTokens: { [`${A}|${EMAIL}`]: "rt-A", [`${B}|sam@example.com`]: "rt-SAM" },
    "lastUsed:a1": { i1: 5 },
  });
  await fake.session.set({ "pinsFloor:a1": 7 });
  await avatars.keep("a1", { seq: 1, sealed: "x" });
  await syncCache.set("a1", { revision: 3, bundle: {}, vaults: [], items: [] } as never);
  await deviceMemory.update(A, "u-A", () => ({ marker: 1 }));
  await trustMemory.update(A, "u-A", () => ({ marker: 1 }));
}
const ended = { ...accountRecord(A, EMAIL), tokens: null, sessionEnded: true, userId: "u-A", name: "Alex", lastSync: 9, secretKeyEnabled: true };

test("Change server forgets the old server's vault copy, Secret Key, remember token and the record's details (SEC-3)", async () => {
  servers();
  await fake.local.set({ accounts: { a1: ended }, active: "a1" });
  await kept();
  await vault.setServer(B);
  expect(stored("secretKeys")).toStrictEqual({ [`${B}|sam@example.com`]: "SK-SAM" });
  expect(stored("rememberTokens")).toStrictEqual({ [`${B}|sam@example.com`]: "rt-SAM" });
  // Only the email stays, for the sign-in form.
  expect((fake.local.data.get("accounts") as Record<string, unknown>).a1).toStrictEqual({ server: B, email: EMAIL, name: "", tokens: null, lastSync: 0, persistedKeys: null });
  expect(await syncCache.get("a1")).toBeUndefined();
  expect([...fake.local.data.keys()].filter((k) => k.startsWith("lastUsed:") || k.startsWith("avatar:"))).toStrictEqual([]);
  expect(fake.session.data.has("pinsFloor:a1")).toBe(false);
  // What notices a server going back to old data stays, as in the desktop app.
  expect(await deviceMemory.read(A, "u-A")).toStrictEqual({ marker: 1 });
  expect(await trustMemory.read(A, "u-A")).toStrictEqual({ marker: 1 });
});

test("Change server after the timeout's sign-out: nothing of the old server is left on disk", async () => {
  servers();
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), tokens: null } }, active: "a1" });
  await vault.login(EMAIL, "pw", "SK-A");
  await vault.logoutAll();
  // The timeout's sign-out keeps the Secret Key on purpose.
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-A" });
  await vault.setServer(B);
  await vault.login(EMAIL, "pw", "SK-B");
  await vault.logout();
  expect(JSON.stringify([...fake.local.data])).not.toContain("SK-");
});

test("Change server: the same address keeps everything, and so does another record of the same account what it uses", async () => {
  servers();
  await fake.local.set({ accounts: { a1: ended }, active: "a1" });
  await kept();
  await vault.setServer(`${A}/`);
  expect(stored("secretKeys")[`${A}|${EMAIL}`]).toBe("SK-A");
  expect((fake.local.data.get("accounts") as Record<string, unknown>).a1).toMatchObject({ server: A, userId: "u-A", name: "Alex", lastSync: 9, sessionEnded: false });
  expect(await syncCache.get("a1")).toBeDefined();
  // The account is in the list twice.
  await fake.local.set({ accounts: { a1: ended, a2: { ...ended, email: "ALEX@example.com" } }, active: "a1" });
  await vault.setServer(B);
  expect(stored("secretKeys")[`${A}|${EMAIL}`]).toBe("SK-A");
  expect(stored("rememberTokens")[`${A}|${EMAIL}`]).toBe("rt-A");
});

test("S10: removing an account forgets what the browser kept for it", async () => {
  await fake.local.set({
    accounts: { a1: accountRecord(A, EMAIL), a2: accountRecord(B, "sam@example.com") },
    active: "a1",
    secretKeys: { [`${A}|${EMAIL}`]: "SK-A", [`${B}|sam@example.com`]: "SK-SAM" },
    rememberTokens: { [`${A}|${EMAIL}`]: "rt-A" },
  });
  await local.removeAccount("a1");
  expect(stored("secretKeys")).toStrictEqual({ [`${B}|sam@example.com`]: "SK-SAM" });
  expect(stored("rememberTokens")).toStrictEqual({});
});

test("Forget this browser: the active account's Secret Key and remember token go; the sign-in stays", async () => {
  await fake.local.set({
    accounts: { a1: accountRecord(A, EMAIL) },
    active: "a1",
    secretKeys: { [`${A}|${EMAIL}`]: "SK-A", [`${B}|${EMAIL}`]: "SK-B" },
    rememberTokens: { [`${A}|${EMAIL}`]: "rt-A" },
  });
  expect((await vault.state()).secretKeyStored).toBe(true);
  await vault.forgetBrowser();
  expect(stored("secretKeys")).toStrictEqual({ [`${B}|${EMAIL}`]: "SK-B" });
  expect(stored("rememberTokens")).toStrictEqual({});
  const state = await vault.state();
  expect([state.secretKeyStored, state.rememberedDevice, state.status]).toStrictEqual([false, false, "locked"]);
});

test("unlocking with a typed Secret Key stores it under server|email", async () => {
  const s: FakeServer = servers().a;
  s.bundle = { account_id: "acc-1", password: "pw", secret_key_enabled: true, secret_key: "SK-A" };
  await fake.local.set({ accounts: { a1: accountRecord(A, "Alex@Example.com") }, active: "a1" });
  await vault.unlock("pw", " SK-A ");
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|alex@example.com`]: "SK-A" });
});

test("unlocking asks the server for its features and policies again (a lowered vault timeout applies from this unlock)", async () => {
  const s: FakeServer = servers().a;
  s.bundle = { account_id: "acc-1", password: "pw", secret_key_enabled: false };
  await fake.local.set({ accounts: { a1: accountRecord(A, EMAIL) }, active: "a1" });
  const configs = () => s.requests.filter((r) => r.path === "/config").length;
  await vault.state();
  const before = configs();
  await vault.unlock("pw");
  await vault.state();
  expect(configs()).toBe(before + 1);
});

const accountsNow = () => fake.local.data.get("accounts") as Record<string, { tokens: { access: string } | null; email: string }>;

test("adding an account that is here already: its record gets the new session and keeps its offline changes; nothing is listed twice (ext-bg-8)", async () => {
  const { a } = servers();
  await fake.local.set({
    // The older record doesn't know its account id: it is found by server and email.
    accounts: { a1: accountRecord(A, "Alex@Example.com"), b1: accountRecord(B, EMAIL) },
    active: "b1",
    secretKeys: { [`${A}|${EMAIL}`]: "SK-A" },
    "offlineChanges:a1": { sealed: "offline:u-1:[]", count: 1 },
  });
  await vault.addAccount();
  await local.set({ server: A });
  await vault.login(EMAIL, "pw", "SK-A");
  expect(Object.keys(accountsNow()).sort()).toStrictEqual(["a1", "b1"]);
  expect(fake.local.data.get("active")).toBe("a1");
  expect(accountsNow().a1?.tokens?.access).toBe("a");
  expect(fake.session.data.has("unlocked:a1")).toBe(true);
  expect(stored("secretKeys")).toStrictEqual({ [`${A}|${EMAIL}`]: "SK-A" });
  expect(fake.local.data.has("offlineChanges:a1")).toBe(true);
  // The session it had before ends on the server.
  await vi.waitFor(() => expect(a.requests.find((r) => r.path === "/auth/logout")?.headers.authorization).toBe("Bearer access-1"));
});

test("the same by the account id, after the email changed; another account's signed-out record is left as it is", async () => {
  servers();
  await fake.local.set({
    accounts: { a1: { ...accountRecord(A, "before@example.com"), userId: "u-1", tokens: null }, k1: { ...accountRecord(A, "kim@example.com"), userId: "u-9", tokens: null } },
    active: "k1",
  });
  await vault.login(EMAIL, "pw", "SK-A");
  expect(fake.local.data.get("active")).toBe("a1");
  expect(accountsNow()).toMatchObject({ a1: { email: EMAIL, tokens: { access: "a" } }, k1: { email: "kim@example.com", tokens: null } });
});

test("an approved device sign-in goes into the account's record too", async () => {
  const { a } = servers();
  await fake.local.set({ accounts: { a1: { ...accountRecord(A, EMAIL), userId: "u-1" } }, active: "a1" });
  await vault.addAccount();
  await local.set({ server: A });
  const added = fake.local.data.get("active") as string;
  await vault.finishDeviceSignIn(added, { email: EMAIL, accessToken: "a", refreshToken: "r", bundle: a.bundle as never, accountId: "acc-1", keys: "AQID" });
  expect(Object.keys(accountsNow())).toStrictEqual(["a1"]);
  expect(accountsNow().a1?.tokens?.access).toBe("a");
});

test("an account that is in the list twice from before: signing out of one keeps what the other still needs (ext-bg-8)", async () => {
  const { trustMemory, deviceMemory } = await import("../src/background/storage");
  servers();
  const twice = { a1: { ...accountRecord(A, EMAIL), userId: "u-1" }, a2: { ...accountRecord(A, EMAIL), userId: "u-1" } };
  await fake.local.set({ accounts: twice, active: "a1", secretKeys: { [`${A}|${EMAIL}`]: "SK-A" }, rememberTokens: { [`${A}|${EMAIL}`]: "rt-A" } });
  await trustMemory.update(A, "u-1", () => "trust");
  await deviceMemory.update(A, "u-1", () => "device");
  await vault.logout();
  expect(Object.keys(accountsNow())).toStrictEqual(["a2"]);
  expect([stored("secretKeys"), stored("rememberTokens")]).toStrictEqual([{ [`${A}|${EMAIL}`]: "SK-A" }, { [`${A}|${EMAIL}`]: "rt-A" }]);
  expect([await trustMemory.read(A, "u-1"), await deviceMemory.read(A, "u-1")]).toStrictEqual(["trust", "device"]);
  // The last one takes everything with it.
  await local.removeAccount("a2");
  expect(stored("secretKeys")).toStrictEqual({});
  expect([await trustMemory.read(A, "u-1"), await deviceMemory.read(A, "u-1")]).toStrictEqual([undefined, undefined]);
});

test("the timeout's sign-out: signed out here at once, every session ended on its server, also with an expired access token (ext-bg-4)", async () => {
  const { a, b } = servers();
  for (const s of [a, b]) {
    s.handlers["POST /auth/logout"] = (req) => (req.headers.authorization === "Bearer fresh" ? { body: {} } : { status: 401, body: { error: "unauthorized" } });
    s.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "fresh", refresh_token: "r2" } });
  }
  await fake.local.set({ accounts: { a1: accountRecord(A, EMAIL), b1: accountRecord(B, EMAIL) }, active: "a1" });
  await vault.logoutAll();
  expect([accountsNow().a1?.tokens, accountsNow().b1?.tokens]).toStrictEqual([null, null]);
  for (const s of [a, b]) await vi.waitFor(() => expect(s.requests.at(-1)).toMatchObject({ path: "/auth/logout", headers: { authorization: "Bearer fresh" } }));
  expect([accountsNow().a1?.tokens, accountsNow().b1?.tokens]).toStrictEqual([null, null]);

  // A server that never answers doesn't hold the sign-out up.
  await fake.local.set({ accounts: { a1: accountRecord(A, EMAIL) }, active: "a1" });
  vi.stubGlobal("fetch", () => new Promise(() => {}));
  await vault.logoutAll();
  expect(accountsNow().a1?.tokens).toBe(null);
});
