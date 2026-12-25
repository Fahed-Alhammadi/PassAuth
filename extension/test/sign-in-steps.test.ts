// Signing in, as the popup needs it from the worker: a two-step sign-in the popup left goes on (from memory only, for
// 5 minutes), a stored Secret Key that is no longer the account's, the address typed as the server, and what the
// sign-in screen is told about the server (on, off, not known).

import { beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer } from "./fake-server";
import { expectReject } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const core = await import("../src/wasm/passauth_core");
const vault = await import("../src/background/vault");
const { forgetServerFeatures } = await import("../src/background/api");
const { popupHandlers } = await import("../src/background/handlers/popup");

const EMAIL = "alex@example.com";
let server: FakeServer;
let fake: FakeChrome;

beforeEach(async () => {
  vi.useRealTimers();
  await vault.clearUnlocked();
  vi.unstubAllGlobals();
  fake = installChrome();
  forgetServerFeatures();
  server = fakeServer();
  vi.stubGlobal("fetch", server.fetch);
  server.handlers["POST /auth/prelogin"] = () => ({ body: { account_id: "acc-1", kdf: {}, secret_key_required: server.bundle.secret_key_enabled } });
  server.handlers["POST /auth/login/start"] = () => ({ body: { login_id: "l1", message: "m" } });
  server.handlers["POST /auth/login/finish"] = () => ({ body: { two_factor_required: true, two_factor_token: "tok-1", providers: ["email", "recovery"] } });
  server.handlers["POST /auth/2fa/email"] = () => ({ body: {} });
  server.handlers["POST /auth/2fa/verify"] = () => ({ body: session() });
  await fake.local.set({ accounts: { a1: { ...accountRecord(), tokens: null } }, active: "a1" });
});

const session = () => ({ access_token: "access-2", refresh_token: "refresh-2", email: EMAIL, bundle: server.bundle });

test("a two-step sign-in is still there for a popup that was closed and opened again, and finishes from there", async () => {
  expect(vault.pendingSignIn()).toBeNull();
  await vault.login(EMAIL, "pw");
  expect(vault.pendingSignIn()).toStrictEqual({ email: EMAIL, challenge: { token: "tok-1", providers: ["email", "recovery"], keyPage: false }, emailed: false });
  await vault.sendTwoFactorEmail("tok-1");
  expect(vault.pendingSignIn()?.emailed).toBe(true);
  // Memory only: neither storage area learns the token, the password or a key.
  expect(JSON.stringify([[...fake.local.data], [...fake.session.data]])).not.toMatch(/tok-1|"pw"/);
  await vault.verifyTwoFactor(vault.pendingSignIn()!.challenge.token, "email", "123456", false);
  expect(vault.pendingSignIn()).toBeNull();
  expect((await vault.state()).status).toBe("unlocked");
});

test("a waiting two-step sign-in ends with Back, with a lock, and after the server's 5 minutes", async () => {
  await vault.login(EMAIL, "pw");
  vault.dropPendingSignIn();
  expect(vault.pendingSignIn()).toBeNull();
  await expectReject(vault.verifyTwoFactor("tok-1", "email", "123456", false), (e) => e.code === "expired");
  await vault.login(EMAIL, "pw");
  await vault.lockAll();
  expect(vault.pendingSignIn()).toBeNull();
  await vault.login(EMAIL, "pw");
  const now = Date.now();
  vi.spyOn(Date, "now").mockReturnValue(now + 5 * 60_000 + 1000);
  expect(vault.pendingSignIn()).toBeNull();
});

test("signing in with an old Secret Key kept here says so, and the new one typed replaces it only once it worked", async () => {
  server.bundle.secret_key_enabled = true;
  await fake.local.set({ secretKeys: { [`https://vault.test|${EMAIL}`]: "OLD" } });
  const finish = vi.mocked(core.opaqueLoginFinish);
  finish.mockImplementation(() => {
    if (vi.mocked(core.deriveMasterKeys).mock.lastCall?.[1] !== "NEW") throw new Error("opaque");
    return "finish";
  });
  server.handlers["POST /auth/login/finish"] = () => ({ body: session() });
  await expectReject(vault.login(EMAIL, "pw"), (e) => e.code === "stored_secret_key_rejected" && /Wrong email, master password or Secret Key/.test(e.message));
  // A typed key that is wrong is an ordinary failure, and nothing is stored.
  await expectReject(vault.login(EMAIL, "pw", "TYPO"), (e) => e.code !== "stored_secret_key_rejected");
  expect(Object.values(fake.local.data.get("secretKeys") as object)).toStrictEqual(["OLD"]);
  await vault.login(EMAIL, "pw", "NEW");
  expect(Object.values(fake.local.data.get("secretKeys") as object)).toStrictEqual(["NEW"]);
  finish.mockImplementation(() => "finish");
});

test("unlocking with an old Secret Key kept here says so; a session that ended meanwhile leads to signing in", async () => {
  Object.assign(server.bundle, { secret_key_enabled: true, secret_key: "NEW" });
  await fake.local.set({ accounts: { a1: accountRecord() }, secretKeys: { [`https://vault.test|${EMAIL}`]: "OLD" } });
  await expectReject(vault.unlock("pw"), (e) => e.code === "stored_secret_key_rejected");
  await vault.unlock("pw", "NEW");
  expect(Object.values(fake.local.data.get("secretKeys") as object)).toStrictEqual(["NEW"]);
  await vault.lockAll();
  // New keys made elsewhere signed this browser out: the offline copy doesn't open, and the server refuses the session.
  server.handlers["GET /sync"] = () => ({ status: 401, body: { error: "unauthorized" } });
  await expectReject(vault.unlock("the new password"), (e) => e.code === "signed_out");
  expect((await vault.state()).status).toBe("logged-out");
});

test("the server address: a page of the web vault leads to its server, a sub-path is tried first", async () => {
  const page = () => new Response("<!doctype html>", { status: 200 });
  const asked: string[] = [];
  const answering = (...servers: string[]) =>
    vi.stubGlobal("fetch", async (input: string) => {
      asked.push(input);
      return servers.some((s) => input === `${s}/api/config`) ? new Response(JSON.stringify({ name: "PassAuth", features: ["signed_sharing"] })) : page();
    });
  const now = async () => (await fake.local.get("accounts")).accounts.a1.server;
  answering("https://vault.example.com");
  await vault.setServer("https://vault.example.com/vault/all");
  expect(await now()).toBe("https://vault.example.com");
  expect(asked.slice(0, 2)).toStrictEqual(["https://vault.example.com/vault/all/api/config", "https://vault.example.com/api/config"]);
  answering("https://home.example.com", "https://home.example.com/passauth");
  await vault.setServer("home.example.com/passauth/");
  expect(await now()).toBe("https://home.example.com/passauth");
  answering();
  await expectReject(vault.setServer("https://other.example.com/x"), (e) => /No PassAuth server answered/.test(e.message));
  await expectReject(vault.setServer("my server"), (e) => /isn't a web address. Example: https:/.test(e.message));
});

test("the sign-in screen learns whether the server offers a feature, or that it isn't known", async () => {
  // The state itself never asks (vault.state); while signed out the popup's request asks the server afterwards ("wait": first).
  const state = () => popupHandlers.state.run({ check: "wait" });
  server.features.push("login_with_device");
  server.handlers["GET /config"] = () => ({ body: { name: "PassAuth", features: [...server.features, "signed_sharing"], signups_allowed: false } });
  expect("deviceSignIn" in (await vault.state())).toBe(false);
  expect(await state()).toMatchObject({ status: "logged-out", deviceSignIn: true, signUps: false });
  forgetServerFeatures();
  server.handlers["GET /config"] = () => ({ body: { name: "PassAuth", features: ["signed_sharing"], signups_allowed: true } });
  expect(await state()).toMatchObject({ deviceSignIn: false, signUps: true });
  forgetServerFeatures();
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("Failed to fetch");
  });
  // What was stored of an earlier answer still counts; a server never read is "not known".
  expect(await state()).toMatchObject({ deviceSignIn: false });
  await fake.local.remove("serverFeatures");
  const unknown = await state();
  expect("deviceSignIn" in unknown || "signUps" in unknown).toBe(false);
});

test("the server ended the session: the state says so while signed out, until the next sign-in or the user's own sign-out", async () => {
  const ended = async () => (await vault.state()).sessionEnded;
  await fake.local.set({ accounts: { a1: { ...accountRecord(), tokens: null, sessionEnded: true } }, active: "a1" });
  expect(await ended()).toBe(true);
  await vault.login(EMAIL, "pw");
  await vault.verifyTwoFactor("tok-1", "email", "123456", false);
  expect(await ended()).toBeUndefined();
  await vault.logout();
  const s = await vault.state();
  expect([s.status, s.sessionEnded]).toStrictEqual(["logged-out", undefined]);
});
