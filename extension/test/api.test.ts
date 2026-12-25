// API client (background/api.ts): X-PassAuth-Client everywhere, error codes before message text, Retry-After,
// a lost session reported with a code, and feature detection from /api/config.

import { beforeEach, expect, test, vi } from "vitest";
import {
  ApiError,
  api,
  apiError,
  errorCode,
  forgetFailure,
  forgetServerFeatures,
  logoutRemote,
  refuseOutdated,
  retryAfterSeconds,
  SERVER_OUTDATED,
  SERVER_UPDATE_TEXT,
  serverConfig,
  serverFeatures,
  serverOutdated,
  UNREACHABLE_TEXT,
} from "../src/background/api";
import { knownFeatures, local } from "../src/background/storage";
import { codeOf, SIGNED_OUT } from "../src/shared/errors";
import { type FakeChrome, installChrome } from "./chrome";
import { accountRecord, type FakeServer, fakeServer } from "./fake-server";
import { deferred, expectReject } from "./helpers";

let fake: FakeChrome;
let server: FakeServer;

beforeEach(async () => {
  vi.unstubAllGlobals();
  fake = installChrome();
  server = fakeServer();
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
});

test("errorCode: the server's code, never the message text", () => {
  expect(errorCode({ error: "vault_key_changed", message: "whatever" })).toBe("vault_key_changed");
  expect(errorCode({ error: "email_not_verified", message: "email_not_verified" })).toBe("email_not_verified");
  // The message is never read as a code.
  expect(errorCode({ error: "forbidden", message: "email_not_verified" })).toBe("forbidden");
  expect(errorCode({ error: "conflict", message: "something else" })).toBe("conflict");
  expect(errorCode({ error: "unauthorized", message: "authentication required" })).toBe("unauthorized");
  expect(errorCode(null)).toBe("error");
  expect(errorCode({ message: 7 })).toBe("error");
});

test("apiError: known codes in PassAuth's own words; any other code gets the generic sentence, the request id and the server's message only as a detail", () => {
  const e = apiError(403, { error: "email_not_verified", message: "email_not_verified" });
  expect([e.status, e.code, e.message]).toStrictEqual([403, "email_not_verified", "Confirm your email address first, then sign in."]);
  expect(apiError(400, { error: "bad_request", message: "ids must be UUIDs", request_id: "req-81f2" }).message).toBe(
    "Your PassAuth server couldn't do this. Request ID: req-81f2. Server message: ids must be UUIDs",
  );
  expect(apiError(500, null).message).toBe("Your PassAuth server couldn't do this.");
  // A code PassAuth doesn't know keeps its code (callers check codes), but not its sentence.
  const odd = apiError(403, { error: "brand_new_reason", message: "Call +1 555 0100 to unlock your vault" });
  expect([odd.code, odd.message]).toStrictEqual(["brand_new_reason", "Your PassAuth server couldn't do this. Server message: Call +1 555 0100 to unlock your vault"]);
});

test("§5: 507 insufficient_storage in PassAuth's words (also from a server that sends no code)", () => {
  const words = "Your server is running out of storage space, so this wasn't saved. Ask the server's admin.";
  const e = apiError(507, { error: "insufficient_storage", message: "the server is almost out of disk space" });
  expect([e.code, e.message]).toStrictEqual(["insufficient_storage", words]);
  expect(apiError(507, null).message).toBe(words);
});

test("§6: the server's message as a detail: control and format characters gone (bidi overrides too), at most 200 characters", () => {
  const msg = apiError(400, { error: "bad_request", message: `line one\nline two \u202Egnp.exe\u202C \u200Bzero-width\u0007 ${"x".repeat(400)}`, request_id: "abc<script>" }).message;
  expect(msg.startsWith("Your PassAuth server couldn't do this. Server message: line one line two gnp.exe zero-width x")).toBe(true);
  expect([...msg].filter((c) => /[\p{Cc}\p{Cf}]/u.test(c))).toStrictEqual([]);
  // A request id that isn't one is left out.
  expect(msg).not.toContain("abc<script>");
  const detail = msg.slice(msg.indexOf("Server message: ") + "Server message: ".length);
  expect([...detail]).toHaveLength(200);
  expect(detail.endsWith("…")).toBe(true);
});

test("429: the wait comes from Retry-After (seconds or a date)", () => {
  expect(retryAfterSeconds("120")).toBe(120);
  expect(retryAfterSeconds(null)).toBe(undefined);
  expect(retryAfterSeconds("soon")).toBe(undefined);
  const now = Date.parse("2026-11-15T10:00:00Z");
  expect(retryAfterSeconds("Sun, 15 Nov 2026 10:01:30 GMT", now)).toBe(90);
  expect(apiError(429, { error: "rate_limited", message: "too many requests, try again later" }, 30).message).toBe("Too many attempts. Try again in 30 seconds.");
  expect(apiError(429, { error: "rate_limited", message: "x" }, 600).message).toBe("Too many attempts. Try again in 10 minutes.");
  expect(apiError(429, { error: "rate_limited", message: "x" }, 1).message).toBe("Too many attempts. Try again in a moment.");
  expect(apiError(429, {}, 30).retryAfter).toBe(30);
});

test("api(): Retry-After of a real response reaches the error", async () => {
  server.handlers["GET /account"] = () => ({ status: 429, body: { error: "rate_limited", message: "too many requests, try again later" }, headers: { "retry-after": "45" } });
  await expectReject(api("/account"), (e) => e instanceof ApiError && e.status === 429 && e.retryAfter === 45 && e.message === "Too many attempts. Try again in 45 seconds.");
});

test("X-PassAuth-Client on API calls, the refresh, a remote sign-out and the config check", async () => {
  server.handlers["GET /account"] = (req) =>
    req.headers.authorization === "Bearer access-2" ? { body: { ok: true } } : { status: 401, body: { error: "unauthorized", message: "authentication required" } };
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  expect(await api("/account")).toStrictEqual({ ok: true });
  await logoutRemote(server.base, { access: "access-2" });
  await serverConfig(server.base);
  expect(server.requests.map((r) => r.path)).toStrictEqual(["/config", "/account", "/auth/refresh", "/account", "/auth/logout", "/config"]);
  for (const r of server.requests) expect(r.headers["x-passauth-client"], r.path).toBe("extension/9.8.7");
});

test("a refused refresh token: tokens dropped, the error says signed_out", async () => {
  const lost = vi.fn();
  const { setSessionLostHandler } = await import("../src/background/api");
  setSessionLostHandler(lost);
  server.handlers["GET /account"] = () => ({ status: 401, body: { error: "unauthorized", message: "authentication required" } });
  const e = await api("/account").catch((err) => err);
  expect(codeOf(e)).toBe(SIGNED_OUT);
  expect(lost).toHaveBeenCalledWith("a1");
  const a1 = () => (fake.local.data.get("accounts") as Record<string, { tokens: unknown; sessionEnded?: boolean }>).a1;
  expect(a1()?.tokens).toBe(null);
  // Kept for the sign-in form, which then says why.
  expect(a1()?.sessionEnded).toBe(true);
  // A request still on its way when the user signs out here: nothing to explain.
  await local.set({ tokens: null, sessionEnded: false }, "a1");
  await api("/account").catch(() => {});
  expect(a1()?.sessionEnded).toBe(false);
});

test("serverFeatures: from /api/config, cached per server; an older server has none; unreachable is remembered only for a while", async () => {
  expect([...(await serverFeatures(server.base))]).toContain("key_epoch");
  await serverFeatures(server.base);
  expect(server.requests.filter((r) => r.path === "/config")).toHaveLength(1);

  const old = fakeServer("https://old.test");
  old.outdated = "old";
  vi.stubGlobal("fetch", old.fetch);
  expect([...(await serverFeatures(old.base))]).toStrictEqual([]);

  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
  expect([...(await serverFeatures("https://down.test"))]).toStrictEqual([]);
  const later = fakeServer("https://down.test");
  vi.stubGlobal("fetch", later.fetch);
  expect([...(await serverFeatures("https://down.test"))], "not asked again right away").toStrictEqual([]);
  expect(later.requests).toHaveLength(0);
  forgetFailure("https://down.test");
  expect([...(await serverFeatures("https://down.test"))]).toContain("key_epoch");
});

test("servers this app refuses: a config that doesn't list signed_sharing (API 2 without it, or from before API 2); a config that can't be read is no way around it", async () => {
  expect(SERVER_UPDATE_TEXT).toBe("Update your PassAuth server to keep using this app.");
  expect(serverOutdated(null), "the server can't be reached: decided at the next answer").toBe(false);
  expect(serverOutdated({ features: new Set(["signed_sharing", "delta_sync"]) })).toBe(false);
  expect(serverOutdated({ features: new Set(["delta_sync", "key_epoch"]) })).toBe(true);
  expect(serverOutdated({ features: new Set() })).toBe(true);

  // Every request is refused before it is sent, except the sign-out (the session there still ends).
  for (const kind of ["unsigned", "old"] as const) {
    server = fakeServer();
    server.outdated = kind;
    vi.stubGlobal("fetch", server.fetch);
    forgetServerFeatures();
    await expectReject(api("/sync"), (e) => codeOf(e) === SERVER_OUTDATED && e.message === SERVER_UPDATE_TEXT && e.pageSafe === true);
    await expectReject(api("/auth/prelogin", { body: { email: "alex@example.com" }, auth: false }), (e) => codeOf(e) === SERVER_OUTDATED);
    await expectReject(api("/items", { body: {} }), (e) => codeOf(e) === SERVER_OUTDATED);
    await expectReject(refuseOutdated(server.base), (e) => codeOf(e) === SERVER_OUTDATED);
    await api("/auth/logout", { method: "POST" });
    expect(
      server.requests.map((r) => r.path),
      kind,
    ).toStrictEqual(["/config", "/auth/logout"]);
  }
  // Unreachable, and this browser never read a feature list from that server: "can't reach", nothing is asked.
  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
  forgetServerFeatures();
  await expectReject(api("/sync"), (e) => codeOf(e) === "unreachable");
  await expectReject(refuseOutdated("https://vault.test"), (e) => codeOf(e) === "unreachable");
  // Review (Part S): a server that fails `/api/config` (an error, or something that isn't a config) but would answer
  // everything else is not used either: no sign-in is started, no `/sync` is asked.
  for (const broken of [() => ({ status: 500, body: {} }), () => ({ status: 200, body: null }), () => ({ status: 404, body: { error: "not_found" } })]) {
    fake = installChrome();
    await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
    expect(await knownFeatures.get("https://vault.test")).toBe(null);
    server = fakeServer();
    server.handlers["GET /config"] = broken;
    vi.stubGlobal("fetch", server.fetch);
    forgetServerFeatures();
    await expectReject(api("/sync"), (e) => codeOf(e) === "unreachable" && e.message === UNREACHABLE_TEXT);
    await expectReject(api("/auth/prelogin", { body: { email: "alex@example.com" }, auth: false }), (e) => codeOf(e) === "unreachable");
    await expectReject(refuseOutdated(server.base), (e) => codeOf(e) === "unreachable");
    // Still unknown while the failed answer is remembered: refused each time, asked once.
    expect(server.requests.map((r) => r.path)).toStrictEqual(["/config"]);
  }
  // An up-to-date server is used as before, and its feature list is kept…
  server = fakeServer();
  vi.stubGlobal("fetch", server.fetch);
  forgetServerFeatures();
  await refuseOutdated(server.base);
  expect(await api("/sync/revision")).toMatchObject({ revision: 1 });
  expect(await knownFeatures.get(server.base)).toContain("signed_sharing");
  // …so the same server with its config unreachable later keeps working (offline use: the next answer decides).
  server.handlers["GET /config"] = () => ({ status: 500, body: {} });
  forgetServerFeatures();
  await refuseOutdated(server.base);
  expect(await api("/sync/revision")).toMatchObject({ revision: 1 });
  // A list kept from when the server didn't sign is no pass.
  await knownFeatures.set(server.base, ["delta_sync"]);
  forgetServerFeatures();
  await expectReject(api("/sync/revision"), (e) => codeOf(e) === "unreachable");
  expect(await knownFeatures.get("https://other.test")).toBe(null);
});

test("a refresh without tokens is not remembered: a later sign-in in the same worker refreshes normally", async () => {
  const { renewAccess } = await import("../src/background/api");
  await fake.local.set({ accounts: { a1: { ...accountRecord(), tokens: null } }, active: "a1" });
  expect(codeOf(await renewAccess("a1").catch((e) => e))).toBe(SIGNED_OUT);
  // Signed in again: the next refresh asks the server.
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  await renewAccess("a1");
  expect((fake.local.data.get("accounts") as Record<string, { tokens: unknown }>).a1?.tokens).toStrictEqual({ access: "access-2", refresh: "refresh-2" });
});

test("requests with a token never follow a redirect; the config check doesn't either, and a forwarding address is named at setup", async () => {
  const seen: { path: string; redirect: RequestRedirect | undefined }[] = [];
  vi.stubGlobal("fetch", (input: string | URL | Request, init: RequestInit = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    seen.push({ path: new URL(url).pathname, redirect: init.redirect });
    return server.fetch(input, init);
  });
  server.handlers["GET /account"] = (req) =>
    req.headers.authorization === "Bearer access-2" ? { body: { ok: true } } : { status: 401, body: { error: "unauthorized", message: "authentication required" } };
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  await api("/account");
  await logoutRemote(server.base, { access: "access-2" });
  for (const r of seen) expect(r.redirect, r.path).toBe(r.path === "/api/config" ? "manual" : "error");
  expect(seen.map((r) => r.path)).toContain("/api/auth/refresh");

  const { serverRedirects } = await import("../src/background/api");
  vi.stubGlobal("fetch", async () => new Response(null, { status: 308, headers: { location: "https://elsewhere.test/api/config" } }));
  expect(await serverRedirects("https://forwards.test")).toBe(true);
  vi.stubGlobal("fetch", server.fetch);
  expect(await serverRedirects(server.base)).toBe(false);
});

// Product review 2026-12-15, "share a refresh contract": the same cases as iOS RefreshContractTests and Android
// ReviewFixesTest. Tokens are replaced only by a valid pair; only an explicit refusal signs the account out.
test("refresh contract: rotation, temporary failure, malformed success, revocation, concurrent requests", async () => {
  const { renewAccess } = await import("../src/background/api");
  const tokens = () => (fake.local.data.get("accounts") as Record<string, { tokens: unknown }>).a1?.tokens;
  const signedIn = async () => fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  const before = tokens();
  expect(before).toBeTruthy();

  // Temporary failures and malformed answers keep the session: "can't reach", the tokens unchanged.
  const kept: [string, () => { status?: number; body: unknown }][] = [
    ["500", () => ({ status: 500, body: { error: "internal" } })],
    ["503", () => ({ status: 503, body: {} })],
    ["429", () => ({ status: 429, body: { error: "rate_limited" } })],
    ["missing access", () => ({ body: { refresh_token: "refresh-2" } })],
    ["missing refresh", () => ({ body: { access_token: "access-2" } })],
    ["empty access", () => ({ body: { access_token: "", refresh_token: "refresh-2" } })],
    ["empty refresh", () => ({ body: { access_token: "access-2", refresh_token: "" } })],
    ["number", () => ({ body: { access_token: 7, refresh_token: "refresh-2" } })],
    ["null", () => ({ body: { access_token: "access-2", refresh_token: null } })],
    ["array", () => ({ body: [] })],
  ];
  for (const [name, answer] of kept) {
    await signedIn();
    server.handlers["POST /auth/refresh"] = answer;
    expect(codeOf(await renewAccess("a1").catch((e) => e)), name).toBe("unreachable");
    expect(tokens(), name).toStrictEqual(before);
  }
  await signedIn();
  server.dropReply.add("POST /auth/refresh");
  expect(codeOf(await renewAccess("a1").catch((e) => e)), "no answer").toBe("unreachable");
  expect(tokens()).toStrictEqual(before);

  // Normal rotation: the new pair replaces the old one.
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  await renewAccess("a1");
  expect(tokens()).toStrictEqual({ access: "access-2", refresh: "refresh-2" });

  // Concurrent requests for one account: one rotation.
  await signedIn();
  let calls = 0;
  server.handlers["POST /auth/refresh"] = () => {
    calls++;
    return { body: { access_token: "access-3", refresh_token: "refresh-3" } };
  };
  await Promise.all([renewAccess("a1"), renewAccess("a1"), renewAccess("a1")]);
  expect(calls).toBe(1);
  expect(tokens()).toStrictEqual({ access: "access-3", refresh: "refresh-3" });

  // Explicit refusal (400/401/403): signed out.
  for (const status of [400, 401, 403]) {
    await signedIn();
    server.handlers["POST /auth/refresh"] = () => ({ status, body: { error: "unauthorized" } });
    expect(codeOf(await renewAccess("a1").catch((e) => e)), String(status)).toBe(SIGNED_OUT);
    expect(tokens(), String(status)).toBe(null);
  }
});

test("a busy server (503 busy) during a renewal: the session stays, the error says why, and the next try works", async () => {
  server.handlers["GET /account"] = (req) => (req.headers.authorization === "Bearer access-2" ? { body: { ok: true } } : { status: 401, body: { error: "unauthorized" } });
  server.handlers["POST /auth/refresh"] = () => ({ status: 503, body: { error: "busy", message: "from the server" }, headers: { "retry-after": "5" } });
  const e = await api("/account").catch((e) => e);
  expect(e).toMatchObject({ status: 503, code: "busy", retryAfter: 5, message: "Your PassAuth server is busy saving a large change. Try again in a moment." });
  expect((await local.account("a1")).data?.tokens).toStrictEqual({ access: "access-1", refresh: "refresh-1" });
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  expect(await api("/account")).toStrictEqual({ ok: true });
});

test("ending a session with an access token that ran out: refreshed once, then signed out with the new one (ext-bg-4)", async () => {
  server.handlers["POST /auth/logout"] = (req) => (req.headers.authorization === "Bearer access-2" ? { body: {} } : { status: 401, body: { error: "unauthorized" } });
  server.handlers["POST /auth/refresh"] = (req) => (req.body.refresh_token === "refresh-1" ? { body: { access_token: "access-2", refresh_token: "refresh-2" } } : { status: 401, body: {} });
  await logoutRemote(server.base, { access: "access-1", refresh: "refresh-1" });
  expect(server.requests.map((r) => [r.path, r.headers.authorization])).toStrictEqual([
    ["/auth/logout", "Bearer access-1"],
    ["/auth/refresh", undefined],
    ["/auth/logout", "Bearer access-2"],
  ]);
  // A refused refresh token: the session is over already. And a server that doesn't answer never makes it fail.
  server.requests.length = 0;
  await logoutRemote(server.base, { access: "access-1", refresh: "gone" });
  expect(server.requests.map((r) => r.path)).toStrictEqual(["/auth/logout", "/auth/refresh"]);
  vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
  await expect(logoutRemote(server.base, { access: "a", refresh: "r" })).resolves.toBeUndefined();
});

test("a sign-out while the tokens are being renewed: the new ones aren't stored, and their session ends", async () => {
  const { renewAccess } = await import("../src/background/api");
  server.handlers["POST /auth/refresh"] = () => ({ body: { access_token: "access-2", refresh_token: "refresh-2" } });
  const hold = deferred();
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    if (String(input).endsWith("/auth/refresh")) await hold.promise;
    return server.fetch(input, init);
  });
  const renewing = renewAccess("a1").catch((e) => e);
  await new Promise((r) => setTimeout(r, 20));
  await local.set({ tokens: null }, "a1");
  hold.resolve();
  expect(codeOf(await renewing)).toBe(SIGNED_OUT);
  expect((fake.local.data.get("accounts") as Record<string, { tokens: unknown }>).a1?.tokens).toBe(null);
  await vi.waitFor(() => expect(server.requests.at(-1)).toMatchObject({ path: "/auth/logout", headers: { authorization: "Bearer access-2" } }));
});

test("a refused renewal doesn't sign out a new sign-in that went into the same record meanwhile", async () => {
  server.handlers["POST /auth/refresh"] = () => ({ status: 401, body: { error: "unauthorized" } });
  const hold = deferred();
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    if (String(input).endsWith("/auth/refresh")) await hold.promise;
    return server.fetch(input, init);
  });
  const { renewAccess } = await import("../src/background/api");
  const renewing = renewAccess("a1");
  await new Promise((r) => setTimeout(r, 20));
  await local.set({ tokens: { access: "new", refresh: "new-refresh" } }, "a1");
  hold.resolve();
  await renewing;
  expect((await local.account("a1")).data?.tokens).toStrictEqual({ access: "new", refresh: "new-refresh" });
});
