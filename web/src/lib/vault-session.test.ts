/**
 * Signing in and out and changing keys through `vault.ts` against a small fake server (real core, the OPAQUE messages
 * faked): a new Secret Key is never lost with the server's answer, a sign-in whose first sync fails ends locked, signing
 * out clears first and never waits long, and live sync catches up after a gap.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { loadCore } from "./test-core";

type Opts = { method?: string; body?: unknown };
const h = vi.hoisted(() => ({
  api: null as null | ((path: string, opts: Opts) => Promise<unknown>),
  signOut: null as null | (() => Promise<void>),
  tokens: null as null | { access: string; refresh: string },
  bundle: null as unknown,
  /** What the server's /config does at start-up. */
  config: "answers" as "answers" | "error" | "no connection",
}));

vi.mock("../wasm/passauth_core", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../wasm/passauth_core")>();
  return {
    ...orig,
    opaqueRegisterStart: () => ({ state: "s", message: "m" }),
    opaqueRegisterFinish: () => "upload",
    opaqueLoginStart: () => ({ state: "s", message: "m" }),
    // Fails exactly when the real exchange would: the password or Secret Key isn't the account's.
    opaqueLoginFinish: (_state: string, master: import("../wasm/passauth_core").MasterKeys) => {
      master.unlock(h.bundle as never).free();
      return "fin";
    },
  };
});
vi.mock("./api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("./api")>();
  const config = { features: ["signed_sharing"] };
  return {
    ...orig,
    api: (path: string, opts?: Opts) => h.api!(path, opts ?? {}),
    getTokens: () => h.tokens,
    setTokens: (t: typeof h.tokens) => {
      h.tokens = t;
    },
    signOutSession: () => h.signOut!(),
    knownPublicConfig: () => config,
    loadPublicConfig: async () => config,
    refreshPublicConfig: async () => (h.config === "answers" ? config : null),
    noConnection: () => h.config === "no connection",
  };
});

const sockets: FakeSocket[] = [];
class FakeSocket {
  onopen: (() => void) | null = null;
  onclose: ((e: { code: number; reason: string }) => void) | null = null;
  constructor() {
    sockets.push(this);
  }
  close() {}
}
const storage = new Map<string, string>();
vi.stubGlobal("WebSocket", FakeSocket);
vi.stubGlobal("location", new URL("https://vault.example.test/"));
vi.stubGlobal("localStorage", {
  getItem: (k: string) => storage.get(k) ?? null,
  setItem: (k: string, v: string) => void storage.set(k, v),
  removeItem: (k: string) => void storage.delete(k),
});

import { ApiError, UnreachableError } from "./api";
import { PENDING_GRACE_MS, pendingKeyKey, pendingKeys } from "./pending-key";
import {
  NEW_ACCOUNT_UNCONFIRMED,
  NEW_KEY_UNCONFIRMED,
  SIGNED_IN_NOT_LOADED,
  SIGN_OUT_MS,
  WRONG_CREDENTIALS,
  boot,
  changeKeys,
  getState,
  holdsKeys,
  lock,
  login,
  logout,
  onVaultChange,
  reauth,
  register,
  rememberedSecretKey,
  resync,
  secretKeySaved,
  sync as syncNow,
  unlock,
  usesKeptKey,
} from "./vault";

const EMAIL = "ada@example.com";
const PASSWORD = "correct horse battery staple";
const ACCOUNT = "00000000-0000-4000-8000-0000000000a1";
type Bundle = { secret_key_enabled: boolean; wrapped_account_key: string; kdf: unknown };

interface World {
  bundle: Bundle | null;
  vault: { id: string; meta: string; wrapped_key: string } | null;
  identity: unknown;
  pins: { key_pins: string | null; seq: number };
  revision: number;
  sessions: number;
  calls: string[];
  /** Before the request is handled (`lost: false`: it never arrives) or after it (`lost: true`: only the answer is lost). */
  fail: { path: string; lost: boolean; error?: Error }[];
}
let w: World;

function handle(path: string, body: Record<string, unknown>): unknown {
  switch (path) {
    case "/auth/register/init":
      return { account_id: ACCOUNT, registration_id: "r" };
    case "/auth/register/start":
    case "/account/keys/start":
      return { message: "m" };
    case "/auth/register/finish":
      if (w.bundle) throw new ApiError(409, "account_exists", "exists");
      w.bundle = body.bundle as Bundle;
      w.vault = body.vault as World["vault"];
      return { email_verification_required: false };
    case "/account/keys/finish":
      w.bundle = body.bundle as Bundle;
      w.revision++;
      return { ok: true };
    case "/auth/prelogin":
      return { account_id: ACCOUNT, kdf: w.bundle!.kdf, secret_key_required: w.bundle!.secret_key_enabled };
    case "/auth/login/start":
      h.bundle = w.bundle;
      return { login_id: "l", message: "m" };
    case "/auth/login/finish":
      if (body.purpose === "reauth") return { reauth_token: "t" };
      w.sessions++;
      return { user_id: ACCOUNT, email: EMAIL, access_token: "a", refresh_token: "r", bundle: w.bundle };
    case "/sync/revision":
      return { revision: w.revision };
    case "/account":
      return {};
    case "/account/identity":
      w.identity = { ...body };
      return { ok: true, created: true };
    case "/account/key-pins":
      if (body.key_pins) w.pins = body as World["pins"];
      return w.pins;
    case "/sync":
      return {
        revision: w.revision,
        user: { id: ACCOUNT, email: EMAIL, name: "Ada", email_verified: true, identity: w.identity, key_pins_seq: w.pins.seq },
        bundle: w.bundle,
        vaults: [{ ...w.vault, role: "owner", key_kind: "account", rotation_pending: 0, key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null }],
        items: [],
        invitations: [],
      };
  }
  throw new ApiError(404, "not_found", path);
}

/** The next request to `path` fails; `lost`: the server did its part and only the answer is gone. */
const failNext = (path: string, lost = false, error: Error = new UnreachableError()) => w.fail.push({ path, lost, error });

beforeAll(() => loadCore());
afterAll(() => vi.unstubAllGlobals());
beforeEach(async () => {
  h.signOut = async () => {};
  h.config = "answers";
  w = { bundle: null, vault: null, identity: null, pins: { key_pins: null, seq: 0 }, revision: 1, sessions: 0, calls: [], fail: [] };
  h.api = async (path, opts) => {
    w.calls.push(path);
    const i = w.fail.findIndex((f) => f.path === path);
    const f = i >= 0 ? w.fail.splice(i, 1)[0] : null;
    if (f && !f.lost) throw f.error;
    const answer = structuredClone(handle(path, (opts.body ?? {}) as Record<string, unknown>));
    if (f) throw f.error;
    return answer;
  };
  await logout();
  storage.clear();
  sockets.length = 0;
});
afterEach(() => {
  vi.useRealTimers();
});

const signUp = async (withSecretKey = false) => {
  const r = await register(EMAIL, "Ada", PASSWORD, withSecretKey);
  await login(EMAIL, PASSWORD, r.secretKey);
  expect(getState().status).toBe("unlocked");
  return r.secretKey;
};

describe("a new Secret Key and a lost answer", () => {
  it("sign-up: the account made with a lost answer opens at the next sign-in, and its key is shown until it is saved", async () => {
    failNext("/auth/register/finish", true);
    await expect(register(EMAIL, "Ada", PASSWORD, true)).rejects.toThrow(NEW_ACCOUNT_UNCONFIRMED);
    const [{ key }] = pendingKeys(EMAIL);
    // Trying again makes another key, which the server refuses: the first one stays.
    await expect(register(EMAIL, "Ada", PASSWORD, true)).rejects.toMatchObject({ code: "account_exists" });
    expect(pendingKeys(EMAIL).map((p) => p.key)).toEqual([key]);

    await login(EMAIL, PASSWORD, null);
    expect(getState()).toMatchObject({ status: "unlocked", unsavedSecretKey: { email: EMAIL, key } });
    expect(rememberedSecretKey(EMAIL)).toBe(key);
    secretKeySaved(EMAIL, key);
    expect(getState().unsavedSecretKey).toBeNull();
    expect(storage.has(pendingKeyKey(EMAIL))).toBe(false);
  });

  it("sign-up refused by the server keeps nothing", async () => {
    failNext("/auth/register/finish", false, new ApiError(403, "signups_closed", "closed"));
    await expect(register(EMAIL, "Ada", PASSWORD, true)).rejects.toMatchObject({ code: "signups_closed" });
    expect(storage.has(pendingKeyKey(EMAIL))).toBe(false);
  });

  it("the key is stored before the server is asked to use it", async () => {
    await signUp();
    const before = h.api!;
    let stored: string | undefined;
    h.api = (path, opts) => {
      if (path === "/account/keys/finish") stored = storage.get(pendingKeyKey(EMAIL));
      return before(path, opts);
    };
    const key = await changeKeys(PASSWORD, PASSWORD, true);
    expect(JSON.parse(stored!)).toMatchObject([{ key }]);
  });

  it("turned on, the answer lost and the server gone for a while: the next sync brings the key", async () => {
    await signUp();
    failNext("/account/keys/finish", true);
    failNext("/sync");
    await expect(changeKeys(PASSWORD, PASSWORD, true)).rejects.toThrow(NEW_KEY_UNCONFIRMED);
    expect(getState().unsavedSecretKey).toBeNull();
    const [{ key }] = pendingKeys(EMAIL);
    await syncNow();
    expect(getState().unsavedSecretKey).toEqual({ email: EMAIL, key });
    expect(rememberedSecretKey(EMAIL)).toBe(key);
    // The master password is accepted again (it needs the key now).
    await expect(reauth(PASSWORD)).resolves.toBe("t");
  });

  it("confirming the master password first finds out that the lost change was made", async () => {
    await signUp();
    failNext("/account/keys/finish", true);
    failNext("/sync");
    await expect(changeKeys(PASSWORD, PASSWORD, true)).rejects.toThrow(NEW_KEY_UNCONFIRMED);
    await expect(reauth(PASSWORD)).resolves.toBe("t");
  });

  it("turned on, only that answer lost: the change counts as made at once", async () => {
    await signUp();
    failNext("/account/keys/finish", true, new ApiError(504, "bad_response", "proxy"));
    const key = await changeKeys(PASSWORD, PASSWORD, true);
    expect(key).toBeTruthy();
    expect(getState().unsavedSecretKey).toEqual({ email: EMAIL, key });
  });

  it("after a reload too: the locked vault opens with the key", async () => {
    await signUp();
    failNext("/account/keys/finish", true);
    failNext("/sync");
    await expect(changeKeys(PASSWORD, PASSWORD, true)).rejects.toThrow(NEW_KEY_UNCONFIRMED);
    const [{ key }] = pendingKeys(EMAIL);
    lock();
    await boot();
    expect(getState().status).toBe("locked");
    expect(rememberedSecretKey(EMAIL)).toBe(key);
    await unlock(PASSWORD, rememberedSecretKey(EMAIL));
    expect(getState().unsavedSecretKey?.key).toBe(key);
  });

  it("a change the server never got: the key stays while the request may still land, then it is dropped", async () => {
    await signUp();
    failNext("/account/keys/finish");
    await expect(changeKeys(PASSWORD, PASSWORD, true)).rejects.toBeInstanceOf(UnreachableError);
    await syncNow();
    expect(pendingKeys(EMAIL)).toHaveLength(1);
    expect(getState().unsavedSecretKey).toBeNull();
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now + PENDING_GRACE_MS + 1);
    await syncNow();
    clock.mockRestore();
    expect(pendingKeys(EMAIL)).toEqual([]);
    expect(rememberedSecretKey(EMAIL)).toBeNull();
  });

  it("locked before the user confirmed it: hidden while locked, shown again after unlocking; gone when turned off", async () => {
    await signUp();
    const key = (await changeKeys(PASSWORD, PASSWORD, true))!;
    lock();
    expect(getState().unsavedSecretKey).toBeNull();
    await unlock(PASSWORD, rememberedSecretKey(EMAIL));
    expect(getState().unsavedSecretKey?.key).toBe(key);
    await changeKeys(PASSWORD, PASSWORD, false);
    expect(storage.has(pendingKeyKey(EMAIL))).toBe(false);
    expect(rememberedSecretKey(EMAIL)).toBeNull();
  });

  it("a wrong master password is still wrong with a pending key", async () => {
    failNext("/auth/register/finish", true);
    await expect(register(EMAIL, "Ada", PASSWORD, true)).rejects.toThrow(NEW_ACCOUNT_UNCONFIRMED);
    expect(rememberedSecretKey(EMAIL)).toBeNull();
    await expect(login(EMAIL, "something else entirely", null)).rejects.toThrow(WRONG_CREDENTIALS);
    // The sign-in page then offers the Secret Key field: the pending key may not be the account's.
    expect(usesKeptKey(EMAIL)).toBe(true);
    expect(usesKeptKey("someone@example.com")).toBe(false);
    expect(pendingKeys(EMAIL)).toHaveLength(1);
  });
});

describe("a sign-in whose first sync fails", () => {
  it("ends locked with the reason and without keys; unlocking goes on with the same session", async () => {
    await register(EMAIL, "Ada", PASSWORD, false);
    failNext("/sync");
    await expect(login(EMAIL, PASSWORD, null)).resolves.toEqual({ done: true });
    expect(getState().status).toBe("locked");
    expect(getState().lockedReason).toContain(SIGNED_IN_NOT_LOADED);
    expect(getState().lockedReason).toContain("Can't reach your PassAuth server");
    expect(holdsKeys()).toBe(false);
    await unlock(PASSWORD, null);
    expect(getState()).toMatchObject({ status: "unlocked", lockedReason: null });
    expect(w.sessions).toBe(1);
  });
});

describe("signing out", () => {
  it("clears the keys and the vault at once, and gives up on a server that doesn't answer", async () => {
    await signUp();
    vi.useFakeTimers();
    h.signOut = () => new Promise(() => {});
    const done = logout();
    expect(holdsKeys()).toBe(false);
    expect(getState()).toMatchObject({ status: "locked", signingOut: true, vaults: [] });
    // Closing the page now leaves no session behind.
    expect(h.tokens).toBeNull();
    await vi.advanceTimersByTimeAsync(SIGN_OUT_MS);
    await done;
    expect(getState()).toMatchObject({ status: "logged-out", signingOut: false });
    expect(h.tokens).toBeNull();
  });
});

describe("signing out, step by step", () => {
  it("leaves a session alone that another tab began meanwhile", async () => {
    await signUp();
    let answer = () => {};
    h.signOut = () => new Promise((r) => (answer = r));
    const done = logout();
    // As the `storage` event brings it.
    h.tokens = { access: "other", refresh: "tab" };
    answer();
    await done;
    expect(getState().status).toBe("logged-out");
    expect(h.tokens).toEqual({ access: "other", refresh: "tab" });
  });

  it("never looks like a plain lock, which the desktop app answers by opening the vault again", async () => {
    await signUp();
    const seen: string[] = [];
    const stop = onVaultChange(() => {
      const s = getState();
      if (s.status === "locked") seen.push(s.signingOut ? "signing out" : "locked");
    });
    await logout();
    stop();
    expect(seen).toContain("signing out");
    expect(seen).not.toContain("locked");
  });
});

describe("live sync after a gap", () => {
  const settled = () => new Promise((r) => setTimeout(r, 20));

  it("a connection that comes back asks for the revision and syncs when it moved", async () => {
    await signUp();
    expect(sockets).toHaveLength(1);
    w.calls = [];
    sockets[0].onopen!();
    await settled();
    // The first one follows the sync that opened the vault.
    expect(w.calls).toEqual([]);

    await resync();
    w.calls = [];
    sockets[1].onopen!();
    await settled();
    expect(w.calls).toEqual(["/sync/revision"]);

    w.revision++;
    w.calls = [];
    sockets[1].onopen!();
    await settled();
    expect(w.calls).toEqual(["/sync/revision", "/sync"]);
    expect(getState().revision).toBe(w.revision);
  });
});

describe("a vault whose key can't be opened", () => {
  it("is listed as blocked, which the export page counts", async () => {
    await signUp();
    w.vault = { ...w.vault!, wrapped_key: `${w.vault!.wrapped_key.slice(0, -4)}AAAA` };
    w.revision++;
    await syncNow();
    expect(getState().vaults).toEqual([]);
    expect(getState().blockedVaults).toHaveLength(1);
  });
});

describe("starting while the server doesn't answer", () => {
  it("no connection: not asked for the vault too, which would only wait as long again", async () => {
    await signUp();
    lock();
    h.config = "no connection";
    w.calls = [];
    await boot();
    expect(getState().status).toBe("unreachable");
    expect(w.calls).toEqual([]);
  });

  it("an error on the settings alone doesn't keep a working server away", async () => {
    await signUp();
    lock();
    h.config = "error";
    await boot();
    expect(getState().status).toBe("locked");
  });
});
