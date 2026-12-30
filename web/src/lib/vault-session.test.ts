/**
 * Signing in and out and changing keys through `vault.ts` against a small fake server (real core, the OPAQUE messages
 * faked): a new Secret Key is never lost with the server's answer, a sign-in whose first sync fails ends locked, signing
 * out clears first and never waits long, and live sync catches up after a gap.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { loadCore } from "./test-core";
import * as core from "../wasm/passauth_core";

type Opts = { method?: string; body?: unknown };
const h = vi.hoisted(() => ({
  api: null as null | ((path: string, opts: Opts) => Promise<unknown>),
  signOut: null as null | (() => Promise<void>),
  tokens: null as null | { access: string; refresh: string },
  bundle: null as unknown,
  /** Tells `vault.ts` that the server ended the session (as api.ts does after a refused refresh). */
  sessionLost: () => {},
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
    onSessionLost: (fn: () => void) => {
      h.sessionLost = fn;
    },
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
  KEY_OFF_UNCONFIRMED,
  NEW_KEY_UNCONFIRMED,
  NEW_PASSWORD_UNCONFIRMED,
  SIGNED_IN_NOT_LOADED,
  SIGN_OUT_MS,
  WRONG_CREDENTIALS,
  boot,
  canLock,
  changeKeys,
  getState,
  holdsKeys,
  lastEmail,
  lock,
  login,
  logout,
  logoutOnceOpened,
  onSignInDropped,
  SIGN_IN_DROPPED,
  confirmDeviceLogin,
  getAccount,
  holdDeviceSignIn,
  onVaultChange,
  reauth,
  register,
  rememberKey,
  rememberSecretKey,
  rememberedSecretKey,
  resync,
  secretKeyKey,
  secretKeySaved,
  sync as syncNow,
  unlock,
  usesKeptKey,
  verifyTwoFactor,
  ADDRESS_BY_INVITATION,
  OTHER_ADDRESS,
  WRONG_CHANGE_NUMBER,
  confirmEmailChange,
  startEmailChange,
} from "./vault";

const EMAIL = "ada@example.com";
const PASSWORD = "correct horse battery staple";
const ACCOUNT = "00000000-0000-4000-8000-0000000000a1";
type Bundle = { secret_key_enabled: boolean; wrapped_account_key: string; kdf: unknown };

interface World {
  /** The account's address now, and the ones it had (they still sign in, and are answered). */
  email: string;
  former: string[];
  /** The address the last sign-in typed. */
  typed: string;
  /** A started email change, and whose id `/sync` names. */
  change: string | null;
  statement: unknown;
  /** The server's own count of address changes. */
  emailSeq: number;
  syncUser: string;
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
      w.typed = String(body.email).trim().toLowerCase();
      if (w.typed !== w.email && !w.former.includes(w.typed)) throw new ApiError(401, "invalid_credentials", "no such account");
      h.bundle = w.bundle;
      return { login_id: "l", message: "m" };
    case "/auth/login/finish":
      if (body.purpose === "reauth") return { reauth_token: "t" };
      w.sessions++;
      return { user_id: ACCOUNT, email: w.typed, access_token: "a", refresh_token: "r", bundle: w.bundle };
    case "/account/email/start":
      w.change = String(body.email);
      w.emailSeq = Math.max(w.emailSeq, Number(body.last_seq));
      return { email: w.change.toLowerCase(), seq: w.emailSeq + 1, code_required: true, email_sent: true, email_error: null };
    case "/account/email/confirm":
      if (!w.change) throw new ApiError(400, "expired", "start again");
      if (body.code !== "123456") throw new ApiError(400, "invalid_code", "invalid code");
      if ((body.statement as { seq: number }).seq !== w.emailSeq + 1) throw new ApiError(400, "bad_signature", "bad signature");
      w.statement = body.statement;
      w.emailSeq++;
      changeTo(w.change.toLowerCase());
      w.change = null;
      return { ok: true };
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
        user: { id: w.syncUser, email: w.email, name: "Ada", email_verified: true, identity: w.identity, key_pins_seq: w.pins.seq, email_statement: w.statement },
        bundle: w.bundle,
        vaults: [{ ...w.vault, role: "owner", key_kind: "account", rotation_pending: 0, key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null }],
        items: [],
        invitations: [],
      };
  }
  throw new ApiError(404, "not_found", path);
}

/** The account's address changes on the server. */
function changeTo(email: string) {
  w.former.push(w.email);
  w.email = email;
  w.revision++;
}

/** The next request to `path` fails; `lost`: the server did its part and only the answer is gone. */
const failNext = (path: string, lost = false, error: Error = new UnreachableError()) => w.fail.push({ path, lost, error });

beforeAll(() => loadCore());
afterAll(() => vi.unstubAllGlobals());
beforeEach(async () => {
  h.signOut = async () => {};
  h.config = "answers";
  w = { email: EMAIL, former: [], typed: "", change: null, statement: null, emailSeq: 0, syncUser: ACCOUNT, bundle: null, vault: null, identity: null, pins: { key_pins: null, seq: 0 }, revision: 1, sessions: 0, calls: [], fail: [] };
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

  it("a lost answer to a new master password, or to turning the key off, says that it may count", async () => {
    await signUp(true);
    const next = "a new and longer passphrase";
    const lose = () => {
      failNext("/account/keys/finish", true);
      failNext("/sync");
    };
    lose();
    await expect(changeKeys(PASSWORD, next, true)).rejects.toThrow(NEW_PASSWORD_UNCONFIRMED);
    await syncNow();
    lose();
    await expect(changeKeys(next, next, false)).rejects.toThrow(KEY_OFF_UNCONFIRMED);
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

  it("says so when the server ended the session meanwhile, instead of an empty sign-in page", async () => {
    await register(EMAIL, "Ada", PASSWORD, false);
    const before = h.api!;
    h.api = async (path, opts) => {
      if (path !== "/sync") return before(path, opts);
      h.tokens = null;
      h.sessionLost();
      throw new ApiError(401, "unauthorized", "signed out");
    };
    await expect(login(EMAIL, PASSWORD, null)).rejects.toThrow("signed out");
    expect(getState()).toMatchObject({ status: "logged-out", opening: false });
    expect(holdsKeys()).toBe(false);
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

describe("a lock while a sign-in or unlock is on its way", () => {
  /** The next answer to `path` waits for the returned function. */
  function holdAnswer(path: string): () => void {
    const before = h.api!;
    let go = () => {};
    const gate = new Promise<void>((r) => (go = r));
    let held = false;
    h.api = async (p, opts) => {
      const answer = await before(p, opts);
      if (p === path && !held) {
        held = true;
        await gate;
      }
      return answer;
    };
    return go;
  }
  const settled = () => new Promise((r) => setTimeout(r, 20));
  const closed = () => {
    expect(getState()).toMatchObject({ status: "locked", vaults: [], opening: false });
    expect(holdsKeys()).toBe(false);
    expect(canLock()).toBe(false);
  };

  it.each(["/auth/prelogin", "/auth/login/start", "/auth/login/finish", "/sync"])("signing in, waiting for %s: signed in, but locked", async (path) => {
    await register(EMAIL, "Ada", PASSWORD, false);
    const seen: string[] = [];
    const stop = onVaultChange(() => void seen.push(getState().status));
    const go = holdAnswer(path);
    const done = login(EMAIL, PASSWORD, null);
    await settled();
    expect(canLock()).toBe(true);
    lock(false);
    go();
    await expect(done).resolves.toEqual({ done: true });
    stop();
    closed();
    expect(seen).not.toContain("unlocked");
    expect(sockets).toHaveLength(0);
    await unlock(PASSWORD, null);
    expect(getState().status).toBe("unlocked");
    expect(w.sessions).toBe(1);
  });

  it("unlocking: stays locked, also when the server then doesn't answer", async () => {
    await signUp();
    lock();
    sockets.length = 0;
    for (const fails of [false, true]) {
      if (fails) failNext("/sync");
      const before = h.api!;
      let go = () => {};
      const gate = new Promise<void>((r) => (go = r));
      h.api = async (p, opts) => {
        if (p === "/sync") await gate;
        return before(p, opts);
      };
      const done = unlock(PASSWORD, null);
      await settled();
      lock(false);
      go();
      await done;
      h.api = before;
      closed();
    }
    expect(sockets).toHaveLength(0);
  });

  it("the timeout's sign-out waits for the sign-in and ends its session", async () => {
    await register(EMAIL, "Ada", PASSWORD, false);
    const go = holdAnswer("/auth/login/finish");
    const done = login(EMAIL, PASSWORD, null);
    await settled();
    let told = 0;
    h.signOut = async () => void told++;
    lock(false);
    const out = logoutOnceOpened();
    go();
    await done;
    await out;
    expect(getState().status).toBe("logged-out");
    expect(h.tokens).toBeNull();
    expect(told).toBe(1);
  });

  it("a sign-out meanwhile (another server): the late session is ended, never kept", async () => {
    await register(EMAIL, "Ada", PASSWORD, false);
    const go = holdAnswer("/auth/login/finish");
    const done = login(EMAIL, PASSWORD, null);
    await settled();
    await logout();
    go();
    await expect(done).rejects.toThrow("Sign-in expired");
    expect(getState()).toMatchObject({ status: "logged-out", opening: false });
    expect(h.tokens).toBeNull();
    expect(w.calls.at(-1)).toBe("/auth/logout");
  });

  it("nothing on its way and nothing open: a lock changes nothing", async () => {
    expect(canLock()).toBe(false);
    lock(false);
    expect(getState().status).toBe("logged-out");
  });
});

describe("a sign-in waiting for its second step", () => {
  /** Signed in as far as the second step, which the fake server takes with any code. */
  async function toSecondStep(fresh = true) {
    if (fresh) await register(EMAIL, "Ada", PASSWORD, false);
    const before = h.api!;
    h.api = async (path, opts) => {
      if (path === "/auth/2fa/verify") {
        w.calls.push(path);
        await verifying;
        if (refuse) throw new ApiError(400, "invalid_code", "invalid code");
        return { user_id: ACCOUNT, email: EMAIL, access_token: "late", refresh_token: "r", bundle: w.bundle, sealed_key: sealed };
      }
      const answer = await before(path, opts);
      return path === "/auth/login/finish" ? { two_factor_required: true, two_factor_token: "t2", providers: ["totp"] } : answer;
    };
    await expect(login(EMAIL, PASSWORD, null)).resolves.toMatchObject({ done: false });
  }
  let verifying: Promise<void> = Promise.resolve();
  /** The code is refused. */
  let refuse = false;
  /** What an approving device sealed for this one. */
  let sealed: string | undefined;
  beforeEach(() => {
    verifying = Promise.resolve();
    refuse = false;
    sealed = undefined;
  });
  /** The same for a sign-in another device approved; returns the code that device shows. */
  async function approvedToSecondStep(): Promise<string> {
    await signUp();
    const key = core.LoginRequestKey.generate();
    const approval = getAccount()!.approveLoginRequest(key.publicKey(), "r1", key.phrase());
    await logout();
    await toSecondStep(false);
    // The password's sign-in is replaced by the device's.
    holdDeviceSignIn(key, "r1", EMAIL);
    sealed = approval.sealed;
    return approval.code;
  }
  /** A lock comes while the server checks the code. */
  async function lockWhileChecking(): Promise<{ done: Promise<unknown>; told: number }> {
    let go = () => {};
    verifying = new Promise<void>((r) => (go = r));
    let told = 0;
    const stop = onSignInDropped(() => void told++);
    const done = verifyTwoFactor("t2", "totp", "123456", false);
    lock(false);
    go();
    await done.catch(() => {});
    stop();
    return { done, told };
  }
  const nothingWaits = async () => {
    expect(getState().status).toBe("logged-out");
    expect(h.tokens).toBeNull();
    refuse = false;
    verifying = Promise.resolve();
    await expect(verifyTwoFactor("t2", "totp", "123456", false)).rejects.toThrow("Sign-in expired");
    await expect(confirmDeviceLogin("123456")).rejects.toThrow("Sign-in expired");
  };

  it("another device's approval: the second step, then its code, then the vault", async () => {
    const code = await approvedToSecondStep();
    await expect(verifyTwoFactor("t2", "totp", "123456", false)).resolves.toBe("confirm");
    expect(getState().status).toBe("logged-out");
    await expect(confirmDeviceLogin(code)).resolves.toMatchObject({ kind: "done" });
    expect(getState().status).toBe("unlocked");
  });

  it("another device's approval, locked while the second step is checked: dropped, its session ended, the page told", async () => {
    await approvedToSecondStep();
    const { done, told } = await lockWhileChecking();
    await expect(done).rejects.toThrow(SIGN_IN_DROPPED);
    expect(told).toBe(1);
    expect(w.calls.at(-1)).toBe("/auth/logout");
    await nothingWaits();
  });

  it.each(["password", "device"])("a %s sign-in locked while a wrong code is checked is dropped too, and the page told", async (kind) => {
    if (kind === "device") await approvedToSecondStep();
    else await toSecondStep();
    refuse = true;
    const { done, told } = await lockWhileChecking();
    await expect(done).rejects.toThrow(SIGN_IN_DROPPED);
    expect(told).toBe(1);
    await nothingWaits();
  });

  it("a wrong code without a lock leaves the sign-in waiting for the right one", async () => {
    await toSecondStep();
    refuse = true;
    await expect(verifyTwoFactor("t2", "totp", "111111", false)).rejects.toMatchObject({ code: "invalid_code" });
    refuse = false;
    await expect(verifyTwoFactor("t2", "totp", "123456", false)).resolves.toBe("done");
  });

  it.each(["lock", "sign-out"])("a %s during the password step leaves nothing waiting for the second one", async (what) => {
    await toSecondStep();
    const before = h.api!;
    let go = () => {};
    const gate = new Promise<void>((r) => (go = r));
    h.api = async (path, opts) => {
      if (path === "/auth/login/finish") await gate;
      return before(path, opts);
    };
    lock(false);
    const done = login(EMAIL, PASSWORD, null);
    await new Promise((r) => setTimeout(r, 20));
    if (what === "lock") lock(false);
    else await logout();
    go();
    await expect(done).rejects.toThrow(SIGN_IN_DROPPED);
    await nothingWaits();
  });

  it("a lock drops an approval waiting for its code, and ends its session", async () => {
    const code = await approvedToSecondStep();
    await verifyTwoFactor("t2", "totp", "123456", false);
    const told = vi.fn();
    const stop = onSignInDropped(told);
    lock(false);
    stop();
    expect(told).toHaveBeenCalledTimes(1);
    expect(w.calls.at(-1)).toBe("/auth/logout");
    await expect(confirmDeviceLogin(code)).rejects.toThrow("Sign-in expired");
  });

  it("signing out drops a sign-in waiting for its second step", async () => {
    await toSecondStep();
    const free = vi.spyOn(core.MasterKeys.prototype, "free");
    await logout();
    expect(free).toHaveBeenCalledTimes(1);
    free.mockRestore();
    await nothingWaits();
  });

  it("signing out drops an approval waiting for its code, and ends its session", async () => {
    const code = await approvedToSecondStep();
    await verifyTwoFactor("t2", "totp", "123456", false);
    w.calls = [];
    await logout();
    expect(w.calls).toEqual(["/auth/logout"]);
    await expect(confirmDeviceLogin(code)).rejects.toThrow("Sign-in expired");
  });

  it("a lock drops its keys and tells the sign-in page, once", async () => {
    const free = vi.spyOn(core.MasterKeys.prototype, "free");
    await toSecondStep();
    free.mockClear();
    const told = vi.fn();
    const stop = onSignInDropped(told);
    lock(false);
    lock(false);
    stop();
    expect(free).toHaveBeenCalledTimes(1);
    free.mockRestore();
    expect(told).toHaveBeenCalledTimes(1);
    expect(getState().status).toBe("logged-out");
    await expect(verifyTwoFactor("t2", "totp", "123456", false)).rejects.toThrow("Sign-in expired");
    // The session the server made for it all the same is signed out again.
    expect(w.calls.at(-1)).toBe("/auth/logout");
    expect(h.tokens).toBeNull();
  });

  it("a lock while its code is being checked: signed in, but locked", async () => {
    await toSecondStep();
    let go = () => {};
    verifying = new Promise<void>((r) => (go = r));
    const done = verifyTwoFactor("t2", "totp", "123456", false);
    lock(false);
    go();
    await expect(done).resolves.toBe("done");
    expect(getState().status).toBe("locked");
    expect(holdsKeys()).toBe(false);
  });

  it("nobody touching it changes nothing: the code still signs in", async () => {
    await toSecondStep();
    await expect(verifyTwoFactor("t2", "totp", "123456", false)).resolves.toBe("done");
    expect(getState().status).toBe("unlocked");
  });
});

describe("signing up from an invitation", () => {
  it("sends the link's secret with the first request, and no field without one", async () => {
    const sent: unknown[] = [];
    const before = h.api!;
    h.api = (path, opts) => {
      if (path === "/auth/register/init") sent.push(opts.body);
      return before(path, opts);
    };
    await register(EMAIL, "Ada", PASSWORD, false, "tok-1");
    w.bundle = null;
    await register(EMAIL, "Ada", PASSWORD, false);
    expect(sent).toEqual([{ email: EMAIL, invite_token: "tok-1" }, { email: EMAIL }]);
  });
});

describe("a question about the session before", () => {
  it("its late end leaves a new sign-in open", async () => {
    await signUp();
    const before = h.api!;
    h.api = (path, opts) => (path === "/account/sessions" ? new Promise(() => {}) : before(path, opts));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    (sockets[0] as unknown as { onmessage: (e: { data: string }) => void }).onmessage({ data: '{"type":"logout"}' });
    await logout();
    await login(EMAIL, PASSWORD, null);
    vi.advanceTimersByTime(11_000);
    expect(getState().status).toBe("unlocked");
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

describe("the account's email address changed", () => {
  const NEW = "ada@new.example";

  it("on another device: the next sync moves the Secret Key and the remember token", async () => {
    const key = await signUp(true);
    storage.set(rememberKey(EMAIL), "token");
    changeTo(NEW);
    await syncNow();
    expect(getState()).toMatchObject({ status: "unlocked", email: NEW });
    expect([lastEmail(), rememberedSecretKey(NEW), rememberedSecretKey(EMAIL)]).toEqual([NEW, key, null]);
    expect([storage.get(rememberKey(NEW)), storage.has(rememberKey(EMAIL))]).toEqual(["token", false]);
    expect(await reauth(PASSWORD)).toBe("t");
    lock();
    await unlock(PASSWORD, rememberedSecretKey(getState().email));
    expect(getState().status).toBe("unlocked");
  });

  it("while the app was closed: it starts locked with the address it knows, finds the key, and moves it once unlocked", async () => {
    const key = await signUp(true);
    lock();
    changeTo(NEW);
    await boot();
    expect(getState()).toMatchObject({ status: "locked", email: EMAIL });
    expect(rememberedSecretKey(getState().email)).toBe(key);
    await unlock(PASSWORD, key);
    expect(getState().email).toBe(NEW);
    expect([rememberedSecretKey(NEW), rememberedSecretKey(EMAIL)]).toEqual([key, null]);
  });

  it("signing in with the old address keeps the Secret Key through a lock", async () => {
    const key = await signUp(true);
    await logout();
    storage.clear();
    changeTo(NEW);
    await login(EMAIL, PASSWORD, key);
    expect(getState().email).toBe(NEW);
    lock();
    expect(rememberedSecretKey(getState().email)).toBe(key);
  });

  it("nothing moves for an answer about another account", async () => {
    const key = await signUp(true);
    changeTo(NEW);
    w.syncUser = "00000000-0000-4000-8000-0000000000ff";
    await expect(syncNow()).rejects.toThrow();
    expect([getState().email, lastEmail(), rememberedSecretKey(EMAIL)]).toEqual([EMAIL, EMAIL, key]);
  });

  it("nothing moves while the stored address is another account's (another tab signed in to it meanwhile)", async () => {
    await signUp(true);
    const BOB = "bob@example.com";
    storage.set("pa.email", BOB);
    storage.set(secretKeyKey(BOB), "PA1-BOB");
    changeTo(NEW);
    await syncNow();
    expect([lastEmail(), rememberedSecretKey(BOB), rememberedSecretKey(NEW)]).toEqual([BOB, "PA1-BOB", null]);
  });

  it("changed while a new Secret Key is on its way: the new key ends up under the new address", async () => {
    await signUp();
    const api = h.api!;
    h.api = async (path, opts) => {
      if (path === "/account/keys/start") {
        changeTo(NEW);
        await syncNow();
      }
      return api(path, opts);
    };
    const key = (await changeKeys(PASSWORD, PASSWORD, true))!;
    expect(getState()).toMatchObject({ email: NEW, unsavedSecretKey: { email: NEW, key } });
    expect([rememberedSecretKey(NEW), rememberedSecretKey(EMAIL)]).toEqual([key, null]);
    expect([pendingKeys(NEW).map((p) => p.key), pendingKeys(EMAIL)]).toEqual([[key], []]);
    lock();
    await unlock(PASSWORD, rememberedSecretKey(getState().email));
    expect(getState().status).toBe("unlocked");
  });

  it("another tab, locked, looks under the new address as soon as this one moved it", async () => {
    await signUp(true);
    const heard: unknown[] = [];
    const other = new BroadcastChannel("passauth");
    other.onmessage = (e) => heard.push(e.data);
    changeTo(NEW);
    await syncNow();
    await vi.waitFor(() => expect(heard).toContainEqual({ type: "email", user: ACCOUNT, old: EMAIL, next: NEW }));
    // The same message from another tab, while this one is locked.
    lock();
    other.postMessage({ type: "email", user: "someone", old: NEW, next: "x@evil.example" });
    other.postMessage({ type: "email", user: ACCOUNT, old: NEW, next: "ada@third.example" });
    await vi.waitFor(() => expect(getState().email).toBe("ada@third.example"));
    other.close();
  });

  it("changed here: the statement is signed by this account, and the address follows", async () => {
    await signUp();
    const change = await startEmailChange(" Ada@New.example ", PASSWORD, null);
    expect(change).toMatchObject({ email: NEW, seq: 1, codeRequired: true, emailSent: true });
    await expect(confirmEmailChange(change, "000000")).rejects.toMatchObject({ code: "invalid_code" });
    expect(getState().email).toBe(EMAIL);
    await confirmEmailChange(change, " 123456 ");
    expect(getState().email).toBe(NEW);
    const me = { ...(w.identity as object), user_id: ACCOUNT, public_key: (w.bundle as unknown as { public_key: string }).public_key } as core.PublicIdentity;
    const pins = core.pinSet(null, me, EMAIL, false, 1);
    expect(core.pinsNoteEmail(pins, me, w.statement as core.EmailStatement).pins[0].moved).toEqual({ seq: 1, email: NEW });
  });

  it("a lost answer to the confirmation, or a second try, counts when the vault says so", async () => {
    await signUp();
    const change = await startEmailChange(NEW, PASSWORD, null);
    failNext("/account/email/confirm", true);
    await confirmEmailChange(change, "123456");
    expect(getState().email).toBe(NEW);
    await confirmEmailChange(change, "123456");
    // Never arrived: still an error, and nothing changed.
    const again = await startEmailChange("ada@third.example", PASSWORD, null);
    failNext("/account/email/confirm");
    await expect(confirmEmailChange(again, "123456")).rejects.toThrow(UnreachableError);
    expect(getState().email).toBe(NEW);
  });

  it("an address only an invitation allows, on a server without email: says what the admin can do, never to make an account", async () => {
    await signUp();
    failNext("/account/email/start", false, new ApiError(403, "invite_link_needed", "x"));
    await expect(startEmailChange("ada@new.example", PASSWORD, null)).rejects.toThrow(ADDRESS_BY_INVITATION);
    // Invited between the two steps.
    const change = await startEmailChange("ada@new.example", PASSWORD, null);
    failNext("/account/email/confirm", false, new ApiError(403, "invite_link_needed", "x"));
    await expect(confirmEmailChange(change, "123456")).rejects.toThrow(ADDRESS_BY_INVITATION);
  });

  it("an address other than the one typed is never signed", async () => {
    await signUp();
    const api = h.api!;
    h.api = async (path, opts) => {
      const a = await api(path, opts);
      return path === "/account/email/start" ? { ...(a as object), email: "ada@evil.example" } : a;
    };
    await expect(startEmailChange(NEW, PASSWORD, null)).rejects.toThrow(OTHER_ADDRESS);
    expect(w.calls).not.toContain("/account/email/confirm");
  });

  /** The server answers every start with this change number. */
  const answerSeq = (seq: number) => {
    const api = h.api!;
    h.api = async (path, opts) => {
      const a = await api(path, opts);
      return path === "/account/email/start" ? { ...(a as object), seq } : a;
    };
  };

  it("a change number that can't come next is never signed: contacts would ignore every later change", async () => {
    await signUp();
    const real = h.api!;
    for (const seq of [Number.MAX_SAFE_INTEGER, 1001, 0, -1]) {
      h.api = real;
      answerSeq(seq);
      await expect(startEmailChange(NEW, PASSWORD, null)).rejects.toThrow(WRONG_CHANGE_NUMBER);
    }
    h.api = real;
    // An account whose earlier changes weren't signed: a little above is fine.
    w.emailSeq = 6;
    await confirmEmailChange(await startEmailChange(NEW, PASSWORD, null), "123456");
    expect(w.statement).toMatchObject({ seq: 7 });
    // The one just signed doesn't come again either.
    answerSeq(7);
    await expect(startEmailChange("ada@third.example", PASSWORD, null)).rejects.toThrow(WRONG_CHANGE_NUMBER);
  });

  it("a server restored from a backup goes on from the number this account signed, also after a reload", async () => {
    await signUp();
    w.emailSeq = 4;
    const backup = structuredClone({ email: w.email, former: w.former, pins: w.pins, emailSeq: w.emailSeq, statement: w.statement });
    await confirmEmailChange(await startEmailChange(NEW, PASSWORD, null), "123456");
    expect(w.statement).toMatchObject({ seq: 5 });
    Object.assign(w, backup, { former: [NEW] });
    lock();
    await boot();
    await unlock(PASSWORD, null);
    const again = await startEmailChange("ada@third.example", PASSWORD, null);
    expect(again.seq).toBe(6);
    await confirmEmailChange(again, "123456");
    expect(w.statement).toMatchObject({ seq: 6, email: "ada@third.example" });
  });

  it("a number signed for a change that wasn't finished isn't used for another address", async () => {
    await signUp();
    const first = await startEmailChange(NEW, PASSWORD, null);
    await expect(confirmEmailChange(first, "000000")).rejects.toMatchObject({ code: "invalid_code" });
    const other = await startEmailChange("ada@third.example", PASSWORD, null);
    expect([first.seq, other.seq]).toEqual([1, 2]);
    await confirmEmailChange(other, "123456");
    expect(getState().email).toBe("ada@third.example");
  });

  it("says that another account has the address, and asks for the Secret Key when none is kept", async () => {
    const key = await signUp(true);
    failNext("/account/email/start", false, new ApiError(409, "account_exists", "exists"));
    await expect(startEmailChange(NEW, PASSWORD, null)).rejects.toThrow("Another account on this server uses that address");
    rememberSecretKey(EMAIL, null);
    await expect(startEmailChange(NEW, PASSWORD, null)).rejects.toThrow("secret_key_required");
    await startEmailChange(NEW, PASSWORD, key);
    expect(rememberedSecretKey(EMAIL)).toBe(key);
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
