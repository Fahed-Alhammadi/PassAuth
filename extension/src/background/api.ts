/** HTTP client for the configured PassAuth server, with refresh-token rotation. */

import type { PublicConfig } from "@web/lib/api";
import { readPolicies } from "@web/lib/policies";
import { oneLine } from "@web/lib/text";
import { AppError, INSUFFICIENT_STORAGE, QUOTA_EXCEEDED, signedOutError, TWO_STEP_REQUIRED, UNREACHABLE } from "../shared/errors";

/** No server address set for the account yet. */
const NO_SERVER = "no_server";

import { knownFeatures, knownLimits, local } from "./storage";

/**
 * A failed API request. `code` is the server's error code (`{error,
 * message}`): callers check codes, never message text.
 */
export class ApiError extends AppError {
  readonly status: number;
  /** Seconds to wait before trying again (429 Retry-After). */
  readonly retryAfter: number | undefined;
  constructor(status: number, code: string, message: string, retryAfter?: number) {
    super(code, message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export const UNREACHABLE_TEXT = "Can't reach your PassAuth server. Check the server address and your connection.";
export const REDIRECT_TEXT = "That address forwards to another one. Enter the address your PassAuth server ends at.";

/**
 * Requests that carry a token or a password step never follow a redirect: a 307/308 resends the body (a refresh token,
 * say) to wherever it points, possibly another origin. A redirect fails the request instead.
 */
const NO_REDIRECT = { redirect: "error" } as const;
export const unreachable = () => new AppError(UNREACHABLE, UNREACHABLE_TEXT, true);

/** Sent with every API request (API contract v2): which client and version is talking. */
export const clientHeaders = (): Record<string, string> => ({ "x-passauth-client": `extension/${chrome.runtime.getManifest().version}` });

/** A hung server must not stall the popup, badge, inline menu or passkey flows. */
const TIMEOUT_MS = 15_000;
export const timeoutSignal = (ms = TIMEOUT_MS) => AbortSignal.timeout(ms);

/** 403 `quota_exceeded` in plain words: the vault owner's item or storage limit (admin page) would be passed. The same words as the other apps. */
export const QUOTA_TEXT = "You've reached this server's storage limit. Delete items or ask the server's admin.";
/** 507 `insufficient_storage`: the server's disk is down to its admin's reserve; nothing new is stored. The same words as the other apps. */
export const STORAGE_TEXT = "Your server is running out of storage space, so this wasn't saved. Ask the server's admin.";
/** 403 `two_step_required`: the server requires two-step login and the account has no method yet. */
export const TWO_STEP_TEXT = "Your server requires two-step login. Set it up in the web vault, then try again.";

/**
 * Codes PassAuth explains in its own words. Any other code — the generic ones (`bad_request`, `forbidden`,
 * `conflict`, `not_found`, `internal`…) too — gets PassAuth's generic sentence with the request id, and the server's
 * message only as a labelled detail (`unknownError`): a server never puts its own sentences into PassAuth's mouth.
 */
const FRIENDLY: Record<string, string> = {
  email_not_verified: "Confirm your email address first, then sign in.",
  reauth_required: "Enter your master password again to confirm it's you.",
  revision_conflict: "This item was changed on another device. PassAuth has the latest version now; check it and try again.",
  item_exists: "This item was already saved.",
  vault_key_changed: "This vault's key was just replaced. Try again.",
  expired: "This step has expired. Start again.",
  invalid_code: "That code isn't right. Check it and try again.",
  invalid_credentials: "Wrong email, master password or Secret Key.",
  session_expired: "Your session has ended. Sign in again.",
  account_disabled: "This account was turned off by your server's admin.",
  signups_closed: "This server isn't taking new accounts.",
  already_enabled: "This is already turned on.",
  too_large: "That's larger than your server allows.",
  attachments_disabled: "Your server's admin has turned files off.",
  login_with_device_disabled: "Your server's admin has turned off signing in with another device.",
  [QUOTA_EXCEEDED]: QUOTA_TEXT,
  [INSUFFICIENT_STORAGE]: STORAGE_TEXT,
  // 503: a large change is being saved; nothing was written.
  busy: "Your PassAuth server is busy saving a large change. Try again in a moment.",
  [TWO_STEP_REQUIRED]: TWO_STEP_TEXT,
};

/** The longest server message shown (as a detail), in characters. */
export const SERVER_MESSAGE_MAX = 200;

/**
 * An error whose code PassAuth has no words for: its generic sentence, the request id (to give the server's admin),
 * and the server's message as a labelled detail: one line without control or format characters, cut short
 * (`oneLine`, the web vault's).
 */
export function unknownError(json: unknown): string {
  const j = (json ?? {}) as { message?: unknown; request_id?: unknown };
  const id = typeof j.request_id === "string" && /^[\w.:-]{1,64}$/.test(j.request_id) ? j.request_id : "";
  const detail = oneLine(j.message, SERVER_MESSAGE_MAX);
  return ["Your PassAuth server couldn't do this.", id ? `Request ID: ${id}.` : "", detail ? `Server message: ${detail}` : ""].filter(Boolean).join(" ");
}

/** The error code of a failed response: its `error` code, else the generic code. */
export function errorCode(json: unknown): string {
  const code = (json as { error?: unknown } | null | undefined)?.error;
  return typeof code === "string" && code ? code : "error";
}

/** Retry-After: seconds, or an HTTP date. */
export function retryAfterSeconds(value: string | null, now = Date.now()): number | undefined {
  if (!value) return undefined;
  const v = value.trim();
  if (/^\d+$/.test(v)) return Number(v);
  const at = Date.parse(v);
  return Number.isFinite(at) ? Math.max(0, Math.ceil((at - now) / 1000)) : undefined;
}

const waitText = (s: number) => (s <= 1 ? "a moment" : s < 90 ? `${s} seconds` : `${Math.ceil(s / 60)} minutes`);

/** The ApiError for a failed response (`json`: its parsed body, or null). */
export function apiError(status: number, json: unknown, retryAfter?: number): ApiError {
  const code = errorCode(json);
  if (status === 429) return new ApiError(status, code, `Too many attempts. Try again in ${waitText(retryAfter ?? 60)}.`, retryAfter);
  // A 507 from an older server without the code says the same.
  const words = FRIENDLY[code] ?? (status === 507 ? STORAGE_TEXT : undefined);
  return new ApiError(status, code, words ?? unknownError(json), retryAfter);
}

/**
 * "rejected": the server refused the refresh token (sign in again).
 * "unavailable": network error, timeout, 5xx or 429: keep the tokens and retry later. An `ApiError`: the same, and
 * the server said that it is busy (503 `busy`).
 */
type RefreshResult = "refreshed" | "rejected" | "unavailable" | ApiError;

// One refresh at a time per account.
const refreshing = new Map<string, Promise<RefreshResult>>();
export let onSessionLost: (accountId: string) => void = () => {};
export function setSessionLostHandler(fn: (accountId: string) => void) {
  onSessionLost = fn;
}
/**
 * Called when the server refuses a request with 403 `two_step_required` (servers with the `policies` feature: it
 * requires two-step login and this account has no method yet), before the error is thrown.
 */
let onTwoStepRequired: (accountId: string) => Promise<void> | void = () => {};
export function setTwoStepHandler(fn: (accountId: string) => Promise<void> | void) {
  onTwoStepRequired = fn;
}

async function refresh(accountId: string): Promise<RefreshResult> {
  const running = refreshing.get(accountId);
  if (running !== undefined) return running;
  const p = (async (): Promise<RefreshResult> => {
    try {
      // Inside the try: every outcome, this one too, must leave `refreshing`, or a later sign-in would get it.
      const { server, tokens } = (await local.account(accountId)).data ?? {};
      if (!server || !tokens) return "rejected";
      const r = await fetch(`${server}/api/auth/refresh`, {
        ...NO_REDIRECT,
        method: "POST",
        headers: { "content-type": "application/json", ...clientHeaders() },
        body: JSON.stringify({ refresh_token: tokens.refresh }),
        signal: timeoutSignal(),
      });
      if (r.status === 400 || r.status === 401 || r.status === 403) {
        // Refused for the tokens this started from: a new sign-in into the same record meanwhile isn't signed out by it.
        const current = (await local.account(accountId)).data?.tokens;
        return current && current.refresh !== tokens.refresh ? "refreshed" : "rejected";
      }
      if (r.status === 503) {
        const e = apiError(503, await r.json().catch(() => null), retryAfterSeconds(r.headers.get("retry-after")));
        return e.code === "busy" ? e : "unavailable";
      }
      if (!r.ok) return "unavailable";
      const j = (await r.json()) as { access_token?: unknown; refresh_token?: unknown };
      if (typeof j.access_token !== "string" || typeof j.refresh_token !== "string" || !j.access_token || !j.refresh_token) return "unavailable";
      const fresh = { access: j.access_token, refresh: j.refresh_token };
      let now: { access: string; refresh: string } | null | undefined;
      // Only in place of the tokens this rotation started from: a sign-out (or a new sign-in) meanwhile stays as it is.
      const written = await local.update((l) => {
        now = l.accounts[accountId]?.tokens;
        return now?.refresh === tokens.refresh ? { tokens: fresh } : null;
      }, accountId);
      if (written) return "refreshed";
      // Nobody uses the pair that just arrived: its session ends.
      void logoutRemote(server, fresh);
      return now ? "refreshed" : "rejected";
    } catch {
      return "unavailable";
    } finally {
      refreshing.delete(accountId);
    }
  })();
  refreshing.set(accountId, p);
  return p;
}

/** The server ended `accountId`'s session. Not noted when the user has signed out here meanwhile: nothing to explain. */
async function sessionLost(accountId: string) {
  const open = !!(await local.account(accountId)).data?.tokens;
  await local.set({ tokens: null, ...(open ? { sessionEnded: true } : {}) }, accountId);
  onSessionLost(accountId);
}

/**
 * A new access token for `accountId` now (its last one was refused, e.g. a file download from the popup after 15
 * minutes). The same rules as a request that gets a 401: a refused refresh token signs the account out here.
 */
export async function renewAccess(accountId: string): Promise<void> {
  const r = await refresh(accountId);
  if (r === "refreshed") return;
  if (r === "unavailable") throw unreachable();
  if (r instanceof ApiError) throw r;
  await sessionLost(accountId);
  throw signedOutError();
}

/**
 * Told after every API request whether the account's server answered (`reached`) or not (no network, DNS, refused,
 * TLS, timeout, or 502/503/504): offline changes (vault.ts) wait while it doesn't and are sent when it answers again.
 */
let reachHook: (accountId: string, reached: boolean) => void = () => {};
export function setReachHandler(fn: (accountId: string, reached: boolean) => void) {
  reachHook = fn;
}

type Options = {
  method?: string;
  body?: unknown;
  auth?: boolean;
  headers?: Record<string, string>;
  /** Account to use (default: the active one at call time). */
  accountId?: string;
};

/** A request to the account's server. `T`: the response's shape (web/src/lib/types.ts where the web vault has one). */
export async function api<T = unknown>(path: string, opts: Options = {}): Promise<T> {
  const { method = opts.body === undefined ? "GET" : "POST", body, auth = true, headers = {} } = opts;
  // Pin the account for this request, so switching accounts mid-request can't mix them up.
  const accountId = opts.accountId ?? (await local.account()).id;
  // A server too old for this app is never asked for anything (signing out here still ends the session there).
  if (path !== "/auth/logout") await refuseOutdated((await local.account(accountId)).data?.server ?? "");
  let asked = "";
  const send = async () => {
    const { server, tokens } = (await local.account(accountId)).data ?? { server: "", tokens: null };
    asked = server;
    if (!server) throw new AppError(NO_SERVER, "Set your PassAuth server address first.", true);
    return fetch(`${server}/api${path}`, {
      ...NO_REDIRECT,
      method,
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...(auth && tokens ? { authorization: `Bearer ${tokens.access}` } : {}),
        ...headers,
        ...clientHeaders(),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: timeoutSignal(),
    });
  };
  const reach = async () => {
    let res: Response;
    try {
      res = await send();
    } catch (e) {
      if (e instanceof AppError) throw e;
      reachHook(accountId, false);
      throw unreachable();
    }
    // 502/503/504: a proxy answered, the server didn't (offline changes wait for these too).
    const reached = res.status < 502 || res.status > 504;
    // It answers: its config is asked for again with the next question about it.
    if (reached) forgetFailure(asked);
    reachHook(accountId, reached);
    return res;
  };
  let res = await reach();
  if (res.status === 401 && auth) {
    const r = await refresh(accountId);
    if (r === "refreshed") res = await reach();
    else if (r === "unavailable") throw unreachable();
    else if (r instanceof ApiError) throw r;
    else {
      await sessionLost(accountId);
      // Signed out elsewhere (or every other session was revoked): the popup goes back to the sign-in screen.
      throw signedOutError();
    }
  }
  // The connection broke while the answer came: no answer (whatever was asked may have been done).
  const text = await res.text().catch(() => {
    reachHook(accountId, false);
    throw unreachable();
  });
  let json: unknown = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    if (res.status >= 500) throw new ApiError(res.status, "unavailable", `Your PassAuth server isn't responding right now (${res.status}). Try again in a moment.`);
    throw new ApiError(res.status, "not_passauth", "That address doesn't look like a PassAuth server.");
  }
  if (!res.ok) {
    const e = apiError(res.status, json, retryAfterSeconds(res.headers.get("retry-after")));
    if (res.status === 403 && e.code === TWO_STEP_REQUIRED) await onTwoStepRequired(accountId);
    throw e;
  }
  return json as T;
}

/** How long ending a session on the server may take, per request (the account is signed out here already). */
const LOGOUT_MS = 5_000;

/**
 * End a session on the server with its own tokens, best effort and never rejecting: the account may be signed out here
 * already, so nothing is read from storage. An access token lives 15 minutes, so the server often answers 401: then the
 * refresh token (when given) gets a new one, once, and the sign-out is sent again. Without that the session would stay
 * listed until its refresh token runs out.
 */
export async function logoutRemote(server: string, tokens: { access: string; refresh?: string } | null): Promise<void> {
  if (!server || !tokens) return;
  const post = (path: string, init: RequestInit & { headers?: Record<string, string> }) =>
    fetch(`${server}/api${path}`, { ...NO_REDIRECT, method: "POST", ...init, headers: { ...init.headers, ...clientHeaders() }, signal: timeoutSignal(LOGOUT_MS) }).catch(() => null);
  const logout = (access: string) => post("/auth/logout", { headers: { authorization: `Bearer ${access}` } });
  const first = await logout(tokens.access);
  if (first?.status !== 401 || !tokens.refresh) return;
  const r = await post("/auth/refresh", { headers: { "content-type": "application/json" }, body: JSON.stringify({ refresh_token: tokens.refresh }) });
  const fresh = r?.ok ? ((await r.json().catch(() => null)) as { access_token?: unknown } | null) : null;
  if (typeof fresh?.access_token === "string" && fresh.access_token) await logout(fresh.access_token);
}

/** `GET /api/config` as far as the extension reads it. */
export interface ServerConfig {
  name?: string;
  features?: unknown;
  /** The admin's account policies (web `readPolicies` reads them). */
  policies?: unknown;
  /** The admin's limits (`max_import_items`, …). */
  limits?: unknown;
  /** Whether anyone may create an account (false: invitations only). */
  signups_allowed?: unknown;
}

/** `GET /api/config` of a server (unauthenticated), or null when no PassAuth server answers. */
export async function serverConfig(server: string): Promise<ServerConfig | null> {
  // Unreachable, or not JSON: no PassAuth server answered (null).
  // Not followed either: an address that forwards elsewhere is reported at setup (`serverRedirects`), not used.
  const r = await fetch(`${server}/api/config`, { redirect: "manual", headers: clientHeaders(), signal: timeoutSignal() }).catch(() => null);
  return r?.ok ? ((await r.json().catch(() => null)) as ServerConfig | null) : null;
}

/** Whether `server`'s `/api/config` answers with a redirect (the setup screen then asks for the address it ends at). */
export async function serverRedirects(server: string): Promise<boolean> {
  const r = await fetch(`${server}/api/config`, { redirect: "manual", headers: clientHeaders(), signal: timeoutSignal() }).catch(() => null);
  return r !== null && (r.type === "opaqueredirect" || (r.status >= 300 && r.status < 400));
}

/**
 * What a server supports (its `features` list) and its account policies (`policies`, raw: web `readPolicies` reads
 * them).
 */
export interface ServerInfo {
  features: ReadonlySet<string>;
  policies: unknown;
  /** The admin's limits, raw (`max_import_items` for the old-trash batches: manifests.ts `purgeBatch`). */
  limits?: unknown;
  /** Whether the server takes new accounts (absent: it didn't say). */
  signUps?: boolean;
}

/** Signed sharing: every server from 0.12.0 lists it, and this app needs it. */
const REQUIRED_FEATURE = "signed_sharing";

export const SERVER_OUTDATED = "server_outdated";
export const SERVER_UPDATE_TEXT = "Update your PassAuth server to keep using this app.";

/**
 * Whether this app refuses the server: its `/api/config` was read and doesn't list `signed_sharing` (a server from
 * before signed sharing, or one that leaves the feature out so that a new browser would skip the checks). Unknown
 * (`null`: the server can't be reached) is never a refusal: the offline copy is used as always, and the next answer
 * decides.
 */
export const serverOutdated = (info: Pick<ServerInfo, "features"> | null): boolean => !!info && !info.features.has(REQUIRED_FEATURE);

export const outdatedError = () => new AppError(SERVER_OUTDATED, SERVER_UPDATE_TEXT, true);

/**
 * Before anything is asked of `server`: fails with "Update your PassAuth server…" when it is one this app refuses
 * (`serverOutdated`), and with "Can't reach your PassAuth server…" when its `/api/config` can't be fetched or read
 * and this browser has never read a feature list with `signed_sharing` from it (`knownFeatures`). So a server can't
 * get around the check by failing `/api/config` while it answers everything else: no sign-in is started and no sync
 * answer is asked for or used. With such a list stored, an unreachable config changes nothing (the next answer
 * decides), which is what working offline needs.
 */
export async function refuseOutdated(server: string): Promise<void> {
  if (!server) return;
  const info = await serverInfo(server);
  if (info) {
    if (serverOutdated(info)) throw outdatedError();
    return;
  }
  const known = await knownFeatures.get(server).catch(() => null);
  if (!known?.includes(REQUIRED_FEATURE)) throw unreachable();
}

/** Whether the active account's server is one this app refuses, as far as its answers to this worker say (for the popup's notice; no request). */
export const outdatedServer = (server: string): boolean => serverOutdated(lastRead.get(server) ?? null);

/** What was last read from each server in this worker, whatever its age (`knownServerInfo`). */
const lastRead = new Map<string, ServerInfo>();
/** What is already stored per server in this worker's lifetime (so a config read doesn't write the same again). */
const storedLists = new Map<string, string>();

/** Keep what was just read for `server`: its feature list (`knownFeatures`) and its longest vault timeout (`knownLimits`). */
async function noteInfo(server: string, info: ServerInfo): Promise<ServerInfo> {
  lastRead.set(server, info);
  const list = [...info.features].sort();
  const limit = readPolicies({ policies: info.policies } as PublicConfig).maxVaultTimeoutMinutes;
  const text = JSON.stringify([list, limit]);
  if (storedLists.get(server) !== text) {
    try {
      await knownFeatures.set(server, list);
      await knownLimits.set(server, limit);
      storedLists.set(server, text);
    } catch {
      /* not stored: asked again with the next config answer */
    }
  }
  return info;
}

/**
 * What this browser knows about `server` without asking it: the last answer in this worker, else what an earlier one
 * stored (the features, and of the policies only the longest vault timeout). Null when it never read one. For what must
 * show at once (the popup's state, the inline menu); anything that decides whether a server is used asks `serverInfo`.
 */
export async function knownServerInfo(server: string): Promise<ServerInfo | null> {
  if (!server) return null;
  const last = lastRead.get(server);
  if (last) return last;
  const features = await knownFeatures.get(server).catch(() => null);
  if (!features) return null;
  const limit = await knownLimits.get(server).catch(() => 0);
  return { features: new Set(features), policies: { max_vault_timeout_minutes: limit } };
}

/** What `server` said about itself now, or the last time it answered. */
export const latestServerInfo = async (server: string): Promise<ServerInfo | null> => (await serverInfo(server)) ?? (await knownServerInfo(server));

const readInfo = (cfg: ServerConfig): ServerInfo => ({
  features: new Set(Array.isArray(cfg.features) ? cfg.features.filter((f): f is string => typeof f === "string") : []),
  policies: cfg.policies ?? null,
  limits: cfg.limits ?? null,
  ...(typeof cfg.signups_allowed === "boolean" ? { signUps: cfg.signups_allowed } : {}),
});

// Feature detection (API contract v2): what a server supports comes from its `features` list, never from its version
// number. Kept per server address for an hour (and asked again at every unlock: `refreshServerInfo`): the live-sync
// socket keeps the worker running for days, and the server can be upgraded or its admin change a policy meanwhile.
const INFO_MS = 60 * 60_000;
const infos = new Map<string, { at: number; p: Promise<ServerInfo | null> }>();

/**
 * How long a server that didn't answer isn't asked for its config again: a home server without the VPN drops the
 * packets, so every question would wait the whole timeout. Over sooner when the browser comes online, when the server
 * answers anything, and at an unlock, a sign-in, a sync by hand or a server change (`forgetFailure`).
 */
export const FAILED_MS = 45_000;
const failures = new Map<string, number>();
/** Raised by every `forgetFailure`: a request that was on its way then and fails afterwards isn't remembered. */
let failureEpoch = 0;

/** Ask `server` (default: every one) for its config again with the next question, also if it didn't answer just now. */
export function forgetFailure(server?: string) {
  failureEpoch++;
  if (server === undefined) failures.clear();
  else failures.delete(server);
}

const noteFailure = (server: string, epoch: number) => {
  if (epoch === failureEpoch) failures.set(server, Date.now());
};

function failedJustNow(server: string): boolean {
  const at = failures.get(server);
  if (at === undefined) return false;
  const age = Date.now() - at;
  if (age >= 0 && age < FAILED_MS) return true;
  failures.delete(server);
  return false;
}

/** The server's features and policies (cached per server address), or null while no PassAuth server answers there. */
export function serverInfo(server: string): Promise<ServerInfo | null> {
  const cached = infos.get(server);
  const now = Date.now();
  if (cached && now - cached.at < INFO_MS && now >= cached.at) return cached.p;
  if (failedJustNow(server)) return Promise.resolve(null);
  const epoch = failureEpoch;
  const p = serverConfig(server).then((cfg) => {
    if (!cfg) {
      // Not reachable right now: asked again after a while instead of remembering "no features".
      if (infos.get(server)?.p === p) infos.delete(server);
      noteFailure(server, epoch);
      return null;
    }
    return noteInfo(server, readInfo(cfg));
  });
  infos.set(server, { at: now, p });
  return p;
}

/**
 * Ask the server again now (unlock, sign-in): a policy its admin changed (a lower `max_vault_timeout_minutes`) or a
 * feature turned on or off applies from this unlock, not an hour later. Requests meanwhile wait for this answer; while
 * the server can't be reached, what was known before stays.
 */
export function refreshServerInfo(server: string): Promise<ServerInfo | null> {
  if (!server) return Promise.resolve(null);
  const before = infos.get(server);
  const now = Date.now();
  forgetFailure(server);
  const epoch = failureEpoch;
  const p: Promise<ServerInfo | null> = serverConfig(server).then(async (cfg) => {
    if (cfg) return noteInfo(server, readInfo(cfg));
    noteFailure(server, epoch);
    const old = before ? await before.p : null;
    // Unreachable: keep the earlier answer (with its own age), or ask again next time when there was none.
    if (infos.get(server)?.p === p) {
      if (before && old) infos.set(server, before);
      else infos.delete(server);
    }
    return old;
  });
  infos.set(server, { at: now, p });
  return p;
}

/**
 * Whether website icons are shown: the user wants them (`showIcons`) and the server offers them. Servers say so with
 * the feature `icons` (only while their icon service is on); while the server's answer is unknown the setting alone
 * decides (a failed icon falls back to the letter). The same rule as the web vault's `siteIconsShown`
 * (web/src/lib/site-icons.ts).
 */
export function siteIconsShown(wanted: boolean, info: Pick<ServerInfo, "features"> | null): boolean {
  if (!wanted) return false;
  if (!info) return true;
  return info.features.has("icons");
}

/** `siteIconsShown` for `server`, from what is known of it: the inline menu and the popup never wait for the server here. */
export async function iconsShown(server: string, wanted: boolean): Promise<boolean> {
  if (!wanted || !server) return false;
  return siteIconsShown(wanted, await knownServerInfo(server));
}

/** The server's API features (none for one that can't be reached right now). */
export async function serverFeatures(server: string): Promise<ReadonlySet<string>> {
  return (await serverInfo(server))?.features ?? new Set<string>();
}

/** Forget what a server supports (its address changed, or it may have been upgraded). */
export function forgetServerFeatures(server?: string) {
  forgetFailure(server);
  for (const known of [infos, storedLists, lastRead]) server ? known.delete(server) : known.clear();
}
