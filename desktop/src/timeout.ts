/**
 * The vault timeout ("Lock after") of the desktop app, with the extension's options and meaning:
 * - minutes: counted from the last keyboard or mouse activity in the window, also while it's hidden;
 * - "immediately": as soon as the window is closed to the tray or minimised;
 * - "system-lock": when the screen locks, the computer sleeps or the user session is switched. Offered only where the
 *   shell is told about it (`system_lock_watched`: macOS, Windows, most Linux desktops); a saved choice counts as the
 *   default time elsewhere;
 * - "restart": only when the app quits (keys live in memory);
 * - "never": the unlocked account keys are kept in the OS keychain (`pa.keys`, scoped to the server like
 *   the other secrets) and the vault opens by itself at launch. They are removed on every lock, sign-out,
 *   server change and when the setting leaves "never"; a server that can't be reached keeps them, so the
 *   vault still opens offline later. Without a keychain (secrets in memory only) "Never" isn't offered
 *   and nothing is persisted.
 * The setting is per install (localStorage `desktop.vaultTimeout`), never sent to the server.
 *
 * The server's longest vault timeout (policy `max_vault_timeout_minutes`, from /api/config) caps it: a saved choice
 * above the limit (incl. "On system lock", "On app restart" and "Never") locks after the limit instead, Settings says
 * so, and "never" keeps no keys. The last limit learned is kept per server (localStorage `desktop.timeoutLimit`), so it
 * also applies while the server can't be reached.
 */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { SERVER_UPDATE_NEEDED, getTokens, knownPublicConfig, loadPublicConfig, onPublicConfig } from "@web/lib/api";
import { fromBase64, toBase64 } from "@web/lib/base64";
import { DEFAULT_TIMEOUT, keepableTimeout } from "@web/lib/desktop-timeout";
import { activityStep } from "@web/lib/idle";
import { secretStore, type TimeoutSettings, type VaultTimeout, type VaultTimeoutHook } from "@web/lib/platform";
import { clampTimeout, readPolicies } from "@web/lib/policies";
import { server } from "@web/lib/server";
import { UnreachableError, canLock, getState, holdsKeys, lock, logout, logoutOnceOpened, onVaultChange, restoreUnlocked, sessionKeys, type Status } from "@web/lib/vault";
import { keychainAvailable, keychainMissing, keychainUnsure, recoverKeychain } from "./secrets";

export const KEYS_KEY = "pa.keys";
const SETTINGS_KEY = "desktop.vaultTimeout";
const LIMIT_KEY = "desktop.timeoutLimit";
/** The longest timeout a server can ask for (30 days); a saved number of minutes above it is ignored. */
const MAX_MINUTES = 43_200;
const TICK_MS = 30_000;
const RETRY_MS = 30_000;
const NO_KEYCHAIN = "this computer has no keychain service.";
const KEYCHAIN_REFUSED = "PassAuth can't use this computer's keychain right now.";

const defaults: TimeoutSettings = { vaultTimeout: DEFAULT_TIMEOUT, timeoutAction: "lock" };

const OPTIONS: [VaultTimeout, string][] = [
  ["immediately", "Immediately"],
  [1, "1 minute"],
  [5, "5 minutes"],
  [15, "15 minutes"],
  [30, "30 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  ["system-lock", "On system lock"],
  ["restart", "On app restart"],
  ["never", "Never"],
];

/** Where the app stays while its window is closed. */
const TRAY = navigator.platform.startsWith("Mac") ? "menu bar" : "tray";
const MINUTES_HELP = `Counted from your last keyboard or mouse activity in this window, also while it's hidden in the ${TRAY}.`;
const HELP: VaultTimeoutHook["help"] = {
  immediately: `Locks as soon as the window is closed to the ${TRAY} or minimised.`,
  "system-lock": "Locks when you lock the screen, the computer goes to sleep or you switch to another user.",
  restart: "Stays unlocked until you quit the app.",
  minutes: MINUTES_HELP,
  ...Object.fromEntries(OPTIONS.filter(([v]) => typeof v === "number").map(([v]) => [String(v), MINUTES_HELP])),
};

/** A saved number of minutes: one of the options, or the limit a server offered (Settings adds it as a choice). */
const savedMinutes = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= MAX_MINUTES;

// ---------------------------------------------------------------- settings

let settings = load();
const listeners = new Set<() => void>();

/** Whether the shell learns about screen locks on this computer. */
let systemLockWatched = false;
let options = OPTIONS;
/** What Settings shows: the saved choice, or what counts instead of it on this computer. */
let shown = settings;

function refreshShown() {
  options = systemLockWatched ? OPTIONS : OPTIONS.filter(([v]) => v !== "system-lock");
  shown = { ...settings, vaultTimeout: keepableTimeout(settings.vaultTimeout, systemLockWatched) };
}
refreshShown();

function setSystemLockWatched(watched: boolean) {
  if (watched === systemLockWatched) return;
  const before = effective();
  systemLockWatched = watched;
  refreshShown();
  listeners.forEach((fn) => fn());
  applyChange(before, effective());
}

/** Ask the shell before anything uses the setting. */
export async function loadSystemLock() {
  // Listening first: an observer that starts late must not be missed in between.
  await listen<boolean>("system-lock-watched", ({ payload }) => setSystemLockWatched(payload));
  setSystemLockWatched(await invoke<boolean>("system_lock_watched").catch(() => false));
}

function load(): TimeoutSettings {
  try {
    const raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null") as Partial<TimeoutSettings> | null;
    const timeout = raw?.vaultTimeout;
    const known = OPTIONS.some(([v]) => v === timeout) || savedMinutes(timeout);
    return {
      vaultTimeout: known ? (timeout as VaultTimeout) : defaults.vaultTimeout,
      timeoutAction: raw?.timeoutAction === "logout" ? "logout" : "lock",
    };
  } catch {
    return defaults;
  }
}

/** "Never" needs the keychain: without one the keys could only stay in memory, gone at quit. */
const neverAllowed = () => keychainAvailable();

// ------------------------------------------------------------ server limit

/** The server's longest vault timeout as last learned, for the server it came from; 0 = no limit. */
let limit = loadLimit();

function loadLimit(): { base: string; minutes: number } {
  try {
    const raw = JSON.parse(localStorage.getItem(LIMIT_KEY) ?? "null") as { base?: unknown; minutes?: unknown } | null;
    if (typeof raw?.base === "string" && savedMinutes(raw.minutes)) return { base: raw.base, minutes: raw.minutes };
  } catch {
    /* unreadable: no limit until the server answers */
  }
  return { base: "", minutes: 0 };
}

/** Minutes the server allows at most (0 = no limit), for the server the app is connected to. */
const maxMinutes = (): number => (limit.base === server.base ? limit.minutes : 0);

/** The timeout that applies: the saved choice, or the server's limit when the choice is above it. */
const effective = (value: VaultTimeout = shown.vaultTimeout): VaultTimeout => clampTimeout(value, maxMinutes());

/** The same, for the close notice (closing.tsx). */
export const effectiveTimeout = (): VaultTimeout => effective();

/** Take the limit from the server's latest /config answer (none when it can't be reached: the last one stays). */
function learnLimit() {
  const config = knownPublicConfig();
  if (!config) return;
  const minutes = readPolicies(config).maxVaultTimeoutMinutes;
  if (minutes === maxMinutes()) return;
  const before = effective();
  limit = { base: server.base, minutes };
  try {
    if (minutes) localStorage.setItem(LIMIT_KEY, JSON.stringify(limit));
    else localStorage.removeItem(LIMIT_KEY);
  } catch {
    /* storage unavailable: applies to this run */
  }
  listeners.forEach((fn) => fn());
  applyChange(before, effective());
}

/** The timeout that applies changed (a new choice or a new limit): drop or keep the saved keys, restart the timer. */
function applyChange(before: VaultTimeout, after: VaultTimeout) {
  if (before === after) return;
  if (before === "never") void clearPersistedKeys();
  if (unlockedHere()) {
    if (after === "never" && getState().status === "unlocked") persistKeys();
    arm();
  }
}

function save(next: TimeoutSettings) {
  const before = effective();
  settings = next;
  refreshShown();
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
  } catch {
    /* storage unavailable: applies to this run */
  }
  listeners.forEach((fn) => fn());
  applyChange(before, effective());
}

export const vaultTimeoutHook: VaultTimeoutHook = {
  get options() {
    return options;
  },
  help: HELP,
  disabledReason: (value) => (value === "never" && !neverAllowed() ? (keychainMissing() ? NO_KEYCHAIN : KEYCHAIN_REFUSED) : null),
  maxMinutes,
  get: () => shown,
  set: (patch) => save({ ...settings, ...patch }),
  subscribe(fn) {
    listeners.add(fn);
    return () => {
      listeners.delete(fn);
    };
  },
};

// ------------------------------------------------------------ persisted keys

/** Keychain writes for one entry run in order (`secrets.ts`), so a later delete never overtakes this set. */
function persistKeys() {
  if (!neverAllowed()) return;
  const keys = sessionKeys();
  if (!keys) return;
  const value = JSON.stringify({ accountId: keys.accountId, keys: toBase64(keys.keys) });
  if (secretStore.get(KEYS_KEY) !== value) void secretStore.set(KEYS_KEY, value);
}

/** Remove the keys kept for "never"; resolves once the keychain entry is gone (no-op when there is none). */
export function clearPersistedKeys(): Promise<void> {
  return secretStore.get(KEYS_KEY) === null && !keychainUnsure(KEYS_KEY) ? Promise.resolve() : secretStore.set(KEYS_KEY, null);
}

/** The vault opened or closed: finish deletes the keychain refused, and go back to it if this run had to use memory. */
async function useKeychainAgain() {
  if (!(await recoverKeychain())) return;
  if (effective() === "never" && getState().status === "unlocked") persistKeys();
  listeners.forEach((fn) => fn());
}

let restoring: Promise<void> | null = null;
let retry: number | undefined;

/**
 * "Never" and the session is locked: open the vault with the saved keys. A server that can't be reached (or is
 * refused as too old for this app) keeps the keys and tries again later (and after each `boot()`); anything else removes them.
 */
function maybeRestore(): Promise<void> {
  if (restoring) return restoring;
  clearTimeout(retry);
  // Signing out locks first: the vault must not open again meanwhile.
  if (effective() !== "never" || getState().status !== "locked" || getState().signingOut) return Promise.resolve();
  const raw = secretStore.get(KEYS_KEY);
  if (!raw) return Promise.resolve();
  restoring = (async () => {
    try {
      const saved = JSON.parse(raw) as { accountId: string; keys: string };
      await restoreUnlocked(saved.accountId, fromBase64(saved.keys));
    } catch (e) {
      // A server this app refuses as too old (until it is updated) keeps the keys too, like one that can't be reached.
      if (e instanceof UnreachableError || (e instanceof Error && e.message === SERVER_UPDATE_NEEDED)) retry = window.setTimeout(() => void maybeRestore(), RETRY_MS);
      else await clearPersistedKeys();
    } finally {
      restoring = null;
    }
  })();
  return restoring;
}

/**
 * At launch, after `boot()`: waits for the "never" restore the state change started, so the splash stays
 * until the vault is open; a timeout with the "sign out" action signs out (the lock that a restart means
 * for the "lock" action). A server that couldn't be reached changes nothing: the next `boot()` retries.
 */
export async function applyTimeoutAtStart() {
  // The server's limit first (`boot()` asked for it): "never" may no longer apply. A server that can't be reached was
  // just asked and the last limit counts; signed out, `boot()` didn't ask, and nothing waits for the answer
  // (`onPublicConfig` takes it).
  const { status } = getState();
  if (!knownPublicConfig() && status !== "unreachable") {
    if (status === "logged-out") void loadPublicConfig();
    else await loadPublicConfig();
  }
  learnLimit();
  if (effective() === "never") return maybeRestore();
  await clearPersistedKeys();
  if (settings.timeoutAction === "logout" && getTokens() && getState().status !== "unreachable") void logout();
}

// ------------------------------------------------------------------- timers

let deadline = 0;
let armedAt = 0;
let timer: number | undefined;
let ticker: number | undefined;

/** Whether the keys are open here: the vault, or the two-step screen in front of it (server policy). */
export function unlockedHere(): boolean {
  const { status } = getState();
  return status === "unlocked" || (status === "two-step" && holdsKeys());
}

/**
 * The user's timeout action; a no-op while locked. It also counts for a sign-in or unlock on its way (the window was
 * closed or the screen locked while the server still had to answer). Signing out drops the keys first: the server call
 * may be slow offline.
 */
export async function timeout() {
  if (!canLock()) return;
  lock(false);
  await clearPersistedKeys();
  if (settings.timeoutAction === "logout") void logoutOnceOpened();
}

function minutes(): number | null {
  const value = effective();
  return typeof value === "number" ? value : null;
}

/** Hidden windows may throttle timers, so the deadline is also checked on a slow tick and when the window comes back. */
function check() {
  if (deadline && Date.now() >= deadline) void timeout();
}

/** The tray panel was opened or used: its clicks are no activity here, but time that is up counts at once. */
export const lockIfExpired = check;

function arm() {
  disarm();
  const m = minutes();
  if (m === null) return;
  armedAt = Date.now();
  deadline = armedAt + m * 60_000;
  timer = window.setTimeout(check, m * 60_000 + 50);
  ticker = window.setInterval(check, TICK_MS);
}

function disarm() {
  clearTimeout(timer);
  clearInterval(ticker);
  timer = ticker = undefined;
  deadline = 0;
}

/** The first activity after the computer slept may come before any timer: past the deadline it locks, never starts over. */
const onActivity = () => {
  const step = activityStep(Date.now(), deadline, armedAt);
  if (step === "expired") void timeout();
  else if (step === "restart") arm();
};

function onHidden() {
  if (effective() === "immediately") void timeout();
  else check();
}

async function onFocusLost() {
  // Minimising doesn't always change the document's visibility; ask the window.
  if (effective() === "immediately" && (await getCurrentWindow().isMinimized().catch(() => false))) void timeout();
}

/** Follow the vault: persist, restore or wipe the keys and start or stop the idle timer. Call once at start-up. */
export function installVaultTimeout() {
  let previous: Status = getState().status;
  onVaultChange(() => {
    const { status, signingOut } = getState();
    // Before the server answers: closing the app now must not leave the keys behind.
    if (signingOut) void clearPersistedKeys();
    if (status === previous) return;
    const was = previous;
    previous = status;
    if (status !== "loading") void useKeychainAgain();
    if (status === "unlocked") {
      if (effective() === "never") persistKeys();
      arm();
      return;
    }
    // The two-step screen (server policy) may hold the keys: the timer keeps running for them, but nothing is
    // kept in the keychain until the vault opens.
    if (status === "two-step" && holdsKeys()) {
      if (was === "unlocked") void clearPersistedKeys();
      arm();
      return;
    }
    disarm();
    // Whatever locked an open vault, the saved keys go too; and nothing useful stays without a session
    // (the server rejected it, or the user signed out). A server that can't be reached keeps them.
    if (was === "unlocked" || status === "logged-out") void clearPersistedKeys();
    // A session that just loaded (launch, or "Try again" after the server was unreachable) opens by itself.
    else if (status === "locked") void maybeRestore();
  });

  const events = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"];
  // Captured: the lock comes before what the click or key would do.
  events.forEach((e) => window.addEventListener(e, onActivity, { passive: true, capture: true }));
  document.addEventListener("visibilitychange", () => (document.visibilityState === "hidden" ? onHidden() : check()));
  void listen("window-hidden", onHidden);
  void listen("system-lock", () => {
    if (effective() === "system-lock") void timeout();
  });
  void listen("system-wake", check);
  // A policy change reaches the app with every /config answer (start-up, sign-in, unlock).
  onPublicConfig(learnLimit);
  void getCurrentWindow().onFocusChanged(({ payload: focused }) => (focused ? check() : void onFocusLost()));
}
