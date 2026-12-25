/**
 * Desktop shell settings, shown in Settings → Preferences → "This app":
 * - start at login: an OS login item through the autostart plugin; the app is launched with `--hidden`, so it
 *   starts in the tray without opening the window;
 * - keep the Dock icon while the window is closed (macOS): kept by the shell in its own settings file, because
 *   the shell applies it before the webview loads (`shell_settings_*` commands);
 * - background sync: while the vault is unlocked the live connection pushes changes, but it can die silently
 *   after sleep or a network change. Every `backgroundSyncMinutes` (default 2 hours), when the computer wakes,
 *   and when the window comes back after a while, the app asks the server for its revision, reconnects the
 *   live connection and syncs if anything changed (`resync`). Nothing runs while the vault is locked: there is
 *   no offline copy on desktop, so there is nothing to refresh.
 * - AutoFill on this Mac: the AutoFill extension's "Website matching" and its two switches ("Fill at once
 *   when one login matches", "Suggest every login in Safari's AutoFill list"), in a Keychain item both sides
 *   write (`autofill_settings_*` commands; `desktop/macos/AutoFill/DesktopSettings.swift`); the last change counts,
 *   and the extension takes it on its next request.
 * - automatic updates: the daily update check and its background download (updater.tsx); off = only when asked.
 * The sync interval is per install (localStorage `desktop.app`), never sent to the server.
 */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { disable, enable, isEnabled } from "@tauri-apps/plugin-autostart";
import { toast } from "@web/components/ui";
import type { DesktopAppHook, DesktopAppSettings } from "@web/lib/platform";
import { getState, onVaultChange, resync } from "@web/lib/vault";
import { autoUpdateEnabled, setAutoUpdate } from "./updater";

const SETTINGS_KEY = "desktop.app";
const DEFAULT_SYNC = 120;
const SYNC_OPTIONS: [number, string][] = [
  [0, "Off"],
  [30, "Every 30 minutes"],
  [60, "Every hour"],
  [120, "Every 2 hours"],
  [360, "Every 6 hours"],
  [720, "Every 12 hours"],
];
/** The macOS AutoFill extension's picker (`defaultMatches` in desktop/macos/AutoFill/MacViews.swift); its default first. */
const AUTOFILL_MATCHES: [string, string][] = [
  ["domain", "Base domain"],
  ["host", "Host"],
  ["starts_with", "Starts with"],
  ["exact", "Exact"],
  ["regex", "Regular expression"],
  ["never", "Never"],
];
const AUTOFILL_MATCH_HELP: Record<string, string> = {
  domain: "A login for login.example.com also fills on www.example.com.",
  host: "A login for login.example.com fills only there, not on www.example.com.",
  starts_with: "A login for https://example.com/shop fills on every page whose address starts like that.",
  exact: "A login for https://example.com/login fills only on exactly that address.",
  regex: "The saved website is a pattern, such as ^https://example\\.com/.",
  never: "Logins are never offered by themselves.",
};
/** The timer checks once a minute; a tick this late means the computer slept. */
const TICK_MS = 60_000;
const SLEPT_MS = 5 * 60_000;
/** The window coming back triggers a check only if the last one is older than this. */
const FOCUS_MIN_MS = 5 * 60_000;

const platform: DesktopAppHook["platform"] = navigator.platform.startsWith("Mac")
  ? "macos"
  : navigator.platform.startsWith("Win")
    ? "windows"
    : "linux";

let settings: DesktopAppSettings = { startAtLogin: false, keepDock: false, backgroundSyncMinutes: loadInterval(), autoUpdate: autoUpdateEnabled() };
const listeners = new Set<() => void>();
const notify = () => listeners.forEach((fn) => fn());

function loadInterval(): number {
  try {
    const raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null") as Partial<DesktopAppSettings> | null;
    const m = raw?.backgroundSyncMinutes;
    return SYNC_OPTIONS.some(([v]) => v === m) ? (m as number) : DEFAULT_SYNC;
  } catch {
    return DEFAULT_SYNC;
  }
}

function saveInterval(minutes: number) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify({ backgroundSyncMinutes: minutes }));
  } catch {
    /* storage unavailable: applies to this run */
  }
}

type AutofillShared = { autofillDefaultMatch: string; autofillFillSingleMatch: boolean; autofillSuggestAll: boolean };

/** The AutoFill extension's settings as last written by either side (its defaults for what wasn't written yet); null: none readable. */
async function readAutofillItem(): Promise<AutofillShared | null> {
  const item = await invoke<{ defaultMatch: string; fillSingleMatch?: boolean; suggestAllLogins?: boolean } | null>("autofill_settings_get").catch(
    () => null,
  );
  if (!item) return null;
  const m = item.defaultMatch;
  return {
    autofillDefaultMatch: AUTOFILL_MATCHES.some(([v]) => v === m) ? m : AUTOFILL_MATCHES[0][0],
    autofillFillSingleMatch: item.fillSingleMatch ?? true,
    autofillSuggestAll: item.suggestAllLogins ?? true,
  };
}
const AUTOFILL_DEFAULTS: AutofillShared = { autofillDefaultMatch: AUTOFILL_MATCHES[0][0], autofillFillSingleMatch: true, autofillSuggestAll: true };

/** Take over what the extension changed meanwhile; what can't be read changes nothing here. */
async function refreshAutofill() {
  const a = await readAutofillItem();
  if (
    !a ||
    (a.autofillDefaultMatch === settings.autofillDefaultMatch &&
      a.autofillFillSingleMatch === settings.autofillFillSingleMatch &&
      a.autofillSuggestAll === settings.autofillSuggestAll)
  )
    return;
  settings = { ...settings, ...a };
  notify();
}

/** Read what the OS and the shell hold (login item, Dock setting). Call once before the hooks are registered. */
export async function appHook(): Promise<DesktopAppHook> {
  const mac = platform === "macos";
  const [startAtLogin, shell, autofill] = await Promise.all([
    isEnabled().catch(() => false),
    invoke<{ keepDock: boolean }>("shell_settings_get").catch(() => ({ keepDock: false })),
    mac ? readAutofillItem().then((a) => a ?? AUTOFILL_DEFAULTS) : Promise.resolve(undefined),
  ]);
  // The login item stores this executable's path. Rewrite it once per launch so it follows the app when it was
  // moved (Downloads → Applications) or a new AppImage was downloaded by hand; `isEnabled` only checks existence.
  // Not from a development run (`tauri dev`): the login item is found by the app's name, so the rewrite would
  // point the installed app's login item at the development build.
  if (startAtLogin && !import.meta.env.DEV) enable().catch(() => {});
  settings = { ...settings, startAtLogin, keepDock: shell.keepDock, ...autofill };
  return {
    platform,
    syncOptions: SYNC_OPTIONS,
    ...(mac && {
      autofillMatchOptions: AUTOFILL_MATCHES,
      autofillMatchHelp: AUTOFILL_MATCH_HELP,
      refresh: refreshAutofill,
    }),
    get: () => settings,
    subscribe(fn) {
      listeners.add(fn);
      return () => {
        listeners.delete(fn);
      };
    },
    async set(patch) {
      if (patch.startAtLogin !== undefined && patch.startAtLogin !== settings.startAtLogin) {
        // A development run leaves the login item alone: it belongs to the installed app (see appHook).
        if (import.meta.env.DEV) {
          toast("The login item can't be changed from a development build.");
        } else {
          try {
            await (patch.startAtLogin ? enable() : disable());
            settings = { ...settings, startAtLogin: await isEnabled() };
          } catch {
            toast("Couldn't change the login item.");
          }
        }
      }
      if (patch.keepDock !== undefined && patch.keepDock !== settings.keepDock) {
        try {
          await invoke("shell_settings_set", { keepDock: patch.keepDock });
          settings = { ...settings, keepDock: patch.keepDock };
        } catch {
          toast("Couldn't save the setting.");
        }
      }
      if (
        mac &&
        (patch.autofillDefaultMatch !== undefined || patch.autofillFillSingleMatch !== undefined || patch.autofillSuggestAll !== undefined) &&
        (patch.autofillDefaultMatch === undefined || AUTOFILL_MATCHES.some(([v]) => v === patch.autofillDefaultMatch))
      ) {
        // All three are written together: the two that weren't changed here as the extension last left them, not as this
        // window last saw them.
        const now = await readAutofillItem();
        const next: AutofillShared = {
          autofillDefaultMatch: patch.autofillDefaultMatch ?? now?.autofillDefaultMatch ?? settings.autofillDefaultMatch ?? AUTOFILL_DEFAULTS.autofillDefaultMatch,
          autofillFillSingleMatch: patch.autofillFillSingleMatch ?? now?.autofillFillSingleMatch ?? settings.autofillFillSingleMatch ?? true,
          autofillSuggestAll: patch.autofillSuggestAll ?? now?.autofillSuggestAll ?? settings.autofillSuggestAll ?? true,
        };
        try {
          await invoke("autofill_settings_set", {
            defaultMatch: next.autofillDefaultMatch,
            fillSingleMatch: next.autofillFillSingleMatch,
            suggestAllLogins: next.autofillSuggestAll,
          });
          settings = { ...settings, ...next };
        } catch {
          toast("Couldn't save the AutoFill setting.");
        }
      }
      if (patch.autoUpdate !== undefined && patch.autoUpdate !== settings.autoUpdate) {
        setAutoUpdate(patch.autoUpdate);
        settings = { ...settings, autoUpdate: patch.autoUpdate };
      }
      if (patch.backgroundSyncMinutes !== undefined && SYNC_OPTIONS.some(([v]) => v === patch.backgroundSyncMinutes)) {
        settings = { ...settings, backgroundSyncMinutes: patch.backgroundSyncMinutes };
        saveInterval(patch.backgroundSyncMinutes);
        lastCheck = Date.now();
      }
      notify();
    },
  };
}

// ---------------------------------------------------------- background sync

let ticker: number | undefined;
let lastTick = Date.now();
let lastCheck = Date.now();

function check(reason: "timer" | "wake" | "focus") {
  if (getState().status !== "unlocked") return;
  const now = Date.now();
  if (reason === "focus" && now - lastCheck < FOCUS_MIN_MS) return;
  lastCheck = now;
  resync().catch(() => {});
}

function tick() {
  const now = Date.now();
  const slept = now - lastTick > SLEPT_MS;
  lastTick = now;
  const m = settings.backgroundSyncMinutes;
  if (slept) check("wake");
  else if (m > 0 && now - lastCheck >= m * 60_000) check("timer");
}

/** Start the checks while the vault is unlocked. Call once at start-up. */
export function installBackgroundSync() {
  onVaultChange(() => {
    const unlocked = getState().status === "unlocked";
    if (unlocked && ticker === undefined) {
      lastTick = lastCheck = Date.now();
      ticker = window.setInterval(tick, TICK_MS);
    } else if (!unlocked && ticker !== undefined) {
      clearInterval(ticker);
      ticker = undefined;
    }
  });
  void listen("system-wake", () => check("wake"));
  document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && check("focus"));
  void getCurrentWindow().onFocusChanged(({ payload: focused }) => {
    if (!focused) return;
    check("focus");
    // The user may come back from the AutoFill extension's own settings.
    if (platform === "macos") void refreshAutofill();
  });
}
