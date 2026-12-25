/** Native → web: menu and tray actions. (Root tells the tray the vault state; `timeout.ts` locks by itself.) */
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { askLeave } from "@web/lib/leave-guard";
import { getState, holdsKeys, lock } from "@web/lib/vault";
import { changeServer } from "./hooks";
import { clearPersistedKeys } from "./timeout";
import { checkForUpdates } from "./updater";

/**
 * "Lock Vault" (menu, tray, ⌘L): always a lock, and the keys kept for "never" are removed from the keychain. Also
 * behind the "requires two-step login" screen while it holds the keys (server policy).
 */
const lockNow = async () => {
  const { status } = getState();
  if (status !== "unlocked" && !(status === "two-step" && holdsKeys())) return;
  lock(false);
  await clearPersistedKeys();
};

/**
 * "Lock Vault" with the window in front asks about unsaved changes first, like the sidebar's Lock. Otherwise nobody
 * would see the question: it locks at once.
 */
const lockFromMenu = async () => {
  const inFront = await getCurrentWindow()
    .isFocused()
    .catch(() => false);
  if (inFront) askLeave(() => void lockNow());
  else await lockNow();
};

/**
 * The web vault's router follows popstate, so a native "Settings…" can navigate without a React handle. The entry has
 * the router's own shape (`idx` counts entries): only then can the router go back while it asks about unsaved changes.
 */
export function navigateTo(path: string) {
  const idx = (history.state as { idx?: number } | null)?.idx ?? 0;
  history.pushState({ usr: null, key: crypto.randomUUID().slice(0, 8), idx: idx + 1 }, "", path);
  dispatchEvent(new PopStateEvent("popstate"));
}

export function installBridge() {
  void listen("lock", lockFromMenu);
  // The app shows its window for this one.
  void listen("change-server", () => askLeave(() => void changeServer()));
  void listen("settings", () => navigateTo("/settings"));
  void listen("check-updates", () => checkForUpdates(true).catch(() => {}));
}
