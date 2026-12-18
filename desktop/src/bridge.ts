/** Native → web: menu and tray actions. (Root tells the tray the vault state; `timeout.ts` locks by itself.) */
import { listen } from "@tauri-apps/api/event";
import { getState, holdsKeys, lock } from "@web/lib/vault";
import { changeServer } from "./hooks";
import { clearPersistedKeys } from "./timeout";
import { checkForUpdates } from "./updater";

/**
 * "Lock Vault" (menu, tray, Ctrl+L): always a lock, and the keys kept for "never" are removed from the keychain. Also
 * behind the "requires two-step login" screen while it holds the keys (server policy).
 */
const lockNow = async () => {
  const { status } = getState();
  if (status !== "unlocked" && !(status === "two-step" && holdsKeys())) return;
  lock(false);
  await clearPersistedKeys();
};

/** The web vault's router follows popstate, so a native "Settings…" can navigate without a React handle. */
export function navigateTo(path: string) {
  history.pushState(null, "", path);
  dispatchEvent(new PopStateEvent("popstate"));
}

export function installBridge() {
  void listen("lock", lockNow);
  void listen("change-server", () => void changeServer());
  void listen("settings", () => navigateTo("/settings"));
  void listen("check-updates", () => checkForUpdates(true).catch(() => {}));
}
