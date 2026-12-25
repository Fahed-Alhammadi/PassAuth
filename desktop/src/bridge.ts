/** Native → web: menu and tray actions. (Root tells the tray the vault state; `timeout.ts` locks by itself.) */
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { windowInFront } from "@web/lib/desktop-front";
import { askEnd } from "@web/lib/leave-guard";
import { filterPath } from "@web/lib/routes";
import { getState, holdsKeys, lock } from "@web/lib/vault";
import { dialogOpen } from "@web/lib/dialogs";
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
  if (await windowInFront(getCurrentWindow(), () => document.hasFocus())) askEnd("lock", () => void lockNow());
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

/** The vault isn't open, or a dialog is: it keeps the window to itself (what it shows may be shown only once). */
const blocked = () => getState().status !== "unlocked" || dialogOpen();

const usable = (el: HTMLElement | null) => (el?.offsetParent ? el : null);

/**
 * Do `act` with a control of the vault page's list, opening all items first when it isn't on the screen (another page,
 * the trash, or one item in a narrow window). An unsaved edit is asked about by the router; an open dialog keeps the
 * window to itself.
 */
function withListControl(selector: string, act: (el: HTMLElement) => void) {
  const find = () => usable(document.querySelector<HTMLElement>(selector));
  if (blocked()) return;
  const here = find();
  if (here) return act(here);
  navigateTo(filterPath("all"));
  let tries = 60;
  const wait = () => {
    if (blocked()) return;
    const el = find();
    if (el) act(el);
    else if (--tries > 0) requestAnimationFrame(wait);
  };
  requestAnimationFrame(wait);
}

export function installBridge() {
  void listen("lock", lockFromMenu);
  // The app shows its window for this one.
  void listen("change-server", () => askEnd("change server", () => void changeServer()));
  void listen("settings", () => !blocked() && navigateTo("/settings"));
  void listen("find", () =>
    withListControl(".list-head input[type=search]", (el) => {
      el.focus();
      (el as HTMLInputElement).select();
    }),
  );
  void listen("new-item", () => withListControl("[data-new-item]", (el) => el.click()));
  void listen("check-updates", () => checkForUpdates(true).catch(() => {}));
}
