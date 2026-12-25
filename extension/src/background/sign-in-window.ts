/**
 * A sign-in that waits for its two-step code moves from the toolbar popup into PassAuth's own window: the toolbar
 * popup closes as soon as the user looks at their mail or another app. Only the window is opened here; the sign-in
 * itself stays in this worker's memory (vault.ts `pendingSignIn`), and the new window asks for it. Nothing is stored.
 * Quick unlock's prompts move there for the same reason.
 */
import { openCentered, POPUP_WINDOW } from "../shared/windows";

/** How long the window has to connect before the "Immediately" vault timeout counts the popup as closed. */
const CONNECT_MS = 5_000;

let movedAt = 0;

export async function moveSignIn(windowId?: number): Promise<void> {
  movedAt = Date.now();
  // `step=1`: the window goes on with a sign-in, so it says when there is none left to go on with.
  await openCentered(chrome.runtime.getURL("popup.html?popout=1&step=1"), POPUP_WINDOW, windowId === undefined ? {} : { windowId });
}

/** Quick unlock (background/device-unlock.ts) in PassAuth's own window: the toolbar popup closes at the system's prompt. */
export async function openQuick(quick: "setup" | "unlock", windowId?: number): Promise<void> {
  movedAt = Date.now();
  await openCentered(chrome.runtime.getURL(`popup.html?popout=1&quick=${quick}`), POPUP_WINDOW, windowId === undefined ? {} : { windowId });
}

/** The last popup closed: right after `moveSignIn` or `openQuick`, wait until its window had the time to connect. */
export async function windowOpened(): Promise<void> {
  const left = movedAt + CONNECT_MS - Date.now();
  movedAt = 0;
  if (left > 0 && left <= CONNECT_MS) await new Promise((resolve) => setTimeout(resolve, left));
}
