/** Which vault timeout the desktop app applies (desktop/src/timeout.ts), and what the close notice says about it. Pure. */
import type { VaultTimeout } from "./platform";

/** Locks in time where nothing better is known: the default. */
export const DEFAULT_TIMEOUT = 15;

/**
 * The saved choice as this computer can keep it: "On system lock" needs the app to be told when the screen locks. Where
 * nothing tells it, the vault locks after the default time instead of never.
 */
export const keepableTimeout = (saved: VaultTimeout, systemLockWatched: boolean): VaultTimeout =>
  saved === "system-lock" && !systemLockWatched ? DEFAULT_TIMEOUT : saved;

/** The notice at the first close of the window: what happens to the vault then. `open`: the keys are open now. */
export function closeNotice(place: string, open: boolean, timeout: VaultTimeout): string {
  const vault = !open ? "" : timeout === "immediately" ? ", and your vault locks" : ", and your vault stays open until it locks";
  return `Closing the window leaves PassAuth in the ${place}${vault}. Open the window again from there, or by starting PassAuth again.`;
}
