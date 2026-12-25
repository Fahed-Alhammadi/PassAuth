/** Which vault timeout the desktop app applies (desktop/src/timeout.ts). Pure. */
import type { VaultTimeout } from "./platform";

/** Locks in time where nothing better is known: the default. */
export const DEFAULT_TIMEOUT = 15;

/**
 * The saved choice as this computer can keep it: "On system lock" needs the app to be told when the screen locks. Where
 * nothing tells it, the vault locks after the default time instead of never.
 */
export const keepableTimeout = (saved: VaultTimeout, systemLockWatched: boolean): VaultTimeout =>
  saved === "system-lock" && !systemLockWatched ? DEFAULT_TIMEOUT : saved;
