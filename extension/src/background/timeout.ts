/**
 * The vault timeout: after the user's chosen minutes without activity (activity.ts), when the system locks, when
 * the browser restarts, or "immediately" when the last PassAuth window closes, run the timeout action: lock every
 * account, or sign every account out. main.ts registers these listeners.
 */
import { AUTOLOCK_ALARM } from "./activity";
import { windowOpened } from "./sign-in-window";
import { getSettings, local, scratch } from "./storage";
import { keySignInWaits } from "./two-step-key";
import * as vault from "./vault";

/**
 * Run the user's timeout action (lock, or sign out which also forgets the vault data). `signInWaits`: only the popup
 * closed, while a sign-in goes on in the security key window; that sign-in stays (vault.ts `lockAll`).
 */
export async function timeout(signInWaits = false) {
  const { settings } = await local.get();
  if (settings.timeoutAction === "logout") await vault.logoutAll(signInWaits);
  else await vault.lockAll(signInWaits);
}

export function onAlarm(alarm: chrome.alarms.Alarm) {
  if (alarm.name === AUTOLOCK_ALARM) void timeout();
}

export async function onIdleState(state: string) {
  if (state !== "locked") return;
  const { vaultTimeout } = await getSettings();
  // "Immediately" lets a sign-in wait in the security key window without a popup: not past the system's lock.
  if (vaultTimeout === "system-lock" || (vaultTimeout === "immediately" && keySignInWaits())) await timeout();
}

/** Keys in session storage are gone after a browser restart (locked); "sign out" also drops the session. */
export async function onBrowserStart() {
  const { vaultTimeout, timeoutAction } = await getSettings();
  if (vaultTimeout !== "never" && timeoutAction === "logout") await timeout();
}

// "Immediately": time out as soon as the last PassAuth window closes. The popup
// keeps a port open and sends a heartbeat (which also keeps this worker awake);
// if the worker was stopped anyway, the popup reconnects. As a backstop, the
// last heartbeat time is kept in session storage and checked before the vault
// is used (`lockCheck`). One exception: the security key window takes the focus, which closes the popup. The sign-in
// that waits there goes on (every vault is still locked), and the timeout runs once that wait is over (`keyWaitOver`).
const popupPorts = new Set<chrome.runtime.Port>();
const POPUP_SEEN = "popupSeen";

export function onConnect(port: chrome.runtime.Port) {
  if (port.name !== "popup" || port.sender?.id !== chrome.runtime.id || !(port.sender.url ?? "").startsWith(chrome.runtime.getURL(""))) return;
  popupPorts.add(port);
  void scratch.set(POPUP_SEEN, Date.now());
  port.onMessage.addListener(() => void scratch.set(POPUP_SEEN, Date.now()));
  port.onDisconnect.addListener(async () => {
    popupPorts.delete(port);
    // A sign-in (or quick unlock) moving from the toolbar popup into PassAuth's own window: that window connects in a moment.
    if (!popupPorts.size) await windowOpened();
    if (popupPorts.size) return;
    await scratch.set(POPUP_SEEN, 0);
    if (await popupGone()) await timeout(keySignInWaits());
  });
}

/** "Immediately", and no PassAuth window is open: a vault must not open now. */
export const popupGone = async (): Promise<boolean> => (await getSettings()).vaultTimeout === "immediately" && !popupPorts.size;

/** The security key window's sign-in is over, however it ended: "Immediately" applies as usual (two-step-key.ts). */
export async function keyWaitOver() {
  if (await popupGone()) await timeout();
}

/** Before the vault is used: the "Immediately" timeout, if the popup closed while this worker was asleep. */
export async function lockCheck() {
  if (popupPorts.size || (await getSettings()).vaultTimeout !== "immediately") return;
  const seen = (await scratch.get<number>(POPUP_SEEN)) ?? 0;
  if (Date.now() - seen > 60_000 && (await vault.anyUnlocked())) await timeout(keySignInWaits());
}
