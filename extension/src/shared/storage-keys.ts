/** Storage keys shared by the popup and the background (their value shapes are in types.ts or named here). */

/** chrome.storage.session: a page the popup opens once at its next start (`PopupRouteRequest`); the popup removes it. */
export const POPUP_ROUTE_KEY = "popupRoute";

/**
 * chrome.storage.session: where the popup was (route, search, filters, list scroll), so reopening it within
 * VIEW_KEEP_MS comes back to the same place. Removed when PassAuth locks or signs out.
 */
export const POPUP_VIEW_KEY = "popupView";
export const VIEW_KEEP_MS = 2 * 60_000;

/** chrome.storage.local: the generator options (`GeneratorSettings` from @web/lib/generator), written by the popup. */
export const GENERATOR_OPTIONS_KEY = "generatorOptions";

/**
 * chrome.storage.session: why the last fill on a tab's page didn't work (`fillProblem:<tab>`, written by
 * background/fill-problems.ts); the popup removes it when the user dismisses it.
 */
export const FILL_PROBLEM_PREFIX = "fillProblem:";

/**
 * chrome.storage.local: `true` after "On system lock" was replaced by a timed vault timeout, because this browser never
 * says when the computer locks (background/policies.ts); gone when the user picks a timeout or dismisses the notice.
 */
export const TIMEOUT_REPLACED_KEY = "timeoutReplaced";

/**
 * chrome.storage.session: the popup's state (`state`) is out of date (a time): the background asked the server after it
 * had answered from what it knew, and something changed. An open popup loads its state again.
 */
export const STATE_CHANGED_KEY = "stateChanged";

/** chrome.storage.session: popup notices dismissed for this browser session, by kind (`policy`, `invitations`), each the key of the set dismissed. */
export const DISMISSED_KEY = "popupDismissed";

/** chrome.storage.local: the hint to unlock with a PIN was dismissed or followed (it never shows again in this browser). */
export const PIN_HINT_KEY = "pinHintDone";

/**
 * chrome.storage.local: an account's keys sealed for quick unlock (`deviceUnlock:<account>`, background/storage.ts
 * `DeviceUnlock`). On disk: only the passkey's secret opens it. Removed when the session ends (background/device-unlock.ts).
 */
export const DEVICE_UNLOCK_PREFIX = "deviceUnlock:";

/**
 * chrome.storage.local: an account's keys sealed for PIN unlock after a browser restart (`pinUnlock:<account>`,
 * background/storage.ts `PinRecord`). Opens only with the PIN and what the server gives back for a right PIN. Removed
 * when the session ends (background/pin.ts).
 */
export const PIN_UNLOCK_PREFIX = "pinUnlock:";

/**
 * chrome.storage.session: an account's sign-ins on other devices waiting for its approval (`signInRequests:<account>`,
 * written by background/sign-in-requests.ts while it is unlocked); the toolbar badge and an open popup follow it.
 */
export const SIGN_IN_REQUESTS_PREFIX = "signInRequests:";

/** chrome.storage.session: sign-in requests the user put off ("Not now"): the popup doesn't open their sheet again. */
export const SIGN_IN_PUT_OFF_KEY = "signInPutOff";

/**
 * chrome.storage.local: an account's profile picture, sealed as the server sent it (`avatar:<account>`,
 * background/avatar.ts `KeptAvatar`). Removed when the account signs out or is removed.
 */
export const AVATAR_PREFIX = "avatar:";

/**
 * chrome.storage.session: an unlocked account's opened profile picture (`avatarOpen:<account>`, background/avatar.ts
 * `OpenedAvatar`), rebuilt from the sealed copy at unlock. Removed with the account's session keys.
 */
export const AVATAR_OPEN_PREFIX = "avatarOpen:";

/**
 * chrome.storage.local: an account's offline changes waiting to sync (`offlineChanges:<account>`, background/vault.ts
 * section "offline changes"): `{ sealed, count }`, the list sealed with the account key (core `sealOfflineChanges`) and
 * how many changes it holds (shown before Log out while locked). Removed with the account, at Log out and Change server.
 */
export const OFFLINE_CHANGES_PREFIX = "offlineChanges:";
