/** Shared popup types and helpers. */
import type { ItemKind } from "@web/lib/types";
import type { PopupState } from "../shared/types";

/** What a new item starts with (the page's address, a typed user name). */
export interface Prefill {
  url?: string;
  username?: string;
  /** A generated password ("Save as new login"). Never part of a stored route. */
  password?: string;
}

export type Route =
  | { tab: "vault"; page: "list" }
  | { tab: "vault"; page: "item"; id: string }
  | { tab: "vault"; page: "history"; id: string }
  | { tab: "vault"; page: "edit"; id: string }
  | { tab: "vault"; page: "new"; kind: ItemKind; prefill?: Prefill }
  /** Add the page at `url` to one of the user's logins. */
  | { tab: "vault"; page: "addSite"; url: string }
  /** Offline changes waiting to sync, and the decision sheet for one in conflict. */
  | { tab: "vault"; page: "changes" }
  | { tab: "vault"; page: "conflict"; id: string }
  | { tab: "generator" }
  | { tab: "settings"; section?: string };

/** What a list row or an item page copies through the background. */
export type CopyField = "username" | "password" | "totp" | "cardNumber" | "cardCode";

export type CopyRequest =
  | { text: string }
  | { id: string; field: CopyField }
  /** A generated password: also kept under "Recent" on the Generator page. */
  | { generated: string };

/** Show a note: a short confirmation, or with "error" why something failed (stays until closed or the next action). "" clears both. */
export type Notify = (text: string, kind?: "error") => void;

export interface Ctx {
  state: PopupState;
  /** Copy through the background (cleared after the user's delay); resolves true when it worked. */
  copy: (req: CopyRequest, label: string) => Promise<boolean>;
  notify: Notify;
  go: (route: Route) => void;
  /** Reload popup state (after lock, log out, settings changes). */
  reload: () => void;
  /** Ask before signing out of the active account (says what signing in again needs). */
  signOut: () => void;
  /** Sign-ins on other devices put off with "Not now" (a notice above the list offers them again). */
  signIns?: { putOff: number; review: () => void };
  /** PassAuth's own window was opened to turn quick unlock on: its dialog opens once in Settings, then `taken`. */
  quickSetup?: { taken: () => void };
  /** Right after a master-password unlock: the hint that a PIN unlocks faster (shown until it is dismissed or followed once). */
  pinHint?: { open: () => void; dismiss: () => void };
}

/** What the core says about a Secret Key it can't read (a letter missing, say), in the web vault's words. */
const BAD_SECRET_KEY = "That Secret Key isn't valid. Secret Keys start with PA1 and use only the letters A–Z and the digits 2–7.";
/** The text to show for a failed request (the background already words its errors for people). */
export const msg = (e: unknown) => {
  const text = e instanceof Error ? e.message : String(e);
  return text === "invalid secret key" ? BAD_SECRET_KEY : text;
};

/**
 * The host of a saved website address, or "" when it isn't a valid address
 * ("https://my site"): item data is whatever was typed or imported, and must
 * never break the page that shows it.
 */
export function hostOf(url: string): string {
  return parseUrl(url)?.hostname ?? "";
}

/** `new URL(url)`, or null for an address that doesn't parse (URL.parse needs Chrome 126; PassAuth supports 120). */
export function parseUrl(url: string): URL | null {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

export const sameOrigin = (a: string, b: string) => {
  const origin = parseUrl(a)?.origin;
  return !!origin && origin === parseUrl(b)?.origin;
};

export const seconds = (s: number) => (s < 60 ? `${s} seconds` : `${s / 60} minute${s > 60 ? "s" : ""}`);

/** Whether this page is PassAuth's own window (not the toolbar popup). */
export const isPopOut = () => new URLSearchParams(location.search).has("popout");

/** The page the user is on: the popup's window, or (when popped out) the last focused browser window. */
export async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url?.startsWith("http") || !isPopOut()) return tab;
  const win = await chrome.windows?.getLastFocused({ windowTypes: ["normal"] }).catch(() => null);
  if (!win?.id) return tab;
  const [other] = await chrome.tabs.query({ active: true, windowId: win.id });
  return other ?? tab;
}

export function formatDate(unixSeconds: number) {
  return new Date(unixSeconds * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

/** A one-time code in two halves for reading ("123 456", "1234 5678"). */
export function splitCode(code: string): [string, string] {
  const half = Math.ceil(code.length / 2);
  return [code.slice(0, half), code.slice(half)];
}

/** Two-step methods as every PassAuth app names them. */
export const PROVIDER_TITLES: Record<string, string> = { totp: "Authenticator app", email: "Email code", passkey: "Security key or passkey", recovery: "Recovery code" };
export const PROVIDER_ICONS: Record<string, "phone" | "mail" | "key" | "note"> = { totp: "phone", email: "mail", passkey: "key", recovery: "note" };
/** The account has a security key, but its server has no key page: said under the choice of methods. */
export const KEY_NOT_OFFERED = "Your server doesn't offer security keys in the extension. Use another method or the web vault.";
/** What "Use security key" does (the server's key page in a PassAuth window: background/two-step-key.ts). */
export const KEY_PAGE_TEXT = "PassAuth opens your server's page in the browser. Touch your security key or use your passkey there.";
/** Under "Waiting for your security key…" in every PassAuth app. */
export { KEY_PAGE_WARNING } from "@web/lib/key-page";
