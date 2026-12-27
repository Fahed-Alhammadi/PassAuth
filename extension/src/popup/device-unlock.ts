/**
 * The page side of quick unlock (background/device-unlock.ts): the browser's passkey prompts, with a passkey that
 * belongs to the extension itself (RP ID = the extension's id). They run in PassAuth's own windows only: the toolbar
 * popup closes as soon as the system's prompt takes the focus. What the passkey gives goes straight to the worker and is
 * never logged, stored or put into a message to the user.
 */
import { fromBase64, fromBase64Url, toBase64, toBase64Url } from "@web/lib/base64";
import { browserName, isFirefox, isSafari } from "../shared/browser";
import { codeOf } from "../shared/errors";
import { callPopup } from "../shared/protocol";
import type { DeviceUnlockInfo } from "../shared/types";
import { isPopOut } from "./ctx";

export const DEVICE_UNLOCK = "Unlock with fingerprint, face or device PIN";
/** The passkey's name in the user's password manager (never the email: it may be synced). */
export const PASSKEY_NAME = "PassAuth quick unlock";
const DELETE_HINT = `You can delete the passkey "${PASSKEY_NAME}".`;
const NOTHING_ON = "Nothing was turned on.";

/** What the PRF is asked for. Fixed: each passkey gives its own output for it. */
const prfInput = () => new TextEncoder().encode("passauth/device-unlock/v1");
const PROMPT_MS = 120_000;
/** How long a window may take to get the focus before the prompt counts as cancelled. */
const FOCUS_MS = 30_000;

export const onMac = (): boolean => /Mac/.test(navigator.userAgent);

/** Why quick unlock can't be used in this browser at all, or null. Only what the browser says; the test at setup decides. */
export async function deviceUnlockOff(): Promise<string | null> {
  if (isFirefox() || isSafari()) return `${browserName()} doesn't offer this to extensions. You can set a PIN instead.`;
  const none = "This browser has no fingerprint, face or device PIN check PassAuth can use. You can set a PIN instead.";
  const api = globalThis.PublicKeyCredential as (typeof PublicKeyCredential & { getClientCapabilities?: () => Promise<Record<string, boolean>> }) | undefined;
  if (!api || !(await api.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false))) return none;
  const can = await api.getClientCapabilities?.().catch(() => undefined);
  return can?.["extension:prf"] === false ? none : null;
}

/** A prompt that didn't give what was asked: `text` is for the user. */
class PromptError extends Error {
  constructor(readonly kind: "cancelled" | "unusable") {
    super(kind);
  }
}

/** WebAuthn refuses to start in a window without the focus (one that is still opening). */
async function focused(): Promise<void> {
  if (document.hasFocus()) return;
  await new Promise<void>((resolve, reject) => {
    const done = () => {
      clearTimeout(timer);
      removeEventListener("focus", done);
      resolve();
    };
    const timer = setTimeout(() => {
      removeEventListener("focus", done);
      reject(new PromptError("cancelled"));
    }, FOCUS_MS);
    addEventListener("focus", done);
  });
}

const random = () => crypto.getRandomValues(new Uint8Array(32));

/** The one passkey `credentialId`, after the computer's own check: its 32-byte secret, base64. */
async function secretOf(credentialId: string): Promise<string> {
  const id = fromBase64Url(credentialId);
  if (!id?.length) throw new PromptError("unusable");
  await focused();
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: random(),
      rpId: chrome.runtime.id,
      allowCredentials: [{ type: "public-key", id, transports: ["internal"] }],
      userVerification: "required",
      timeout: PROMPT_MS,
      extensions: { prf: { eval: { first: prfInput() } } },
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new PromptError("cancelled");
  const first = credential.getClientExtensionResults().prf?.results?.first;
  const secret = first && new Uint8Array(ArrayBuffer.isView(first) ? first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength) : first);
  try {
    // The flags byte of the authenticator data: UV (0x04), the user was verified and not only present.
    const flags = new Uint8Array((credential.response as AuthenticatorAssertionResponse).authenticatorData)[32] ?? 0;
    if (toBase64Url(new Uint8Array(credential.rawId)) !== credentialId || !(flags & 0x04) || secret?.length !== 32) throw new PromptError("unusable");
    return toBase64(secret);
  } finally {
    secret?.fill(0);
  }
}

/** The user said no, the prompt timed out or another one is open. (The browser doesn't say which.) */
const cancelled = (e: unknown) => (e instanceof PromptError ? e.kind === "cancelled" : e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError"));

/** On a Mac only Apple's Passwords gives a passkey's secret, and macOS offers it only when it is switched on there. */
export const MAC_PLACE = "If you aren't asked, or Passwords isn't offered, turn on Passwords in System Settings → General → AutoFill & Passwords first.";

const unusableText = () =>
  onMac()
    ? `This passkey can't unlock PassAuth, so nothing was turned on. Try again and save it in Passwords (iCloud Keychain), not in PassAuth or Chrome. ${MAC_PLACE} Or set a PIN. ${DELETE_HINT}`
    : `This passkey can't unlock PassAuth, so nothing was turned on. Try another place to save it, or set a PIN. ${DELETE_HINT}`;

/**
 * Turn quick unlock on: check the master password, make the passkey, then always test it (what the browser says about
 * the PRF at creation is no proof either way). Only a passkey that gave its secret is ever stored. Throws the text to show.
 */
export async function setUpDeviceUnlock(password: string): Promise<void> {
  const off = await deviceUnlockOff();
  if (off) throw new Error(off);
  const { userHandle } = await callPopup("device:check", { password });
  let made: PublicKeyCredential | null = null;
  let secret: string;
  try {
    await focused();
    made = (await navigator.credentials.create({
      publicKey: {
        challenge: random(),
        rp: { id: chrome.runtime.id, name: "PassAuth" },
        user: { id: fromBase64(userHandle), name: PASSKEY_NAME, displayName: PASSKEY_NAME },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        attestation: "none",
        timeout: PROMPT_MS,
        authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required", userVerification: "required" },
        extensions: { prf: {} },
      },
    })) as PublicKeyCredential | null;
    if (!made) throw new PromptError("cancelled");
    secret = await secretOf(toBase64Url(new Uint8Array(made.rawId)));
  } catch (e) {
    // A passkey that was made and not tested stays where the user saved it: say so.
    if (cancelled(e)) throw new Error(made ? `${NOTHING_ON} ${DELETE_HINT}` : NOTHING_ON);
    throw new Error(made ? unusableText() : `This browser couldn't create a passkey for PassAuth. ${NOTHING_ON}`);
  }
  const credentialId = toBase64Url(new Uint8Array(made.rawId));
  try {
    await callPopup("device:set", { password, credentialId, prf: secret });
  } catch (e) {
    // The answer can get lost after the copy was kept (the worker was stopped): what is stored now decides what is said.
    const now = await callPopup("state", { check: "none" }).catch(() => null);
    if (now?.deviceUnlock?.credentialId === credentialId) return;
    throw new Error(`${e instanceof Error ? e.message : String(e)}${now ? ` ${NOTHING_ON} ${DELETE_HINT}` : ""}`);
  }
}

/** Unlock with the passkey: true, or what to say. `gone`: quick unlock is off now, so the button goes. */
export async function unlockByDevice(info: DeviceUnlockInfo): Promise<true | { text: string; gone: boolean }> {
  let prf: string;
  try {
    prf = await secretOf(info.credentialId);
  } catch {
    // Also a passkey that was deleted: the browser answers that like a cancel.
    return { text: "Not unlocked. Try again or use your master password.", gone: false };
  }
  try {
    const { unlocked } = await callPopup("device:unlock", { accountId: info.accountId, credentialId: info.credentialId, prf });
    return unlocked || { text: "Quick unlock is off because your keys changed or the passkey no longer fits. Unlock with your master password.", gone: true };
  } catch (e) {
    return { text: codeOf(e) === "locked" ? "Not unlocked. Try again or use your master password." : e instanceof Error ? e.message : String(e), gone: false };
  }
}

/** Go on in PassAuth's own window, opened by the worker (the "Immediately" timeout then waits for it); this popup closes. */
export async function deviceWindow(quick: "setup" | "unlock"): Promise<void> {
  const browser = await chrome.windows?.getCurrent().catch(() => null);
  await callPopup("device:window", { quick, ...(browser?.id === undefined ? {} : { windowId: browser.id }) });
  window.close();
}

/** What the window was opened for (`&quick=`), once: it leaves the address, so a reload doesn't ask again. */
export function takeQuick(): "setup" | "unlock" | null {
  const q = new URLSearchParams(location.search);
  const quick = q.get("quick");
  if (!isPopOut() || !quick) return null;
  history.replaceState(null, "", `${location.pathname}?popout=1`);
  return quick === "setup" || quick === "unlock" ? quick : null;
}
