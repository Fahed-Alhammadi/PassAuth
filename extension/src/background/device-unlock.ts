/**
 * Quick unlock (Settings → Account security → "Unlock with fingerprint, face or device PIN"), in Chromium browsers only.
 *
 * A WebAuthn passkey that belongs to the extension itself (RP ID = the extension's id: no website, server or other
 * extension can use it) gives a 32-byte secret (its PRF output for one fixed input) only after the computer's own check.
 * The core seals the account's keys under a key derived from that secret; the sealed copy is on disk
 * (chrome.storage.local, storage.ts `DeviceUnlock`), so quick unlock also works after a browser restart. The secret, the
 * master password and the keys are never stored. The prompts run in PassAuth's own window (popup/device-unlock.ts).
 *
 * Setting it up needs the vault unlocked and the master password in the request that writes the copy. It goes with the
 * session (sign-out, the timeout's sign-out, a session the server refused, another server, the account removed), with
 * "Forget this browser", with the timeout "Never" or the timeout action "Sign out", when the account's keys were wrapped
 * anew (a new master password or Secret Key), and when the passkey's secret doesn't open it (vault.ts, storage.ts).
 * A lock and an account switch keep it. The server never learns of it.
 */
import { fromBase64, toBase64 } from "@web/lib/base64";
import { AppError, lockedError, NOT_ALLOWED } from "../shared/errors";
import type { DeviceUnlockResult } from "../shared/types";
import { type DeviceUnlock, deviceUnlocks, getSettings, local, quickUnlockAllowed } from "./storage";
import * as vault from "./vault";

const NOT_WITH_SETTINGS = 'Quick unlock isn\'t used with "Never", with the action "Sign out", or in this browser.';
const refuse = () => new AppError(NOT_ALLOWED, NOT_WITH_SETTINGS);

/** The passkey's secret as the page sends it, or an error that doesn't repeat it. */
function secretOf(prf: unknown): Uint8Array {
  let bytes: Uint8Array | null = null;
  try {
    bytes = typeof prf === "string" && prf.length === 44 ? fromBase64(prf) : null;
  } catch {
    // Not base64: refused below.
  }
  if (bytes?.length !== 32 || bytes.every((b) => b === 0)) throw new AppError(NOT_ALLOWED, "This passkey can't unlock PassAuth.");
  return bytes;
}

const validCredential = (id: unknown): id is string => typeof id === "string" && /^[A-Za-z0-9_-]{1,1364}$/.test(id);

/** The master password typed for the account that is open now, and that this account stayed open meanwhile. */
async function confirmOwner(password: string) {
  if (!quickUnlockAllowed(await getSettings())) throw refuse();
  if (!(await vault.ensureUnlocked())) throw lockedError();
  const who = vault.owner();
  // Throws "Wrong master password or Secret Key."
  await vault.verifyMasterPassword(password);
  if (!vault.stillOwner(who)) throw lockedError();
  return who;
}

/**
 * Before the first prompt: may quick unlock be set up, and is the master password right? Answers the passkey's user
 * handle: a digest of this browser's random id for the account, so setting it up again replaces the old passkey, and
 * another computer's (a synced one) isn't overwritten.
 */
export async function checkDevice(password: string): Promise<{ userHandle: string }> {
  const { id } = await confirmOwner(password);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`passauth/device-unlock-user/v1/${id}`));
  return { userHandle: toBase64(new Uint8Array(digest)) };
}

/** After both prompts: seal the open account's keys under the secret the passkey gave, and keep the copy. */
export async function setDevice(password: string, credentialId: unknown, prf: unknown): Promise<void> {
  if (!validCredential(credentialId)) throw new AppError(NOT_ALLOWED, "This passkey can't unlock PassAuth.");
  const secret = secretOf(prf);
  try {
    const who = await confirmOwner(password);
    const { sealed, wrappedAccountKey } = await vault.sealForDevice(who, secret);
    const record: DeviceUnlock = { v: 1, credentialId, sealed, wrappedAccountKey };
    // The session and the settings are read in the step that writes: what ended them removes the copy after it, or was before it.
    const stored = await deviceUnlocks.update(who.id, (_, l) => (vault.stillOwner(who) && l.accounts[who.id]?.tokens && quickUnlockAllowed(l.settings) ? record : undefined));
    if (stored !== record) throw quickUnlockAllowed(await getSettings()) ? lockedError() : refuse();
    if (!vault.stillOwner(who)) {
      // Locked, signed out or switched while it was written: take it back.
      await deviceUnlocks.update(who.id, (now) => (now?.sealed === sealed ? null : undefined));
      throw lockedError();
    }
  } finally {
    secret.fill(0);
  }
}

/** Turn quick unlock off for the active account (the passkey stays where the user saved it; it opens nothing). */
export async function removeDevice(): Promise<void> {
  const { id } = await local.account();
  await deviceUnlocks.remove([id]);
}

// One at a time, like the PIN.
let queue: Promise<unknown> = Promise.resolve();
const serial = <T>(fn: () => Promise<T>): Promise<T> => {
  const next = queue.then(fn, fn);
  queue = next.catch(() => {});
  return next;
};

/**
 * Unlock `accountId` with the secret its passkey gave. `unlocked: false`: there is no copy for this passkey any more (or
 * it was just removed because it no longer fits), so the master password is needed. Throws when something else ended it
 * (a lock or sign-out meanwhile, the server can't be reached and there is no offline copy): the copy stays.
 */
export function unlockWithDevice(accountId: unknown, credentialId: unknown, prf: unknown): Promise<DeviceUnlockResult> {
  return serial(async () => {
    // Before anything is read: a lock or sign-out from here on wins.
    const since = vault.owner().generation;
    const secret = secretOf(prf);
    try {
      const l = await local.get();
      if (typeof accountId !== "string" || !accountId || l.activeId !== accountId || !l.tokens || !quickUnlockAllowed(l.settings)) return { unlocked: false };
      const copy = await deviceUnlocks.get(accountId);
      if (!copy || copy.credentialId !== credentialId) return { unlocked: false };
      return { unlocked: await vault.unlockWithDevice(accountId, copy, secret, since) };
    } finally {
      secret.fill(0);
    }
  });
}
