/**
 * Unlock with a PIN (Settings → Account security → "Unlock with a PIN").
 *
 * Setting it needs the vault unlocked and the master password typed in the same step. Up to two copies of the
 * account's keys open with it:
 * - For this browser session (storage.ts `PinCopy`): the core re-wraps the keys under a key it derives from the PIN with
 *   its own Argon2id (the account KDF's cost, a new salt, no Secret Key). It lives only in chrome.storage.session:
 *   memory-only, extension-private, gone when the browser closes. It is used first and works offline. Each try is
 *   counted before the PIN is checked; MAX_PIN_TRIES wrong ones delete it and the record below.
 * - After a browser restart (storage.ts `PinRecord`, on disk), when the server has the feature `pin_unlock` and the
 *   settings allow it (`pinOnDiskAllowed`): the keys sealed under a key from the PIN, a random secret in the record and
 *   a share only the server has. The server gives the share for a right PIN only, counts the tries and deletes its row
 *   after too many, so a copied browser profile can't be used to guess the PIN offline. The server learns neither the
 *   PIN nor the keys. Without the server the master password is needed.
 *
 * Locking keeps both. Signing out (also the timeout's "sign out"), a session the server refused, another server, the
 * account removed, new account keys, the timeout "Never" and turning PIN unlock off delete both; the action "Sign out"
 * and "Forget this browser" delete the record. Switching accounts deletes only the copy of this browser session
 * (vault.ts, storage.ts). A PIN unlock never counts as a master-password entry for passkey user verification.
 */
import { AppError, codeOf, FAILED, LOCKED, lockedError, signedOutError } from "../shared/errors";
import { logged } from "../shared/log";
import type { PinUnlockResult } from "../shared/types";
import { api, knownServerInfo, refreshServerInfo, unreachable } from "./api";
import { getSettings, local, type PinRecord, pinCopies, pinOnDiskAllowed, pinRecords } from "./storage";
import * as vault from "./vault";

export const PIN_MIN_DIGITS = 6;
export const PIN_MAX_DIGITS = 64;
/** Wrong PINs before the copy of this browser session is deleted (the server counts its own five). */
export const MAX_PIN_TRIES = 5;

/** No PIN opens the active account (never set, deleted, or it was for the last browser session). */
export const PIN_UNAVAILABLE = "pin_unavailable";

export const validPin = (pin: unknown): pin is string => typeof pin === "string" && new RegExp(`^\\d{${PIN_MIN_DIGITS},${PIN_MAX_DIGITS}}$`).test(pin);

/** One of the first PINs anyone tries: a block of 1 to 3 digits repeated, or a straight run up or down (0 follows 9). Asked only when a PIN is set. */
export function trivialPin(pin: string): boolean {
  const d = [...pin].map(Number);
  const every = (fits: (digit: number, i: number) => boolean, from: number) => d.slice(from).every((digit, i) => fits(digit, i + from));
  const repeated = [1, 2, 3].some((n) => every((digit, i) => digit === d[i - n], n));
  const run = [1, 9].some((step) => every((digit, i) => digit === ((d[i - 1] as number) + step) % 10, 1));
  return repeated || run;
}

// One PIN change or check at a time in this worker (the counter in session storage also covers a worker restart).
let queue: Promise<unknown> = Promise.resolve();
const serial = <T>(fn: () => Promise<T>): Promise<T> => {
  const next = queue.then(fn, fn);
  queue = next.catch(() => {});
  return next;
};

const NOT_WITH_NEVER = 'PIN unlock isn\'t used while "Lock after" is "Never".';

/** Whether the server of `id` can guard a PIN. Throws when it can't be reached and this browser doesn't know: nothing is changed then. */
async function serverGuards(id: string): Promise<boolean> {
  const server = (await local.account(id)).data?.server ?? "";
  // Asked now, not from the last answer: the server may have been updated since.
  const info = (await refreshServerInfo(server)) ?? (await knownServerInfo(server));
  if (!info) throw unreachable();
  return info.features.has(vault.PIN_FEATURE);
}

/**
 * Turn PIN unlock on for the active account, after checking the master password (typed in the same dialog). `kept`:
 * the PIN also works after a browser restart.
 */
export function setPin(pin: string, password: string): Promise<{ kept: boolean }> {
  return serial(async () => {
    if (!validPin(pin)) throw new AppError("bad_pin", `Use ${PIN_MIN_DIGITS} or more digits, numbers only.`);
    if (trivialPin(pin)) throw new AppError("bad_pin", "This PIN is too easy to guess. Use one without a simple pattern.");
    if ((await getSettings()).vaultTimeout === "never") throw new AppError("bad_pin", NOT_WITH_NEVER);
    if (!(await vault.ensureUnlocked())) throw lockedError();
    const who = vault.owner();
    // Throws "Wrong master password or Secret Key." (and records a master-password entry when it is right).
    await vault.verifyMasterPassword(password);
    const { wrapped, base, owner } = await vault.wrapForPin(pin);
    // The account whose master password was checked, still open since then.
    if (!vault.stillOwner(who) || !vault.stillOwner(owner)) throw lockedError();
    const keep = pinOnDiskAllowed(await getSettings()) && (await serverGuards(who.id));
    let record: PinRecord | null = null;
    if (keep) record = await keepPin(who, pin);
    // The PIN set before goes, so it can't open the vault after a restart.
    else await vault.endPinRecords([who.id]);
    try {
      if (!vault.stillOwner(who)) throw lockedError();
      await pinCopies.update(who.id, (c) => (vault.stillOwner(who) ? { wrapped, base, failures: 0 } : c));
      // Signed out, switched or not allowed any more while it was written: take it back.
      if (!vault.stillOwner(who)) throw lockedError();
      if ((await getSettings()).vaultTimeout === "never") throw new AppError("bad_pin", NOT_WITH_NEVER);
      if (record && (await pinRecords.get(who.id))?.id !== record.id) throw changedMeanwhile();
    } catch (e) {
      await dropBoth(who.id);
      throw e;
    }
    return { kept: !!record };
  });
}

const changedMeanwhile = () => new AppError(FAILED, "PassAuth's settings changed meanwhile, so no PIN was set. Try again.");

/** Hand the server its part of the PIN and keep the record. When something ended it meanwhile, both are taken back and it throws. */
async function keepPin(who: { id: string; generation: number }, pin: string): Promise<PinRecord> {
  const { auth, share, ...own } = await vault.sealForPin(who, pin);
  // Replaces the server's row of this session: the record of the PIN set before opens nothing from here on.
  const answer = await api<{ id?: unknown } | null>("/account/pin-unlock", { method: "PUT", body: { auth, share }, accountId: who.id });
  const id = answer?.id;
  if (typeof id !== "string" || !id) {
    await dropBoth(who.id);
    throw new AppError(FAILED, "Your PassAuth server gave an unexpected answer, so no PIN was set.");
  }
  const record: PinRecord = { v: 1, id, ...own };
  // The session and the settings are read in the step that writes: what ended them removes the record after it, or was before it.
  const stored = await pinRecords
    .update(who.id, (_, l) => (vault.stillOwner(who) && l.accounts[who.id]?.tokens && pinOnDiskAllowed(l.settings) ? record : null))
    .catch(async (e: unknown) => {
      // Not written (the browser's storage is full): the record on disk is the old one, which opens nothing any more.
      logged("Storing the PIN record")(e);
      void vault.deletePinRow(who.id, id);
      await dropBoth(who.id);
      throw new AppError(FAILED, "This browser couldn't store the PIN, so no PIN was set.");
    });
  if (stored === record && vault.stillOwner(who)) return record;
  await dropBoth(who.id);
  if (stored !== record) void vault.deletePinRow(who.id, id);
  throw vault.stillOwner(who) ? changedMeanwhile() : lockedError();
}

/** Neither copy opens `id` any more: here first, then the server's row. */
async function dropBoth(id: string): Promise<void> {
  await pinCopies.remove([id]);
  await vault.endPinRecords([id]);
}

/** Turn PIN unlock off for the active account. */
export function removePin(): Promise<void> {
  return serial(async () => {
    const { id } = await local.account();
    await dropBoth(id);
  });
}

const pinOff = () => new AppError(PIN_UNAVAILABLE, "Unlock with your master password.", true);

/**
 * Unlock the active account with its PIN: with the copy of this browser session when there is one, else (after a browser
 * restart) with the record on disk and the server. A wrong PIN answers how many tries are left; the last one deletes both
 * (`triesLeft: 0`). Throws when there is nothing for a PIN to open (`pin_unavailable`), when the server is needed and
 * can't be reached (the record stays), or the account is signed out.
 */
export function unlockWithPin(pin: string): Promise<PinUnlockResult> {
  return serial(async () => {
    // Before the copy is read: a lock or sign-out from here on wins.
    const since = vault.owner().generation;
    const { id, data } = await local.account();
    if (!id || !data?.tokens) throw signedOutError();
    // Count the try before checking it: a worker stopped in the middle can't hand out free tries.
    const counted = await pinCopies.update(id, (c) => (c ? { ...c, failures: c.failures + 1 } : undefined));
    if (!counted) return unlockWithRecord(id, pin, since);
    const right = validPin(pin) && (await vault.unlockWithPin(counted.wrapped, counted.base, pin, id, since));
    if (right) {
      // Only the same copy is reset: one deleted meanwhile (sign-out, a new master password) stays deleted.
      await pinCopies.update(id, (c) => (c && JSON.stringify(c.wrapped) === JSON.stringify(counted.wrapped) ? { ...c, failures: 0 } : undefined));
      return { unlocked: true };
    }
    if (counted.failures >= MAX_PIN_TRIES) {
      await dropBoth(id);
      return { unlocked: false, triesLeft: 0 };
    }
    return { unlocked: false, triesLeft: MAX_PIN_TRIES - counted.failures };
  });
}

async function unlockWithRecord(id: string, pin: string, since: number): Promise<PinUnlockResult> {
  const record = pinOnDiskAllowed(await getSettings()) ? await pinRecords.get(id) : null;
  if (!record) throw pinOff();
  // Can't be right: the server isn't asked, so no try is lost.
  if (!validPin(pin)) throw new AppError("bad_pin", `Use ${PIN_MIN_DIGITS} or more digits, numbers only.`);
  const r = await vault.unlockWithPinRecord(id, record, pin, since);
  if (r === "off") throw pinOff();
  if (r !== "open") return { unlocked: false, triesLeft: r.triesLeft };
  await copyForSession(id, record, pin).catch((e: unknown) => {
    // Locked again already is no failure: the next unlock asks the server.
    if (codeOf(e) !== LOCKED) logged("Keeping the PIN for this browser session")(e);
  });
  return { unlocked: true };
}

/** After an unlock with the record: a copy for this browser session, so the next unlocks work without the server. Only while the record still exists. */
async function copyForSession(id: string, record: PinRecord, pin: string): Promise<void> {
  const { wrapped, base, owner } = await vault.wrapForPin(pin);
  const same = async () => owner.id === id && vault.stillOwner(owner) && (await pinRecords.get(id))?.id === record.id;
  if (!(await same())) return;
  await pinCopies.update(id, (c) => (vault.stillOwner(owner) ? { wrapped, base, failures: 0 } : c));
  // Locked, or the record ended while it was written: take it back.
  if (!(await same())) await pinCopies.remove([id]);
}
