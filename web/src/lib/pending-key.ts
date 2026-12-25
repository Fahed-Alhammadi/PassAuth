/**
 * New Secret Keys on their way (ARCHITECTURE "New Secret Keys"): kept from before the server is asked to use one (a keys
 * change, a new account) until the user says it is saved, so a lost answer never leaves an account whose Secret Key
 * nobody has. They live where the Secret Key itself is remembered (`secretStore`: this browser's storage, the desktop
 * app's keychain) and nowhere else; without storage, in this page's memory.
 */
import { getDesktop, loadSecrets, secretStore } from "./platform";

export interface PendingKey {
  key: string;
  /** `wrapped_account_key` of the bundle made with it: an account whose bundle has this uses the key. */
  wrapped: string;
  /** When it was made (ms). */
  at: number;
}

/** A key the server's bundle doesn't use is dropped only after this long: until then the request may still land. */
export const PENDING_GRACE_MS = 10 * 60_000;
/** More lost answers in a row than this for one account: the oldest goes. */
const MAX_PENDING = 5;

const PREFIX = "pa.sk-new.";
export const pendingKeyKey = (email: string) => `${PREFIX}${email.trim().toLowerCase()}`;
export const isPendingKeyName = (key: string) => key.startsWith(PREFIX);

/** The lists the storage didn't take (blocked or full), by storage key. */
const unstored = new Map<string, PendingKey[]>();

const isPending = (v: unknown): v is PendingKey => {
  const p = v as Partial<PendingKey> | null;
  return !!p && typeof p === "object" && typeof p.key === "string" && !!p.key && typeof p.wrapped === "string" && !!p.wrapped && typeof p.at === "number";
};

/** The account's pending keys, newest first. */
export function pendingKeys(email: string): PendingKey[] {
  const at = pendingKeyKey(email);
  const kept = unstored.get(at);
  if (kept) return kept;
  try {
    const list = JSON.parse(secretStore.get(at) ?? "[]") as unknown;
    return Array.isArray(list) ? list.filter(isPending) : [];
  } catch {
    return [];
  }
}

function write(email: string, list: PendingKey[]): Promise<void> {
  const at = pendingKeyKey(email);
  const text = list.length ? JSON.stringify(list) : null;
  const written = secretStore.set(at, text);
  if (secretStore.get(at) === text) unstored.delete(at);
  else unstored.set(at, list);
  return written;
}

/** Keep a new key before the server is asked to use it; resolves once it is stored. */
export async function addPendingKey(email: string, key: string, wrapped: string): Promise<void> {
  // Desktop: one from an earlier start may only be in the keychain, and writing the list would lose it.
  await loadPendingKeys(email);
  return write(email, [{ key, wrapped, at: Date.now() }, ...pendingKeys(email)].slice(0, MAX_PENDING));
}

/** The server refused the key, or the user saved it. */
export function dropPendingKey(email: string, key: string) {
  const list = pendingKeys(email);
  const left = list.filter((p) => p.key !== key);
  if (left.length !== list.length) void write(email, left);
}

/** The account has no Secret Key any more: nothing of it is pending. */
export function clearPendingKeys(email: string) {
  if (pendingKeys(email).length) void write(email, []);
}

/**
 * The pending key the server's bundle was made with (null: none of them). The others are dropped, but only once they
 * are too old to be on their way still.
 */
export function settlePendingKeys(email: string, wrapped: unknown, now = Date.now()): string | null {
  const list = pendingKeys(email);
  if (!list.length) return null;
  const used = list.find((p) => p.wrapped === wrapped);
  const left = list.filter((p) => p === used || Math.abs(now - p.at) < PENDING_GRACE_MS);
  if (left.length !== list.length) void write(email, left);
  return used?.key ?? null;
}

/** The account's address changed and the stored list was moved with it: the same for one only this page's memory has. */
export function movedPendingKeys(old: string, next: string) {
  const list = unstored.get(pendingKeyKey(old));
  unstored.delete(pendingKeyKey(old));
  if (list) unstored.set(pendingKeyKey(next), list);
  else unstored.delete(pendingKeyKey(next));
}

/** Desktop: read the account's pending keys from the keychain, for an address that wasn't known at start-up. */
export async function loadPendingKeys(email: string): Promise<void> {
  if (!getDesktop() || pendingKeys(email).length) return;
  await loadSecrets([pendingKeyKey(email)]).catch(() => {});
}
