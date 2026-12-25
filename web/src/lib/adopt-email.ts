/**
 * The account's email address changed (ARCHITECTURE "Changing the email address"): what this device keeps under the old
 * one moves to the new one. The Secret Key, the "remember this device" token and a pending Secret Key are stored by
 * address, and losing the only stored copy of a Secret Key can lock someone out, so the order matters: write the copies,
 * check that they are really stored, switch the stored address, and only then delete the old entries. Stopping anywhere
 * in between leaves both sets, and running it again changes nothing.
 *
 * What is already stored under the new address is replaced: this account has been using the entries under the old one,
 * and this app keeps one account per server, so nobody else uses the new name. Without an old entry the target stays.
 */
import { movedPendingKeys, pendingKeyKey } from "./pending-key";
import { loadSecrets, secretStore, secretStored } from "./platform";

/** Keys of the secrets kept per account (see `secretStore`); the desktop app preloads them from its keychain. */
export const EMAIL_KEY = "pa.email";
export const secretKeyKey = (email: string) => `pa.sk.${email.trim().toLowerCase()}`;
export const rememberKey = (email: string) => `pa.remember.${email.trim().toLowerCase()}`;

/** Everything stored under an account's address. */
export const secretNames = (email: string) => [secretKeyKey(email), pendingKeyKey(email), rememberKey(email)];

export const sameEmail = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/** Copies made again when an entry changed while they were being written. */
const ROUNDS = 5;

/**
 * Move this device's entries from `old` to `next`. `current`: whether they are still the ones to move (the same account
 * is signed in). `switched` runs at the moment the stored address changes. False: nothing was switched (the copies
 * couldn't be stored, or the account changed); the old entries are untouched.
 */
export async function adoptEmail(old: string, next: string, current: () => boolean, switched: () => void): Promise<boolean> {
  const from = secretNames(old);
  const to = secretNames(next);
  // Desktop: entries under the new address may exist in the keychain only.
  await loadSecrets(to);
  for (let round = 0; round < ROUNDS; round++) {
    const kept = from.map((k) => secretStore.get(k));
    await Promise.all(kept.map((value, i) => (value === null ? null : secretStore.set(to[i], value))));
    const stored = await Promise.all(kept.map((value, i) => value === null || secretStored(to[i], value)));
    if (!current() || !stored.every(Boolean)) return false;
    if (from.some((k, i) => secretStore.get(k) !== kept[i])) continue;
    const written = secretStore.set(EMAIL_KEY, next);
    movedPendingKeys(old, next);
    switched();
    await written;
    // The next start looks under the stored address: the old entries go only once that is the new one.
    if (await secretStored(EMAIL_KEY, next)) await Promise.all(from.map((k) => secretStore.set(k, null)));
    return true;
  }
  return false;
}
