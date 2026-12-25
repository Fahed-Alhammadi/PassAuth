/**
 * When the user last filled or copied each item, per account, so suggestions,
 * the right-click menu and the fill shortcut can put the last used first.
 * Only item ids, passkey credential ids (public identifiers, `passkeyUseKey`) and
 * times are kept (chrome.storage.local, `lastUsed:<account>`), never names,
 * websites or secrets; at most MAX_ENTRIES per account.
 */

const MAX_ENTRIES = 500;
const key = (accountId: string) => `lastUsed:${accountId}`;

// Writes are serialized so two quick fills don't drop each other's time.
let queue: Promise<unknown> = Promise.resolve();

/** The last-used key of a passkey (one login can hold several passkeys for one site). */
export const passkeyUseKey = (credentialId: string) => `passkey:${credentialId}`;

export function markUsed(accountId: string, itemId: string, at = Date.now()): Promise<void> {
  if (!accountId || !itemId) return Promise.resolve();
  const next = queue.then(async () => {
    const k = key(accountId);
    const stored = ((await chrome.storage.local.get(k))[k] ?? {}) as Record<string, number>;
    stored[itemId] = at;
    const entries = Object.entries(stored);
    const kept = entries.length > MAX_ENTRIES ? Object.fromEntries(entries.sort((a, b) => b[1] - a[1]).slice(0, MAX_ENTRIES)) : stored;
    await chrome.storage.local.set({ [k]: kept });
  });
  queue = next.catch(() => {});
  return next;
}

export async function lastUsedMap(accountId: string): Promise<Record<string, number>> {
  if (!accountId) return {};
  const k = key(accountId);
  return ((await chrome.storage.local.get(k))[k] ?? {}) as Record<string, number>;
}

/** Forget an account's history (sign-out, account removal). In the same queue: a fill still being noted never brings it back. */
export function forgetLastUsed(accountId: string): Promise<void> {
  if (!accountId) return Promise.resolve();
  const next = queue.then(() => chrome.storage.local.remove(key(accountId)));
  queue = next.catch(() => {});
  return next;
}

/** Most recently used first; items never used keep their current order after them. */
export function byLastUsed<T extends { id: string }>(items: T[], used: Record<string, number>): T[] {
  return items
    .map((item, i) => ({ item, i, t: used[item.id] ?? 0 }))
    .sort((a, b) => b.t - a.t || a.i - b.i)
    .map((x) => x.item);
}
