/**
 * Generated passwords the user copied or filled lately, so one that was pasted into a form and never saved isn't lost
 * (the popup's Generator page lists them under "Recent"). Per account, at most MAX_RECENT, only in
 * chrome.storage.session (memory-only, extension-private); a lock, sign-out or account switch removes them (main.ts,
 * the vault's keys-dropped handler). Values that were only shown are never kept.
 */
import type { RecentPassword } from "../shared/types";
import { scratch } from "./storage";
import * as vault from "./vault";

export const MAX_RECENT = 10;
const PREFIX = "generated:";
const key = (accountId: string) => `${PREFIX}${accountId}`;

// One queue for writes and removals: a password noted while PassAuth locks can't come back after the removal.
let queue: Promise<unknown> = Promise.resolve();
const serial = <T>(fn: () => Promise<T>): Promise<T> => {
  const next = queue.then(fn, fn);
  queue = next.catch(() => {});
  return next;
};

/** The web origin of `url`, or undefined for anything that isn't a website. */
function originOf(url: string | undefined): string | undefined {
  try {
    const u = new URL(url ?? "");
    return /^https?:$/.test(u.protocol) ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

/** Note a generated password that was copied or filled on the page at `url` (callers leave a private window's out). Nothing is kept while PassAuth is locked. */
export async function noteGenerated(value: string, url?: string): Promise<void> {
  if (!value || !(await vault.ensureUnlocked())) return;
  const owner = vault.owner();
  await serial(async () => {
    const k = key(owner.id);
    const stored = (await scratch.get<RecentPassword[]>(k)) ?? [];
    if (!vault.stillOwner(owner)) return;
    const origin = originOf(url);
    await scratch.set(k, [{ value, at: Date.now(), ...(origin ? { url: origin } : {}) }, ...stored.filter((r) => r.value !== value)].slice(0, MAX_RECENT));
  });
}

/** The active account's list, newest first. */
export async function recentPasswords(): Promise<RecentPassword[]> {
  return (await scratch.get<RecentPassword[]>(key(vault.owner().id))) ?? [];
}

/** The keys of `accountId` (default: of every account) were dropped: their lists go too. */
export function forgetGenerated(accountId?: string): Promise<void> {
  return serial(async () => {
    const keys = accountId ? [key(accountId)] : Object.keys(await chrome.storage.session.get(null)).filter((k) => k.startsWith(PREFIX));
    if (keys.length) await scratch.remove(keys);
  });
}
