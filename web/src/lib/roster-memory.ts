/**
 * What this device remembers of the account's list of emergency contacts (`emergency-client.ts`): the newest version it
 * opened and that list itself (sealed), per server and account like the rest of the trust memory (`isTrustMemoryKey`).
 * The version never goes down, so a server can't bring back an older list.
 *
 * Earlier apps kept both under the account id alone. Those values belong to the server connected now: a browser keeps
 * its storage per address, and the desktop app removed them on Change server. They are taken over once, and only
 * removed after they are stored under the new name.
 */
import { localGet, localSet } from "./local-store";
import { ROSTER_COPY_PREFIX, ROSTER_PREFIX, trustScope } from "./signing";

const OLD_SEEN = "pa.roster.";
const OLD_COPY = "pa.roster-trusted.";

const versionOf = (text: string | null): number => {
  const n = Number(text ?? "0");
  return Number.isInteger(n) && n > 0 ? n : 0;
};

/** Take over what an earlier app kept for `userId` on the server at `origin`, unless this device knows a newer list. */
function adopt(origin: string, userId: string) {
  const oldSeen = localGet(OLD_SEEN + userId);
  const oldCopy = localGet(OLD_COPY + userId);
  if (oldSeen === null && oldCopy === null) return;
  const scope = trustScope(origin, userId);
  const old = versionOf(oldSeen);
  const known = versionOf(localGet(ROSTER_PREFIX + scope));
  if (old > known || (old === known && localGet(ROSTER_COPY_PREFIX + scope) === null)) {
    localSet(ROSTER_PREFIX + scope, String(old));
    localSet(ROSTER_COPY_PREFIX + scope, oldCopy);
    // The storage is full or blocked: the old ones stay, and still count.
    if (versionOf(localGet(ROSTER_PREFIX + scope)) !== old || localGet(ROSTER_COPY_PREFIX + scope) !== oldCopy) return;
  }
  localSet(OLD_SEEN + userId, null);
  localSet(OLD_COPY + userId, null);
}

/** The same for every account in `keys` (the storage's own), before the desktop app leaves the server at `origin`. */
export function adoptOldRosters(origin: string, keys: readonly string[]) {
  const ids = keys.flatMap((k) => [OLD_SEEN, OLD_COPY].filter((prefix) => k.startsWith(prefix)).map((prefix) => k.slice(prefix.length)));
  for (const id of new Set(ids)) adopt(origin, id);
}

/** The highest list version this device has opened for the account (0: none). */
export function seenRoster(origin: string, userId: string): number {
  adopt(origin, userId);
  return Math.max(versionOf(localGet(ROSTER_PREFIX + trustScope(origin, userId))), versionOf(localGet(OLD_SEEN + userId)));
}

/** The last list this device trusted, sealed; null when it keeps none. */
export function rosterCopy(origin: string, userId: string): string | null {
  adopt(origin, userId);
  return localGet(OLD_COPY + userId) ?? localGet(ROSTER_COPY_PREFIX + trustScope(origin, userId));
}

/** Remember a list this device trusts (`sealed` null: the server has none), never one older than the newest seen. */
export function keepRoster(origin: string, userId: string, version: number, sealed: string | null) {
  if (version < seenRoster(origin, userId)) return;
  const scope = trustScope(origin, userId);
  localSet(ROSTER_PREFIX + scope, String(version));
  localSet(ROSTER_COPY_PREFIX + scope, sealed);
}
