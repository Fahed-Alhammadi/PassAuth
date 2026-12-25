/**
 * What the web vault, the desktop app and the extension say and decide the same way about a vault's record of changes
 * (docs/ARCHITECTURE.md, "Vault manifests") and about items a server sent in an older version: texts, limits, the form
 * of a manifest link and the rule for deleting old trash. No storage, network or React here; each client keeps its own
 * memory and its own rules for when writes wait (`manifest.ts`, the extension's background/manifests.ts).
 */
import type { SyncItemRow } from "./types";

// ------------------------------------------------------------------- texts

/** Shown on a vault whose items don't match its manifest, or whose manifest went back. */
export const VAULT_WARNING = "Your server's copy of this vault doesn't match its record of changes. Items may be missing, restored or out of date.";
/** Under the warning, for members who can't write, when the server's copy can't be accepted on this device alone. */
export const VAULT_WARNING_READER = "Someone who can edit this vault can review it.";
/**
 * The notice of a vault that holds an item its key can't open (the vault's record itself may check out: such a row is
 * counted in it). It never says to delete the item: a server can make an item fail to open on one device, and deleting
 * it removes it for everyone.
 */
export const VAULT_UNOPENABLE = "An item in this vault can't be opened.";
/** How a row that doesn't decrypt is listed. */
export const UNOPENABLE_ITEM = "Item that can't be opened";
/**
 * How a row is listed that decrypts but holds an item this app can't read (a type or format a later release added).
 * Its one action, "Delete for good", is for the vault's owners and admins only: anyone who can write can add such
 * rows, and they stop a key replacement.
 */
export const NEWER_ITEM = "Item from a newer version of PassAuth";
export const NEWER_ITEM_NOTE = "Update PassAuth to see this item.";
/** This device's record of the vaults' manifests can't be read (after `UNREADABLE_READS` tries and a whole sync). */
export const MEMORY_UNREADABLE = "PassAuth can't read this device's record of your vaults.";
export const MEMORY_RESET = "Reset on this device";
export const MEMORY_RESET_BODY = "PassAuth will trust what your server shows now and start a new record on this device.";
/** The action on a vault's warning when the served copy checks out on its own, and its confirmation. */
export const USE_SERVER_COPY = "Use the server's copy";
export const USE_SERVER_COPY_TITLE = "Use the server's copy?";
export const USE_SERVER_COPY_BODY =
  "PassAuth will accept this vault as the server has it now, including anything that is missing, restored or out of date. Do this only if you know why it changed, for example after the server was restored from a backup.";
/**
 * The confirmation when accepting would forget the vault's memory: the server shows no record for a vault that had
 * one, so from then on nothing is checked for it until a new record is started.
 */
export const USE_SERVER_COPY_NO_RECORD_BODY =
  "Your server no longer shows a record of changes for this vault. If you continue, PassAuth stops checking this vault for missing, restored or out-of-date items until a new record is started.";
/** The quiet note on a vault after such an acceptance, until it has a record again. */
export const VAULT_NOT_CHECKED = "This vault isn't being checked for missing or restored items.";
/** A write refused here because the vault's warning is unresolved. */
export const MANIFEST_HELD = "This vault can't be changed until its warning is resolved.";
/** A write into a vault whose check couldn't be finished (its record couldn't be fetched, or this device's memory can't be read). */
export const MANIFEST_UNCHECKED = "PassAuth couldn't check this vault with your server yet. Try again in a moment.";
/** A write that met other writes three times in a row. */
export const MANIFEST_BUSY = "This vault changed on another device. Try again.";
/** Shown on an item the server sent older than this device saw. */
export const ROLLBACK_ITEM = "Your server sent an older version of this item.";
/** Sync notice when every rolled-back item had a newer copy here, which is shown instead. */
export const ROLLBACK_KEPT = "Your server sent older versions of some items. PassAuth kept the newer copies it had.";
/** Sync notice when some rolled-back item is shown as the server sent it. */
export const ROLLBACK_SHOWN = "Your server sent older versions of some items.";

// ------------------------------------------------------------------ limits

/** Sends of one user action at most, when the vault keeps changing under it (409 `manifest_conflict`). */
export const MANIFEST_TRIES = 3;

/**
 * How many requests one check may spend on a vault's manifest log: 25 pages of up to 2000 entries each (a log with
 * more pages doesn't connect).
 */
export const LOG_REQUESTS = 25;

/** An app never deletes an item it has seen in the trash for fewer days than this, whatever the server says. */
export const TRASH_FLOOR_DAYS = 7;

const DAY = 86400;
/** The server's clock and this device's may differ by this much (seconds) for old trash to be deleted here. */
export const CLOCK_SLACK = DAY;

// ------------------------------------------------------------------- links

/** A manifest link as it travels: base64url of 32 bytes. */
export const isLink = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);

/** The link no manifest has (32 zero bytes): what a vault's first manifest names as the one it replaces. */
export const ZERO_LINK = "A".repeat(43);

// --------------------------------------------------------------- old trash

const whole = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;

/**
 * The trashed items of a vault (`rows`) that this device deletes for good. All of these hold (review 9: the server's
 * word alone never empties a trash):
 * - the server's rule, with its clock and retention: in the trash for longer than `trashDays` (at least 1; none when
 *   the server keeps the trash forever or didn't say);
 * - this device itself has seen the item in the trash for at least that long and never less than `TRASH_FLOOR_DAYS`
 *   days, by its own clock (`seen`: when it first saw each row trashed; `now`), whatever retention the server names;
 * - the two clocks agree within a day.
 * So a server that lies about its clock, its setting or a row's `deleted_at` can at worst delay it.
 */
export function dueTrash(
  rows: readonly SyncItemRow[],
  serverTime: number | null | undefined,
  trashDays: number | null | undefined,
  seen: (id: string) => number | undefined,
  now: number,
): SyncItemRow[] {
  if (!whole(serverTime) || !whole(trashDays) || !whole(now)) return [];
  const keep = trashDays * DAY;
  if (!Number.isSafeInteger(keep) || Math.abs(serverTime - now) > CLOCK_SLACK) return [];
  const watched = Math.max(trashDays, TRASH_FLOOR_DAYS) * DAY;
  return rows.filter((r) => {
    const first = seen(r.id);
    // Subtractions only: nothing here can leave the whole numbers.
    return whole(r.deleted_at) && serverTime - r.deleted_at > keep && whole(first) && now - first >= watched;
  });
}
