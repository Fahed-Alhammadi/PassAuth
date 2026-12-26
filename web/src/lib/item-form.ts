/**
 * What an open item form saves, and what it asks (no React: `pages/Vault.tsx` shows it, the tests drive it). The rules:
 * nothing another device, or another save on this one, changed since the form opened is saved over before the user
 * decides, and nothing typed is dropped when the item is trashed or deleted meanwhile: it can be saved as a new item.
 */
import { withAttachmentsOf } from "./attachments";
import { keepingPasswords } from "./offline-changes";
import type { ChangedHow } from "./trash";
import type { Item, VaultEntry } from "./types";
import { createItem, getState, isOwnNew, newItemId, sameContent, updateItem, type OwnTries } from "./vault";

export interface ItemForm {
  /** The item it saves. A new one keeps its id across tries, so a save whose answer got lost can't make a second copy. */
  id: string;
  /** The version the changes were made to; null: a new item. Saving names it, so the server refuses to go over another. */
  base: VaultEntry | null;
  /** The vault the item was in when the form opened (null: a new item). */
  openedIn: string | null;
  /** The version whose changes the user turned into a new item, because the original is gone. */
  copyOf: VaultEntry | null;
  /** What it sent so far: a save whose answer got lost, or isn't there yet, is no other device's change. */
  tries: OwnTries;
}

export const openForm = (entry?: VaultEntry): ItemForm => ({ id: entry?.id ?? newItemId(), base: entry ?? null, openedIn: entry?.vaultId ?? null, copyOf: null, tries: new Set() });

/**
 * Nothing to decide about `now`, the item as it is shown elsewhere: only its encryption or its file list changed (a new
 * vault key, an upload that finished), or this form changed it.
 */
export function sameAsForm(f: ItemForm, now: VaultEntry): boolean {
  if (!f.base) return now.deletedAt === null && isOwnNew(now) && !waits(now);
  if (sameContent(now, f.base)) return true;
  const moved = (now.deletedAt === null) !== (f.base.deletedAt === null);
  return !moved && f.tries.has(now.enc.data) && !waits(now);
}

/** Shown from a waiting change: another save's, on top of what the server holds. */
const waits = (e: VaultEntry): boolean => getState().offlineChanges.some((c) => c.item_id === e.id);

/** What the form asks before it saves (null: nothing). `now`: the item as it is (undefined: there is none). */
export function formQuestion(f: ItemForm, now: VaultEntry | undefined): ChangedHow | null {
  if (!now) return f.base ? "deleted" : null;
  if (sameAsForm(f, now)) return null;
  return now.deletedAt !== null && (f.base === null || f.base.deletedAt === null) ? "trashed" : "changed";
}

/** The form goes on from `now`: nothing to decide, or "Keep my changes" over what the user was shown. */
export const goOnFrom = (f: ItemForm, now: VaultEntry): ItemForm => ({ ...f, base: now });

/** "Save mine as a new item": the original (`now`: as it is, if it is) stays as it is. */
export const asNewItem = (f: ItemForm, now: VaultEntry | undefined): ItemForm => ({ ...f, id: newItemId(), base: null, openedIn: null, copyOf: f.base ?? now ?? null, tries: new Set() });

/** Save what was typed. `ItemChanged`: nothing was written, `formQuestion` says what to ask. */
export async function saveForm(f: ItemForm, item: Item, vaultId: string): Promise<void> {
  if (f.base) {
    // Not moved in the form: it stays in the vault it is in now.
    const target = vaultId === f.openedIn ? f.base.vaultId : vaultId;
    // The editor doesn't change the file list: keep the one the item has (files may come and go meanwhile).
    return updateItem(f.base, withAttachmentsOf(item, f.base.item), target, f.tries);
  }
  // The passwords the original had stay in the history of the item that takes its place.
  const mine = f.copyOf ? keepingPasswords(item, f.copyOf.item, Math.floor(Date.now() / 1000)) : item;
  await createItem(vaultId, withAttachmentsOf(mine, null), f.id);
}
