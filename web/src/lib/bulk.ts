/**
 * One change to several items, one after the other through the same signed writes as a single item (a vault with a
 * record of its changes takes one signed change per write). Items that fail are named with the reason and the rest go
 * on; a lock, a lost connection or Stop ends the run with the others untouched.
 */
import { errorMessage, UnreachableError } from "./api";
import { NOT_IN_TRASH } from "./trash";
import { isTrashed, type VaultEntry } from "./types";
import { getState, purgeItem, restoreItem, trashItem, updateItem } from "./vault";

/** The change to one item, given the item as it is now and as it was when the user was asked. */
export type ItemAction = (entry: VaultEntry, shown: VaultEntry) => Promise<void>;

export interface BulkResult {
  /** Ids of the items changed (or that already were as asked). */
  done: string[];
  failed: { id: string; name: string; reason: string }[];
  /** Ids of the items not tried, because the run ended before them. */
  left: string[];
  /** Why it ended early (null: the user stopped it). */
  ended: string | null;
}

export const GONE = "It is no longer in your vault.";
const LOCKED = "PassAuth was locked.";

/** `shown`: the items as they were when the user was asked (default: as they are now). */
export async function runBulk(
  ids: readonly string[],
  act: ItemAction,
  o: { progress?: (tried: number) => void; stopped?: () => boolean; shown?: ReadonlyMap<string, VaultEntry> } = {},
): Promise<BulkResult> {
  const r: BulkResult = { done: [], failed: [], left: [], ended: null };
  for (const [n, id] of ids.entries()) {
    const locked = getState().status !== "unlocked";
    if (locked || o.stopped?.()) return { ...r, left: ids.slice(n), ended: locked ? LOCKED : null };
    // As it is now: a sync, or an earlier change of this run, may have replaced it.
    const entry = getState().items.find((e) => e.id === id);
    try {
      if (!entry) throw new Error(GONE);
      await act(entry, o.shown?.get(id) ?? entry);
      r.done.push(id);
    } catch (e) {
      if (e instanceof UnreachableError) return { ...r, left: ids.slice(n), ended: errorMessage(e) };
      r.failed.push({ id, name: entry?.item.name || "Untitled", reason: errorMessage(e) });
    }
    o.progress?.(n + 1);
  }
  return r;
}

export const toTrash: ItemAction = async (e, shown) => {
  if (!isTrashed(e)) await trashItem(shown);
};
export const outOfTrash: ItemAction = async (e, shown) => {
  if (isTrashed(e)) await restoreItem(shown);
};
/** Only what is still in the trash: an item someone restored meanwhile is never deleted (`purgeItem` asks the server too). */
export const forGood: ItemAction = async (e, shown) => {
  if (!isTrashed(e)) throw new Error(NOT_IN_TRASH);
  await purgeItem(shown);
};
export const toVault =
  (vaultId: string): ItemAction =>
  async (e, shown) => {
    if (e.vaultId !== vaultId) await updateItem(shown, shown.item, vaultId);
  };
/** null: out of its folder. */
export const toFolder =
  (folder: string | null): ItemAction =>
  async (e) => {
    if ((e.item.folder || null) !== folder) await updateItem(e, { ...e.item, folder });
  };
