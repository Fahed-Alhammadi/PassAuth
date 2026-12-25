/** Where a new item goes and what it starts as, from the view it is added in. */
import { KIND_LABEL, type ItemKind, type Role } from "./types";

export interface NewItemPlace {
  /** The open vault, when the user can add to it. A shared vault is only picked this way: the user opened it, and the form names it. */
  vaultId: string | null;
  folder: string | null;
  /** The open type: added without asking which. */
  kind: ItemKind | null;
}

export function newItemPlace(filter: string, vaults: readonly { id: string; role: Role }[]): NewItemPlace {
  const open = filter.startsWith("vault:") ? vaults.find((v) => v.id === filter.slice(6)) : undefined;
  return {
    vaultId: open && open.role !== "read" ? open.id : null,
    folder: filter.startsWith("folder:") ? filter.slice(7) || null : null,
    kind: Object.hasOwn(KIND_LABEL, filter) ? (filter as ItemKind) : null,
  };
}

/** Who else sees a vault; null for one that was never shared. */
export const sharedText = (v: { kind: string; rosterSeq: number }): string | null => (v.kind === "sealed" ? "shared with others" : v.rosterSeq > 0 ? "shared by you" : null);

/** "Saves to Family, shared with others." for the item form (`from`: the vault an existing item is in). */
export function vaultNote(v: { id: string; name: string; kind: string; rosterSeq: number }, from?: string): string {
  const verb = from === undefined ? "Saves to" : from === v.id ? "Saved in" : "Moves to";
  return `${verb} ${[v.name, sharedText(v)].filter(Boolean).join(", ")}.`;
}
