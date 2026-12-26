/**
 * What an editor saw of an item (the popup's editor, popup/editor.tsx): a digest of the content its save would overwrite.
 * It goes to the editor with the item and comes back with the save; when the item has other content by then (another
 * device changed it, and live sync brought that in), the save is refused instead of silently replacing it.
 */
import { stripAttachments } from "@web/lib/attachments";
import type { Item } from "@web/lib/types";

/** JSON with the keys in order: the same content gives the same text. */
export function stableJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableJson((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

async function digest(v: unknown): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(stableJson(v))));
  return Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The stamps made so far, by item. */
const stamps = new WeakMap<Item, string>();
/** The `contentStamp` of `item`, when it was made before (a form that is open has asked for it). */
export const knownStamp = (item: Item): string | undefined => stamps.get(item);

/** The digest of `item`, without what a save doesn't take from the editor: the format, the edit counter, the time of the change and the file list. */
export async function contentStamp(item: Item): Promise<string> {
  const { format: _f, rev: _r, updated_at: _u, ...rest } = stripAttachments(item) as Item & { rev?: unknown };
  const stamp = await digest(rest);
  stamps.set(item, stamp);
  return stamp;
}

/** The digest of what "Save in" is about to replace in a login (save-prompt.ts). */
export const loginStamp = (login: Pick<NonNullable<Item["login"]>, "username" | "password">): Promise<string> => digest([login.username, login.password]);

/** The digest of everything a page showed of `item`, its files too: what "Move to trash" is about. */
export function shownStamp(item: Item): Promise<string> {
  const { format: _f, rev: _r, updated_at: _u, ...rest } = item as Item & { rev?: unknown };
  return digest(rest);
}
