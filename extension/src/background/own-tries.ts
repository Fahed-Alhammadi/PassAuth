/**
 * Saves of this browser that may have reached the server although nobody here knows: the answer got lost, the server
 * failed after storing it, or the worker stopped while it waited. The user was told the save failed and presses Save
 * again; found on the server then, such a try is this browser's own and not another device's change, so it is saved
 * over without a question. Everything else asks (ARCHITECTURE "Lost answers").
 *
 * Kept per item from before the request until a save of the item works, in memory and in the session of the browser
 * (`tries:<account>`, next to the account's keys: a stopped worker forgets nothing, a lock or sign-out removes it).
 * Pure except for `triesStore`.
 */
import { stripAttachments } from "@web/lib/attachments";
import { byName } from "@web/lib/offline-changes";
import type { Item } from "@web/lib/types";
import { contentStamp, stableJson } from "./item-stamp";
import { scratch, triesKey } from "./storage";

export interface OwnTry {
  /** The hash of the data sent (the core's `manifestDataHash`). */
  hash: string;
  /** The item the save was made from (null: a new item), and the item it saved. */
  from: Item | null;
  to: Item;
}

/** By item id. */
export type Tries = Record<string, OwnTry[]>;

const MAX_PER_ITEM = 16;
const MAX_ITEMS = 40;
/** More than this isn't written to the session (10 MB for the whole browser): kept in memory only. */
const MAX_STORED_CHARS = 2 * 1024 * 1024;

export function withTry(tries: Tries, itemId: string, t: OwnTry): Tries {
  const { [itemId]: mine = [], ...others } = tries;
  return Object.fromEntries([...Object.entries(others), [itemId, [...mine, t].slice(-MAX_PER_ITEM)] as const].slice(-MAX_ITEMS));
}

/** What the user chose in an item; not what a save sets or joins itself (times, counters, history, files). */
function chosen(i: Item): unknown {
  const { format: _f, rev: _r, created_at: _c, updated_at: _u, password_history: _h, ...rest } = stripAttachments(i) as Item & { rev?: unknown };
  return rest;
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const equal = (a: unknown, b: unknown) => stableJson(a ?? null) === stableJson(b ?? null);

/** Something `tried` changed in `start` is in `next` as it was in `start`; so is an entry it added to a list and `next` lacks. */
function undoes(start: unknown, tried: unknown, next: unknown): boolean {
  if (equal(tried, start) || equal(next, tried)) return false;
  if (Array.isArray(start) || Array.isArray(tried) || Array.isArray(next)) {
    const list = (v: unknown) => (v === undefined || v === null ? {} : Array.isArray(v) ? byName(v) : null);
    const [a, b, c] = [list(start), list(tried), list(next)];
    return a && b && c ? undoes(a, b, c) : equal(next, start);
  }
  if (!isObject(start) || !isObject(tried) || !isObject(next)) return equal(next, start);
  return [...new Set([...Object.keys(start), ...Object.keys(tried)])].some((k) => undoes(start[k], tried[k], next[k]));
}

/** `tried` added a passkey to `start` that `next` doesn't have. */
function dropsPasskey(start: Item, tried: Item, next: Item): boolean {
  const ids = (i: Item) => new Set((i.login?.passkeys ?? []).map((p) => p.credential_id));
  const [before, after] = [ids(start), ids(next)];
  return [...ids(tried)].some((id) => !before.has(id) && !after.has(id));
}

/**
 * The hashes of `tries` a later change of the same item may go over without a question. It started from the content
 * `startStamp` (item-stamp.ts) and saves `next` (null: moves the item to the trash). A new item's tries always; an
 * edit's only when
 * - it was made from that same content, or from such a try: else it holds a change that the later one never saw;
 * - `next` takes nothing of it back unknowingly: a star set on the item as it was before must not bring back its old
 *   password, and a second passkey must not push out the first.
 */
export async function covered(tries: readonly OwnTry[], startStamp: string, next: Item | null): Promise<Set<string>> {
  const known = new Set([startStamp]);
  const out = new Set<string>();
  let start: Item | null = null;
  for (const t of tries) {
    if (t.from) {
      if (!known.has(await contentStamp(t.from))) continue;
      // The first one that fits was made from the start itself.
      start ??= t.from;
      known.add(await contentStamp(t.to));
      if (next && (undoes(chosen(start), chosen(t.to), chosen(next)) || dropsPasskey(start, t.to, next))) continue;
    }
    out.add(t.hash);
  }
  return out;
}

/** The tries of a new item. */
export const newItemTries = (tries: readonly OwnTry[]): Set<string> => new Set(tries.filter((t) => !t.from).map((t) => t.hash));

export const triesStore = {
  async get(accountId: string): Promise<Tries> {
    const v = await scratch.get<unknown>(triesKey(accountId));
    return isObject(v) ? (v as Tries) : {};
  },
  async set(accountId: string, tries: Tries): Promise<void> {
    if (!Object.keys(tries).length || JSON.stringify(tries).length > MAX_STORED_CHARS) await scratch.remove(triesKey(accountId));
    else await scratch.set(triesKey(accountId), tries);
  },
};
