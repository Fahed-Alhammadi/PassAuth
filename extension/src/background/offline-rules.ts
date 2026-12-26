/**
 * Offline changes (waiting to sync), the pure part: ARCHITECTURE "Offline changes". The list's shape, how a new
 * change is merged into the one an item already has, how the list is shown over the offline copy, what the sender
 * does with each change (send, done, hold, conflict), what an error means, and the user's choices in a conflict.
 * Nothing here touches storage, the network or keys: background/vault.ts does (section "offline changes").
 */
import { stripAttachments, withAttachmentsOf } from "@web/lib/attachments";
import type { Item } from "@web/lib/types";
import { DISCARD_TEXT, lostText } from "../shared/offline-text";

export { DISCARD_TEXT, lostText };

/** The list's own format version (`{"version": 1, "changes": [...]}`). */
export const OFFLINE_LIST_VERSION = 1;
/** At most this many changes wait; the next one is refused with `TOO_MANY_TEXT`. */
export const MAX_OFFLINE_CHANGES = 500;
/** How often one change is synced and decided again after `revision_conflict`, or sent again after a manifest/key refusal. */
export const SEND_TRIES = 3;

export const TOO_MANY_TEXT = "Too many changes are waiting. Connect to the internet before making more.";
export const TRASHED_OFFLINE_TEXT = "This item is waiting to move to the trash. To change it, take it back under “Waiting to sync” first.";
export const WAITING_MARK = "Waiting to sync";
export const CONFLICT_MARK = "Changed on another device";
export const CHANGED_REASON = "This item was changed on another device.";
export const DELETED_REASON = "This item was moved to the trash or deleted.";
export const VAULT_GONE_REASON = "The vault is gone, or it was no longer shared with you.";
export const READ_ONLY_REASON = "You can no longer change items in this vault.";
export const SHARING_HELD_REASON = "This vault didn't pass PassAuth's sharing checks, or it waits for you to accept it.";
export const BUSY_REASON = "The vault kept changing while PassAuth sent this. It's sent again at the next sync.";
/** Your server refuses this new item's id, and doesn't show the item that has it. */
export const ID_TAKEN_REASON = "Your server already has an item with this id.";
export const OFFLINE_COPY_SUFFIX = " (offline copy)";
/** The list doesn't decrypt for this account: it is dropped, with this notice. */
export const DROPPED_TEXT = "Changes waiting on this device couldn't be read and were removed.";
/** The list can't be read for another reason: it is kept, and nothing is written over it. */
export const OFFLINE_UNREADABLE_TEXT = "Changes waiting on this device can't be read.";

export type ChangeKind = "create" | "edit" | "trash";
export type ChangeState = "waiting" | "held" | "conflict";

/** How many attempts before the last one a change remembers (`earlier`). */
const MAX_EARLIER = 100;

/** The exact body of the last attempt that may have reached the server. */
export interface SentBody {
  key: string;
  data: string;
  key_epoch: number | null;
}

export interface OfflineChange {
  id: string;
  kind: ChangeKind;
  vault_id: string;
  item_id: string;
  /** The server revision the change started from; null for a create (and a create turned into a trash). */
  base_revision: number | null;
  /** The decrypted item as the editor saved it (create/edit). A trash: what was saved here before it and isn't sent yet (it goes first), else null. */
  item: Item | null;
  sent: SentBody | null;
  /** The hashes (the core's `manifestDataHash` of `data`) of attempts before `sent`: each of them may have arrived, also late. */
  earlier?: string[];
  /** A trash whose request went out over `base_revision`, so it may have arrived. */
  trash_sent?: boolean;
  /**
   * What the item held at `base_revision` (a hash, without the edit counter and the format), and the epoch of the vault's
   * key then. A new key gives every item another revision: one that still holds the same is nobody's change.
   */
  base_mark?: string;
  base_epoch?: number;
  /** ms */
  created_at: number;
  state: ChangeState;
  /** Shown for held/conflict, else null. */
  reason: string | null;
}

/**
 * A save or trash that is on its way to the server, noted beside the list until its end is known here: a lock or a closed
 * browser takes away the page that would say that it failed. After the next unlock it waits like any other change
 * (`adoptOpen`).
 */
export interface OpenSave extends Omit<OfflineChange, "state" | "reason"> {
  /** The unlock it was made in; "": that one was locked meanwhile. */
  unlock: string;
  /** The item as it was shown when the change was made (null: a new item). */
  shown: Item | null;
}

export interface OfflineList {
  version: number;
  changes: OfflineChange[];
  open?: OpenSave[];
}

const KINDS: readonly string[] = ["create", "edit", "trash"];
const STATES: readonly string[] = ["waiting", "held", "conflict"];
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const isHash = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length < 100;
const isRevision = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

function readSent(v: unknown): SentBody | null | undefined {
  if (v === null || v === undefined) return null;
  if (!isObj(v) || typeof v.key !== "string" || typeof v.data !== "string") return undefined;
  const epoch = v.key_epoch;
  if (epoch !== null && epoch !== undefined && !isRevision(epoch)) return undefined;
  return { key: v.key, data: v.data, key_epoch: epoch ?? null };
}

/** One change as stored, or null when it isn't one (dropped: a list from a newer version keeps what this one reads). */
export function readChange(v: unknown): OfflineChange | null {
  if (!isObj(v)) return null;
  const { id, kind, vault_id, item_id, base_revision, item, created_at, state, reason } = v;
  if (typeof id !== "string" || typeof kind !== "string" || !KINDS.includes(kind) || typeof vault_id !== "string" || typeof item_id !== "string") return null;
  if (!vault_id || !item_id) return null;
  if (base_revision !== null && !isRevision(base_revision)) return null;
  if (!isObj(item) && !(kind === "trash" && item === null)) return null;
  const sent = readSent(v.sent);
  if (sent === undefined) return null;
  if (typeof created_at !== "number" || !Number.isFinite(created_at)) return null;
  if (typeof state !== "string" || !STATES.includes(state)) return null;
  if (reason !== null && typeof reason !== "string") return null;
  const earlier = Array.isArray(v.earlier) ? v.earlier.filter(isHash) : [];
  return {
    id,
    kind: kind as ChangeKind,
    vault_id,
    item_id,
    base_revision,
    item: (item as Item | null) ?? null,
    sent,
    ...(earlier.length ? { earlier } : {}),
    ...(kind === "trash" && v.trash_sent === true ? { trash_sent: true } : {}),
    ...(isHash(v.base_mark) && isRevision(v.base_epoch) ? { base_mark: v.base_mark, base_epoch: v.base_epoch } : {}),
    created_at,
    state: state as ChangeState,
    reason,
  };
}

function readOpen(v: unknown): OpenSave | null {
  if (!isObj(v) || typeof v.unlock !== "string") return null;
  const change = readChange({ ...v, state: "waiting", reason: null });
  if (!change) return null;
  const { state: _s, reason: _r, ...rest } = change;
  return { ...rest, unlock: v.unlock, shown: isObj(v.shown) ? (v.shown as unknown as Item) : null };
}

/**
 * The opened list (JSON); null when it isn't a list this version reads (not JSON, no `changes`, another version): the
 * caller keeps it and writes nothing over it. Single changes it can't read, and changes for the same item after the
 * first, are dropped (one change per item).
 */
export function parseList(json: string): OfflineList | null {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObj(raw) || raw.version !== OFFLINE_LIST_VERSION || !Array.isArray(raw.changes)) return null;
  const seen = new Set<string>();
  const changes: OfflineChange[] = [];
  for (const c of raw.changes) {
    const change = readChange(c);
    if (!change || seen.has(change.item_id)) continue;
    seen.add(change.item_id);
    changes.push(change);
  }
  const open = Array.isArray(raw.open) ? raw.open.map(readOpen).filter((s) => s !== null) : [];
  return { version: OFFLINE_LIST_VERSION, changes: changes.slice(0, MAX_OFFLINE_CHANGES), ...(open.length ? { open } : {}) };
}

export const serializeList = (list: OfflineList): string => JSON.stringify({ version: OFFLINE_LIST_VERSION, changes: list.changes, ...(list.open?.length ? { open: list.open } : {}) });

/** A change the user just made, before it is merged. */
export interface NewChange {
  kind: ChangeKind;
  vault_id: string;
  item_id: string;
  base_revision: number | null;
  item: Item | null;
  /** Hashes of this browser's own tries that this change may go over without a question (own-tries.ts). */
  earlier?: string[];
  trash_sent?: boolean;
  base_mark?: string;
  base_epoch?: number;
}

/** What a change starts from. */
export type ChangeBase = Pick<OfflineChange, "base_revision" | "base_mark" | "base_epoch">;

/** `c` starting from `base`. */
export function startingFrom<T extends ChangeBase>(c: T, base: ChangeBase): T {
  const { base_mark: _m, base_epoch: _e, ...rest } = c;
  return { ...rest, ...base } as T;
}

export class OfflineRuleError extends Error {
  constructor(
    readonly code: "too_many" | "trashed",
    message: string,
  ) {
    super(message);
    this.name = "OfflineRuleError";
  }
}

/** `earlier` with `more` added, each once, the newest `MAX_EARLIER`. */
const joinHashes = (earlier: readonly string[] | undefined, more: readonly string[] | undefined): { earlier?: string[] } => {
  const all = [...new Set([...(earlier ?? []), ...(more ?? [])])].slice(-MAX_EARLIER);
  return all.length ? { earlier: all } : {};
};

/**
 * The list with `incoming` merged in (one change per item): create + edit = create with the new item; edit + edit =
 * edit (first `base_revision`, newest item); edit or create + trash = a trash (first `base_revision`; a create's:
 * null) that keeps the item saved before it, which is sent first: a trashed item can be restored, with what was typed.
 * A change waiting to move to the trash can't be edited. A merged change is decided again (state "waiting"), and the
 * attempts known to either stay known (a trash's own ones only without something saved before it). A new change past `MAX_OFFLINE_CHANGES` is refused. `sent`: the body of an
 * attempt that failed without an answer (a new change only).
 */
export function mergeChange(changes: readonly OfflineChange[], incoming: NewChange, now: number, newId: () => string, sent: SentBody | null = null): OfflineChange[] {
  const at = changes.findIndex((c) => c.item_id === incoming.item_id);
  const { earlier, trash_sent, ...plain } = incoming;
  if (at < 0) {
    if (incoming.kind === "trash" && incoming.item !== null) throw new Error("A trash carries no item.");
    if (changes.length >= MAX_OFFLINE_CHANGES) throw new OfflineRuleError("too_many", TOO_MANY_TEXT);
    return [...changes, { id: newId(), ...plain, sent, ...joinHashes(earlier, undefined), ...(trash_sent ? { trash_sent } : {}), created_at: now, state: "waiting", reason: null }];
  }
  const old = changes[at] as OfflineChange;
  const fresh = { ...joinHashes(old.earlier, earlier), state: "waiting" as const, reason: null };
  let next: OfflineChange;
  if (old.kind === "trash") {
    if (incoming.kind !== "trash") throw new OfflineRuleError("trashed", TRASHED_OFFLINE_TEXT);
    next = old;
  } else if (incoming.kind === "trash") {
    // What was saved before it goes over the attempts it knew, not over those only the trash may take along.
    next = { ...old, state: "waiting", reason: null, kind: "trash", base_revision: old.kind === "create" ? null : old.base_revision, ...(trash_sent ? { trash_sent } : {}) };
  } else {
    // create + edit stays a create; edit + edit keeps the first base revision.
    next = { ...old, ...fresh, item: incoming.item };
  }
  const out = [...changes];
  out[at] = next;
  return out;
}

/**
 * The list with the saves in `open` that a lock or a closed browser cut off, and those that found no room (`left`).
 * One made in the unlock that still lasts (`unlock`) goes: only the worker stopped, and the popup still has its form.
 * Nobody can be asked here: a save over another waiting change that it never saw becomes an item of its own, named with
 * "(offline copy)", and a trash of an item that something else changed is dropped. `same`: the same content, files and
 * times aside; `hash`: of a try's data.
 */
export function adoptOpen(
  changes: readonly OfflineChange[],
  open: readonly OpenSave[],
  unlock: string | null,
  newId: () => string,
  same: (a: Item, b: Item) => boolean,
  hash: (data: string) => string,
): { changes: OfflineChange[]; left: OpenSave[] } {
  let out = [...changes];
  const left: OpenSave[] = [];
  for (const s of open) {
    if (s.unlock && s.unlock === unlock) continue;
    const { id: _id, unlock: _u, shown, sent, created_at, ...change } = s;
    const old = changeFor(out, s.item_id);
    const over = !!old?.item && old.kind !== "trash" && !!shown && same(shown, old.item);
    try {
      if (!old) out = mergeChange(out, change, created_at, newId, sent);
      else if (over) out = mergeChange(out, { ...change, earlier: [...(change.earlier ?? []), ...(sent ? [hash(sent.data)] : [])] }, created_at, newId);
      else if (s.item && !(old.item && same(s.item, old.item))) {
        const item = { ...stripAttachments(s.item), name: `${s.item.name || "Untitled"}${OFFLINE_COPY_SUFFIX}` };
        out = mergeChange(out, { kind: "create", vault_id: s.vault_id, item_id: newId(), base_revision: null, item }, created_at, newId);
      }
    } catch (e) {
      if (!(e instanceof OfflineRuleError)) throw e;
      left.push({ ...s, unlock: "" });
    }
  }
  return { changes: out, left };
}

/** `c` about to be sent as `body`; the attempt before it (`hash` of its data) stays known. */
export const sending = (c: OfflineChange, body: SentBody, hash: (data: string) => string): OfflineChange => ({
  ...c,
  ...joinHashes(c.earlier, c.sent && c.sent.data !== body.data ? [hash(c.sent.data)] : undefined),
  sent: body,
});

/** Whether the server's data with this `hash` is what any attempt of `c` sent. */
export const wasSent = (c: OfflineChange, hash: string | null, hashOf: (data: string) => string): boolean => !!hash && ((!!c.sent && hashOf(c.sent.data) === hash) || !!c.earlier?.includes(hash));

/**
 * The list after "take back" of a waiting trash, or after "Discard this change" of anything else (removed). A trash
 * taken back: what was saved before it waits again. `shown`: the item as the copy has it; when the trash request may
 * have arrived, it waits as an edit, so an item that is in the trash after all is asked about and not lost from sight.
 * That edit only says "as it was": it goes over no earlier attempt, which may hold more than the copy shows.
 */
export function takeBack(changes: readonly OfflineChange[], itemId: string, shown: Item | null): OfflineChange[] {
  return changes.flatMap((c) => {
    if (c.item_id !== itemId) return [c];
    const item = c.kind === "trash" ? (c.item ?? (c.trash_sent ? shown : null)) : null;
    if (!item) return [];
    const { trash_sent: _t, earlier, ...rest } = c;
    const own = c.item ? { ...rest, ...joinHashes(earlier, undefined) } : { ...rest, sent: null };
    return [{ ...own, kind: c.base_revision === null ? ("create" as const) : ("edit" as const), item, state: "waiting" as const, reason: null }];
  });
}

/** The change for `itemId`, if there is one. */
export const changeFor = (changes: readonly OfflineChange[], itemId: string) => changes.find((c) => c.item_id === itemId);

// ------------------------------------------------------------ showing it

export interface Marker {
  changeId: string;
  kind: ChangeKind;
  state: ChangeState;
  /** "Waiting to sync", "Not sent: <reason>", "Changed on another device". */
  text: string;
}

export function markerText(c: Pick<OfflineChange, "state" | "reason">): string {
  if (c.state === "conflict") return CONFLICT_MARK;
  if (c.state === "held") return `Not sent: ${c.reason ?? "PassAuth couldn't send this change."}`;
  return WAITING_MARK;
}

export const markerOf = (c: OfflineChange): Marker => ({ changeId: c.id, kind: c.kind, state: c.state, text: markerText(c) });

/**
 * The offline copy with the list on top: created items appear (or replace the copy's when it already holds them),
 * edits show the new content (an edited item the copy no longer has is shown too, so it can be decided), trashed items
 * go (the extension never shows the trash), except while the trash waits for the user's decision, or the server refused
 * what was saved before it: the item is still there. `make`: an entry for an item the copy doesn't hold (null: not shown, e.g.
 * its vault isn't open). `markers`: every change, by item id.
 */
export function overlay<E extends { id: string; vaultId: string; item: Item }>(
  entries: readonly E[],
  changes: readonly OfflineChange[],
  make: (c: OfflineChange) => E | null,
): { entries: E[]; markers: Map<string, Marker> } {
  const markers = new Map<string, Marker>();
  if (!changes.length) return { entries: [...entries], markers };
  const byItem = new Map(changes.map((c) => [c.item_id, c]));
  const out: E[] = [];
  const placed = new Set<string>();
  for (const e of entries) {
    const c = byItem.get(e.id);
    if (!c) {
      out.push(e);
      continue;
    }
    placed.add(e.id);
    if (c.kind === "trash" && c.state === "conflict") out.push(e);
    else if (c.kind !== "trash" || refused(c)) out.push({ ...e, item: c.item as Item });
  }
  for (const c of changes) {
    markers.set(c.item_id, markerOf(c));
    if (placed.has(c.item_id) || (c.kind === "trash" && !(c.item && (c.state === "conflict" || refused(c))))) continue;
    const made = make(c);
    if (made) out.push(made);
  }
  return { entries: out, markers };
}

/** A trash whose unsent content the server refused. */
const refused = (c: OfflineChange) => c.state === "held" && !!c.item;

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The sync status line: "N changes waiting to sync" / "N changes need your decision" (both when both). */
export function statusOf(changes: readonly OfflineChange[]): { waiting: number; decide: number; text: string | null } {
  const decide = changes.filter((c) => c.state === "conflict").length;
  const waiting = changes.length - decide;
  const parts = [
    ...(waiting ? [plural(waiting, "change waiting to sync", "changes waiting to sync")] : []),
    ...(decide ? [plural(decide, "change needs your decision", "changes need your decision")] : []),
  ];
  return { waiting, decide, text: parts.length ? parts.join(" · ") : null };
}

// ------------------------------------------------------------ sending

/** Whether a failed request got no answer from the server (no network, DNS, refused/reset, TLS, timeout) or 502/503/504. */
export function isOfflineError(e: unknown): boolean {
  if (!e || typeof e !== "object") return false;
  const { code, status } = e as { code?: unknown; status?: unknown };
  if (code === "unreachable") return true;
  return status === 502 || status === 503 || status === 504;
}

/** The server's row for the item as the checked copy holds it, in the vault it is in now. */
export interface ServerRow {
  revision: number;
  trashed: boolean;
  vault_id: string;
}

/** What the row holds, compared with a change. */
export interface RowContent {
  /** The change's item is what the server has (files, times and the edit counter aside): nothing is left to send. */
  same: boolean;
  /** It is what an attempt of this change sent (`wasSent`): this browser's own, not another device's change. */
  landed: boolean;
  /** It is what the change started from, only encrypted again: the vault got a new key since. */
  rekeyed?: boolean;
}

/** Whether the change's vault can be written into after this sync's checks: "wait" while no checked answer covers it. */
export type VaultStanding = "ok" | "wait" | { hold: string };

export type SendAction =
  | { do: "wait" }
  | { do: "hold"; reason: string }
  | { do: "done" }
  | { do: "conflict"; reason: string }
  | { do: "create" }
  | { do: "update"; revision: number }
  | { do: "trash"; revision: number }
  /** A trash with something unsent: that goes first (`revision` null: as a new item), then the trash. */
  | { do: "item-first"; revision: number | null };

/**
 * What to do with one change now. `row`: the server's row from the checked copy (null: none); `content`: asked only
 * when there is one.
 * - create: no row → create; the server has it → done; the row holds an own attempt → an edit over it (in the trash:
 *   conflict "deleted"); anything else → conflict, also when nothing is known of an attempt: an id made here is on the
 *   server only because a save of this very item arrived, and it was changed since. Never a second item.
 * - edit: no row (deleted for good) or in the trash → conflict "deleted"; the server has it → done; an own attempt, or
 *   at `base_revision` → an edit over it; otherwise → conflict. (Everywhere: a row that only the vault's new key gave
 *   another revision counts as the one at `base_revision`, except for a trash that may have arrived.)
 * - trash: what was saved here before it and isn't there yet goes first; when another device trashed or deleted the
 *   item meanwhile → conflict "deleted". Nothing unsent: gone or in the trash → done; at `base_revision`, or an own
 *   attempt → trash; otherwise → conflict. A trash that went out over another revision may have arrived, and another
 *   device restored the item since: conflict, never trashed again.
 * A change that waits for the user goes when nothing is left to decide.
 */
export function decideSend(change: OfflineChange, vault: VaultStanding, row: ServerRow | null, content: () => RowContent): SendAction {
  if (vault === "wait") return { do: "wait" };
  if (change.state === "conflict") {
    const now = vault === "ok" ? decide(change, row, content) : null;
    return now?.do === "done" ? now : { do: "wait" };
  }
  if (vault !== "ok") return { do: "hold", reason: vault.hold };
  return decide(change, row, content);
}

function decide(change: OfflineChange, row: ServerRow | null, content: () => RowContent): SendAction {
  const { same, landed, rekeyed } = row ? content() : { same: false, landed: false };
  const deleted: SendAction = { do: "conflict", reason: DELETED_REASON };
  const changed: SendAction = { do: "conflict", reason: CHANGED_REASON };
  if (change.kind === "create") {
    if (!row) return { do: "create" };
    if (same) return { do: "done" };
    if (row.trashed) return deleted;
    return landed ? { do: "update", revision: row.revision } : changed;
  }
  if (change.kind === "edit") {
    if (!row || row.trashed) return deleted;
    if (same) return { do: "done" };
    return landed || rekeyed || row.revision === change.base_revision ? { do: "update", revision: row.revision } : changed;
  }
  const unsent = !!change.item && !same;
  if (!row) return !unsent ? { do: "done" } : change.base_revision === null ? { do: "item-first", revision: null } : deleted;
  if (row.trashed) return unsent ? deleted : { do: "done" };
  if (row.revision !== change.base_revision && (change.trash_sent || !(landed || rekeyed))) return changed;
  return { do: unsent ? "item-first" : "trash", revision: row.revision };
}

export type AfterError = { do: "stop" } | { do: "redecide" } | { do: "retry" } | { do: "exists" } | { do: "hold"; reason: string };

/**
 * After a failed request (`creating`: a `POST /items`): no answer → stop (try later); `revision_conflict`, or the item
 * is gone → sync and decide again; a manifest or key
 * refusal → sync and send again; `item_exists` on a create → look at the stored row; anything else → held with the
 * app's words for it (`message`).
 */
export function afterSendError(e: unknown, creating: boolean, message: string): AfterError {
  if (isOfflineError(e)) return { do: "stop" };
  const code = e && typeof e === "object" ? (e as { code?: unknown }).code : undefined;
  if (code === "revision_conflict" || (!creating && (e as { status?: unknown } | null)?.status === 404)) return { do: "redecide" };
  if (code === "manifest_conflict" || code === "manifest_required" || code === "vault_key_changed") return { do: "retry" };
  if (code === "item_exists" && creating) return { do: "exists" };
  return { do: "hold", reason: message };
}

// ------------------------------------------------------------ conflicts

export type ConflictKind = "edit" | "deleted" | "trash";

/** Which decision sheet a change in conflict gets: its kind and the server's row now. */
export function conflictKind(change: Pick<OfflineChange, "kind" | "item">, row: Pick<ServerRow, "trashed"> | null): ConflictKind {
  // A trash with something unsent, of an item that is gone: about that content, as for an edit.
  if (change.kind === "trash" && !(change.item && (!row || row.trashed))) return "trash";
  return !row || row.trashed ? "deleted" : "edit";
}

export type Resolution = "mine" | "other" | "both" | "new" | "discard" | "trash";

export interface ResolutionChoice {
  id: Resolution;
  title: string;
  sub: string;
}

export const RESOLUTIONS: Record<ConflictKind, ResolutionChoice[]> = {
  edit: [
    { id: "mine", title: "Keep mine", sub: "Your version replaces the other device's." },
    { id: "other", title: "Keep the other", sub: "Your change is dropped." },
    { id: "both", title: "Keep both", sub: "Yours is saved as a new item named “(offline copy)”." },
  ],
  deleted: [
    { id: "new", title: "Save mine as a new item", sub: "Your version is added again." },
    { id: "discard", title: "Discard mine", sub: "Your change is dropped." },
  ],
  trash: [
    { id: "trash", title: "Move to trash anyway", sub: "The other device's version goes to the trash." },
    { id: "other", title: "Keep the other", sub: "The item stays as the other device left it." },
  ],
};

/** The choices for `change`; a trash that carries something unsent says what becomes of it. */
export function choicesFor(kind: ConflictKind, change: Pick<OfflineChange, "kind" | "item">): ResolutionChoice[] {
  if (kind !== "trash" || !change.item) return RESOLUTIONS[kind];
  return [
    { id: "trash", title: "Move to trash anyway", sub: "The other device's version goes to the trash. A password you saved here stays in its history." },
    { id: "other", title: "Keep the other", sub: "The item stays as the other device left it. What you changed here is dropped." },
  ];
}

/**
 * `mine` saved over `theirs` at `now` (Unix seconds): no password of either is lost. The one it replaces and those only
 * the other version's history has join `mine`'s, newest first.
 */
export function keepPasswords(mine: Item, theirs: Item, now: number): Item {
  const has = new Set([mine.login?.password, ...mine.password_history.map((h) => h.password)]);
  const more: Item["password_history"] = [];
  const add = (h: Item["password_history"][number]) => {
    if (!h.password || has.has(h.password)) return;
    has.add(h.password);
    more.push(h);
  };
  const old = theirs.login?.password;
  if (old) add({ password: old, changed_at: now });
  for (const h of theirs.password_history) add(h);
  if (!more.length) return mine;
  return { ...mine, password_history: [...more, ...mine.password_history].sort((a, b) => b.changed_at - a.changed_at).slice(0, 20) };
}

/**
 * The list after the user's choice for `change` (in conflict): Keep mine = an edit over the server's current row;
 * Keep the other / Discard mine = removed; Keep both = mine as a new item (new id, name + " (offline copy)") in the same
 * vault; Save mine as a new item = the same without the suffix; Move to trash anyway = a trash at the current revision.
 * Throws when the choice doesn't fit the conflict, or the server's row needed for it is gone (sync and decide again).
 *
 * Attached files belong to one item (they are encrypted for its id): a new item never lists them, and Keep mine lists
 * the ones of the server's item now (`stored`, decrypted), so a file attached or removed on another device stays so.
 * Keep mine and Move to trash anyway keep the passwords of both versions in the history (`now`: Unix seconds), and
 * follow an item that another device moved to its new vault.
 */
export function resolveConflict(change: OfflineChange, choice: Resolution, row: ServerRow | null, newId: () => string, stored: Item | null = null, now = 0): OfflineChange | null {
  const kind = conflictKind(change, row);
  if (!RESOLUTIONS[kind].some((r) => r.id === choice)) throw new Error("That choice doesn't fit this change.");
  const { trash_sent: _t, base_mark: _m, base_epoch: _b, ...plain } = change;
  const { earlier: _e, ...untried } = plain;
  // What was sent stays known: an attempt that arrives late is still this browser's own.
  const fresh = { ...plain, state: "waiting" as const, reason: null };
  switch (choice) {
    case "other":
    case "discard":
      return null;
    case "mine":
      if (!row || row.trashed || !change.item) throw new Error(DELETED_REASON);
      return { ...fresh, kind: "edit", vault_id: row.vault_id, base_revision: row.revision, item: stored ? withAttachmentsOf(keepPasswords(change.item, stored, now), stored) : change.item };
    case "both":
    case "new": {
      if (!change.item) throw new Error("There is no version of yours to keep.");
      const name = choice === "both" ? `${change.item.name || "Untitled"}${OFFLINE_COPY_SUFFIX}` : change.item.name;
      return { ...untried, state: "waiting", reason: null, sent: null, kind: "create", item_id: newId(), base_revision: null, item: { ...stripAttachments(change.item), name } };
    }
    case "trash": {
      // Already gone on the server: nothing left to move.
      if (!row || row.trashed) return null;
      // The other version goes to the trash as it is, with the password saved here in its history.
      const kept = change.item && stored ? keepPasswords(stored, change.item, now) : null;
      return { ...fresh, vault_id: row.vault_id, base_revision: row.revision, item: kept === stored ? null : kept };
    }
  }
}

/** One line of the decision sheet's comparison. */
export interface FieldDiff {
  label: string;
  mine: string;
  theirs: string;
  /** Hidden until shown (passwords, codes, card numbers, hidden fields). */
  secret: boolean;
  differs: boolean;
}

function fieldsOf(i: Item | null): [string, string, boolean][] {
  if (!i) return [];
  const out: [string, string, boolean][] = [
    ["Name", i.name ?? "", false],
    ["Folder", i.folder ?? "", false],
    ["Favorite", i.favorite ? "Yes" : "", false],
  ];
  if (i.login) {
    out.push(["User name", i.login.username ?? "", false], ["Password", i.login.password ?? "", true]);
    out.push(["Websites", (i.login.urls ?? []).map((u) => u.url).join("\n"), false]);
    out.push(["Setup key", i.login.totp ?? "", true]);
    const passkeys = i.login.passkeys?.length ?? 0;
    out.push(["Passkeys", passkeys ? String(passkeys) : "", false]);
  }
  if (i.card) {
    const c = i.card;
    out.push(
      ["Cardholder", c.cardholder_name ?? "", false],
      ["Card number", c.number ?? "", true],
      ["Expires", [c.exp_month, c.exp_year].filter(Boolean).join("/"), false],
      ["Security code", c.code ?? "", true],
    );
  }
  if (i.identity) {
    for (const [k, v] of Object.entries(i.identity)) if (typeof v === "string") out.push([k.replace(/_/g, " ").replace(/^./, (s) => s.toUpperCase()), v, false]);
  }
  if (i.ssh_key) out.push(["SSH key", JSON.stringify(i.ssh_key), true]);
  for (const f of i.fields ?? []) out.push([f.name || "Field", f.value ?? "", f.type === "hidden"]);
  out.push(["Notes", i.notes ?? "", false], ["Tags", (i.tags ?? []).join(", "), false]);
  return out;
}

/** Both versions field by field (labels in the order the item shows them), the differing ones marked; empty on both sides left out. */
export function compareItems(mine: Item | null, theirs: Item | null): FieldDiff[] {
  const a = fieldsOf(mine);
  const b = fieldsOf(theirs);
  const labels: string[] = [];
  for (const [l] of [...a, ...b]) if (!labels.includes(l)) labels.push(l);
  const pick = (list: [string, string, boolean][], l: string) => list.filter(([x]) => x === l);
  const out: FieldDiff[] = [];
  for (const label of labels) {
    const ma = pick(a, label);
    const mb = pick(b, label);
    const n = Math.max(ma.length, mb.length);
    for (let k = 0; k < n; k++) {
      const m = ma[k];
      const t = mb[k];
      const mine = m?.[1] ?? "";
      const theirs = t?.[1] ?? "";
      if (!mine && !theirs) continue;
      out.push({ label, mine, theirs, secret: !!(m?.[2] || t?.[2]), differs: mine !== theirs });
    }
  }
  return out;
}
