/**
 * Offline changes (waiting to sync): the pure rules of ARCHITECTURE "Offline changes". The list, how a new change is
 * merged into it, how it is shown on top of the vault, what the sender does with each change given the server's row,
 * how errors are judged and what each conflict answer does. No I/O here: `vault.ts` stores, seals and sends.
 */
import { applyFileDelta, fileDelta, readAttachments, setAttachments, stripAttachments, type FileDelta } from "./attachments";
import { emptyItem, type Identity, type Item, type VaultEntry } from "./types";

const emptyIdentity = emptyItem("identity").identity as Identity;

export type ChangeKind = "create" | "edit" | "trash";
export type ChangeState = "waiting" | "held" | "conflict";

/** The exact body of the last attempt that may have reached the server. */
export interface SentBody {
  key: string;
  data: string;
  key_epoch?: number | null;
}

export interface OfflineChange {
  id: string;
  kind: ChangeKind;
  vault_id: string;
  item_id: string;
  /** The server revision the change started from; null for a create. */
  base_revision: number | null;
  /**
   * The decrypted item as the editor saved it (create/edit). Of a trash: what was saved here before it and isn't on the
   * server yet (null: nothing). That is sent first, so the item in the trash holds it.
   */
  item: Item | null;
  sent: SentBody | null;
  /** Milliseconds. */
  created_at: number;
  state: ChangeState;
  /** Shown for held and conflict, else null. */
  reason: string | null;
  /** Marks (`markOf`) of the attempts before `sent`: any of them may have reached the server, also late. */
  earlier?: string[];
  /**
   * A trash whose request went out over `base_revision`, so it may have arrived. Kept when the trash is taken back
   * here: an item found in the trash then is restored once.
   */
  trash_sent?: boolean;
  /** The trashed revision the request to take the item out again went out over: still there, it never arrived. */
  restoring?: number;
  /** Files added to and removed from the item here, for which the server's list isn't the newer one. */
  files?: FileDelta;
  /**
   * Only lists `files.added` in the server's item, whatever it holds by now, also in the trash. Without any files: only
   * takes the item out of the trash again (`takenBack`).
   */
  files_only?: boolean;
  /**
   * What the item held at `base_revision` (`StartsFrom`), and the epoch of its vault's key then: a new vault key gives every
   * item a new revision, and one that still holds the same is no other device's change (`afterNewKey`).
   */
  base_mark?: string;
  base_epoch?: number;
}

/** What a change is made to. The mark and the epoch are missing with servers without key epochs. */
export type StartsFrom = Pick<OfflineChange, "base_revision" | "base_mark" | "base_epoch">;

export interface ChangeList {
  version: 1;
  changes: OfflineChange[];
}

export const LIST_VERSION = 1;
export const MAX_CHANGES = 500;
/** Sends at most this many times when the server answers that something moved meanwhile. */
export const MAX_TRIES = 3;

export const TOO_MANY_CHANGES = "Too many changes are waiting. Connect to the internet before making more.";
export const NEEDS_CONNECTION = "You're offline. This needs a connection.";
export const TRASHED_NO_EDIT = "This item is in the trash. Restoring it needs a connection.";
export const HAS_CHANGE =
  "This item has a change that hasn't been sent yet. Wait until it is sent, or open the item and decide about it first.";
export const WAITING_TEXT = "Waiting to sync";
export const CONFLICT_TEXT = "Changed on another device";
export const DELETED_TEXT = "Deleted on another device";
export const TRASHED_TEXT = "Moved to the trash on another device";
export const MOVED_TEXT = "Moved to another vault on another device";
export const DISCARD_TITLE = "Discard this change?";
export const DISCARD_BODY = "Your change to this item will be lost.";
export const DISCARD_ACTION = "Discard this change";
export const OFFLINE_COPY_SUFFIX = " (offline copy)";
export const LIST_UNREADABLE = "Changes waiting on this device can't be read.";
export const LIST_DROPPED = "Changes saved on this device earlier couldn't be opened with this account and were removed.";
export const HELD_VAULT_GONE = "The vault is no longer available.";
export const HELD_READ_ONLY = "You can no longer change this vault.";
export const HELD_VAULT_WARNING = "This vault has a warning. Check it before your change is sent.";

export const emptyList = (): ChangeList => ({ version: 1, changes: [] });

/** An error the user sees when a change can't go into the list. */
export class OfflineChangeError extends Error {}

// ------------------------------------------------------------------ reading

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const KINDS: readonly string[] = ["create", "edit", "trash"];
const STATES: readonly string[] = ["waiting", "held", "conflict"];

function readSent(v: unknown): SentBody | null | undefined {
  if (v === null || v === undefined) return null;
  if (!isObj(v) || typeof v.key !== "string" || typeof v.data !== "string") return undefined;
  const epoch = v.key_epoch;
  if (epoch !== undefined && epoch !== null && typeof epoch !== "number") return undefined;
  return { key: v.key, data: v.data, ...(epoch === undefined ? {} : { key_epoch: epoch }) };
}

function readChange(v: unknown): OfflineChange | null {
  if (!isObj(v)) return null;
  const { id, kind, vault_id, item_id, base_revision, item, created_at, state, reason } = v;
  if (typeof id !== "string" || !id || typeof kind !== "string" || !KINDS.includes(kind)) return null;
  if (typeof vault_id !== "string" || !vault_id || typeof item_id !== "string" || !item_id) return null;
  if (base_revision !== null && typeof base_revision !== "number") return null;
  if (kind === "create" && base_revision !== null) return null;
  if (!(kind === "trash" && item === null) && (!isObj(item) || typeof item.name !== "string")) return null;
  if (typeof created_at !== "number" || typeof state !== "string" || !STATES.includes(state)) return null;
  if (reason !== null && typeof reason !== "string") return null;
  const sent = readSent(v.sent);
  if (sent === undefined) return null;
  return {
    id,
    kind: kind as ChangeKind,
    vault_id,
    item_id,
    base_revision,
    item: (item as unknown as Item) ?? null,
    sent,
    created_at,
    state: state as ChangeState,
    reason: reason ?? null,
    ...extras({ earlier: strings(v.earlier), trash_sent: v.trash_sent === true, restoring: typeof v.restoring === "number" ? v.restoring : undefined, files: isObj(v.files) ? { added: strings(v.files.added), removed: strings(v.files.removed) } : undefined, files_only: v.files_only === true, base_mark: typeof v.base_mark === "string" ? v.base_mark : undefined, base_epoch: typeof v.base_epoch === "number" ? v.base_epoch : undefined }),
  };
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** The fields only this app adds, written only when they say something. */
type Extras = Pick<OfflineChange, "earlier" | "trash_sent" | "restoring" | "files" | "files_only" | "base_mark" | "base_epoch">;
function extras(c: Extras): Extras {
  return {
    ...(c.earlier?.length ? { earlier: c.earlier } : {}),
    ...(c.trash_sent ? { trash_sent: true } : {}),
    ...(c.restoring === undefined ? {} : { restoring: c.restoring }),
    ...(c.files ? { files: c.files } : {}),
    ...(c.files_only ? { files_only: true } : {}),
    ...(c.base_mark !== undefined && c.base_epoch !== undefined ? { base_mark: c.base_mark, base_epoch: c.base_epoch } : {}),
  };
}

// ------------------------------------------------------------------- tries

/** Attempts remembered per change (and per item outside the list), the newest. */
export const TRIES_KEPT = 32;

/**
 * Names what an attempt sent without keeping it: the start of the encrypted data (its random nonce) and its end (the
 * authentication tag). Every attempt is encrypted afresh, so no two have the same.
 */
export const markOf = (data: string): string => `${data.slice(0, 44)}.${data.slice(-24)}`;

const union = (...lists: (readonly string[] | undefined)[]): string[] => [...new Set(lists.flatMap((l) => l ?? []))].slice(-TRIES_KEPT);

/** Whether the server's `data` is what this device sent for the change, in any attempt. */
export const sentHere = (c: OfflineChange, data: string): boolean => !!data && (data === c.sent?.data || !!c.earlier?.includes(markOf(data)));

/** `c` about to be sent as `body`: what was sent before stays known. */
export const sending = (c: OfflineChange, body: SentBody): OfflineChange => ({ ...c, ...extras({ ...c, earlier: union(c.earlier, c.sent && c.sent.data !== body.data ? [markOf(c.sent.data)] : []) }), sent: body });

/** A write the user was told had failed (or one still on its way), which may be stored all the same. */
export interface OwnTry {
  mark: string;
  /** The item it was made from; null: a new item's. */
  from: Item | null;
  to: Item;
}

/**
 * The marks of `tries` a later change may be saved over without a question: it started from the item `start` and saves
 * `next` (null: moves it to the trash). A new item's tries always; an edit's only when
 * - it was made from what `start` shows, or from such a try: else it holds another device's change the later one never
 *   saw;
 * - `next` takes nothing of it back without knowing it: a star set on the item as it was before must not bring its old
 *   password back.
 */
export function covered(tries: readonly OwnTry[], start: Item, next: Item | null): Set<string> {
  const known = [start];
  const out = new Set<string>();
  for (const t of tries) {
    if (t.from) {
      const from = t.from;
      if (!known.some((k) => sameItem(k, from))) continue;
      known.push(t.to);
      if (next && undoes(start, t.to, next)) continue;
    }
    out.add(t.mark);
  }
  return out;
}

/** A list by what names its entries (a passkey, a website, a field, a tag), so that each is compared on its own. */
export function byName(list: readonly unknown[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const x of list) {
    const name = JSON.stringify(isObj(x) ? (x.credential_id ?? x.url ?? x.name ?? x) : x);
    let n = 0;
    while (Object.hasOwn(out, `${n}${name}`)) n++;
    out[`${n}${name}`] = x;
  }
  return out;
}

/** Something `tried` changed in `start` is in `next` as it was in `start`; so is an entry it added to a list and `next` lacks. */
function undoes(start: Item, tried: Item, next: Item): boolean {
  const lost = (s: unknown, t: unknown, n: unknown): boolean => {
    if (sameValue(t, s) || sameValue(n, t)) return false;
    if (Array.isArray(s) || Array.isArray(t) || Array.isArray(n)) {
      const list = (x: unknown) => (x === undefined || x === null ? {} : Array.isArray(x) ? byName(x) : null);
      const [a, b, c] = [list(s), list(t), list(n)];
      return a && b && c ? lost(a, b, c) : sameValue(n, s);
    }
    if (!isObj(s) || !isObj(t) || !isObj(n)) return sameValue(n, s);
    return [...new Set([...Object.keys(s), ...Object.keys(t)])].some((k) => lost(s[k], t[k], n[k]));
  };
  // Set by saving; replaced passwords and the file list are joined when the save goes over the other.
  const content = (i: Item) => ({ ...i, rev: undefined, format: undefined, created_at: undefined, updated_at: undefined, password_history: undefined, attachments: undefined });
  return lost(content(start), content(tried), content(next));
}

// ----------------------------------------------------------------- joining

const HISTORY_MAX = 20;

/**
 * `mine` going over `theirs`: no password of either is lost. The one replaced now (`at`, seconds) and those in the other
 * version's history go into the history, newest first.
 */
export function keepingPasswords(mine: Item, theirs: Item, at: number): Item {
  const history = mine.password_history ?? [];
  const had = theirs.login?.password;
  const more = [...(had ? [{ password: had, changed_at: at }] : []), ...(theirs.password_history ?? [])];
  const missing = more.filter((o, n) => o.password !== mine.login?.password && !history.some((m) => m.password === o.password) && more.findIndex((x) => x.password === o.password) === n);
  return missing.length ? { ...mine, password_history: [...history, ...missing].sort((a, b) => b.changed_at - a.changed_at).slice(0, HISTORY_MAX) } : mine;
}

/**
 * What a save of `next` (made from `start`; null: a new item) becomes over the version `shown`: the files as they are
 * there with what was added or removed here, and the passwords of both in the history.
 */
export function savedOver(next: Item, start: Item | null, shown: Item, at: number): Item {
  const files = shown === start ? next : setAttachments(next, applyFileDelta(shown, next, fileDelta(start, next)));
  return keepingPasswords({ ...files, created_at: next.created_at || shown.created_at }, shown, at);
}

const NO_FILES: FileDelta = { added: [], removed: [] };

/**
 * The change's item as it goes over the server's `stored` one: with the files listed there now and those added here, and
 * the passwords of both in the history. `atBase`: that is the row the change started from.
 */
export function itemToSend(c: OfflineChange, stored: Item | null, at: number, atBase = false): Item {
  const item = c.item as Item;
  if (!stored) return item;
  // A list from before `files` was kept: over the row it started from, the change's own file list is the newer one.
  if (!c.files && atBase) return keepingPasswords(item, stored, at);
  const files = applyFileDelta(stored, item, c.files ?? NO_FILES);
  return setAttachments(c.files_only ? stored : keepingPasswords(item, stored, at), files);
}

// ---------------------------------------------------------------- the list

/** The list from its JSON (as `openOfflineChanges` returns it). Changes that don't read are left out. */
export function parseList(json: string): ChangeList {
  const v: unknown = JSON.parse(json);
  if (!isObj(v) || v.version !== LIST_VERSION || !Array.isArray(v.changes)) throw new Error("unexpected offline change list");
  const changes: OfflineChange[] = [];
  const seen = new Set<string>();
  for (const raw of v.changes) {
    const c = readChange(raw);
    // One change per item: a second one for the same item can't be told apart, so only the first counts.
    if (c && !seen.has(c.item_id)) {
      seen.add(c.item_id);
      changes.push(c);
    }
  }
  return { version: 1, changes };
}

export const serializeList = (list: ChangeList): string => JSON.stringify(list);

export const changeFor = (list: ChangeList, itemId: string): OfflineChange | undefined => list.changes.find((c) => c.item_id === itemId);

// ------------------------------------------------------------------ merging

/** What the app wants to record: the change before it is merged with one the item may have already. */
export interface NewChange {
  id: string;
  kind: ChangeKind;
  vault_id: string;
  item_id: string;
  base_revision: number | null;
  item: Item | null;
  sent?: SentBody | null;
  created_at: number;
  earlier?: string[];
  trash_sent?: boolean;
  files?: FileDelta;
  base_mark?: string;
  base_epoch?: number;
}

function fresh(c: NewChange): OfflineChange {
  return {
    id: c.id,
    kind: c.kind,
    vault_id: c.vault_id,
    item_id: c.item_id,
    base_revision: c.kind === "create" ? null : c.base_revision,
    item: c.kind === "trash" ? null : c.item,
    sent: c.sent ?? null,
    created_at: c.created_at,
    state: "waiting",
    reason: null,
    ...extras(c),
  };
}

/** The files changed by `old`, then by `next`. */
function joinFiles(old: FileDelta | undefined, next: FileDelta | undefined): FileDelta | undefined {
  if (!old || !next) return old ?? next;
  const without = (a: string[], b: string[]) => a.filter((x) => !b.includes(x));
  return { added: [...new Set([...without(old.added, next.removed), ...next.added])], removed: [...new Set([...without(old.removed, next.added), ...next.removed])] };
}

/**
 * The list with `next` added. One change per item: a change to an item that has one already is merged into it
 * (create + edit = create with the new item; edit + edit = edit with the first base revision and the newest item; edit
 * + trash = trash with the first base revision; create + trash = trash with no base revision; a trash keeps what was
 * saved before it, so the item can be restored with it; a trashed item can't be edited). A merged change waits again,
 * and what either of them sent stays known. A new change beyond `MAX_CHANGES` is refused.
 */
export function mergeChange(list: ChangeList, next: NewChange): ChangeList {
  const at = list.changes.findIndex((c) => c.item_id === next.item_id);
  if (at < 0) {
    if (list.changes.length >= MAX_CHANGES) throw new OfflineChangeError(TOO_MANY_CHANGES);
    if (next.kind === "edit" && next.base_revision === null) throw new Error("an edit needs the revision it started from");
    return { version: 1, changes: [...list.changes, fresh(next)] };
  }
  // What it started from (`base_revision`, `base_mark`, `base_epoch`) stays the first change's.
  const { earlier: _e, trash_sent: _t, restoring: _r, files: _f, files_only: _o, ...old } = list.changes[at];
  const was = list.changes[at];
  if (old.kind === "trash" && next.kind !== "trash") throw new OfflineChangeError(TRASHED_NO_EDIT);
  const sent = next.sent ?? old.sent;
  const more = extras({
    earlier: union(was.earlier, old.sent && old.sent !== sent ? [markOf(old.sent.data)] : [], next.earlier).filter((m) => !sent || m !== markOf(sent.data)),
    trash_sent: was.trash_sent || next.trash_sent,
    restoring: was.restoring,
    files: joinFiles(was.files, next.files),
  });
  const merged: OfflineChange =
    next.kind === "trash" ? { ...old, kind: "trash", item: was.files_only && !was.files?.added.length ? null : old.item, sent, state: "waiting", reason: null, ...more } : { ...old, item: next.item, sent, state: "waiting", reason: null, ...more };
  const changes = [...list.changes];
  changes[at] = merged;
  return { version: 1, changes };
}

/**
 * A waiting trash taken back: what was saved here before it waits again. Null: nothing is left to send. When the trash
 * may have arrived, a change without content of its own waits instead (the item as `shown`), so the sender notices the
 * item in the trash and takes it out. What another device made of the item since is no question then.
 */
export function takenBack(c: OfflineChange, shown: Item | null): OfflineChange | null {
  if (c.item) return { ...c, kind: c.base_revision === null ? "create" : "edit", state: "waiting", reason: null };
  if (!c.trash_sent || !shown) return null;
  return { ...c, kind: "edit", item: shown, state: "waiting", reason: null, files: NO_FILES, files_only: true };
}

export const removeChange = (list: ChangeList, changeId: string): ChangeList => ({ version: 1, changes: list.changes.filter((c) => c.id !== changeId) });

export const replaceChange = (list: ChangeList, change: OfflineChange): ChangeList => ({
  version: 1,
  changes: list.changes.map((c) => (c.id === change.id ? change : c)),
});

// ------------------------------------------------------------------ sending

/** The server's row for the change's item, as the last checked sync holds it. */
export interface ServerRow {
  vault_id: string;
  revision: number;
  data: string;
  deleted_at: number | null;
}

/**
 * `c` as it is to be judged when its item's row is `now`: a new vault key encrypted every item again, each under another
 * revision. While the item holds what it did when the change started and only the key's epoch is higher, nobody changed
 * it, and the change goes on from the row there is. Not a trash that went out: another device may have restored the item.
 */
export function afterNewKey(c: OfflineChange, vaultId: string, now: StartsFrom): OfflineChange {
  if (c.base_mark === undefined || c.base_epoch === undefined || now.base_epoch === undefined || now.base_epoch <= c.base_epoch) return c;
  if (now.base_mark !== c.base_mark || vaultId !== c.vault_id || (c.kind === "trash" && c.trash_sent)) return c;
  return { ...c, ...now };
}

export type SendStep =
  | { step: "post" }
  /** A create that never went out, whose id is taken by another item: give it a new id once and post. */
  | { step: "new-id" }
  /** Send the change's item over the server's row. Of a trash: what was saved before it; the trash goes after it. */
  | { step: "put"; revision: number }
  | { step: "trash"; revision: number }
  /** Taken back here, but the trash had arrived: out of the trash again. */
  | { step: "restore"; revision: number }
  /** Nothing (more) to send: the server already holds the change. */
  | { step: "done" }
  | { step: "conflict"; why: "changed" | "deleted" | "trashed" };

/** Deep equality of JSON values; a property that is undefined counts as missing. */
function sameValue(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => sameValue(x, b[i]));
  }
  if (!isObj(a) || !isObj(b)) return false;
  const keys = (o: Record<string, unknown>) => Object.keys(o).filter((k) => o[k] !== undefined);
  const ka = keys(a);
  const kb = keys(b);
  return ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && sameValue(a[k], b[k]));
}

/**
 * Whether two versions of an item hold the same content. What a save stamps on its own doesn't count: `rev` and `format`
 * (set by the core) and the times (set again by every attempt).
 */
export function sameItem(a: Item | null, b: Item | null): boolean {
  if (!a || !b) return false;
  const content = (i: Item) => ({ ...i, rev: undefined, format: undefined, created_at: undefined, updated_at: undefined });
  return sameValue(content(a), content(b));
}

/** The server's item says everything the change does, whoever wrote it. */
function says(c: OfflineChange, stored: Item | null): boolean {
  if (!c.item || !stored) return false;
  const there = new Set(readAttachments(stored).map((a) => a.id.toLowerCase()));
  if (c.files && !(c.files.added.every((id) => there.has(id)) && c.files.removed.every((id) => !there.has(id)))) return false;
  return c.files_only || sameItem(stripAttachments(c.item), stripAttachments(stored));
}

/**
 * What to send for `change`, given the server's row for its item (null: the server has no such item) and that row's
 * decrypted item (`stored`; null when this device can't open it). A row that says what the change does is done. One that
 * holds an attempt of this device (`sentHere`) is this device's own: what was changed since goes on top of it. Anything
 * else that isn't the row the change started from is another device's change, and the user decides.
 */
export function decideSend(change: OfflineChange, row: ServerRow | null, stored: Item | null = null): SendStep {
  const same = !!row && says(change, stored);
  const landed = !!row && sentHere(change, row.data);
  const trashed = !!row && row.deleted_at !== null;
  // Taken back here while its trash may have arrived: it did (or the request to take it out again never arrived).
  if (change.kind !== "trash" && row && trashed && (change.trash_sent || row.revision === change.restoring)) return { step: "restore", revision: row.revision };
  if (change.files_only) return !row || same ? { step: "done" } : { step: "put", revision: row.revision };
  switch (change.kind) {
    case "create":
      if (!row) return { step: "post" };
      if (same) return { step: "done" };
      // It arrived, and another device moved it to the trash: what was typed here since isn't lost without asking.
      if (landed) return trashed ? { step: "conflict", why: "trashed" } : { step: "put", revision: row.revision };
      // It went out before, so the item is this one: another device changed it since.
      if (change.sent || change.earlier?.length) return { step: "conflict", why: trashed ? "trashed" : "changed" };
      return { step: "new-id" };
    case "edit":
      if (!row) return { step: "conflict", why: "deleted" };
      if (same && (landed || !trashed)) return { step: "done" };
      // An edit never goes into the trash, where the user wouldn't see it again.
      if (trashed) return { step: "conflict", why: "trashed" };
      if (landed || row.revision === change.base_revision) return { step: "put", revision: row.revision };
      return { step: "conflict", why: "changed" };
    case "trash": {
      const unsent = change.item !== null && !same;
      // A new item goes first; what was saved into one another device deleted for good is asked about.
      if (!row) return !unsent ? { step: "done" } : change.base_revision === null ? { step: "post" } : { step: "conflict", why: "deleted" };
      if (trashed) return unsent ? { step: "conflict", why: "trashed" } : { step: "done" };
      // A trash that went out over another revision may have arrived, and another device restored the item since.
      if (row.revision !== change.base_revision && (change.trash_sent || !landed)) return { step: "conflict", why: "changed" };
      return { step: unsent ? "put" : "trash", revision: row.revision };
    }
  }
}

/** Why a change can't be sent into its vault now (it is held), or null when it can. */
export function holdReason(vault: { writable: boolean; warning: boolean } | null): string | null {
  if (!vault) return HELD_VAULT_GONE;
  if (vault.warning) return HELD_VAULT_WARNING;
  if (!vault.writable) return HELD_READ_ONLY;
  return null;
}

/** A failed request, described without its classes (pure). */
export interface Failure {
  /** No answer from the server: no network, DNS, refused or reset, TLS, timeout. */
  unreachable?: boolean;
  status?: number;
  code?: string;
}

export type FailureKind =
  /** No answer: the change waits, the run stops and is tried later. */
  | "offline"
  /** The item changed meanwhile: sync and decide again. */
  | "revision"
  /** The vault changed meanwhile (manifest, key): sync and try again. */
  | "retry"
  /** A create's id exists already. */
  | "exists"
  /** Any other answer: held with the app's wording. */
  | "other";

export function classifyFailure(f: Failure): FailureKind {
  if (f.unreachable || f.status === 502 || f.status === 503 || f.status === 504) return "offline";
  if (f.code === "revision_conflict") return "revision";
  if (f.code === "manifest_conflict" || f.code === "manifest_required" || f.code === "vault_key_changed") return "retry";
  if (f.code === "item_exists") return "exists";
  return "other";
}

/** The server failed itself (a 5xx, or too many requests): worth trying again without anything else changing. */
export const serverFailed = (f: Failure): boolean => classifyFailure(f) === "other" && f.status !== undefined && (f.status >= 500 || f.status === 429);

/** How often waiting changes are tried again while nothing else brings the server's answer. */
export const RETRY_EVERY_MS = 60_000;
/** The pause after the `tries`-th failure of a change the server failed on: 1, 2, 4 … 32 minutes (a little less, so the timer's tick isn't missed). */
export const retryPause = (tries: number): number => RETRY_EVERY_MS * 2 ** Math.min(tries - 1, 5) - 1000;

/** Whether a save that failed this way goes into the list instead (no answer, or 502/503/504). */
export const waitsAfter = (f: Failure): boolean => classifyFailure(f) === "offline";

// ------------------------------------------------------------------ conflicts

export type ConflictKind = "edit" | "deleted" | "trashed" | "trash";

/**
 * Which decision sheet a conflict gets: by the change's kind, and whether the server still has the item in the change's
 * vault (an edit of an item moved to another vault gets the "deleted" sheet: Keep mine there would only conflict again)
 * and outside the trash (Keep mine would save it into the trash, out of sight, so "trashed" has the answers of "deleted").
 * A trash is asked about as an edit when what was saved before it has no item to go to any more.
 */
export function conflictKind(change: OfflineChange, row: ServerRow | null): ConflictKind {
  if (change.kind === "trash" && (!change.item || (row && row.deleted_at === null))) return "trash";
  if (!row || row.vault_id !== change.vault_id) return "deleted";
  return row.deleted_at === null ? "edit" : "trashed";
}

export type Resolution = "keep-mine" | "keep-other" | "keep-both" | "save-new" | "discard" | "trash-anyway";

export const RESOLUTIONS: Record<ConflictKind, Resolution[]> = {
  edit: ["keep-mine", "keep-other", "keep-both"],
  deleted: ["save-new", "discard"],
  trashed: ["save-new", "discard"],
  trash: ["trash-anyway", "keep-other"],
};

export const RESOLUTION_TEXT: Record<Resolution, { title: string; sub: string }> = {
  "keep-mine": { title: "Keep mine", sub: "Your version replaces the other one." },
  "keep-other": { title: "Keep the other", sub: "Your change on this device is dropped." },
  "keep-both": { title: "Keep both", sub: `Yours is saved as a new item, named with "${OFFLINE_COPY_SUFFIX.trim()}".` },
  "save-new": { title: "Save mine as a new item", sub: "Your version is added again as a new item." },
  discard: { title: "Discard mine", sub: "Your change on this device is dropped." },
  "trash-anyway": { title: "Move to trash anyway", sub: "The other version goes to the trash." },
};

/**
 * The list after the user's answer to a conflict (nothing is sent before they answer). `row` is the server's current
 * row for the item; `newId` an item id for answers that save a new item. Keep mine / Move to trash anyway start again
 * from the server's current revision; Keep both / Save mine as a new item turn the change into a create in the same
 * vault; Keep the other / Discard mine remove it.
 *
 * Attached files belong to one item (they are encrypted for its id): a new item never lists them. Keep mine lists the ones
 * of the server's item now (`stored`, decrypted), so a file attached or removed on another device stays so, and the ones
 * added here. With a new item, a file added here whose listing still waits is listed in the original (a change of its own).
 * `at`: seconds, for the password history. `base`: the server's item as what the change starts from now.
 */
export function resolveConflict(list: ChangeList, changeId: string, answer: Resolution, row: ServerRow | null, newId: string, stored: Item | null = null, at = 0, base?: StartsFrom): ChangeList {
  const c = list.changes.find((x) => x.id === changeId);
  if (!c) return list;
  const kind = conflictKind(c, row);
  if (!RESOLUTIONS[kind].includes(answer)) throw new Error("This answer doesn't fit this change.");
  const { earlier: _e, trash_sent: _t, restoring: _r, files: _f, base_mark: _m, base_epoch: _p, ...plain } = c;
  /** The change again, over the server's row now; what was sent before stays known. */
  const over = (r: ServerRow): OfflineChange => ({
    ...plain,
    state: "waiting",
    reason: null,
    sent: null,
    base_revision: r.revision,
    ...extras({ files: c.files, earlier: union(c.earlier, c.sent ? [markOf(c.sent.data)] : []), base_mark: base?.base_mark, base_epoch: base?.base_epoch }),
  });
  switch (answer) {
    case "keep-other":
    case "discard":
      return removeChange(list, changeId);
    case "keep-mine":
      // A new item that arrived is an edit from here.
      return replaceChange(list, { ...over(row!), kind: "edit", item: stored ? itemToSend(c, stored, at) : c.item });
    case "trash-anyway": {
      if (!row) return removeChange(list, changeId);
      // The other version goes to the trash as it is, with the password saved here in its history. It follows an item
      // moved to another vault meanwhile (it is held there if it can't go).
      const theirs = stored && c.item ? setAttachments(keepingPasswords(stored, c.item, at), applyFileDelta(stored, c.item, c.files ?? NO_FILES)) : null;
      return replaceChange(list, { ...over(row), kind: "trash", vault_id: row.vault_id, item: theirs && !sameItem(theirs, stored) ? theirs : null });
    }
    case "keep-both":
    case "save-new": {
      const item = stripAttachments(c.item as Item);
      const named = answer === "keep-both" ? { ...item, name: `${item.name}${OFFLINE_COPY_SUFFIX}` } : item;
      const next = replaceChange(list, { ...plain, kind: "create", item_id: newId, base_revision: null, item: named, sent: null, state: "waiting", reason: null });
      if (!row || !stored || !c.files?.added.length) return next;
      const listing: FileDelta = { added: c.files.added, removed: [] };
      const original: OfflineChange = {
        ...plain,
        id: `${c.id}-files`,
        kind: "edit",
        vault_id: row.vault_id,
        base_revision: row.revision,
        item: setAttachments(stored, applyFileDelta(stored, c.item as Item, listing)),
        sent: null,
        state: "waiting",
        reason: null,
        files: listing,
        files_only: true,
      };
      return { version: 1, changes: [...next.changes, original] };
    }
  }
}

// ------------------------------------------------------------------ showing

export interface Marker {
  state: ChangeState;
  text: string;
}

export function markerOf(c: OfflineChange): Marker {
  if (c.state === "held") return { state: "held", text: `Not sent: ${c.reason ?? "try again later."}` };
  if (c.state === "conflict") return { state: "conflict", text: c.reason === DELETED_TEXT || c.reason === TRASHED_TEXT || c.reason === MOVED_TEXT ? c.reason : CONFLICT_TEXT };
  return { state: "waiting", text: WAITING_TEXT };
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many.replace("N", String(n)));

/** The sync status lines: changes waiting (waiting or held), and those that need a decision. */
export function statusLines(list: ChangeList): { waiting: string | null; decisions: string | null } {
  const decisions = list.changes.filter((c) => c.state === "conflict").length;
  const waiting = list.changes.length - decisions;
  return {
    waiting: waiting ? plural(waiting, "1 change waiting to sync", "N changes waiting to sync") : null,
    decisions: decisions ? plural(decisions, "1 change needs your decision", "N changes need your decision") : null,
  };
}

/** The warning before the list is deleted (sign-out, change server, delete account); n unknown while locked. */
export function lostText(n: number | null): string {
  if (n === null) return "Changes made on this device haven't been sent and will be lost.";
  return plural(n, "1 change hasn't been sent and will be lost.", "N changes haven't been sent and will be lost.");
}

const trashedAt = (c: OfflineChange) => Math.max(1, Math.floor(c.created_at / 1000));

/**
 * The vault's items with the list applied on top: created items appear, edits show the new content, trashed items
 * are in the trash. An edit whose item the server no longer has is shown from the change (so it can be decided).
 * An item shown from its change has the revision that change started from: the server may hold a newer version by now
 * that nobody here has seen, and what is made from the shown one isn't about that. `vaults`: the vaults shown (changes
 * into others aren't). The result is sorted with `compare`.
 */
export function overlay(items: readonly VaultEntry[], list: ChangeList, vaults: ReadonlySet<string>, compare: (a: VaultEntry, b: VaultEntry) => number): VaultEntry[] {
  if (!list.changes.length) return items as VaultEntry[];
  const byItem = new Map(list.changes.map((c) => [c.item_id, c]));
  const out: VaultEntry[] = [];
  const shown = new Set<string>();
  for (const e of items) {
    const c = byItem.get(e.id);
    shown.add(e.id);
    if (!c) out.push(e);
    else if (c.kind === "trash") out.push({ ...e, revision: c.item ? (c.base_revision ?? 0) : e.revision, item: c.item ?? e.item, deletedAt: e.deletedAt ?? trashedAt(c) });
    else if (c.item) out.push({ ...e, revision: c.base_revision ?? 0, item: c.item });
    else out.push(e);
  }
  for (const c of list.changes) {
    if (shown.has(c.item_id) || !c.item || !vaults.has(c.vault_id)) continue;
    out.push({ id: c.item_id, item: c.item, vaultId: c.vault_id, revision: 0, deletedAt: c.kind === "trash" ? trashedAt(c) : null, enc: { id: c.item_id, vault_id: c.vault_id, key: "", data: "" } });
  }
  return out.sort(compare);
}

// ------------------------------------------------------------------ differences

export interface FieldDiff {
  label: string;
  mine: string;
  other: string;
  secret: boolean;
  differs: boolean;
}

/** The fields of both versions, in the item page's order, with the ones that differ marked. */
export function diffFields(mine: Item | null, other: Item | null): FieldDiff[] {
  const rows: FieldDiff[] = [];
  const add = (label: string, a: string | undefined | null, b: string | undefined | null, secret = false) => {
    const x = a ?? "";
    const y = b ?? "";
    if (!x && !y) return;
    rows.push({ label, mine: x, other: y, secret, differs: x !== y });
  };
  add("Name", mine?.name, other?.name);
  add("Username", mine?.login?.username, other?.login?.username);
  add("Password", mine?.login?.password, other?.login?.password, true);
  add("Websites", mine?.login?.urls.map((u) => u.url).filter(Boolean).join("\n"), other?.login?.urls.map((u) => u.url).filter(Boolean).join("\n"));
  add("Setup key", mine?.login?.totp, other?.login?.totp, true);
  const passkeys = (i: Item | null) => String(i?.login?.passkeys?.length || "");
  const ids = (i: Item | null) => (i?.login?.passkeys ?? []).map((k) => k.credential_id).sort();
  // As many, but not the same ones: only one version's can stay.
  const otherKeys = !!mine && !!other && passkeys(mine) === passkeys(other) && !sameValue(ids(mine), ids(other));
  add("Passkeys", passkeys(mine), otherKeys ? `${passkeys(other)} (not the same)` : passkeys(other));
  add("Cardholder name", mine?.card?.cardholder_name, other?.card?.cardholder_name);
  add("Card number", mine?.card?.number, other?.card?.number, true);
  const exp = (i: Item | null) => (i?.card && (i.card.exp_month || i.card.exp_year) ? `${i.card.exp_month}/${i.card.exp_year}` : "");
  add("Expires", exp(mine), exp(other));
  add("Security code", mine?.card?.code, other?.card?.code, true);
  const person = (i: Item | null) => (i?.identity ? [i.identity.title, i.identity.first_name, i.identity.middle_name, i.identity.last_name].filter(Boolean).join(" ") : "");
  add("Full name", person(mine), person(other));
  add("Email", mine?.identity?.email, other?.identity?.email);
  add("Phone", mine?.identity?.phone, other?.identity?.phone);
  const address = (i: Item | null) =>
    i?.identity ? [i.identity.address1, i.identity.address2, i.identity.city, i.identity.state, i.identity.postal_code, i.identity.country].filter(Boolean).join(", ") : "";
  add("Address", address(mine), address(other));
  add("Public key", mine?.ssh_key?.public_key, other?.ssh_key?.public_key);
  add("Private key", mine?.ssh_key?.private_key, other?.ssh_key?.private_key, true);
  add("Notes", mine?.notes, other?.notes);
  add("Folder", mine?.folder, other?.folder);
  const names = [...new Set([...(mine?.fields ?? []), ...(other?.fields ?? [])].map((f) => f.name))];
  for (const name of names) {
    const a = mine?.fields.find((f) => f.name === name);
    const b = other?.fields.find((f) => f.name === name);
    add(name || "Field", a?.value, b?.value, a?.type === "hidden" || b?.type === "hidden");
  }
  // Only a file the other version doesn't list: it goes with this one.
  const theirs = readAttachments(other);
  const here = readAttachments(mine).filter((a) => !theirs.some((b) => b.id.toLowerCase() === a.id.toLowerCase()));
  if (here.length) add("Attached files", here.map((a) => a.name).join("\n"), theirs.map((a) => a.name).join("\n"));
  add("Favorite", mine?.favorite ? "Yes" : "", other?.favorite ? "Yes" : "");
  // What has no row of its own is never dropped without a word either.
  if (mine && other && !sameValue(withoutRow(mine), withoutRow(other))) rows.push({ label: "Other details", mine: "Not the same", other: "Not the same", secret: false, differs: true });
  return rows;
}

/** What `diffFields` has no row for: how websites match, tags, the smaller fields of cards and identities, repeated field names. */
function withoutRow(i: Item): unknown {
  const { title: _t, first_name: _f, middle_name: _m, last_name: _l, email: _e, phone: _p, address1: _1, address2: _2, city: _c, state: _s, postal_code: _z, country: _n, ...identity } = i.identity ?? emptyIdentity;
  const named = new Set<string>();
  const repeated = i.fields.filter((f) => named.has(f.name) || !named.add(f.name));
  return {
    urls: i.login?.urls.filter((u) => u.url),
    brand: i.card?.brand || undefined,
    identity,
    tags: i.tags,
    types: i.fields.map((f) => [f.name, f.type]).sort(),
    repeated,
  };
}
