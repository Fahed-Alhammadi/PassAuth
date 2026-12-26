/**
 * Every pair of changes on this device, with every way an answer can go missing and every change another device can make
 * in between (real core, a fake server that behaves like the real one, with vault manifests and delta sync and without).
 * Whatever happens, nothing disappears without a question or an error: no password, no star, no file and no change of
 * the other device, and no item is there twice.
 *
 * All cases take minutes, so a run takes every 41st (a prime, so every kind comes up). `PASSAUTH_ALL_CASES=1` in the
 * environment takes all: run them after a change to how items are saved or to the offline list.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as core from "../wasm/passauth_core";
import { loadCore, signedVectors, unb64, vectorAccounts, type SignedVectors } from "./test-core";

type Opts = { method?: string; body?: unknown };
const h = vi.hoisted(() => ({
  handler: null as null | ((path: string, opts: Opts) => Promise<unknown>),
  config: { features: [] as string[], limits: {} },
}));
vi.mock("./api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("./api")>();
  return {
    ...orig,
    api: (path: string, opts?: Opts) => h.handler!(path, opts ?? {}),
    getTokens: () => ({ access: "access", refresh: "refresh" }),
    setTokens: () => {},
    knownPublicConfig: () => h.config,
    loadPublicConfig: async () => h.config,
    refreshPublicConfig: async () => h.config,
  };
});
class FakeSocket {
  close() {}
}
const storage = new Map<string, string>();
const net = { onLine: true };
vi.stubGlobal("WebSocket", FakeSocket);
vi.stubGlobal("navigator", net);
vi.stubGlobal("location", new URL("https://vault.example.test/"));
vi.stubGlobal("localStorage", {
  getItem: (k: string) => storage.get(k) ?? null,
  setItem: (k: string, v: string) => void storage.set(k, v),
  removeItem: (k: string) => void storage.delete(k),
});
// The pauses between tries of a file's listing take no time here.
const realTimeout = globalThis.setTimeout;
vi.stubGlobal("setTimeout", (fn: () => void, _ms?: number) => realTimeout(fn, 0));

import { ApiError, UnreachableError } from "./api";
import { readAttachments, addAttachments } from "./attachments";
import { listedAfterAll, listInItem } from "./files";
import { asNewItem, formQuestion, goOnFrom, openForm, sameAsForm, saveForm, type ItemForm } from "./item-form";
import { RESOLUTIONS, type Resolution } from "./offline-changes";
import { registerDesktop, type DesktopHooks } from "./platform";
import { ItemChanged } from "./trash";
import { emptyItem, type Attachment, type Item, type VaultEntry } from "./types";
import { boot, conflictView, discardChange, getState, lock, purgeItem, resolveChange, restoreItem, restoreUnlocked, senderIdle, sync, trashItem, updateItem } from "./vault";

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const ALL = env.PASSAUTH_ALL_CASES === "1";
const STEP = ALL ? 1 : 41;
/** `PASSAUTH_CASE="text"`: only the cases whose name holds it. */
const ONLY = env.PASSAUTH_CASE ?? "";
const TIMEOUT = 1_800_000;

// ------------------------------------------------------------- fake server

interface Row {
  id: string;
  vault_id: string;
  item_key: string;
  data: string;
  revision: number;
  deleted_at: number | null;
  created_at: number;
  updated_at: number;
  at: number;
}
interface VaultState {
  id: string;
  meta: string;
  wrapped: string;
  seq: number;
  manifest: string | null;
  manifestSeq: number;
  manifestPrev: string | null;
  log: { seq: number; prev: string; digest: string }[];
}
interface Entry {
  vault_id: string;
  seq: number;
  prev: string;
  sealed: string;
}
let v: SignedVectors;
let alice: { id: string; account: core.Account; record: core.IdentityRecord };
let plain = false;
const A = () => v.vault.id;
const B = "00000000-0000-4000-8000-0000000000b2";
let clock = 1;
let vaults: Map<string, VaultState>;
let keys: Map<string, core.VaultKey>;
let items: Map<string, Row>;
let tombs: { id: string; vault_id: string; at: number }[];
let pins: { key_pins: string | null; seq: number };
/** Files the server was asked to delete. */
let filesGone: Set<string>;

const err = (status: number, code: string) => new ApiError(status, code, code, undefined, undefined, { error: code });
const linkOf = (x: VaultState): string | null => (x.manifestSeq > 0 ? core.manifestLink(x.manifestSeq, x.manifestPrev!, x.manifest!) : null);
function setManifest(x: VaultState, m: { seq: number; prev: string; sealed: string }) {
  Object.assign(x, { manifest: m.sealed, manifestSeq: m.seq, manifestPrev: m.prev });
  x.log.push({ seq: m.seq, prev: m.prev, digest: core.manifestDataHash(m.sealed) });
}
const bump = (id: string) => {
  clock++;
  return ++vaults.get(id)!.seq;
};
function checkManifests(affected: string[], sent: Entry[]) {
  for (const m of sent) {
    const x = vaults.get(m.vault_id)!;
    if (x.manifestSeq === 0 || m.seq !== x.manifestSeq + 1 || m.prev !== linkOf(x)) throw err(409, "manifest_conflict");
  }
  for (const id of affected) if (vaults.get(id)!.manifestSeq > 0 && !sent.some((m) => m.vault_id === id)) throw err(400, "manifest_required");
}
const answer = (vaultId: string, seq = vaults.get(vaultId)!.seq) => ({ revision: clock * 1000, vault_seq: seq, manifest_seq: vaults.get(vaultId)!.manifestSeq, manifest_link: linkOf(vaults.get(vaultId)!) });

function syncAnswer(since: number | null) {
  return {
    revision: clock,
    ...(plain ? {} : { cursor: `c${clock}` }),
    user: { id: alice.id, email: "alice@example.com", name: "Alice", email_verified: true, identity: alice.record, key_pins_seq: pins.seq },
    bundle: { account_id: alice.id },
    vaults: [...vaults.values()].map((x) => ({
      id: x.id,
      meta: x.meta,
      role: "owner",
      wrapped_key: x.wrapped,
      key_kind: "account",
      rotation_pending: 0,
      key_epoch: 0,
      member_roster: null,
      member_roster_seq: 0,
      share: null,
      ...(plain ? {} : { seq: x.seq, manifest: x.manifest, manifest_seq: x.manifestSeq, manifest_prev: x.manifestSeq > 0 ? x.manifestPrev : null, manifest_ok: true }),
    })),
    items: [...items.values()].filter((r) => since === null || r.at > since).map(({ at: _at, ...r }) => r),
    invitations: [],
    server_time: 100_000_000,
    trash_days: 0,
    ...(since === null ? {} : { delta: true, deleted: tombs.filter((t) => t.at > since).map(({ id, vault_id }) => ({ id, vault_id })), reset: [] }),
  };
}

/** The requests that matter here, with the answers and refusals of `crates/server/src/vault/items.rs`. */
function handle(path: string, method: string, b: Record<string, unknown>): unknown {
  if (path === "/sync") return syncAnswer(null);
  if (path.startsWith("/sync?since=")) return syncAnswer(Number(decodeURIComponent(path.split("=")[1]).slice(1)));
  if (path === "/sync/revision") return { revision: clock };
  if (path === "/account") return {};
  if (path === "/account/identity") return { ok: true, created: false };
  if (path === "/account/key-pins") {
    if (method === "GET") return pins;
    pins = { key_pins: b.key_pins as string, seq: b.seq as number };
    return { seq: b.seq };
  }
  const log = /^\/vaults\/([^/]+)\/manifest-log\?after=(\d+)$/.exec(path);
  if (log) return { entries: vaults.get(log[1])!.log.filter((e) => e.seq > Number(log[2])), more: false };
  const file = /^\/attachments\/([^/]+)$/.exec(path);
  if (file && method === "DELETE") {
    filesGone.add(file[1]);
    return {};
  }
  const [bare, query = ""] = path.split("?");
  const q = new URLSearchParams(query);
  const [, , id = b.id as string, rest] = bare.split("/");
  if (!bare.startsWith("/items")) throw err(404, "not_found");
  const have = items.get(id);
  if (bare === "/items") {
    const to = b.vault_id as string;
    if (have) {
      if (have.data !== b.data) throw err(409, "item_exists");
      return { ...answer(to), revision: have.revision };
    }
    const sent = (b.manifests ?? []) as Entry[];
    checkManifests([to], sent);
    bump(to);
    sent.forEach((m) => setManifest(vaults.get(m.vault_id)!, m));
    items.set(id, { id, vault_id: to, item_key: b.key as string, data: b.data as string, revision: clock * 1000, deleted_at: null, created_at: 1, updated_at: 1, at: clock });
    return answer(to);
  }
  if (!have) throw err(404, "not_found");
  if (method === "PUT") {
    if (b.revision !== have.revision) throw err(409, "revision_conflict");
    const to = b.vault_id as string;
    const sent = (b.manifests ?? []) as Entry[];
    const affected = [...new Set([have.vault_id, to])];
    checkManifests(affected, sent);
    affected.forEach(bump);
    sent.forEach((m) => setManifest(vaults.get(m.vault_id)!, m));
    if (have.vault_id !== to) tombs.push({ id, vault_id: have.vault_id, at: clock });
    items.set(id, { ...have, vault_id: to, item_key: b.key as string, data: b.data as string, revision: clock * 1000, at: clock });
    return answer(to);
  }
  if (q.has("revision") && Number(q.get("revision")) !== have.revision) throw err(409, "revision_conflict");
  const sent: Entry[] = q.has("manifest_seq") ? [{ vault_id: have.vault_id, seq: Number(q.get("manifest_seq")), prev: q.get("manifest_prev")!, sealed: q.get("manifest")! }] : [];
  checkManifests([have.vault_id], sent);
  bump(have.vault_id);
  sent.forEach((m) => setManifest(vaults.get(m.vault_id)!, m));
  if (rest === "permanent") {
    items.delete(id);
    tombs.push({ id, vault_id: have.vault_id, at: clock });
  } else items.set(id, { ...have, deleted_at: rest === "restore" ? null : 100_000_000, revision: clock * 1000, at: clock });
  return answer(have.vault_id);
}

// ---------------------------------------------------------- another device

/** What the server holds of an item, opened. */
const there = (id: string): Item | null => {
  const r = items.get(id);
  return r ? (keys.get(r.vault_id)!.decryptItem({ id, vault_id: r.vault_id, key: r.item_key, data: r.data }) as Item) : null;
};

/** Another device writes the item the right way, its vaults' manifests included. `next` null: deleted for good. */
function elsewhere(id: string, next: { item?: Item; trashed?: boolean; to?: string } | null) {
  const old = items.get(id);
  const from = old?.vault_id;
  const to = next === null ? undefined : (next.to ?? from ?? A());
  let row: Row | null = null;
  if (next && to) {
    const enc = next.item || to !== from ? (keys.get(to)!.encryptItem(next.item ?? there(id)!, id, to) as { key: string; data: string }) : { key: old!.item_key, data: old!.data };
    const deleted_at = next.trashed === undefined ? (old?.deleted_at ?? null) : next.trashed ? 100_000_000 : null;
    row = { id, vault_id: to, item_key: enc.key, data: enc.data, revision: 0, deleted_at, created_at: 1, updated_at: 1, at: 0 };
  }
  const line = (r: Row) => ({ id, data: r.data, deleted_at: r.deleted_at });
  for (const vaultId of new Set([from, to])) {
    if (!vaultId) continue;
    const x = vaults.get(vaultId)!;
    if (x.manifestSeq > 0) {
      const m = keys.get(vaultId)!.manifestNext(vaultId, 0, x.manifestSeq, x.manifestPrev!, x.manifest!, vaultId === from ? [line(old!)] : [], row && vaultId === to ? [line(row)] : []);
      setManifest(x, m as { seq: number; prev: string; sealed: string });
    }
    bump(vaultId);
  }
  if (old && from !== to) tombs.push({ id, vault_id: from!, at: clock });
  if (row) items.set(id, { ...row, revision: clock * 1000, at: clock });
  else items.delete(id);
}

// ------------------------------------------------------------- the stories

const OPS = ["Nothing", "Create", "Edit", "SameForm", "Star", "Trash", "Restore", "Purge", "File", "Move"] as const;
type Op = (typeof OPS)[number];
/** How a request of this device ends. `LostAndDown`: it arrived, and after it nothing answers any more. */
const ANSWERS = ["Fine", "FailedButArrived", "Lost", "LostAndDown", "NeverArrived", "Offline"] as const;
type Answer = (typeof ANSWERS)[number];
const OTHERS = ["Nothing", "Edit", "File", "Trash", "Restore", "Delete", "RestoreAndEdit", "Move"] as const;
type Other = (typeof OTHERS)[number];

let how: Answer = "Fine";
let down = false;
function ends(as: Answer) {
  how = as;
  down = false;
  net.onLine = as !== "Offline";
}
async function request(path: string, opts: Opts): Promise<unknown> {
  const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
  const write = path.startsWith("/items") && method !== "GET";
  if (how === "Offline" || down || (write && how === "NeverArrived")) throw new UnreachableError();
  const out = structuredClone(handle(path, method, structuredClone((opts.body ?? {}) as Record<string, unknown>)));
  if (!write || how === "Fine") return out;
  if (how === "FailedButArrived") throw err(500, "internal");
  if (how === "LostAndDown") down = true;
  throw new UnreachableError();
}

const login = (name: string, password: string): Item => {
  const i = emptyItem("login");
  return { ...i, name, login: { ...i.login!, password } };
};
const passwords = (i: Item | null | undefined): string[] => (i ? [i.login!.password, ...i.password_history.map((p) => p.password)] : []);
const files = (i: Item | null | undefined): string[] => readAttachments(i).map((a) => a.name);
const file = (name: string): Attachment => ({ id: core.newId(), name, size: 1, key: "k" });

const wrong: string[] = [];
let cases = 0;
let told = 0;

/** One item's life: what was typed or added where, and what must be found at the end. */
class Story {
  id = "";
  form: ItemForm | null = null;
  /** What the form holds, apart from the password typed last. */
  draft: Item | null = null;
  /** The new item's form is still open: its save failed. */
  typed = new Set<string>();
  added = new Set<string>();
  ids = new Map<string, string>();
  /** The other device's note: gone means its change was overwritten. */
  note: string | null = null;
  starred = false;
  asked = false;
  deleted = false;
  /** Trashed here without having seen the other device's note. */
  blind = false;
  trashedHere: boolean | null = null;
  /** Another device took it out of the trash last. */
  restoredThere = false;
  most = 1;
  n = 0;
  constructor(
    readonly what: string,
    readonly isNew: boolean,
  ) {}

  get shown(): VaultEntry | undefined {
    return getState().items.find((e) => e.id === this.id);
  }
  get trashed(): boolean {
    return (items.get(this.id)?.deleted_at ?? null) !== null;
  }
  open(entry?: VaultEntry) {
    this.form = openForm(entry);
    this.draft = entry ? structuredClone(entry.item) : login("Item", "");
    this.id = this.form.id;
  }
  typedIn(password: string): Item {
    return { ...this.draft!, login: { ...this.draft!.login!, password } };
  }

  async act(op: Op, as: Answer) {
    ends(as);
    const password = `${op}-${this.n++}`;
    const e = this.shown;
    const live = e && e.deletedAt === null ? e : undefined;
    const binned = e && e.deletedAt !== null ? e : undefined;
    let may = "";
    let name = "";
    let failed: unknown = null;
    if (op === "Trash" && live) {
      this.restoredThere = false;
      this.trashedHere = null;
    }
    const unseen = this.note !== null && !!e && e.item.notes !== this.note;
    try {
      switch (op) {
        case "Create":
          this.open();
          may = password;
          await saveForm(this.form!, this.typedIn(password), A());
          break;
        case "Edit":
          if (!live) break;
          this.open(live);
          may = password;
          await saveForm(this.form!, this.typedIn(password), live.vaultId);
          break;
        case "SameForm":
          if (!this.form) break;
          // As the page does when a sync shows another version there is nothing to decide about.
          if (this.form.base && e && sameAsForm(this.form, e)) this.form = goOnFrom(this.form, e);
          may = password;
          await saveForm(this.form, this.typedIn(password), this.form.openedIn ?? A());
          break;
        case "Star":
          if (!live) break;
          await updateItem(live, { ...live.item, favorite: true });
          this.starred = true;
          break;
        case "Trash":
          if (!live) break;
          await trashItem(live);
          this.trashedHere = true;
          this.blind = unseen;
          break;
        case "Restore":
          if (!binned) break;
          // Only a move to the trash that never went out is taken back, without a connection: another device's own stands.
          this.trashedHere = as === "Offline" && this.change && !this.change.trash_sent && !this.change.item ? null : false;
          await restoreItem(binned);
          break;
        case "Purge":
          if (!binned) break;
          await purgeItem(binned);
          break;
        case "Move":
          if (live) await updateItem(live, live.item, live.vaultId === B ? A() : B);
          break;
        case "File": {
          if (!live) break;
          const att = file(password);
          this.ids.set(password, att.id);
          name = password;
          try {
            await listInItem(this.id, att);
          } catch (x) {
            if (!(await listedAfterAll(this.id, att.id))) throw x;
          }
          break;
        }
        case "Nothing":
      }
    } catch (x) {
      failed = x;
    }
    if (failed && !(failed instanceof Error)) throw failed;
    if (!failed && may) this.typed.add(may);
    if (!failed && name) this.added.add(name);
    if (failed && op === "Restore") this.trashedHere = null;
    if (failed instanceof ItemChanged) this.asked = true;
    // A programming error isn't a message for the user.
    if (failed instanceof TypeError || failed instanceof ReferenceError) throw failed;
    if (op === "Purge" && binned && !items.has(this.id) && !this.deleted) {
      // What the user saw may go.
      passwords(binned.item).forEach((p) => this.typed.delete(p));
      files(binned.item).forEach((f) => this.added.delete(f));
      if (binned.item.notes === this.note) this.note = null;
      this.deleted = true;
    }
    await senderIdle();
  }

  elsewhere(o: Other) {
    const now = there(this.id);
    if (o === "Nothing" || !now) return;
    const trashed = this.trashed;
    switch (o) {
      case "Edit":
      case "RestoreAndEdit": {
        if (trashed === (o === "Edit")) return;
        const p = `theirs-${this.n++}`;
        elsewhere(this.id, {
          trashed: false,
          item: { ...now, notes: `note ${p}`, login: { ...now.login!, password: p }, password_history: [{ password: now.login!.password, changed_at: 1 }, ...now.password_history] },
        });
        this.typed.add(p);
        this.note = `note ${p}`;
        if (trashed) {
          this.trashedHere = null;
          this.restoredThere = true;
        }
        return;
      }
      case "File": {
        if (trashed) return;
        const name = `theirs-${this.n++}`;
        const att = file(name);
        this.ids.set(name, att.id);
        elsewhere(this.id, { item: addAttachments(now, [att]) });
        this.added.add(name);
        return;
      }
      case "Trash":
        if (trashed) return;
        elsewhere(this.id, { trashed: true });
        this.trashedHere = null;
        this.restoredThere = false;
        return;
      case "Restore":
        if (!trashed) return;
        elsewhere(this.id, { trashed: false });
        this.trashedHere = null;
        this.restoredThere = true;
        return;
      case "Delete":
        passwords(now).forEach((p) => this.typed.delete(p));
        // The server deletes every file of the item, listed or not.
        this.added.clear();
        this.note = null;
        this.deleted = true;
        elsewhere(this.id, null);
        return;
      case "Move":
        if (!trashed) elsewhere(this.id, { to: items.get(this.id)!.vault_id === B ? A() : B });
    }
  }

  async look() {
    ends("Fine");
    await sync();
    await senderIdle();
  }

  async settle() {
    for (let i = 0; i < 3; i++) await this.look();
    const left = getState().offlineChanges.filter((c) => c.state !== "conflict");
    if (left.length) wrong.push(`${this.what}: still waiting: ${left.map((c) => `${c.kind} ${c.state} ${c.reason}`).join()}`);
  }

  get change() {
    return getState().offlineChanges.find((c) => c.item_id === this.id);
  }

  /** Everything there is of the item: on the server and waiting here. */
  check() {
    cases++;
    const at = there(this.id);
    const c = this.change;
    const question = this.asked || !!c;
    const bad = (why: string) =>
      wrong.push(`${this.what}: ${why} (server ${at ? passwords(at).join("<") : "none"}, files ${files(at).join()}, ${this.trashed ? "in the trash" : "live"}, waits ${c?.kind} ${c?.state} ${passwords(c?.item).join("<")})`);
    const all = [...items.keys()].flatMap((id) => passwords(there(id)));
    for (const p of this.typed) if (!all.includes(p) && !passwords(c?.item).includes(p)) bad(`password ${p} is gone`);
    for (const f of this.added) {
      if (!files(at).includes(f) && !files(c?.item).includes(f)) bad(`file ${f} is gone`);
      if (filesGone.has(this.ids.get(f)!)) bad(`file ${f} was deleted`);
    }
    for (const f of files(at)) if (filesGone.has(this.ids.get(f)!)) bad(`file ${f} is listed, but was deleted`);
    if (this.note !== null && at?.notes !== this.note) bad("the other device's note is gone");
    if (this.starred && !question && !this.deleted && !at?.favorite) bad("the star is gone");
    if (this.trashedHere === false && !question && this.trashed) bad("restored, and in the trash");
    if (this.restoredThere && this.trashed) bad("restored on the other device, and trashed again");
    if (this.blind && this.trashed && this.trashedHere && !question) bad("trashed without having seen the other device's change");
    if (items.size > this.most) bad(`${items.size} items`);
    if (this.deleted && !this.isNew && !question && at) bad("deleted for good and there again");
  }

  /** The user's answer to the question about a waiting change. */
  async decide(choice: Resolution, as: Answer): Promise<boolean> {
    const view = conflictView(this.id);
    if (!view || !RESOLUTIONS[view.kind].includes(choice)) return false;
    const mine = view.change.item;
    if (choice === "keep-mine") this.note = null;
    if (choice === "trash-anyway") this.restoredThere = false;
    if (choice === "keep-other" || choice === "discard") {
      const stay = passwords(there(this.id));
      passwords(mine).forEach((p) => stay.includes(p) || this.typed.delete(p));
      const listed = files(there(this.id));
      files(mine).forEach((f) => listed.includes(f) || this.added.delete(f));
      this.starred = false;
    }
    if (choice === "keep-both" || choice === "save-new") {
      this.most = 2;
      this.starred = false;
    }
    ends(as);
    await resolveChange(this.id, choice);
    await senderIdle();
    return true;
  }
}

async function story(what: string, isNew: boolean, trashed: boolean, body: (s: Story) => Promise<void>) {
  if (told++ % STEP !== 0 || !what.includes(ONLY)) return;
  // Without manifests a device never forgets an item's counter: a new unlock now and then keeps the run fast.
  if (cases % 500 === 499) await world(plain);
  const s = new Story(what, isNew);
  if (!isNew) {
    s.id = core.newId();
    elsewhere(s.id, { item: login("Item", "old"), trashed });
    ends("Fine");
    await sync();
    s.open(s.shown);
    s.typed.add("old");
  }
  try {
    await body(s);
    await s.settle();
    s.check();
  } catch (e) {
    wrong.push(`${what}: ${e instanceof Error ? (e.stack ?? e.message).split("\n").slice(0, 4).join(" | ") : String(e)}`);
  }
  ends("Fine");
  for (const c of getState().offlineChanges) await discardChange(c.item_id);
  for (const id of [...items.keys()]) elsewhere(id, null);
  await sync();
}

/** Two changes here, the other device's in between, seen before the second one or not. */
async function pairs(first: Op) {
  const trashed = first === "Restore" || first === "Purge";
  for (const h1 of ANSWERS)
    for (const other of OTHERS)
      for (const seen of [false, true])
        for (const second of OPS)
          for (const h2 of ANSWERS) {
            if (second === "Create" || (second === "Nothing" && h2 !== "Fine")) continue;
            await story(`${first}/${h1}, other ${other}, seen ${seen}, ${second}/${h2}`, first === "Create", trashed, async (s) => {
              await s.act(first, h1);
              s.elsewhere(other);
              if (seen) await s.look();
              await s.act(second, h2);
            });
          }
}

/**
 * Three changes: the first waits here, the sender's request for it ends in every way, and then the item is changed again,
 * also from the form that was open all the time.
 */
async function sentLater(first: Op) {
  const seconds: Op[] = ["Nothing", "Edit", "SameForm", "Star", "Trash", "File", "Move"];
  for (const h1 of ANSWERS)
    for (const second of seconds)
      for (const h2 of ["Fine", "Offline"] as const)
        for (const other of OTHERS)
          for (const third of [...seconds, "Restore"] as Op[])
            for (const late of [false, true]) {
              if (second === "Nothing" && h2 !== "Fine") continue;
              await story(`${first}/Offline, sent ${h1}, ${second}/${h2}, other ${other}, late ${late}, ${third}`, first === "Create", false, async (s) => {
                await s.act(first, "Offline");
                if (first === "Create") s.open(s.shown);
                if (!late) s.elsewhere(other);
                if (h1 !== "Offline") {
                  ends(h1);
                  await sync().catch(() => {});
                  await senderIdle();
                }
                await s.act(second, h2);
                if (late) {
                  s.elsewhere(other);
                  await s.look();
                }
                await s.act(third, "Fine");
              });
            }
}

const BEFORE: Other[][] = [["Edit"], ["File"], ["Edit", "File"], ["Trash"], ["Edit", "Trash"], ["Delete"], ["Move"]];
const AFTER: Other[] = ["Nothing", "Edit", "File", "Trash", "Delete"];

/** A question about a waiting change, every answer to it, every end of that answer's request, and one more change there. */
async function questions() {
  const here: Op[][] = [["Create"], ["Edit"], ["Star"], ["Trash"], ["File"], ["Edit", "Trash"], ["File", "Edit"], ["Create", "Edit", "Trash"], ["Star", "Edit"]];
  for (const ops of here)
    for (const o1 of BEFORE)
      for (const choice of ["keep-mine", "keep-other", "keep-both", "save-new", "discard", "trash-anyway"] as Resolution[])
        for (const as of ANSWERS)
          for (const o2 of AFTER)
            for (const before of [false, true])
              await story(`${ops.join("+")}, other ${o1.join("+")}, ${choice}/${as}, then ${o2}, before ${before}`, ops[0] === "Create", false, async (s) => {
                // A new item arrived without an answer; a file is attached online, and only its listing gets none.
                await s.act(ops[0], ops[0] === "Create" ? "LostAndDown" : ops[0] === "File" ? "NeverArrived" : "Offline");
                for (const op of ops.slice(1)) await s.act(op, "Offline");
                o1.forEach((o) => s.elsewhere(o));
                await s.settle();
                if (before) {
                  s.elsewhere(o2);
                  await s.look();
                }
                if (!(await s.decide(choice, as))) return;
                if (!before) s.elsewhere(o2);
                await s.settle();
                // Asked once more: the same answer, this time without trouble.
                await s.decide(choice, "Fine");
              });
}

/** The question in an open form, both answers to it, every end of the save that follows, and one more change there. */
async function formQuestions() {
  for (const isNew of [true, false])
    for (const h1 of ANSWERS)
      for (const o1 of BEFORE)
        for (const seen of [false, true])
          for (const mine of [true, false])
            for (const as of ANSWERS)
              for (const o2 of AFTER)
                for (const again of [false, true]) {
                  if (isNew && h1 === "Offline") continue;
                  await story(`form ${isNew ? "new" : "edit"}/${h1}, other ${o1.join("+")}, seen ${seen}, ${mine ? "keep mine" : "discard"}/${as}, then ${o2}, again ${again}`, isNew, false, async (s) => {
                    if (isNew) s.open();
                    const save = async (h: Answer) => {
                      const { form, n } = s;
                      ends(h);
                      const password = `form-${n}`;
                      s.n++;
                      try {
                        await saveForm(form!, s.typedIn(password), form!.openedIn ?? A());
                        s.typed.add(password);
                        s.form = null;
                      } catch (e) {
                        if (e instanceof TypeError) throw e;
                      }
                      await senderIdle();
                    };
                    const answer = () => {
                      if (!s.form) return;
                      const now = getState().items.find((e) => e.id === s.form!.id);
                      const q = formQuestion(s.form, now);
                      if (!q) return;
                      if (!mine) {
                        s.form = null;
                        return;
                      }
                      if (q === "changed") {
                        s.form = goOnFrom(s.form, now!);
                        s.note = null;
                      } else {
                        s.form = asNewItem(s.form, now);
                        s.most = 2;
                      }
                    };
                    await save(h1);
                    o1.forEach((o) => s.elsewhere(o));
                    if (seen) await s.look();
                    if (s.form) await save("Fine");
                    await s.look();
                    answer();
                    if (again) s.elsewhere(o2);
                    if (s.form) await save(as);
                    if (!again) s.elsewhere(o2);
                    await s.look();
                    answer();
                    if (s.form) await save("Fine");
                    // Typed and never saved is only fine when the user was told: the form is still open then.
                    if (mine && s.form && !formQuestion(s.form, getState().items.find((e) => e.id === s.form!.id))) wrong.push(`${s.what}: the form can't be saved and doesn't say why`);
                    // What waits here is asked about on its own.
                    if (s.change) s.asked = true;
                  });
                }
}

// ------------------------------------------------------------------- tests

beforeAll(async () => {
  await loadCore();
  v = await signedVectors();
  alice = vectorAccounts(v).get("alice")!;
  vi.spyOn(core.Account.prototype, "matchesBundle").mockImplementation(() => true);
});
afterAll(() => vi.unstubAllGlobals());

async function world(old: boolean) {
  plain = old;
  h.config = { features: old ? ["signed_sharing", "key_epoch"] : ["delta_sync", "signed_sharing", "key_epoch", "vault_manifest"], limits: {} };
  h.handler = request;
  lock();
  storage.clear();
  ends("Fine");
  const first = alice.account.openVaultKey(v.vault.id, v.vault.wrappedKey, "account", 0, true);
  const nv = alice.account.newVaultKey(B);
  const second = nv.takeKey();
  keys = new Map([
    [A(), first],
    [B, second],
  ]);
  const vault = (id: string, key: core.VaultKey, wrapped: string, name: string): VaultState => ({ id, meta: key.encryptMeta(id, { name }), wrapped, seq: 1, manifest: null, manifestSeq: 0, manifestPrev: null, log: [] });
  vaults = new Map([
    [A(), vault(A(), first, v.vault.wrappedKey, "Personal")],
    [B, vault(B, second, nv.wrapped, "Second")],
  ]);
  items = new Map();
  tombs = [];
  pins = { key_pins: null, seq: 0 };
  filesGone = new Set();
  if (!old) for (const [id, key] of keys) setManifest(vaults.get(id)!, key.manifestStart(id, 0, 1, null, []) as { seq: number; prev: string; sealed: string });
  await boot();
  await restoreUnlocked(alice.id, unb64(v.accounts.find((x) => x.name === "alice")!.sessionBytes));
  expect(getState().status).toBe("unlocked");
}

const table = (name: string, old: boolean, run: () => Promise<void>) =>
  it(
    name,
    async () => {
      await world(old);
      wrong.length = 0;
      cases = 0;
      await run();
      if (ALL) console.info(`${name}: ${cases} cases`);
      expect(wrong.slice(0, 40), `${wrong.length} of ${cases}`).toEqual([]);
      if (!ONLY) expect(cases).toBeGreaterThan(0);
    },
    TIMEOUT,
  );

const FIRSTS: Op[] = ["Create", "Edit", "Star", "Trash", "Restore", "Purge", "File", "Move"];

describe.each([
  ["a server with manifests", false],
  ["a server without", true],
] as const)("the browser, %s:", (_name, old) => {
  for (const first of FIRSTS) table(`${first}, then anything`, old, () => pairs(first));
  table("the question in a form", old, formQuestions);
});

// Last: a platform once registered stays for this file.
describe.each([
  ["a server with manifests", false],
  ["a server without", true],
] as const)("the desktop app, %s:", (_name, old) => {
  beforeAll(() => {
    const lists = new Map<string, string>();
    registerDesktop({
      secrets: { get: async () => null, set: async () => {}, delete: async () => {} },
      offlineChanges: { get: async (id: string) => lists.get(id) ?? null, set: async (id: string, x: string | null) => void (x ? lists.set(id, x) : lists.delete(id)) },
    } as unknown as DesktopHooks);
  });
  for (const first of FIRSTS) table(`${first}, then anything`, old, () => pairs(first));
  for (const first of ["Create", "Edit", "Star", "Trash", "File"] as Op[]) table(`${first} sent later`, old, () => sentLater(first));
  table("the question in a form", old, formQuestions);
  table("the question about a waiting change", old, questions);
});
