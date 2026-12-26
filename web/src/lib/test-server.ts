/**
 * Tests only: a fake server that behaves like the real one (`crates/server/src/vault/items.rs`) for item writes, with
 * vault manifests and delta sync and without, another device that writes to it, and a line that can fail in every way.
 * The test file mocks `./api` itself and hands its hooks over with `useServer` (Vitest hoists mocks per file).
 */
import { expect, vi } from "vitest";
import * as core from "../wasm/passauth_core";
import { ApiError, UnreachableError } from "./api";
import { loadCore, signedVectors, unb64, vectorAccounts, type SignedVectors } from "./test-core";
import type { Item } from "./types";
import { boot, getState, lock, restoreUnlocked } from "./vault";

export type Opts = { method?: string; body?: unknown };
export interface ApiHooks {
  handler: null | ((path: string, opts: Opts) => Promise<unknown>);
  config: { features: string[]; limits: object };
}
let h: ApiHooks;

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

export async function useServer(hooks: ApiHooks) {
  h = hooks;
  await loadCore();
  v = await signedVectors();
  alice = vectorAccounts(v).get("alice")!;
  vi.spyOn(core.Account.prototype, "matchesBundle").mockImplementation(() => true);
}

/** How a request of this device ends. `LostAndDown`: it arrived, and after it nothing answers any more. */
export const ANSWERS = ["Fine", "FailedButArrived", "Lost", "LostAndDown", "NeverArrived", "Offline"] as const;
export type Answer = (typeof ANSWERS)[number];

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
  epoch: number;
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
export let plain = false;
export const A = () => v.vault.id;
export const B = "00000000-0000-4000-8000-0000000000b2";
let clock = 1;
let vaults: Map<string, VaultState>;
export let keys: Map<string, core.VaultKey>;
export let items: Map<string, Row>;
let tombs: { id: string; vault_id: string; at: number }[];
let pins: { key_pins: string | null; seq: number };
/** Files the server was asked to delete. */
export let filesGone: Set<string>;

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
      key_epoch: x.epoch,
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
export function handle(path: string, method: string, b: Record<string, unknown>): unknown {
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
  // Encrypted with a key that was replaced meanwhile: refused before anything else.
  if (typeof b.key_epoch === "number" && b.key_epoch !== vaults.get(b.vault_id as string)!.epoch) throw err(409, "vault_key_changed");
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
export const there = (id: string): Item | null => {
  const r = items.get(id);
  return r ? (keys.get(r.vault_id)!.decryptItem({ id, vault_id: r.vault_id, key: r.item_key, data: r.data }) as Item) : null;
};

/** Another device writes the item the right way, its vaults' manifests included. `next` null: deleted for good. */
export function elsewhere(id: string, next: { item?: Item; trashed?: boolean; to?: string } | null) {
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
      const m = keys.get(vaultId)!.manifestNext(vaultId, x.epoch, x.manifestSeq, x.manifestPrev!, x.manifest!, vaultId === from ? [line(old!)] : [], row && vaultId === to ? [line(row)] : []);
      setManifest(x, m as { seq: number; prev: string; sealed: string });
    }
    bump(vaultId);
  }
  if (old && from !== to) tombs.push({ id, vault_id: from!, at: clock });
  if (row) items.set(id, { ...row, revision: clock * 1000, at: clock });
  else items.delete(id);
}

/** Another device replaces the vault's key: every item is encrypted again and gets a new revision, though nobody changed it. */
export function newKey(vaultId: string) {
  const x = vaults.get(vaultId)!;
  const nv = alice.account.newVaultKey(vaultId);
  const fresh = nv.takeKey();
  const mine = [...items.values()].filter((r) => r.vault_id === vaultId);
  const again = mine.map((r) => ({ ...r, ...(fresh.encryptItem(there(r.id)!, r.id, vaultId) as { key: string; data: string }) }));
  bump(vaultId);
  for (const { key, ...r } of again as (Row & { key: string })[]) items.set(r.id, { ...r, item_key: key, revision: clock * 1000, at: clock });
  Object.assign(x, { epoch: x.epoch + 1, wrapped: nv.wrapped, meta: fresh.encryptMeta(vaultId, { name: vaultId === B ? "Second" : "Personal" }) });
  if (x.manifestSeq > 0)
    setManifest(x, fresh.manifestStart(vaultId, x.epoch, x.manifestSeq + 1, linkOf(x), again.map((r) => ({ id: r.id, data: r.data, deleted_at: r.deleted_at }))) as { seq: number; prev: string; sealed: string });
  keys.get(vaultId)!.free();
  keys.set(vaultId, fresh);
}

// ---------------------------------------------------------------- the line

let how: Answer = "Fine";
let down = false;
export function ends(as: Answer) {
  how = as;
  down = false;
  net.onLine = as !== "Offline";
}
/** Writes that wait on the line, by their method: whatever happens until the returned function is called, happens meanwhile. */
const gates = new Set<{ method: string; one: boolean; open: Promise<void> }>();
/** `one`: only the next one waits, those after it pass. */
export function holdWrites(method: "POST" | "PUT" | "DELETE", one = false): () => void {
  let letGo = () => {};
  const gate = { method, one, open: new Promise<void>((done) => (letGo = done)) };
  gates.add(gate);
  return () => {
    gates.delete(gate);
    letGo();
  };
}
async function request(path: string, opts: Opts): Promise<unknown> {
  const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
  const write = path.startsWith("/items") && method !== "GET";
  for (const g of write ? [...gates] : [])
    if (g.method === method) {
      if (g.one) gates.delete(g);
      await g.open;
    }
  if (how === "Offline" || down || (write && how === "NeverArrived")) throw new UnreachableError();
  const out = structuredClone(handle(path, method, structuredClone((opts.body ?? {}) as Record<string, unknown>)));
  if (!write || how === "Fine") return out;
  if (how === "FailedButArrived") throw err(500, "internal");
  if (how === "LostAndDown") down = true;
  throw new UnreachableError();
}

/** A new account on a new server, unlocked. `old`: a server without vault manifests and delta sync. */
export async function world(old: boolean) {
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
  const vault = (id: string, key: core.VaultKey, wrapped: string, name: string): VaultState => ({ id, meta: key.encryptMeta(id, { name }), wrapped, epoch: 0, seq: 1, manifest: null, manifestSeq: 0, manifestPrev: null, log: [] });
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
  await unlock();
  expect(getState().status).toBe("unlocked");
}

/** Unlock with the account's keys, as the desktop app and a reloaded extension do. */
export const unlock = () => restoreUnlocked(alice.id, unb64(v.accounts.find((x) => x.name === "alice")!.sessionBytes));
