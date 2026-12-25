/**
 * Signed sharing flows (`signed-sharing.ts`) with the real core against a fake server: the signing identity at unlock
 * (own identity memory, pause), "me" from the core, key pins (compare-and-swap, merge, rollback, saved locally on every
 * change), every check of a vault row and an invitation and the attacks they refuse (planted rows → consent, epoch
 * rollbacks, forged signers, stripped rosters, tombstones, caps), the verdict cache, and the member review before
 * signing (version 1, missing people, automatic flows).
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as core from "../wasm/passauth_core";
import { loadCore, signedVectors, vectorAccounts, type SignedVectors } from "./test-core";

const h = vi.hoisted(() => {
  class ApiError extends Error {
    constructor(
      public status: number,
      public code: string,
      message: string,
    ) {
      super(message);
    }
  }
  const server = {
    /** The caller's user id. */
    user: "",
    identity: new Map<string, unknown>(),
    pins: new Map<string, { key_pins: string | null; seq: number }>(),
    rosters: new Map<string, string[]>(),
    /** Rosters per page (the real server sends 100). */
    pageSize: 100,
    calls: [] as string[],
    /** Next request fails like this once (by path prefix). */
    fail: null as null | { path: string; error: Error },
    /** Next request to this path is handled, but its answer is lost (a network error after the server stored it). */
    lose: null as null | string,
    /** `GET /vaults/{id}/members` answers per vault (200 unless set: the account is still in the vault). */
    members: new Map<string, number>(),
    /** What it answers (else nobody). */
    answers: new Map<string, unknown>(),
  };
  async function api(path: string, opts: { method?: string; body?: unknown } = {}): Promise<unknown> {
    const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
    server.calls.push(`${method} ${path}`);
    if (server.fail && path.startsWith(server.fail.path)) {
      const e = server.fail.error;
      server.fail = null;
      throw e;
    }
    if (path === "/account/identity" && method === "PUT") {
      const have = server.identity.get(server.user);
      if (have && JSON.stringify(have) !== JSON.stringify(opts.body)) throw new ApiError(409, "identity_exists", "exists");
      server.identity.set(server.user, opts.body);
      if (server.lose === path) {
        server.lose = null;
        throw new Error("network");
      }
      return { ok: true, created: !have };
    }
    if (path === "/account/key-pins") {
      const have = server.pins.get(server.user) ?? { key_pins: null, seq: 0 };
      if (method === "GET") return have;
      const b = opts.body as { key_pins: string; seq: number };
      if (b.seq !== have.seq + 1) throw new ApiError(409, "key_pins_changed", "changed");
      server.pins.set(server.user, { key_pins: b.key_pins, seq: b.seq });
      return { seq: b.seq };
    }
    const mem = /^\/vaults\/([^/]+)\/members$/.exec(path);
    if (mem && method === "GET") {
      const status = server.members.get(decodeURIComponent(mem[1])) ?? 200;
      if (status !== 200) throw new ApiError(status, status === 403 ? "forbidden" : "not_found", "gone");
      const answer = server.answers.get(decodeURIComponent(mem[1]));
      if (answer) return answer;
      return { members: [], key_epoch: 0, member_roster: null, member_roster_seq: 0 };
    }
    const m = /^\/vaults\/([^/]+)\/rosters\?after=(\d+)$/.exec(path);
    if (m) {
      const list = server.rosters.get(decodeURIComponent(m[1])) ?? [];
      const page = list.slice(Number(m[2]), Number(m[2]) + server.pageSize);
      return { rosters: page, latest: list.length, more: Number(m[2]) + page.length < list.length };
    }
    throw new ApiError(404, "not_found", `no route ${method} ${path}`);
  }
  return { server, ApiError, api };
});

vi.mock("./api", () => ({
  api: h.api,
  ApiError: h.ApiError,
  hasErrorCode: (e: unknown, code: string) => e instanceof h.ApiError && e.code === code,
}));

import {
  CHECK_LATER,
  KeyChangedError,
  RaceError,
  ReviewNeededError,
  acceptConsent,
  acceptInvitationTrust,
  CHANGED_SINCE_SHOWN,
  checksRemembered,
  consentAcceptable,
  consentDeclinable,
  endSigning,
  noteEmails,
  noteVaultsSeen,
  flushPins,
  identityFingerprint,
  invitationDeclinable,
  markDeclined,
  markLeft,
  recordOwnKey,
  personState,
  pinReviewed,
  pinsNotice,
  planChange,
  prepareSigning,
  fetchKeyEvidence,
  judgeKey,
  rememberGiven,
  signingProblem,
  signingReady,
  trustPerson,
  useStore,
  verifiedRoster,
  verifySnapshot,
  type Consent,
  type SignedInvitationRow,
  type SignedVaultRow,
  type VaultVerdict,
} from "./signed-sharing";
import {
  ACCOUNT_MISMATCH,
  HELD_INVITATION,
  MEMORY_UNREADABLE,
  NEW_DEVICE,
  STILL_CHECKING,
  seenKey,
  PINS_ROLLED_BACK,
  SHARING_PAUSED,
  TOO_MANY_CHANGES,
  TRUST_MEMORY_MISSING,
  VAULT_LEFT,
  VAULT_REFUSED,
  memoryKey,
  namesFromRows,
  pinsKey,
  readMemory,
  updateMemory,
  trustScope,
  type MembersAnswer,
  type PublicIdentity,
} from "./signing";

let v: SignedVectors;
let accounts: ReturnType<typeof vectorAccounts>;
let signers: Map<string, core.SigningIdentity>;
const local = new Map<string, string>();
const EMAIL: Record<string, string> = { alice: "alice@example.com", bob: "bob@example.com", carol: "carol@example.com", dave: "dave@example.com" };
const store = { get: (k: string) => local.get(k) ?? null, set: (k: string, val: string | null) => void (val === null ? local.delete(k) : local.set(k, val)) };

beforeAll(async () => {
  await loadCore();
  v = await signedVectors();
  accounts = vectorAccounts(v);
  signers = new Map([...accounts].map(([name, a]) => [name, a.account.openSigningIdentity(a.record)]));
  useStore(store);
});

beforeEach(() => {
  endSigning();
  local.clear();
  h.server.user = "";
  h.server.identity = new Map(v.accounts.map((a) => [a.id, a.record]));
  h.server.pins = new Map();
  h.server.rosters = new Map();
  h.server.pageSize = 100;
  h.server.calls = [];
  h.server.fail = null;
  h.server.lose = null;
  h.server.members = new Map();
  h.server.answers = new Map();
});

const acct = (name: string) => accounts.get(name)!;
const id = (name: string) => acct(name).id;
const pub = (name: string) => v.identities.find((i) => i.name === name)!.publicIdentity as PublicIdentity;
const VID = () => v.vault.id;
const vaultKey = () => acct("alice").account.openVaultKey(VID(), v.vault.wrappedKey, "account", 0, true);
const scope = (name: string) => trustScope("", id(name));

/** Unlock as `name`: the session's identity and key pins, as `vault.ts` does at every sync. */
async function as(name: string, user: { identity?: unknown; key_pins_seq?: unknown; id?: string } = {}) {
  endSigning();
  const a = acct(name);
  h.server.user = a.id;
  await prepareSigning(
    a.account,
    {
      id: user.id ?? a.id,
      identity: "identity" in user ? user.identity : (h.server.identity.get(a.id) ?? null),
      key_pins_seq: user.key_pins_seq ?? h.server.pins.get(a.id)?.seq ?? 0,
    },
    async () => ({ identity: h.server.identity.get(a.id) ?? null }),
  );
}

type Members = [string, string][];
const inputs = (members: Members): core.RosterMemberInput[] => members.map(([n, role]) => ({ ...pub(n), role, email: EMAIL[n] }));

/** Sign the next roster of the vault (by `signer`, after `previous`), as an app would after the review. */
function signRoster(signer: string, previous: string | null, epoch: number, members: Members, key = vaultKey()): string {
  const s = signers.get(signer)!;
  const review = core.rosterReview(VID(), previous, s.publicIdentity(), inputs(members), null);
  return s.signRoster(key, VID(), previous, epoch, inputs(members), review.digest);
}

const shareOf = (signer: string, signature: string, extra: Record<string, unknown> = {}) => ({
  signature,
  signer: { ...pub(signer), email: EMAIL[signer], name: signer, ...extra },
  signer_deleted: false,
});

/** Alice's vault shared with `to` (signed by alice at epoch 0); the server holds the rosters. */
function sharedRow(to: string, role: string, members: Members = [["alice", "owner"], [to, role]], key = vaultKey()): SignedVaultRow {
  const r1 = signRoster("alice", null, 0, members, key);
  h.server.rosters.set(VID(), [r1]);
  const share = signers.get("alice")!.sealAndSignShare(key, VID(), pub(to), role, 0);
  return { id: VID(), role, wrapped_key: share.sealed_key, key_kind: "sealed", key_epoch: 0, member_roster: r1, member_roster_seq: 1, share: shareOf("alice", share.signature) };
}

const invitationOf = (row: SignedVaultRow): SignedInvitationRow => ({
  vault_id: row.id,
  role: row.role,
  wrapped_key: row.wrapped_key,
  key_epoch: row.key_epoch,
  share: row.share,
  member_roster: row.member_roster,
});

async function verdict(row: SignedVaultRow): Promise<VaultVerdict> {
  return (await verifySnapshot([row], []))!.vaults.get(row.id)!;
}

/** Bob accepts the vault (as through its invitation) so later syncs admit it. */
async function bobAccepts(row: SignedVaultRow) {
  await as("bob");
  const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
  expect(inv.kind).toBe("signed");
  if (inv.kind === "signed") acceptInvitationTrust(row.id, inv);
}

describe("signing identity at unlock", () => {
  it("makes one and uploads it when the account has none, and remembers it as its own", async () => {
    h.server.identity.set(id("alice"), null);
    await as("alice", { identity: null });
    expect(signingReady()).toBe(true);
    expect(h.server.identity.get(id("alice"))).toMatchObject({ x25519_signature: expect.any(String) });
    expect(identityFingerprint()).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$/);
    expect(readMemory(store, scope("alice")).own).toBeTruthy();
  });

  it("opens the stored one when another device uploaded first (409 identity_exists)", async () => {
    h.server.identity.set(id("alice"), acct("alice").record);
    await as("alice", { identity: null });
    expect(signingReady()).toBe(true);
    expect(identityFingerprint()).toBe(v.identities.find((i) => i.name === "alice")!.fingerprint);
  });

  it("refuses a sync for another account than the one unlocked (H1)", async () => {
    await expect(as("alice", { id: id("bob") })).rejects.toThrow(ACCOUNT_MISMATCH);
  });

  it("pauses sharing when the server lists keys that aren't this account's", async () => {
    await as("alice", { identity: acct("bob").record });
    expect(signingReady()).toBe(false);
    expect(signingProblem()).toBe(SHARING_PAUSED);
    expect(identityFingerprint()).toBeNull();
  });

  it("pauses when the identity it had disappears, or another one is listed later (L4)", async () => {
    await as("alice");
    expect(signingReady()).toBe(true);
    // Next unlock: the server lists none. No second identity is made.
    await as("alice", { identity: null });
    expect(signingProblem()).toBe(SHARING_PAUSED);
    expect(h.server.calls.filter((c) => c === "PUT /account/identity")).toHaveLength(0);
    // A malformed record pauses too.
    await as("alice", { identity: { signing_key: "x" } });
    expect(signingProblem()).toBe(SHARING_PAUSED);
  });

  it("refuses every sealed vault while paused, but keeps own vaults (aligned with the extension)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await flushPins();
    await as("bob", { identity: acct("carol").record });
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: SHARING_PAUSED });
  });
});

describe("vault rows", () => {
  it("holds a signed vault the account never accepted for consent (planted row, H2/H3), and uses it after accepting", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const first = await verdict(row);
    expect(first).toMatchObject({ status: "consent", consent: { rejoin: false, signer: { label: "alice@example.com", pin: "new" } } });
    // Nothing was pinned: the signer is pinned only when the user accepts (M1).
    expect(personState(pub("alice")).status).toBe("new");
    acceptConsent((first as { consent: Consent }).consent);
    expect(personState(pub("alice")).status).toBe("match");
    expect(await verdict(row)).toMatchObject({ status: "ok", trust: { kind: "signed", signer: { label: "alice@example.com" } }, rosterSeq: 1 });
    expect(verifiedRoster(VID())).toBe(row.member_roster);
  });

  it("can't accept an unsigned vault the account never accepted (once its trust memory is in place)", async () => {
    const key = vaultKey();
    const row: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    // First unlock: an identity from before but no key pins (trust memory missing): unsigned vaults may be accepted then.
    await as("bob");
    const missing = await verdict(row);
    expect(missing).toMatchObject({ status: "consent", consent: { signer: null, unsignedAllowed: true } });
    expect(pinsNotice()).toBe(TRUST_MEMORY_MISSING);
    await flushPins();
    // Next unlock: the (empty) grandfathered list is written. The vaults that waited then still may be accepted here
    // (device memory `missing`), but one the server adds later is decline only.
    await as("bob");
    expect(await verdict(row)).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    const otherKey = acct("alice").account.newVaultKey("vault-planted-later").takeKey();
    const later: SignedVaultRow = { ...row, id: "vault-planted-later", wrapped_key: otherKey.shareTo("vault-planted-later", pub("bob").public_key) };
    otherKey.free();
    const c = (await verifySnapshot([row, later], []))!.vaults.get(later.id)!;
    expect(c).toMatchObject({ status: "consent", consent: { signer: null, unsignedAllowed: false, replaced: false } });
    expect(() => acceptConsent((c as { consent: Consent }).consent)).toThrow(/isn't signed/);
  });

  it("a sync while sharing is paused doesn't take a waiting vault out of the missing trust memory", async () => {
    const key = vaultKey();
    const row: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    await as("bob");
    expect(await verdict(row)).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    await flushPins();
    // The server lists another identity for a while (a restored backup, say).
    await as("bob", { identity: acct("carol").record });
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: SHARING_PAUSED });
    await as("bob");
    expect(await verdict(row)).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    expect(pinsNotice()).toBe(TRUST_MEMORY_MISSING);
    // Accepted: it leaves the list.
    acceptConsent(((await verdict(row)) as { consent: Consent }).consent);
    expect(await verdict(row)).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    expect(pinsNotice()).toBeNull();
  });

  it("a server gains nothing by refusing a waiting vault first: never used unasked, always the key served now, one question per key", async () => {
    const bobKey = pub("bob").public_key;
    const unsigned = (key: ReturnType<typeof vaultKey>, epoch: number): SignedVaultRow => ({
      id: VID(), role: "write", wrapped_key: key.shareTo(VID(), bobKey), key_kind: "sealed", key_epoch: epoch, member_roster: null, member_roster_seq: 0, share: null,
    });
    const fresh = () => acct("alice").account.newVaultKey(VID()).takeKey();
    const first = unsigned(vaultKey(), 0);
    const other = unsigned(fresh(), 0);
    await as("bob");
    const asked = ((await verdict(first)) as { consent: Consent }).consent;
    // A row that can't be checked for a while, then another key under the same id: still only a question.
    expect(await verdict({ ...first, wrapped_key: "AAAA" })).toMatchObject({ status: "refused" });
    const now = ((await verdict(other)) as { consent: Consent }).consent;
    expect(now).toMatchObject({ unsignedAllowed: true, signer: null, declinable: false });
    expect(now.epoch.key_id).not.toBe(asked.epoch.key_id);
    // What the first dialog showed doesn't accept the other key.
    expect(() => acceptConsent(now, asked)).toThrow(CHANGED_SINCE_SHOWN);
    acceptConsent(now);
    // Accepted, then refused and served with new keys: the same epoch is refused, a higher one asks as a replaced key.
    expect(await verdict({ ...other, wrapped_key: "AAAA" })).toMatchObject({ status: "refused" });
    expect(await verdict(first)).toMatchObject({ status: "refused" });
    expect(await verdict(unsigned(fresh(), 1))).toMatchObject({ status: "consent", consent: { replaced: true, unsignedAllowed: false } });
    // Left: an unsigned row never brings it back, however long it waited before.
    markLeft(VID());
    expect(await verdict(other)).toMatchObject({ status: "refused" });
  });

  it("asks before using a key an app that doesn't sign replaced on a grandfathered vault (consent replaced)", async () => {
    const key = vaultKey();
    const unsigned: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, [VID()]); // an earlier session on this device
    await as("bob", { identity: null });
    expect(await verdict(unsigned)).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    const fresh = acct("alice").account.newVaultKey(VID()).takeKey();
    const replaced = { ...unsigned, key_epoch: 1, wrapped_key: fresh.shareTo(VID(), pub("bob").public_key) };
    const c = await verdict(replaced);
    expect(c).toMatchObject({ status: "consent", consent: { replaced: true } });
    acceptConsent((c as { consent: Consent }).consent);
    expect(await verdict(replaced)).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
  });

  it("grandfathers only the unsigned shares present when this unlock made the identity", async () => {
    const key = vaultKey();
    const unsigned: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, [VID()]); // an earlier session on this device
    await as("bob", { identity: null });
    // Bob's new identity: the share to his legacy identity still verifies.
    expect(await verdict(unsigned)).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
  });

  it("warns and grandfathers nothing when the identity exists but the key pins are missing", async () => {
    const key = vaultKey();
    const unsigned: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    await as("bob");
    expect(await verdict(unsigned)).toMatchObject({ status: "consent" });
    expect(pinsNotice()).toBe(TRUST_MEMORY_MISSING);
  });

  it("refuses a role the share and roster don't give", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict({ ...row, role: "admin" })).toMatchObject({ status: "refused", reason: VAULT_REFUSED });
  });

  it("refuses a share signed by someone the roster doesn't make an owner or admin", async () => {
    const key = vaultKey();
    const r1 = signRoster("alice", null, 0, [["alice", "owner"], ["bob", "write"], ["carol", "write"]], key);
    h.server.rosters.set(VID(), [r1]);
    const share = signers.get("carol")!.sealAndSignShare(key, VID(), pub("bob"), "write", 0);
    const row: SignedVaultRow = { id: VID(), role: "write", wrapped_key: share.sealed_key, key_kind: "sealed", key_epoch: 0, member_roster: r1, member_roster_seq: 1, share: shareOf("carol", share.signature) };
    await as("bob");
    expect(await verdict(row)).toMatchObject({ status: "refused" });
  });

  it("refuses a vault key the server sealed itself (the roster commits to another key)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    const other = acct("alice").account.newVaultKey(VID()).takeKey();
    expect(await verdict({ ...row, wrapped_key: other.shareTo(VID(), pub("bob").public_key) })).toMatchObject({ status: "refused" });
  });

  it("refuses a stripped roster or share once the vault was seen signed (rollback)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    expect(await verdict({ ...row, member_roster: null, member_roster_seq: 0 })).toMatchObject({ status: "refused" });
    expect(await verdict({ ...row, share: null })).toMatchObject({ status: "refused" });
  });

  it("refuses a row without a key epoch (missing_epoch)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict({ ...row, key_epoch: undefined })).toMatchObject({ status: "refused" });
  });

  it("refuses an older key epoch than the account's apps saw, also on a vault without a roster (H4)", async () => {
    await as("alice");
    const own: SignedVaultRow = { id: VID(), role: "owner", wrapped_key: v.vault.wrappedKey, key_kind: "account", key_epoch: 3, member_roster: null, member_roster_seq: 0, share: null };
    expect(await verdict(own)).toMatchObject({ status: "ok", trust: { kind: "own" } });
    // The same key served as an older epoch, then relabelled as newer: both refused (key ids).
    expect(await verdict({ ...own, key_epoch: 2 })).toMatchObject({ status: "refused" });
    expect(await verdict({ ...own, key_epoch: 4 })).toMatchObject({ status: "refused" });
  });

  it("stops at a signer whose keys changed, until the user trusts exactly the new key shown", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    // The server now lists another identity under Alice's user id (Carol's keys).
    const forged = { ...row, share: { ...shareOf("alice", "x"), signer: { ...pub("carol"), user_id: id("alice"), email: EMAIL.alice, name: "alice" } } };
    const out = await verdict(forged);
    expect(out.status).toBe("refused");
    // Mark as verified / trust only for the identity shown (hash compared).
    expect(() => trustPerson(pub("alice"), "alice@example.com", { mode: "verify", shownHash: "other" })).toThrow(/changed since/);
    const info = core.verifyIdentity(pub("alice"));
    trustPerson(pub("alice"), "alice@example.com", { mode: "verify", shownHash: info.hash });
    expect(personState(pub("alice")).verified).toBe(true);
  });

  it("refuses a new account using an email already pinned for another (email_conflict)", async () => {
    await as("bob");
    trustPerson(pub("alice"), "alice@example.com", { mode: "trust", shownHash: core.verifyIdentity(pub("alice")).hash });
    // Dave's account, listed with Alice's email, signs a share for a vault.
    const key = vaultKey();
    const r1 = signRoster("dave", null, 0, [["dave", "owner"], ["bob", "write"]], key);
    h.server.rosters.set(VID(), [r1]);
    const share = signers.get("dave")!.sealAndSignShare(key, VID(), pub("bob"), "write", 0);
    const planted: SignedVaultRow = {
      id: VID(),
      role: "write",
      wrapped_key: share.sealed_key,
      key_kind: "sealed",
      key_epoch: 0,
      member_roster: r1,
      member_roster_seq: 1,
      share: shareOf("dave", share.signature, { email: " ALICE@example.com" }),
    };
    expect(await verdict(planted)).toMatchObject({ status: "refused", changed: { status: "email_conflict" } });
  });

  it("caches a verdict while the row and its state stay the same, and checks again when the remembered roster or pins change (L5)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    h.server.calls = [];
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    expect(h.server.calls).toEqual([]);
    // Another tab forgets the roster (cleared storage for the vault): checked again, roster fetched again.
    const m = JSON.parse(local.get(memoryKey(scope("bob")))!);
    delete m.vaults[VID()];
    local.set(memoryKey(scope("bob")), JSON.stringify(m));
    await verdict(row);
    expect(h.server.calls.some((c) => c.includes("/rosters?after=0"))).toBe(true);
  });

  it("doesn't use a vault whose roster history can't be fetched, and checks again later", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    h.server.fail = { path: `/vaults/${VID()}/rosters`, error: new Error("offline") };
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: CHECK_LATER });
    expect((await verdict(row)).status).toBe("consent");
  });

  it("refuses a roster history beyond the caps (M2)", async () => {
    const key = vaultKey();
    const list: string[] = [];
    let prev: string | null = null;
    for (let i = 0; i < 12; i++) {
      prev = signRoster("alice", prev, 0, [["alice", "owner"], ["bob", i % 2 ? "read" : "write"]], key);
      list.push(prev);
    }
    h.server.rosters.set(VID(), list);
    h.server.pageSize = 1; // 12 pages > 10
    const share = signers.get("alice")!.sealAndSignShare(key, VID(), pub("bob"), "write", 0);
    await as("bob");
    const row: SignedVaultRow = { id: VID(), role: "write", wrapped_key: share.sealed_key, key_kind: "sealed", key_epoch: 0, member_roster: prev, member_roster_seq: 12, share: shareOf("alice", share.signature) };
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: TOO_MANY_CHANGES });
  });

  it("refuses a vault the account left (tombstone), until it's shared again with a newer roster", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    markLeft(VID());
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: VAULT_LEFT });
  });

  it("writes the key pins once, saved locally at every change (L4)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(local.get(pinsKey(scope("bob")))).toContain('"dirty":true');
    await verdict(row);
    await flushPins();
    expect(h.server.calls.filter((c) => c === "PUT /account/key-pins")).toHaveLength(1);
    expect(local.get(pinsKey(scope("bob")))).toContain('"dirty":false');
  });

  it("keeps trust memory per server and account", async () => {
    await as("alice");
    expect(local.has(memoryKey(scope("alice")))).toBe(true);
    expect(checksRemembered(acct("alice").account, { user: {}, vaults: [], invitations: [] })).toBe(true);
    expect(checksRemembered(acct("carol").account, { user: {}, vaults: [], invitations: [] })).toBe(false);
    expect(checksRemembered(acct("carol").account, { user: { key_pins_seq: 1 }, vaults: [], invitations: [] })).toBe(true);
  });
});

describe("key pins", () => {
  it("merges with another device's write (409 key_pins_changed) and writes the next version", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    h.server.pins.set(id("bob"), { key_pins: acct("bob").account.sealKeyPins({ version: 1, pins: [] }, 1), seq: 1 });
    await flushPins();
    expect(h.server.pins.get(id("bob"))?.seq).toBe(2);
    const stored = acct("bob").account.openKeyPins(h.server.pins.get(id("bob"))!.key_pins!, 2);
    expect(stored.epochs?.[VID()]).toBeTruthy();
  });

  it("keeps this device's newer list when the server sends an older one", async () => {
    await as("alice");
    await verifySnapshot([], []);
    await flushPins();
    expect(h.server.pins.get(id("alice"))?.seq).toBe(1);
    h.server.pins.set(id("alice"), { key_pins: null, seq: 0 });
    await as("alice", { key_pins_seq: 0 });
    expect(pinsNotice()).toBe(PINS_ROLLED_BACK);
  });
});

describe("invitations", () => {
  it("shows a signed invitation with its signer's fingerprint and pin state, pinning nothing until accepted", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(VID())!;
    expect(inv).toMatchObject({ kind: "signed", signer: { label: "alice@example.com", pin: "new", fingerprint: expect.any(String) }, rosterVersion: 1 });
    expect(personState(pub("alice")).status).toBe("new");
  });

  it("refuses an unsigned one (decline only)", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    expect((await verifySnapshot([], [{ ...invitationOf(row), share: null }]))!.invitations.get(VID())).toEqual({ kind: "unsigned" });
  });

  it("refuses a forged invitation: signed by someone the roster doesn't list as owner or admin", async () => {
    const row = sharedRow("bob", "write");
    const key = vaultKey();
    const forged = signers.get("carol")!.sealAndSignShare(key, VID(), pub("bob"), "write", 0);
    await as("bob");
    const inv = (await verifySnapshot([], [{ ...invitationOf(row), wrapped_key: forged.sealed_key, share: shareOf("carol", forged.signature) }]))!.invitations.get(VID());
    expect(inv).toMatchObject({ kind: "refused" });
  });

  it("refuses an invitation whose signature doesn't verify", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const inv = (await verifySnapshot([], [{ ...invitationOf(row), role: "admin" }]))!.invitations.get(VID());
    expect(inv).toMatchObject({ kind: "refused" });
  });
});

describe("someone's email address changed", () => {
  const NEW = "alice@new.example";
  const move = (email = NEW, seq = 1, by = "alice") => ({ identity: pub("alice"), statement: signers.get(by)!.signEmail(email, seq) });
  const pinAlice = () => trustPerson(pub("alice"), EMAIL.alice, { mode: "trust", shownHash: core.verifyIdentity(pub("alice")).hash });
  const listed = (email: string) => personState(pub("alice"), email);

  it("never looks like changed keys or an unknown account, with and without the signed statement", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    // Without a statement: the known address stays the name, and the server's is only what it lists.
    expect(listed(NEW)).toMatchObject({ status: "match", pinnedEmail: EMAIL.alice, movedEmail: null });
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    noteEmails([move()]);
    expect(listed(NEW)).toMatchObject({ status: "match", pinnedEmail: EMAIL.alice, movedEmail: NEW });
    expect(listed(EMAIL.alice)).toMatchObject({ status: "match", movedEmail: NEW });
    // A share signed before the change and one signed after it both check out.
    const signed = row.share as { signer: object };
    for (const email of [EMAIL.alice, NEW]) {
      const share = { ...signed, signer: { ...signed.signer, email } };
      const v = (await verdict({ ...row, share })) as Extract<VaultVerdict, { status: "ok" }>;
      expect(v).toMatchObject({ status: "ok", trust: { kind: "signed", signer: { label: EMAIL.alice, listedAs: `now uses ${NEW}` } } });
    }
  });

  it("a stranger at the known or the new address is a conflict", async () => {
    await as("bob");
    pinAlice();
    expect(personState(pub("dave"), NEW).status).toBe("new");
    noteEmails([move()]);
    for (const email of [EMAIL.alice, NEW]) expect(personState(pub("dave"), email).status).toBe("email_conflict");
  });

  it("notes nothing from someone else's signature, a known person's address or someone not pinned, and never throws", async () => {
    await as("bob");
    noteEmails([move()]);
    pinAlice();
    trustPerson(pub("carol"), EMAIL.carol, { mode: "trust", shownHash: core.verifyIdentity(pub("carol")).hash });
    noteEmails([null, undefined, move(NEW, 1, "carol"), move(EMAIL.carol), { ...move(), statement: { email: "x", seq: 9, signature: "?" } }]);
    expect(listed(NEW).movedEmail).toBeNull();
  });

  it("is written to the server's key pins, follows the newest number, and reaches another device", async () => {
    await as("bob");
    pinAlice();
    noteEmails([move("alice@two.example", 2)]);
    noteEmails([move(NEW, 1)]);
    await flushPins();
    const seq = h.server.pins.get(h.server.user)!.seq;
    noteEmails([move("alice@two.example", 2)]);
    await flushPins();
    expect(h.server.pins.get(h.server.user)!.seq).toBe(seq);
    endSigning();
    local.clear();
    await as("bob");
    expect(listed("alice@two.example").movedEmail).toBe("alice@two.example");
  });

  it("one the pins have no room for shows in this session, and only for the keys that signed it", async () => {
    await as("bob");
    pinAlice();
    const account = acct("bob").account;
    const full = vi.spyOn(account, "sealKeyPins").mockImplementation(() => {
      throw new Error("too_large");
    });
    noteEmails([move()]);
    full.mockRestore();
    expect(listed(NEW).movedEmail).toBe(NEW);
    // Alice made new keys, and Bob trusts them: they signed no move.
    const made = acct("alice").account.newSigningIdentity();
    const next = made.takeIdentity().publicIdentity() as ReturnType<typeof pub>;
    trustPerson(next, EMAIL.alice, { mode: "trust", shownHash: core.verifyIdentity(next).hash });
    expect(personState(next, NEW)).toMatchObject({ status: "match", movedEmail: null });
  });

  it("the member review shows it, isn't blocked and signs the same list", async () => {
    await as("bob");
    pinAlice();
    const rows = [
      { ...pub("bob"), role: "owner", email: EMAIL.bob },
      { ...pub("alice"), role: "read", email: NEW },
    ];
    const review = () => core.rosterReview(VID(), null, pub("bob"), rows, acct("bob").account.openKeyPins(h.server.pins.get(h.server.user)!.key_pins!, h.server.pins.get(h.server.user)!.seq));
    await flushPins();
    const before = review();
    noteEmails([move()]);
    await flushPins();
    const after = review();
    expect(after).toMatchObject({ blocked: false, digest: before.digest });
    expect(after.members.find((m) => !m.is_self)).toMatchObject({ pinned_email: EMAIL.alice, moved_email: NEW, pin: "match" });
  });
});

describe("member review before signing", () => {
  const members = (list: Members, roster: string | null, epoch = 0): MembersAnswer => ({
    members: list.map(([n, role]) => ({ ...pub(n), email: EMAIL[n], name: n, role: role as "read", key_kind: n === "alice" ? "account" : "sealed", share: null })),
    keyEpoch: epoch,
    roster,
    rosterSeq: roster ? 1 : 0,
  });
  const ownRow = (roster: string | null): SignedVaultRow => ({ id: VID(), role: "owner", wrapped_key: v.vault.wrappedKey, key_kind: "account", key_epoch: 0, member_roster: roster, member_roster_seq: roster ? 1 : 0, share: null });
  const plan = (answer: MembersAnswer, extra: Partial<Parameters<typeof planChange>[0]> = {}) =>
    planChange({ vaultId: VID(), answer, rows: inputs(answer.members.map((m) => [Object.keys(EMAIL).find((n) => id(n) === m.user_id)!, m.role])), keyEpoch: 0, what: "didn't change the key", nameOf: namesFromRows(answer.members), ...extra });

  it("asks for the version-1 review of every member (H4), and accepts exactly the confirmed list", async () => {
    await as("alice");
    await verifySnapshot([ownRow(null)], []);
    const answer = members([["alice", "owner"], ["bob", "write"]], null);
    let review: ReviewNeededError | null = null;
    try {
      plan(answer);
    } catch (e) {
      review = e as ReviewNeededError;
    }
    expect(review).toBeInstanceOf(ReviewNeededError);
    expect(review!.review).toMatchObject({ first: true, members: [{ label: "You" }, { label: "bob@example.com", pin: "new" }] });
    // Confirming another list (another digest) isn't enough.
    expect(() => plan(answer, { confirmed: { digest: "x", missing: [] } })).toThrow(ReviewNeededError);
    expect(plan(answer, { confirmed: { digest: review!.review.digest, missing: [] } }).trusted).toBeNull();
  });

  it("never creates version 1 in an automatic flow", async () => {
    await as("alice");
    await verifySnapshot([ownRow(null)], []);
    expect(() => plan(members([["alice", "owner"], ["bob", "write"]], null), { automatic: true })).toThrow(/didn't replace its key automatically/);
  });

  it("asks per missing user id, by name, never by raw id (L1/L2)", async () => {
    const r1 = signRoster("alice", null, 0, [["alice", "owner"], ["bob", "write"], ["carol", "read"]]);
    h.server.rosters.set(VID(), [r1]);
    await as("alice");
    await verifySnapshot([ownRow(r1)], []);
    const answer = members([["alice", "owner"], ["bob", "write"]], r1);
    let review: ReviewNeededError | null = null;
    try {
      plan(answer, { confirmed: { digest: "whatever", missing: [] } });
    } catch (e) {
      review = e as ReviewNeededError;
    }
    expect(review!.review.missing).toEqual([{ userId: id("carol"), role: "read", label: "Someone who was in this vault" }]);
    expect(JSON.stringify(review!.review)).not.toContain(`"label":"${id("carol")}"`);
    // Confirming the digest without Carol's id isn't enough.
    expect(() => plan(answer, { confirmed: { digest: review!.review.digest, missing: [] } })).toThrow(ReviewNeededError);
    expect(plan(answer, { confirmed: { digest: review!.review.digest, missing: [id("carol")] } }).trusted).toBe(r1);
    // The removed member is expected to be missing.
    expect(plan(members([["alice", "owner"], ["bob", "write"]], r1), { removed: id("carol") }).trusted).toBe(r1);
  });

  it("stops when the server lists someone the trusted roster doesn't, and when its version isn't the trusted one (L3)", async () => {
    const r1 = signRoster("alice", null, 0, [["alice", "owner"], ["bob", "write"]]);
    h.server.rosters.set(VID(), [r1]);
    await as("alice");
    await verifySnapshot([ownRow(r1)], []);
    expect(() => plan(members([["alice", "owner"], ["bob", "write"], ["carol", "read"]], r1))).toThrow(/doesn't: carol@example.com/);
    expect(() => plan({ ...members([["alice", "owner"], ["bob", "write"]], r1), rosterSeq: 2 })).toThrow(RaceError);
    expect(() => plan(members([["alice", "owner"], ["bob", "write"]], r1), { keyEpoch: 1 })).toThrow(RaceError);
  });

  it("stops at a member whose keys changed", async () => {
    const r1 = signRoster("alice", null, 0, [["alice", "owner"], ["bob", "write"]]);
    h.server.rosters.set(VID(), [r1]);
    await as("alice");
    await verifySnapshot([ownRow(r1)], []);
    trustPerson(pub("bob"), "bob@example.com", { mode: "trust", shownHash: core.verifyIdentity(pub("bob")).hash });
    const answer = members([["alice", "owner"], ["bob", "write"]], r1);
    // The server now lists Bob without his signing key (a downgrade): his pin says his keys changed.
    answer.members[1] = { ...answer.members[1], ...(acct("bob").account.legacyIdentity() as PublicIdentity) };
    const rows = answer.members.map((m) => ({ ...m, role: m.role, email: m.email }));
    expect(() => planChange({ vaultId: VID(), answer, rows, keyEpoch: 0, what: "x", nameOf: () => null })).toThrow(KeyChangedError);
  });
});

describe("emergency access: is a key this account's alone", () => {
  const ALONE: Members = [["alice", "owner"]];
  const BOTH: Members = [["alice", "owner"], ["bob", "write"]];
  const fresh = () => {
    const made = acct("alice").account.newVaultKey(VID());
    try {
      return { key: made.takeKey(), wrapped: made.wrapped };
    } finally {
      made.free();
    }
  };
  const row = (roster: string | null, epoch: number, wrapped = v.vault.wrappedKey): SignedVaultRow => ({
    id: VID(), role: "owner", wrapped_key: wrapped, key_kind: "account", key_epoch: epoch, member_roster: roster, member_roster_seq: roster ? (JSON.parse(roster) as { version: number }).version : 0, share: null,
  });
  /** What the members request answers (default: only alice, at the row's key and list). */
  const listed = (r: SignedVaultRow, who: Members = ALONE, extra: Record<string, unknown> = {}) => {
    h.server.answers.set(VID(), { members: who.map(([n, role]) => ({ ...pub(n), role, email: EMAIL[n], name: n })), key_epoch: r.key_epoch, member_roster: r.member_roster, member_roster_seq: r.member_roster_seq, ...extra });
  };
  /** Shared with Bob, who was removed with a new key: `rosters`, the row now, and its key. */
  const removed = () => {
    const r1 = signRoster("alice", null, 0, BOTH);
    const next = fresh();
    const r2 = signRoster("alice", r1, 1, ALONE, next.key);
    h.server.rosters.set(VID(), [r1, r2]);
    const now = row(r2, 1, next.wrapped);
    listed(now);
    return { r1, r2, now, key: next.key };
  };
  const judge = async (key: core.VaultKey, epoch: number) => judgeKey(VID(), key, epoch, await fetchKeyEvidence(VID()));

  it("yes for a vault never shared, and no without a session, a sync or readable, current pins", async () => {
    const r = row(null, 0);
    listed(r);
    const key = vaultKey();
    expect(judgeKey(VID(), key, 0, null)).toBe("unknown");
    await as("alice");
    expect(await judge(key, 0)).toBe("unknown");
    await verdict(r);
    expect(await judge(key, 0)).toBe("mine");
    // Another key epoch, or a list the sync didn't see: the vault moved.
    expect(await judge(key, 1)).toBe("moved");
    listed(r, ALONE, { member_roster_seq: 1 });
    expect(await judge(key, 0)).toBe("moved");
    // The server lists someone else, or nobody.
    listed(r, BOTH);
    expect(await judge(key, 0)).toBe("others");
    listed(r, []);
    expect(await judge(key, 0)).toBe("others");
    listed(r, [["bob", "owner"]]);
    expect(await judge(key, 0)).toBe("others");
    // This device's memory can't be read any more.
    listed(r);
    local.set(memoryKey(scope("alice")), "{broken");
    expect(await judge(key, 0)).toBe("unknown");
  });

  it("no while the server sends older known keys, or another identity", async () => {
    const r = row(null, 0);
    listed(r);
    await as("alice");
    await verdict(r);
    trustPerson(pub("bob"), EMAIL.bob, { mode: "trust", shownHash: core.verifyIdentity(pub("bob")).hash });
    await flushPins();
    h.server.pins.clear();
    await as("alice", { key_pins_seq: 0 });
    expect(pinsNotice()).toBe(PINS_ROLLED_BACK);
    await verdict(r);
    expect(await judge(vaultKey(), 0)).toBe("unknown");
    local.clear();
    await as("alice", { identity: acct("bob").record });
    await verdict(r);
    expect(await judge(vaultKey(), 0)).toBe("unknown");
  });

  it("yes again after everyone was removed with a new key, also on a new device; asked once per member list", async () => {
    const { r1, r2, now, key } = removed();
    await as("alice");
    expect(await verdict(now)).toMatchObject({ status: "ok" });
    expect(await judge(key, 1)).toBe("mine");
    const asked = () => h.server.calls.filter((c) => c.endsWith("/rosters?after=0")).length;
    const before = asked();
    expect(await judge(key, 1)).toBe("mine");
    expect(asked()).toBe(before);
    // The answer from before never stands for another key.
    expect(await judge(vaultKey(), 1)).toBe("unknown");
    // The device that knew the vault as shared, too: no while it was, yes with the new key.
    local.clear();
    await as("alice");
    h.server.rosters.set(VID(), [r1]);
    listed(row(r1, 0));
    await verdict(row(r1, 0));
    expect(await judge(vaultKey(), 0)).toBe("given");
    h.server.rosters.set(VID(), [r1, r2]);
    listed(now);
    await verdict(now);
    expect(await judge(key, 1)).toBe("mine");
  });

  it("no while the newest list still names someone the server doesn't list (left, or a hidden invitation)", async () => {
    const r1 = signRoster("alice", null, 0, BOTH);
    h.server.rosters.set(VID(), [r1]);
    const r = row(r1, 0);
    listed(r);
    await as("alice");
    await verdict(r);
    expect(await judge(vaultKey(), 0)).toBe("given");
  });

  it("no when shared again after being alone, until the next new key", async () => {
    const { r1, r2, now, key } = removed();
    const r3 = signRoster("alice", r2, 1, [["alice", "owner"], ["carol", "read"]], key);
    h.server.rosters.set(VID(), [r1, r2, r3]);
    const shared = { ...now, member_roster: r3, member_roster_seq: 3 };
    listed(shared);
    await as("alice");
    await verdict(shared);
    expect(await judge(key, 1)).toBe("given");
    // The state from before, to a device that knows the newer list: the sync refuses it, so nothing is judged.
    listed(now);
    h.server.rosters.set(VID(), [r1, r2]);
    expect(await verdict(now)).toMatchObject({ status: "refused" });
    expect(await judge(key, 1)).toBe("unknown");
    const next = fresh();
    const r4 = signRoster("alice", r3, 2, ALONE, next.key);
    h.server.rosters.set(VID(), [r1, r2, r3, r4]);
    const last = row(r4, 2, next.wrapped);
    listed(last);
    await verdict(last);
    expect(await judge(next.key, 2)).toBe("mine");
  });

  it("no when the history is cut, forked or too long; a lost connection is an error and isn't remembered", async () => {
    const { r1, r2, now, key } = removed();
    await as("alice");
    await verdict(now);
    h.server.fail = { path: `/vaults/${VID()}/rosters`, error: new Error("no connection") };
    await expect(fetchKeyEvidence(VID())).rejects.toThrow("no connection");
    const forked = signRoster("alice", r1, 1, ALONE, fresh().key);
    for (const chain of [[], [r1], [r2], [r1, forked]]) {
      h.server.rosters.set(VID(), chain);
      expect(await judge(key, 1)).toBe("unknown");
    }
    // Asked again next time.
    h.server.rosters.set(VID(), [r1, r2]);
    expect(await judge(key, 1)).toBe("mine");
    await as("alice");
    await verdict(now);
    h.server.rosters.set(VID(), Array.from({ length: 1001 }, () => r1));
    expect(await judge(key, 1)).toBe("given");
    // The vault is gone.
    h.server.members.set(VID(), 404);
    expect(await fetchKeyEvidence(VID())).toBeNull();
  });

  it("no when the vault changes while the evidence is fetched", async () => {
    const { r2, now, key } = removed();
    await as("alice");
    await verdict(now);
    const evidence = await fetchKeyEvidence(VID());
    const r3 = signRoster("alice", r2, 1, [["alice", "owner"], ["carol", "read"]], key);
    h.server.rosters.get(VID())!.push(r3);
    await verdict({ ...now, member_roster: r3, member_roster_seq: 3 });
    expect(judgeKey(VID(), key, 1, evidence)).toBe("moved");
  });

  it("no for a key this device tried to share, also after a new unlock; the next key is fine", async () => {
    const r = row(null, 0);
    listed(r);
    await as("alice");
    await verdict(r);
    rememberGiven(VID(), vaultKey());
    expect(await judge(vaultKey(), 0)).toBe("given");
    await as("alice");
    await verdict(r);
    expect(await judge(vaultKey(), 0)).toBe("given");
    const next = fresh();
    const now = row(null, 1, next.wrapped);
    listed(now);
    await verdict(now);
    expect(await judge(next.key, 1)).toBe("mine");
  });
});

describe("final review fixes (web)", () => {
  const unsignedRow = (vaultId = VID()): SignedVaultRow => {
    const key = vaultId === VID() ? vaultKey() : acct("alice").account.newVaultKey(vaultId).takeKey();
    const row: SignedVaultRow = { id: vaultId, role: "write", wrapped_key: key.shareTo(vaultId, pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    key.free();
    return row;
  };
  const ownRow = (): SignedVaultRow => ({ id: VID(), role: "owner", wrapped_key: v.vault.wrappedKey, key_kind: "account", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null });
  const unlockUnproven = (name: string) => {
    endSigning();
    const a = acct(name);
    h.server.user = a.id;
    return prepareSigning(a.account, { id: a.id, identity: null, key_pins_seq: 0 }, async () => ({ identity: null }), false);
  };

  it("M-A: config unknown on a server without the feature: a 404 on the identity turns the checks off, and nothing sticky is written", async () => {
    h.server.identity.set(id("alice"), null);
    h.server.fail = { path: "/account/identity", error: new h.ApiError(404, "not_found", "no route") };
    expect(await unlockUnproven("alice")).toBe(false);
    // Nothing that keeps the checks on; and (review r5 L2) not the hash or candidates recorded before the upload either.
    expect(local.get(pinsKey(scope("alice")))).toBeUndefined();
    expect(readMemory(store, scope("alice"))).toMatchObject({ on: false, own: null });
    expect(checksRemembered(acct("alice").account, { user: { identity: null, key_pins_seq: 0 }, vaults: [ownRow()], invitations: [] })).toBe(false);
  });

  it("M-A: config unknown and the identity can't be uploaded (5xx): the checks run, but no memory 'on', local pins or server pins are written", async () => {
    h.server.identity.set(id("alice"), null);
    h.server.fail = { path: "/account/identity", error: new h.ApiError(503, "unavailable", "down") };
    expect(await unlockUnproven("alice")).toBe(true);
    expect(await verdict(ownRow())).toMatchObject({ status: "ok", trust: { kind: "own" } });
    await flushPins();
    expect(h.server.calls.some((c) => c.startsWith("PUT /account/key-pins"))).toBe(false);
    expect(local.get(pinsKey(scope("alice")))).toBeUndefined();
    expect(readMemory(store, scope("alice")).on).toBe(false);
    expect(checksRemembered(acct("alice").account, { user: { identity: null, key_pins_seq: 0 }, vaults: [ownRow()], invitations: [] })).toBe(false);
    // Then the server shows it signs (the upload works): from now on the checks stay on and the pins are kept.
    expect(await unlockUnproven("alice")).toBe(true);
    expect(signingReady()).toBe(true);
    expect(readMemory(store, scope("alice")).on).toBe(true);
    await verdict(ownRow());
    expect(local.get(pinsKey(scope("alice")))).toBeTruthy();
  });

  it("M-B: a device with no earlier record grandfathers nothing, even when this unlock made the identity: consent, unsigned accept allowed", async () => {
    h.server.identity.set(id("bob"), null);
    await as("bob", { identity: null });
    const c = await verdict(unsignedRow());
    expect(c).toMatchObject({ status: "consent", consent: { signer: null, unsignedAllowed: true } });
    expect(pinsNotice()).toBe(NEW_DEVICE);
    acceptConsent((c as { consent: Consent }).consent);
    expect(await verdict(unsignedRow())).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    expect(pinsNotice()).toBeNull();
  });

  it("M-B: only vaults recorded here in an earlier unlock are grandfathered, not ones first seen in this one", async () => {
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, ["some-other-vault"]);
    endSigning();
    // This unlock's own record doesn't count as earlier.
    await as("bob", { identity: null });
    noteVaultsSeen(acct("bob").account, [VID()]);
    expect(await verdict(unsignedRow())).toMatchObject({ status: "consent", consent: { unsignedAllowed: false } });
    expect(JSON.parse(local.get(seenKey(scope("bob")))!)).toEqual(["some-other-vault", VID()]);
  });

  it("L-A: a lost answer to the identity upload still counts as made here when the listed record opens to the hash generated here", async () => {
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, [VID()]);
    h.server.lose = "/account/identity";
    await as("bob", { identity: null });
    expect(signingReady()).toBe(false);
    // Next unlock: the server lists the record it stored; it opens to the hash this device generated.
    await as("bob");
    expect(signingReady()).toBe(true);
    expect(await verdict(unsignedRow())).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    expect(pinsNotice()).toBeNull();
  });

  it("L-A: on identity_exists nothing is grandfathered in that sync (no empty list written)", async () => {
    noteVaultsSeen(acct("bob").account, [VID()]);
    // The server lists none, but already has one (another device made it): 409 identity_exists.
    await as("bob", { identity: null });
    expect(signingReady()).toBe(true);
    // Rule 2: the first signed sync isn't finished, so the unsigned vault is held neutrally (no consent, no decline).
    expect(await verdict(unsignedRow())).toMatchObject({ status: "refused", reason: STILL_CHECKING });
    await flushPins();
    const stored = h.server.pins.get(id("bob"));
    const pins = stored?.key_pins ? acct("bob").account.openKeyPins(stored.key_pins, stored.seq) : null;
    expect(pins?.grandfathered ?? null).toBeNull();
    expect(pinsNotice()).toBeNull();
    // The next sync knows the identity state: the grandfathered list is written, and only then consent is asked.
    const a = acct("bob");
    await prepareSigning(a.account, { id: a.id, identity: h.server.identity.get(a.id) ?? null, key_pins_seq: h.server.pins.get(a.id)?.seq ?? 0 }, async () => null);
    expect((await verdict(unsignedRow())).status).toBe("consent");
  });

  it("L-B: accepting is bound to the consent the dialog showed (signer, key id, epoch, roster)", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const c = ((await verdict(row)) as { consent: Consent }).consent;
    expect(() => acceptConsent(c, { ...c, epoch: { ...c.epoch, key_id: "another-key" } })).toThrow(CHANGED_SINCE_SHOWN);
    expect(() => acceptConsent(c, { ...c, signer: { ...c.signer!, hash: "another" } })).toThrow(CHANGED_SINCE_SHOWN);
    expect(() => acceptConsent(c, { ...c, roster: null })).toThrow(CHANGED_SINCE_SHOWN);
    expect(personState(pub("alice")).status).toBe("new");
    acceptConsent(c, { ...c });
    expect(await verdict(row)).toMatchObject({ status: "ok" });
  });

  it("L-B: accepting an invitation is bound to the trust its dialog showed", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    expect(inv.kind).toBe("signed");
    if (inv.kind !== "signed") return;
    expect(() => acceptInvitationTrust(row.id, inv, { ...inv, epoch: { ...inv.epoch, key_epoch: 9 } })).toThrow(CHANGED_SINCE_SHOWN);
    expect(() => acceptInvitationTrust(row.id, inv, { kind: "unsigned" })).toThrow(CHANGED_SINCE_SHOWN);
    acceptInvitationTrust(row.id, inv, inv);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
  });

  it("pins the email the trust dialog showed, not the one pinned before", async () => {
    await as("bob");
    trustPerson(pub("alice"), "alice@example.com", { mode: "trust", shownHash: core.verifyIdentity(pub("alice")).hash });
    trustPerson(pub("alice"), "Alice@Example.com", { mode: "verify", shownHash: core.verifyIdentity(pub("alice")).hash });
    expect(personState(pub("alice")).pinnedEmail).toBe("alice@example.com");
  });

  it("tombstones an accepted shared vault only once its removal is confirmed (rule 3): two verified syncs without it", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    // One sync omits it while the server still lists its members: not given up.
    await verifySnapshot([], []);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    // Two in a row: tombstoned; served again, it isn't used.
    await verifySnapshot([], []);
    await verifySnapshot([], []);
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: VAULT_LEFT });
  });

  it("tombstones at once when the vault's members request answers 404 (rule 3)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    h.server.members.set(VID(), 404);
    await verifySnapshot([], []);
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: VAULT_LEFT });
  });

  it("a 403 from the members request (two-step or re-auth refusal) doesn't confirm a removal (rule 3)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    h.server.members.set(VID(), 403);
    await verifySnapshot([], []);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
  });

  it("declining an invitation or consent listed under the id of a vault in use doesn't tombstone that vault (rule 3)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    markDeclined(VID());
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    // Leaving it is still a tombstone.
    markLeft(VID());
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: VAULT_LEFT });
  });

  it("records a tombstone while sharing is paused", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    await as("bob", { identity: acct("carol").record });
    expect(signingProblem()).toBe(SHARING_PAUSED);
    markLeft(VID());
    await as("bob");
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: VAULT_LEFT });
  });

  it("merges another tab's unsent change at the same version instead of dropping it", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    const saved = JSON.parse(local.get(pinsKey(scope("bob")))!) as { seq: number; sealed: string };
    // Another tab declines a vault (a tombstone) at the same version and hasn't sent it yet.
    const theirs = acct("bob").account.openKeyPins(saved.sealed, saved.seq);
    const withLeft = core.pinsLeave(theirs, "vault-other-tab", 1, 100);
    local.set(pinsKey(scope("bob")), JSON.stringify({ seq: saved.seq, sealed: acct("bob").account.sealKeyPins({ ...withLeft, version: saved.seq }, saved.seq), dirty: true }));
    // This tab changes the pins too.
    trustPerson(pub("alice"), "alice@example.com", { mode: "verify", shownHash: core.verifyIdentity(pub("alice")).hash });
    const now = JSON.parse(local.get(pinsKey(scope("bob")))!) as { seq: number; sealed: string; dirty: boolean };
    const merged = acct("bob").account.openKeyPins(now.sealed, now.seq);
    expect(now.dirty).toBe(true);
    expect(merged.left?.["vault-other-tab"]).toBeTruthy();
    expect(merged.pins.find((p) => p.user_id === id("alice"))?.verified).toBe(true);
    await flushPins();
    const server = h.server.pins.get(id("bob"))!;
    expect(acct("bob").account.openKeyPins(server.key_pins!, server.seq).left?.["vault-other-tab"]).toBeTruthy();
  });

  it("never writes the local key pins over a stored copy it can't read (rule 7: shared vaults refused, own vaults still checked)", async () => {
    const row = sharedRow("bob", "write");
    local.set(pinsKey(scope("bob")), "{broken");
    await as("bob");
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    expect(inv).toEqual({ kind: "refused", reason: MEMORY_UNREADABLE });
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: MEMORY_UNREADABLE });
    expect(() => markLeft(VID())).not.toThrow();
    expect(() => trustPerson(pub("alice"), EMAIL.alice, { mode: "trust", shownHash: core.verifyIdentity(pub("alice")).hash })).toThrow(MEMORY_UNREADABLE);
    await flushPins();
    expect(h.server.calls.some((c) => c.startsWith("PUT /account/key-pins"))).toBe(false);
    expect(local.get(pinsKey(scope("bob")))).toBe("{broken");
  });

  it("rule 7: unreadable device memory refuses shared vaults but keeps the key id checks of own vaults (server pins, read only)", async () => {
    await as("alice");
    const own: SignedVaultRow = { id: VID(), role: "owner", wrapped_key: v.vault.wrappedKey, key_kind: "account", key_epoch: 3, member_roster: null, member_roster_seq: 0, share: null };
    expect(await verdict(own)).toMatchObject({ status: "ok", trust: { kind: "own" } });
    await flushPins();
    local.set(memoryKey(scope("alice")), "not json");
    await as("alice");
    expect(await verdict(own)).toMatchObject({ status: "ok", trust: { kind: "own" } });
    // The server's pins still refuse an older epoch of the same key.
    expect(await verdict({ ...own, key_epoch: 2 })).toMatchObject({ status: "refused" });
    expect(await verdict({ ...own, id: "shared-with-alice", key_kind: "sealed", wrapped_key: "x" })).toMatchObject({ status: "refused", reason: MEMORY_UNREADABLE });
    expect(local.get(memoryKey(scope("alice")))).toBe("not json");
  });

  it("after a version-1 review pins and signs the emails the review showed, not a later members answer's", async () => {
    await as("alice");
    await verifySnapshot([ownRow()], []);
    const answer = (email: string): MembersAnswer => ({
      members: [
        { ...pub("alice"), email: EMAIL.alice, name: "alice", role: "owner", key_kind: "account", share: null },
        { ...pub("bob"), email, name: "bob", role: "write", key_kind: "sealed", share: null },
      ] as MembersAnswer["members"],
      keyEpoch: 0,
      roster: null,
      rosterSeq: 0,
    });
    const rows = (email: string) => [
      { ...pub("alice"), role: "owner", email: EMAIL.alice },
      { ...pub("bob"), role: "write", email },
    ];
    const input = (email: string) => ({ vaultId: VID(), answer: answer(email), rows: rows(email), keyEpoch: 0, what: "didn't change the key", nameOf: () => null });
    let review: ReviewNeededError | null = null;
    try {
      planChange(input("bob@example.com"));
    } catch (e) {
      review = e as ReviewNeededError;
    }
    const shown = review!.review.members.find((m) => m.userId === id("bob"))!;
    expect(shown.email).toBe("bob@example.com");
    // The confirmed call sees a members answer that lists Bob with another email: the shown one is pinned and signed.
    const p = planChange({ ...input("mallory@example.com"), confirmed: { digest: review!.review.digest, missing: [], emails: { [id("bob")]: shown.email } } });
    expect(p.rows.find((r) => r.user_id === id("bob"))!.email).toBe("bob@example.com");
    pinReviewed(p);
    expect(personState(pub("bob")).pinnedEmail).toBe("bob@example.com");
  });
});

describe("round 4 (web)", () => {
  const unsignedRow = (vaultId = VID()): SignedVaultRow => {
    const key = vaultId === VID() ? vaultKey() : acct("alice").account.newVaultKey(vaultId).takeKey();
    const row: SignedVaultRow = { id: vaultId, role: "write", wrapped_key: key.shareTo(vaultId, pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    key.free();
    return row;
  };
  const serverPins = (name: string) => {
    const stored = h.server.pins.get(id(name))!;
    return acct(name).account.openKeyPins(stored.key_pins!, stored.seq);
  };

  it("accepting uses pinsAccept: the key is pinned with the roster's hash, and the signer with the email shown", async () => {
    const row = sharedRow("bob", "write");
    row.share = shareOf("alice", (row.share as { signature: string }).signature, { email: " ALICE@Example.COM. " });
    await as("bob");
    const c = ((await verdict(row)) as { consent: Consent }).consent;
    expect(c.signer?.email).toBe("alice@example.com");
    // Bound to the email shown too (rule 4).
    expect(() => acceptConsent(c, { ...c, signer: { ...c.signer!, email: "mallory@example.com" } })).toThrow(CHANGED_SINCE_SHOWN);
    acceptConsent(c, { ...c });
    await flushPins();
    const pins = serverPins("bob");
    expect(pins.epochs?.[VID()]).toMatchObject({ roster_version_max: 1, roster_hash: core.rosterHash(row.member_roster as string), signed_since: 1 });
    expect(pins.pins.find((p) => p.user_id === id("alice"))?.email).toBe("alice@example.com");
  });

  it("sends chain_hashes with a fetched chain: a chain re-signed from version 1 can't hide the roster the account pinned", async () => {
    const key = vaultKey();
    const members: Members = [["alice", "owner"], ["bob", "write"]];
    const r1 = signRoster("alice", null, 0, members, key);
    const share = signers.get("alice")!.sealAndSignShare(key, VID(), pub("bob"), "write", 0);
    const row = (latest: string, seq: number): SignedVaultRow => ({ id: VID(), role: "write", wrapped_key: share.sealed_key, key_kind: "sealed", key_epoch: 0, member_roster: latest, member_roster_seq: seq, share: shareOf("alice", share.signature) });
    h.server.rosters.set(VID(), [r1]);
    await bobAccepts(row(r1, 1));
    expect(await verdict(row(r1, 1))).toMatchObject({ status: "ok" });
    await flushPins();
    // A device with no memory of the vault (only the account's pins: highest roster 1 and its hash) is shown a forked
    // history: another version 1, then a version 2. Without chain_hashes version 2 would pass.
    const forked1 = signRoster("alice", null, 0, [["alice", "owner"], ["bob", "write"], ["carol", "read"]], key);
    const forked2 = signRoster("alice", forked1, 0, members, key);
    h.server.rosters.set(VID(), [forked1, forked2]);
    local.clear();
    await as("bob");
    expect(await verdict(row(forked2, 2))).toMatchObject({ status: "refused", reason: VAULT_REFUSED });
    // The genuine history passes (its version 2 differs from the forked one: a roster doesn't name the one before it,
    // so identical texts can follow different version 1s; that is what chain_hashes catch).
    const r2 = signRoster("alice", r1, 0, [["alice", "owner"], ["bob", "write"], ["dave", "read"]], key);
    h.server.rosters.set(VID(), [r1, r2]);
    expect(await verdict(row(r2, 2))).toMatchObject({ status: "ok" });
  });

  it("a newer key signed for the first time on a vault without signed history asks, naming the signer; own vaults say so", async () => {
    await as("alice");
    const own: SignedVaultRow = { id: VID(), role: "owner", wrapped_key: v.vault.wrappedKey, key_kind: "account", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    expect(await verdict(own)).toMatchObject({ status: "ok", trust: { kind: "own" } });
    // The server makes up an account (Carol's keys), signs a newer key for Alice's personal vault and a roster v1.
    const fresh = acct("carol").account.newVaultKey(VID()).takeKey();
    const review = core.rosterReview(VID(), null, signers.get("carol")!.publicIdentity(), inputs([["alice", "write"], ["carol", "owner"]]), null);
    const r1 = signers.get("carol")!.signRoster(fresh, VID(), null, 1, inputs([["alice", "write"], ["carol", "owner"]]), review.digest);
    h.server.rosters.set(VID(), [r1]);
    const sealed = signers.get("carol")!.sealAndSignShare(fresh, VID(), pub("alice"), "write", 1);
    const puppet: SignedVaultRow = { id: VID(), role: "write", wrapped_key: sealed.sealed_key, key_kind: "sealed", key_epoch: 1, member_roster: r1, member_roster_seq: 1, share: shareOf("carol", sealed.signature) };
    const c = await verdict(puppet);
    expect(c).toMatchObject({ status: "consent", consent: { replaced: true, own: true, declinable: false, signer: { email: "carol@example.com", pin: "new" } } });
    // Round 5 M2: a puppet-signed consent for a vault the account holds is never offered for decline ("Not now").
    expect(consentDeclinable((c as { consent: Consent }).consent)).toBe(false);
    // And a decline (had one been sent) never tombstones one of this sync's vault rows (`pinsDecline` currentRow).
    markDeclined(VID());
    expect(await verdict(puppet)).toMatchObject({ status: "consent" });
  });

  it("rule 1: an unsigned consent is never declinable; it's acceptable only while trust memory is missing or for a replaced key", async () => {
    await as("bob");
    const c = ((await verdict(unsignedRow())) as { consent: Consent }).consent;
    expect(c).toMatchObject({ signer: null, unsignedAllowed: true });
    expect(consentAcceptable(c)).toBe(true);
    expect(consentDeclinable(c)).toBe(false);
    await flushPins();
    await as("bob");
    const later = ((await verifySnapshot([unsignedRow(), unsignedRow("vault-planted-later")], []))!.vaults.get("vault-planted-later") as { consent: Consent }).consent;
    expect(consentAcceptable(later)).toBe(false);
    expect(consentDeclinable(later)).toBe(false);
    expect(() => acceptConsent(later)).toThrow(/Ask the vault's owner to sign this vault/);
  });

  it("rule 2: before the first signed sync is finished, unsigned shared vaults are held neutrally and the identity upload is retried every sync", async () => {
    h.server.identity.set(id("bob"), null);
    h.server.fail = { path: "/account/identity", error: new h.ApiError(503, "unavailable", "down") };
    await as("bob", { identity: null });
    expect(signingReady()).toBe(false);
    expect(await verdict(unsignedRow())).toMatchObject({ status: "refused", reason: STILL_CHECKING });
    // The next sync of the same unlock retries the upload (no new unlock needed).
    const a = acct("bob");
    await prepareSigning(a.account, { id: a.id, identity: null, key_pins_seq: 0 }, async () => ({ identity: h.server.identity.get(a.id) ?? null }));
    expect(h.server.calls.filter((c) => c === "PUT /account/identity")).toHaveLength(2);
    expect(signingReady()).toBe(true);
    expect((await verdict(unsignedRow())).status).toBe("consent");
  });

  it("rule 2: nothing is tombstoned or pinned before the server proved it signs", async () => {
    endSigning();
    const a = acct("alice");
    h.server.user = a.id;
    h.server.identity.set(a.id, null);
    h.server.fail = { path: "/account/identity", error: new h.ApiError(503, "unavailable", "down") };
    await prepareSigning(a.account, { id: a.id, identity: null, key_pins_seq: 0 }, async () => ({ identity: null }), false);
    await verifySnapshot([], []);
    markLeft(VID());
    await flushPins();
    expect(local.get(pinsKey(scope("alice")))).toBeUndefined();
    expect(h.server.calls.some((c) => c.startsWith("PUT /account/key-pins"))).toBe(false);
  });

  it("rule 4: an upgraded signer keeps the pinned email and 'verified'", async () => {
    await as("bob");
    const legacy = acct("alice").account.legacyIdentity() as PublicIdentity;
    trustPerson(legacy, EMAIL.alice, { mode: "trust", shownHash: core.verifyIdentity(legacy).hash });
    const row = sharedRow("bob", "write");
    row.share = shareOf("alice", (row.share as { signature: string }).signature, { email: "someone-else@example.com" });
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(VID())!;
    expect(inv).toMatchObject({ kind: "signed", signer: { pin: "upgraded", email: "alice@example.com" } });
    if (inv.kind === "signed") acceptInvitationTrust(VID(), inv, inv);
    expect(personState(pub("alice"))).toMatchObject({ status: "match", verified: true, pinnedEmail: "alice@example.com" });
  });

  it("rule 5: merges this device's last-known pins into a newer server copy and writes back what it adds", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    markLeft("vault-left-here");
    await flushPins();
    expect(h.server.pins.get(id("bob"))?.seq).toBe(1);
    // Another device writes version 2 without this device's tombstone (its own copy, not merged).
    const theirs = core.pinsGrandfather(null, [], false);
    h.server.pins.set(id("bob"), { key_pins: acct("bob").account.sealKeyPins({ ...theirs, version: 2 }, 2), seq: 2 });
    await as("bob", { key_pins_seq: 2 });
    await flushPins();
    expect(h.server.pins.get(id("bob"))?.seq).toBe(3);
    const merged = serverPins("bob");
    expect(merged.left?.["vault-left-here"]).toBeTruthy();
    expect(merged.epochs?.[VID()]).toBeTruthy();
  });

  it("merges another tab's unsent change based on a lower version instead of writing over it", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    markLeft("vault-a");
    await flushPins();
    expect(h.server.pins.get(id("bob"))?.seq).toBe(2);
    // Another tab, still at version 1, declined a vault and hasn't sent it.
    const v1 = acct("bob").account.openKeyPins(h.server.pins.get(id("bob"))!.key_pins!, 2);
    const withLeft = core.pinsLeave({ ...v1, version: 1 }, "vault-other-tab", 1, 100);
    local.set(pinsKey(scope("bob")), JSON.stringify({ seq: 1, sealed: acct("bob").account.sealKeyPins({ ...withLeft, version: 1 }, 1), dirty: true }));
    trustPerson(pub("alice"), EMAIL.alice, { mode: "verify", shownHash: core.verifyIdentity(pub("alice")).hash });
    const now = JSON.parse(local.get(pinsKey(scope("bob")))!) as { seq: number; sealed: string; dirty: boolean };
    expect(now).toMatchObject({ seq: 2, dirty: true });
    expect(acct("bob").account.openKeyPins(now.sealed, 2).left?.["vault-other-tab"]).toBeTruthy();
  });

  it("rule 6: the vaults shown before the identity was generated are recorded then, so a first signed sync that slips keeps the new-device allowance", async () => {
    // A new device: nothing recorded. The upload's answer is lost; this unlock then records its own vaults.
    h.server.identity.set(id("bob"), null);
    h.server.lose = "/account/identity";
    await as("bob", { identity: null });
    noteVaultsSeen(acct("bob").account, ["bobs-own-vault"]);
    expect(readMemory(store, scope("bob")).earlier).toBeNull();
    // Next unlock: the identity opens to the hash generated here; the earlier record (none) decides, not this unlock's.
    await as("bob");
    const c = await verdict(unsignedRow());
    expect(c).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    expect(pinsNotice()).toBe(NEW_DEVICE);
    // The first signed sync is finished: the pending identity and the record are cleared.
    expect(readMemory(store, scope("bob"))).toMatchObject({ generated: [] });
    expect(readMemory(store, scope("bob")).earlier).toBeUndefined();
  });

  it("rule 6 (review r5 I1): an identity created here whose first signed sync slipped to the next unlock still counts as created here", async () => {
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, [VID()]);
    // The identity is made and uploaded (`created: true`), but this unlock never finishes a sync (no grandfathered list).
    await as("bob", { identity: null });
    expect(readMemory(store, scope("bob")).own).toBeTruthy();
    // Next unlock: the own identity is known now, but the pins still lack the grandfathered list and the hash was
    // generated here: the vaults recorded before are grandfathered, no false "missing" notice.
    await as("bob");
    expect(await verdict(unsignedRow())).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    expect(pinsNotice()).toBeNull();
  });

  it("rule 6: a hash not generated here doesn't count as created here when an own identity was already known", async () => {
    h.server.identity.set(id("bob"), null);
    noteVaultsSeen(acct("bob").account, [VID()]);
    await as("bob", { identity: null });
    // Another device's memory: the hash generated here is forgotten.
    updateMemory(store, scope("bob"), { clearPending: true });
    await as("bob");
    expect(await verdict(unsignedRow())).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    expect(pinsNotice()).toBe(TRUST_MEMORY_MISSING);
  });
});

describe("round 5 (web)", () => {
  const unsignedRow = (): SignedVaultRow => {
    const key = vaultKey();
    const row: SignedVaultRow = { id: VID(), role: "write", wrapped_key: key.shareTo(VID(), pub("bob").public_key), key_kind: "sealed", key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null };
    key.free();
    return row;
  };
  const stored = (name: string) => {
    const p = h.server.pins.get(id(name))!;
    return { seq: p.seq, pins: acct(name).account.openKeyPins(p.key_pins!, p.seq) };
  };
  const putServer = (name: string, pins: core.KeyPins, seq: number) =>
    h.server.pins.set(id(name), { key_pins: acct(name).account.sealKeyPins({ ...pins, version: seq }, seq), seq });
  const localPins = (name: string) => {
    const l = JSON.parse(local.get(pinsKey(scope(name)))!) as { seq: number; sealed: string; dirty: boolean };
    return { ...l, pins: acct(name).account.openKeyPins(l.sealed, l.seq) };
  };
  const puts = () => h.server.calls.filter((c) => c.startsWith("PUT /account/key-pins")).length;

  it("M1: a newer server copy that differs only in a person pin is taken as it is: nothing is written back (no rewrite loop)", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    const before = stored("bob");
    // Another device decided later: Alice is pinned there with another identity.
    const other = core.pinSet(before.pins, acct("alice").account.legacyIdentity() as PublicIdentity, EMAIL.alice, false, 50);
    putServer("bob", other, before.seq + 1);
    h.server.calls.length = 0;
    await as("bob", { key_pins_seq: before.seq + 1 });
    await flushPins();
    expect(puts()).toBe(0);
    expect(stored("bob").seq).toBe(before.seq + 1);
    // The device keeps the server's (newer) decision for Alice, not its last-known one.
    expect(localPins("bob").pins.pins.find((p) => p.user_id === id("alice"))?.signing_key ?? null).toBeNull();
  });

  it("M1: what never goes back (a tombstone this device knows) is still merged into a newer server copy and written back", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    const before = stored("bob");
    // This device saved a tombstone the server copy (written by another device from older state) lacks.
    markLeft("vault-known-here");
    await flushPins();
    putServer("bob", before.pins, stored("bob").seq + 1);
    h.server.calls.length = 0;
    await as("bob", { key_pins_seq: stored("bob").seq });
    await flushPins();
    expect(puts()).toBe(1);
    expect(stored("bob").pins.left?.["vault-known-here"]).toBeTruthy();
  });

  it("M1: a server copy remembering another own identity pauses sharing and nothing is merged or written", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    await verdict(row);
    await flushPins();
    const before = stored("bob");
    const savedLocal = local.get(pinsKey(scope("bob")));
    putServer("bob", { ...before.pins, own_identity: signers.get("carol")!.identityHash() }, before.seq + 1);
    h.server.calls.length = 0;
    await as("bob", { key_pins_seq: before.seq + 1 });
    expect(signingProblem()).toBe(SHARING_PAUSED);
    expect(await verdict(row)).toMatchObject({ status: "refused", reason: SHARING_PAUSED });
    markLeft("vault-x");
    await flushPins();
    expect(puts()).toBe(0);
    expect(local.get(pinsKey(scope("bob")))).toBe(savedLocal);
  });

  it("M2: an invitation listed under the id of a vault the account holds is held, and declining it never tombstones that vault", async () => {
    const row = sharedRow("bob", "write");
    await bobAccepts(row);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
    // The server omits the vault this sync and lists an invitation under its id.
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    expect(inv).toEqual({ kind: "refused", reason: HELD_INVITATION });
    expect(invitationDeclinable(inv)).toBe(true);
    markDeclined(VID());
    expect(localPins("bob").pins.left?.[VID()]).toBeUndefined();
    expect(await verdict(row)).toMatchObject({ status: "ok" });
  });

  it("M2: declining a signed invitation tombstones at roster version 0 (never the server's chain version); served again it isn't declinable", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    expect(inv).toMatchObject({ kind: "signed", declinable: true, held: false, own: false, firstSigned: false });
    markDeclined(VID());
    expect(localPins("bob").pins.left?.[VID()]?.roster_version).toBe(0);
    const again = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    expect(again).toMatchObject({ kind: "signed", rejoin: true, declinable: false });
    expect(invitationDeclinable(again)).toBe(false);
  });

  it("M2: the invitation's flags are bound to the accept (a changed flag is CHANGED_SINCE_SHOWN)", async () => {
    const row = sharedRow("bob", "write");
    await as("bob");
    const inv = (await verifySnapshot([], [invitationOf(row)]))!.invitations.get(row.id)!;
    if (inv.kind !== "signed") throw new Error("expected signed");
    expect(() => acceptInvitationTrust(row.id, inv, { ...inv, held: true })).toThrow(CHANGED_SINCE_SHOWN);
    acceptInvitationTrust(row.id, inv, inv);
    expect(await verdict(row)).toMatchObject({ status: "ok" });
  });

  it("first_signed: a held vault signed for the first time at the same key asks once (not declinable); the re-signing device itself doesn't", async () => {
    // Bob's identity exists, his key pins don't: the unsigned vault is accepted by its key id (pinned, never signed).
    await as("bob");
    const waiting = await verdict(unsignedRow());
    expect(waiting).toMatchObject({ status: "consent", consent: { unsignedAllowed: true } });
    acceptConsent((waiting as { consent: Consent }).consent);
    expect(await verdict(unsignedRow())).toMatchObject({ status: "ok", trust: { kind: "unsigned" } });
    const signedRow = sharedRow("bob", "write");
    const c = await verdict(signedRow);
    expect(c).toMatchObject({ status: "consent", consent: { firstSigned: true, declinable: false } });
    expect(consentDeclinable((c as { consent: Consent }).consent)).toBe(false);
    // Had Bob re-signed it himself, the key he signed is recorded with the roster: no consent for his own signature.
    const key = vaultKey();
    recordOwnKey(VID(), "sealed", key.epochPin(VID(), 0), signedRow.member_roster as string);
    key.free();
    expect(await verdict(signedRow)).toMatchObject({ status: "ok" });
  });

  it("L2: a 404 on the identity before the server showed it signs drops the hash and candidates recorded before the upload", async () => {
    h.server.identity.set(id("alice"), null);
    noteVaultsSeen(acct("alice").account, [VID()]);
    h.server.fail = { path: "/account/identity", error: new h.ApiError(404, "not_found", "no route") };
    endSigning();
    h.server.user = id("alice");
    expect(await prepareSigning(acct("alice").account, { id: id("alice"), identity: null, key_pins_seq: 0 }, async () => ({ identity: null }), false)).toBe(false);
    expect(readMemory(store, scope("alice")).generated).toEqual([]);
    expect(readMemory(store, scope("alice")).earlier).toBeUndefined();
  });

  it("I4: unreadable device memory and no listed identity: no second identity is uploaded", async () => {
    h.server.identity.set(id("bob"), null);
    local.set(memoryKey(scope("bob")), "not json");
    await as("bob", { identity: null });
    expect(h.server.calls.some((c) => c === "PUT /account/identity")).toBe(false);
    expect(signingReady()).toBe(false);
  });
});
