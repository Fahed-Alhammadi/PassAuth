/**
 * The emergency client's roster flows against a fake server and a fake account (the core's sealing is stood in for:
 * these tests are about what the app sends and refuses, not the cryptography, which the core's own tests cover).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { readGrant, readRoster, rosterJson, sha256b64, type Roster, type RosterEntry } from "./emergency";
import { adoptOldRosters } from "./roster-memory";

type Json = Record<string, unknown>;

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
  class UnreachableError extends Error {}
  let made = 0;
  const key = (grantId: string, n: number) => ({
    sealFor: () => `sealed:${grantId}:${n}`,
    wrapVaultKey: (_vk: unknown, vaultId: string) => `wrap:${grantId}:${n}:${vaultId}`,
    free() {},
  });
  const account = {
    newEmergencyKey(grantId: string) {
      const n = ++made;
      return { wrapped: `gk:${grantId}:${n}`, takeKey: () => key(grantId, n), free() {} };
    },
    openEmergencyKey(grantId: string, wrapped: string) {
      const m = /^gk:(.+):(\d+)$/.exec(wrapped);
      if (!m || m[1] !== grantId) throw new Error("decrypt_failed");
      return key(grantId, Number(m[2]));
    },
    sealEmergencyRoster: (json: string) => `R:${btoa(json)}`,
    openEmergencyRoster(sealed: string) {
      if (!sealed.startsWith("R:")) throw new Error("decrypt_failed");
      return atob(sealed.slice(2));
    },
  };
  const server = {
    grants: [] as Json[],
    roster: null as string | null,
    rosterSeq: 0,
    fills: [] as string[],
    /** The vaults of the last wraps sent. */
    wrapped: [] as string[],
    /** What removing a contact asks new keys for. */
    rotate: [] as string[],
    confirms: 0,
    ownerEmailed: undefined as boolean | undefined,
    confirmHook: null as null | ((id: string) => void),
  };
  const grantAt = (id: string) => {
    const g = server.grants.find((x) => x.id === id);
    if (!g) throw new ApiError(404, "not_found", "not found");
    return g;
  };
  async function api(path: string, opts: { method?: string; body?: Json } = {}) {
    const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
    if (method === "GET" && path === "/emergency-access")
      return { as_grantor: structuredClone(server.grants), as_grantee: [], roster: server.roster, roster_seq: server.rosterSeq };
    if (method === "PUT" && path === "/emergency-access/roster") {
      if (opts.body?.seq !== server.rosterSeq + 1) throw new ApiError(409, "roster_changed", "changed");
      server.roster = String(opts.body.roster);
      server.rosterSeq += 1;
      return { roster_seq: server.rosterSeq };
    }
    let m = /^\/emergency-access\/([^/]+)\/confirm$/.exec(path);
    if (m) {
      server.confirms++;
      const id = decodeURIComponent(m[1]);
      server.confirmHook?.(id);
      server.wrapped = (opts.body?.vault_keys as { vault_id: string }[]).map((k) => k.vault_id);
      Object.assign(grantAt(id), { status: "confirmed", grantor_key: opts.body?.grantor_key, missing_vaults: [] });
      return grantAt(id);
    }
    m = /^\/emergency-access\/([^/]+)\/vault-keys$/.exec(path);
    if (m) {
      const id = decodeURIComponent(m[1]);
      server.fills.push(id);
      server.wrapped = (opts.body?.vault_keys as { vault_id: string }[]).map((k) => k.vault_id);
      Object.assign(grantAt(id), { missing_vaults: [] });
      return grantAt(id);
    }
    m = /^\/emergency-access\/([^/]+)\/request$/.exec(path);
    if (m) return { ...grantAt(decodeURIComponent(m[1])), ...(server.ownerEmailed === undefined ? {} : { owner_emailed: server.ownerEmailed }) };
    if (method === "DELETE" && grantAt(decodeURIComponent(path.split("/")[2]))) return { ok: true, rotation_pending: server.rotate };
    throw new ApiError(404, "not_found", `no fake for ${method} ${path}`);
  }
  const features = { features: ["emergency_access", "signed_sharing"] };
  return {
    ApiError,
    UnreachableError,
    account,
    server,
    api,
    config: features as { features: string[] } | null,
    features,
    state: { userId: "me", status: "unlocked", vaults: [] as { id: string; name: string; role: string; kind: string; key: object; epoch: number }[] },
    /** What the sharing checks say per vault (default "mine"), and vaults the server can't be asked about. */
    verdicts: new Map<string, string>(),
    offline: new Set<string>(),
    notice: null as string | null,
    doubts: [] as string[],
    synced: null as null | (() => void),
    rotate: vi.fn(async (ids: string[], _members?: ReadonlyMap<string, readonly string[]>) => ids),
    reauth: vi.fn(async (password: string) => {
      if (password !== "right") throw new Error("That master password is wrong.");
      return "reauth-token";
    }),
  };
});

vi.mock("../wasm/passauth_core", () => ({}));
vi.mock("./api", () => ({
  ApiError: h.ApiError,
  UnreachableError: h.UnreachableError,
  api: h.api,
  friendlyError: (e: unknown) => (e instanceof Error ? e.message : String(e)),
  hasErrorCode: (e: unknown, code: string) => e instanceof h.ApiError && e.code === code,
  hasFeature: (config: { features?: string[] } | null, f: string) => !!config?.features?.includes(f),
  knownPublicConfig: () => h.config,
  loadPublicConfig: async () => h.config,
  serverTooOld: (config: { features?: string[] } | null) => config !== null && !config.features?.includes("signed_sharing"),
}));
vi.mock("./vault", () => ({
  getAccount: () => h.account,
  getState: () => h.state,
  onVaultKeysChange: () => {},
  reauth: h.reauth,
  rotateVaultKeys: h.rotate,
  setEmergencyNotice: (text: string | null) => void (h.notice = text),
  askForNewKey: (id: string) => void h.doubts.push(id),
  sync: async () => h.synced?.(),
}));
vi.mock("./signed-sharing", () => ({
  fetchKeyEvidence: async (id: string) => {
    if (h.offline.has(id)) throw new h.UnreachableError("no connection");
    return { roster: null, epoch: 0, members: null, chain: null };
  },
  judgeKey: (id: string) => h.verdicts.get(id) ?? "mine",
}));

const { confirmAgain, confirmContact, fillEmergencyKeys, loadServerRoster, removeContact, requestAccess, rosterState, startNewRoster, useServerRoster } = await import(
  "./emergency-client"
);

const grantJson = (id: string, extra: Json = {}): Json => ({
  id,
  status: "approved",
  wait_days: 7,
  created_at: 1,
  updated_at: 1,
  requested_at: null,
  approved_at: null,
  auto_approve_at: null,
  grantor: { id: "me", email: "me@example.com", name: "Me", public_key: "pk-me" },
  grantee: { id: `u-${id}`, email: `${id}@example.com`, name: `Name ${id}`, public_key: `pk-${id}` },
  key_version: 2,
  grantor_key: `gk:${id}:100`,
  reconfirm: false,
  v1_exposed: false,
  missing_vaults: ["v1"],
  ...extra,
});
const sealRoster = (r: Omit<Roster, "removed"> & { removed?: Roster["removed"] }) =>
  h.account.sealEmergencyRoster(rosterJson({ removed: [], ...r }));
const serverRoster = (): Roster => readRoster(h.account.openEmergencyRoster(h.server.roster!))!;
const entry = async (id: string, name?: string, grantorKey = `gk:${id}:100`): Promise<RosterEntry> => ({
  id,
  contactKey: `pk-${id}`,
  grantorKeyHash: await sha256b64(grantorKey),
  ...(name ? { email: `${id}@example.com`, name } : {}),
});

const store = new Map<string, string>();
beforeEach(() => {
  store.clear();
  vi.stubGlobal("location", new URL("https://vault.example.test/"));
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
  Object.assign(h.server, { grants: [], roster: null, rosterSeq: 0, fills: [], wrapped: [], rotate: [], confirms: 0, confirmHook: null });
  h.state.vaults = ["v1", "v2"].map((id) => ({ id, name: `Vault ${id}`, role: "owner", kind: "account", key: {}, epoch: 0 }));
  h.verdicts.clear();
  h.offline.clear();
  Object.assign(h, { notice: null, doubts: [], synced: null });
  h.rotate.mockReset().mockImplementation(async (ids: string[]) => ids);
});

describe("which vaults a contact gets", () => {
  const accepted = () => grantJson("g1", { status: "accepted", grantor_key: null, missing_vaults: ["v1", "v2"] });
  const confirm = () => {
    h.server.grants = [accepted()];
    return confirmContact(readGrant(accepted())!);
  };

  it("confirms with every vault that is the account's alone", async () => {
    await confirm();
    expect(h.server.wrapped).toEqual(["v1", "v2"]);
  });

  it("stops on a vault whose key someone may know, names it, and has Settings offer a new key", async () => {
    h.verdicts.set("v2", "given");
    await expect(confirm()).rejects.toThrow(/^"Vault v2" can't be given to an emergency contact yet: .* Replace its vault key/);
    expect([h.server.confirms, h.doubts]).toEqual([0, ["v2"]]);
    for (const why of ["unknown", "others"]) {
      h.verdicts.set("v1", why);
      await expect(confirm()).rejects.toThrow("couldn't check that every vault");
    }
    h.verdicts.clear();
    h.state.vaults[0].kind = "sealed";
    await expect(confirm()).rejects.toThrow("couldn't check that every vault");
    expect(h.server.confirms).toBe(0);
  });

  it("syncs and tries once more when a vault changed meanwhile, then says so", async () => {
    h.verdicts.set("v1", "moved");
    h.synced = () => h.verdicts.clear();
    await confirm();
    expect([h.server.confirms, h.server.wrapped]).toEqual([1, ["v1", "v2"]]);
    h.verdicts.set("v1", "moved");
    h.synced = null;
    await expect(confirm()).rejects.toThrow("Your vaults changed");
    expect(h.server.confirms).toBe(1);
  });

  it("a lost connection stops confirming with the connection error", async () => {
    h.offline.add("v1");
    await expect(confirm()).rejects.toThrow("no connection");
    h.offline.clear();
    await confirm();
    expect(h.server.confirms).toBe(1);
  });

  it("a fill leaves out only the vault that can't be given, and a notice names it until it can", async () => {
    const setUp = async () => {
      h.server.grants = [grantJson("g1", { missing_vaults: ["v1", "v2"] })];
      h.server.roster = sealRoster({ version: 1, accesses: [await entry("g1", "Name g1")] });
      h.server.rosterSeq = 1;
      h.server.wrapped = [];
    };
    for (const [why, text] of [["given", /don't get "Vault v1" yet: someone who was in it/], ["unknown", /couldn't check that "Vault v1" is yours alone/]] as const) {
      await setUp();
      h.verdicts.set("v1", why);
      await fillEmergencyKeys();
      expect(h.server.wrapped).toEqual(["v2"]);
      expect(h.notice).toMatch(text);
    }
    expect(h.doubts).toEqual(["v1"]);
    // Just shared, just changed or not reachable: the next run looks again, without a notice.
    for (const why of ["moved", "others"]) {
      await setUp();
      h.verdicts.set("v1", why);
      await fillEmergencyKeys();
      expect([h.server.wrapped, h.notice]).toEqual([["v2"], null]);
    }
    await setUp();
    h.verdicts.clear();
    h.offline.add("v1");
    await fillEmergencyKeys();
    expect([h.server.wrapped, h.notice]).toEqual([["v2"], null]);
    h.offline.clear();
    await setUp();
    await fillEmergencyKeys();
    expect([h.server.wrapped, h.notice]).toEqual([["v1", "v2"], null]);
  });

  it("removing a contact replaces the key of every vault owned alone, whatever the strict check says, and names the rest", async () => {
    h.state.vaults.push({ id: "v3", name: "Vault v3", role: "owner", kind: "sealed", key: {}, epoch: 0 });
    h.server.grants = [grantJson("g1")];
    h.server.rotate = ["v1", "v2", "v3", "v9"];
    h.verdicts.set("v1", "given").set("v2", "unknown");
    h.offline.add("v1");
    h.rotate.mockImplementation(async (ids: string[]) => {
      if (ids[0] === "v1") throw new Error("Some people are no longer in this vault.");
      return ids;
    });
    expect(await removeContact(readGrant(grantJson("g1"))!)).toEqual({ rotated: 1, left: ["Vault v1", "Vault v3", ""] });
    // Only for this account alone: anyone else in the vault stops the replacement.
    expect(h.rotate.mock.calls.map(([ids, members]) => [ids, members?.get(ids[0])])).toEqual([
      [["v1"], ["me"]],
      [["v2"], ["me"]],
    ]);
  });
});

describe("asking for access", () => {
  it("says whether the server can email the owner, and nothing when an older one doesn't say", async () => {
    h.server.grants = [grantJson("g1", { status: "confirmed" })];
    for (const [sent, want] of [[true, true], [false, false], [undefined, null]] as const) {
      h.server.ownerEmailed = sent;
      expect(await requestAccess("g1")).toEqual({ ownerEmailed: want });
    }
  });
});

describe("which servers get keys", () => {
  it("none while the server isn't known, or when it is one this app refuses", async () => {
    h.server.grants = [grantJson("g1", { status: "accepted", grantor_key: null })];
    const g = readGrant(h.server.grants[0])!;
    h.config = null;
    await expect(confirmContact(g)).rejects.toBeInstanceOf(h.UnreachableError);
    h.config = { features: ["emergency_access", "emergency_vault_keys"] };
    await expect(confirmContact(g)).rejects.toThrow("needs an update");
    expect(h.server.confirms).toBe(0);
    h.config = h.features;
    await confirmContact(g);
    expect(h.server.confirms).toBe(1);
  });
});

describe("the roster, between the app and the server", () => {
  it("drops an access the contact ended for good: a server bringing it back later gets no keys and no Confirm again", async () => {
    h.server.grants = [grantJson("g1")];
    h.server.roster = sealRoster({ version: 1, accesses: [await entry("g1", "Name g1")] });
    h.server.rosterSeq = 1;
    await fillEmergencyKeys();
    expect(h.server.fills).toEqual(["g1"]);
    // The contact stepped down: the server no longer lists the access, and the next fill takes it out of the roster.
    h.server.grants = [];
    h.server.fills = [];
    await fillEmergencyKeys();
    const hash = await sha256b64("gk:g1:100");
    expect(serverRoster()).toEqual({ version: 2, accesses: [], removed: [{ id: "g1", grantorKeyHash: hash }] });
    // A server that lists it again, with its old key and vaults to wrap, gets nothing, and it can't be confirmed again.
    h.server.grants = [grantJson("g1")];
    await fillEmergencyKeys();
    expect(h.server.fills).toEqual([]);
    const state = await rosterState();
    expect([state.removed.has("g1"), state.confirmAgain.has("g1")]).toEqual([true, false]);
    await expect(confirmAgain(readGrant(grantJson("g1"))!)).rejects.toThrow("was removed from your emergency contacts");
  });

  it("keeps a contact the grantor removed out, even when the server lists them again", async () => {
    h.server.grants = [grantJson("g1"), grantJson("g2")];
    h.server.roster = sealRoster({ version: 1, accesses: [await entry("g1", "Name g1"), await entry("g2", "Name g2")] });
    h.server.rosterSeq = 1;
    await removeContact(readGrant(grantJson("g1"))!);
    expect(serverRoster().removed).toEqual([{ id: "g1", grantorKeyHash: await sha256b64("gk:g1:100") }]);
    expect(serverRoster().accesses.map((e) => e.id)).toEqual(["g2"]);
    // Re-listed (the server keeps the access after all): no fill, no Confirm again, no new confirmation.
    h.server.grants = [grantJson("g1"), grantJson("g2", { missing_vaults: [] })];
    await fillEmergencyKeys();
    expect(h.server.fills).toEqual([]);
    expect((await rosterState()).removed.has("g1")).toBe(true);
    await expect(confirmAgain(readGrant(grantJson("g1"))!)).rejects.toThrow("add them as a new contact");
    h.server.grants = [grantJson("g1", { status: "accepted", grantor_key: null }), grantJson("g2", { missing_vaults: [] })];
    await expect(confirmContact(readGrant(grantJson("g1", { status: "accepted", grantor_key: null }))!)).rejects.toThrow("add them as a new contact");
    expect(h.server.confirms).toBe(0);
  });

  it("puts an access back with Confirm again, using the key it holds, and refuses a key this account didn't make", async () => {
    h.server.grants = [grantJson("g1")];
    h.server.roster = sealRoster({ version: 2, accesses: [] });
    h.server.rosterSeq = 2;
    const g = readGrant(grantJson("g1"))!;
    expect((await rosterState()).confirmAgain.has("g1")).toBe(true);
    await confirmAgain(g);
    expect(serverRoster()).toEqual({ version: 3, accesses: [await entry("g1", "Name g1")], removed: [] });
    await fillEmergencyKeys();
    expect(h.server.fills).toEqual(["g1"]);
    // A contact key that changed since the user checked it, or a key not made by this account: refused.
    h.server.grants = [grantJson("g1", { missing_vaults: [] }), grantJson("g2", { grantee: { id: "u-g2", email: "g2@example.com", name: "Name g2", public_key: "pk-new" } })];
    await expect(confirmAgain(readGrant(grantJson("g2"))!)).rejects.toThrow("key changed");
    h.server.grants = [grantJson("g1", { missing_vaults: [] }), grantJson("g2", { grantor_key: "gk:someone-else:1" })];
    await expect(confirmAgain(readGrant(grantJson("g2"))!)).rejects.toThrow("wasn't made by your account");
    expect(serverRoster().accesses.map((e) => e.id)).toEqual(["g1"]);
  });

  it("points the roster at the key an access already holds when the confirm answer got lost", async () => {
    const accepted = grantJson("g1", { status: "accepted", grantor_key: null });
    h.server.grants = [accepted];
    // Another try (or another app) confirmed first: the server holds key 99 and refuses this one.
    h.server.confirmHook = (id) => {
      Object.assign(h.server.grants.find((g) => g.id === id)!, { status: "confirmed", grantor_key: "gk:g1:99", missing_vaults: [] });
      throw new h.ApiError(409, "conflict", "this emergency contact is confirmed already");
    };
    await confirmContact(readGrant(accepted)!);
    expect(serverRoster().accesses).toEqual([await entry("g1", "Name g1", "gk:g1:99")]);
    // Trying again from a page that still shows "accepted": no new key, no new confirmation.
    h.server.confirmHook = null;
    const confirms = h.server.confirms;
    await confirmContact(readGrant(accepted)!);
    expect(h.server.confirms).toBe(confirms);
    expect(serverRoster().accesses).toEqual([await entry("g1", "Name g1", "gk:g1:99")]);
  });

  it("reviews an older server list against this device's own, with names from inside it, and writes it forward", async () => {
    h.server.grants = [grantJson("g1"), grantJson("g2")];
    h.server.roster = sealRoster({ version: 5, accesses: [await entry("g1", "Sam")] });
    h.server.rosterSeq = 5;
    expect((await rosterState()).problem).toBeNull();
    // Restored to version 3: g1, g2 (removed since; the server's listing now calls them "Mom") and g4, which it no longer lists.
    h.server.grants = [grantJson("g1"), grantJson("g2", { grantee: { id: "u-g2", email: "mom@example.com", name: "Mom", public_key: "pk-g2" } })];
    h.server.roster = sealRoster({ version: 3, accesses: [await entry("g1", "Sam"), await entry("g2", "Eve"), await entry("g4", "Ann")] });
    h.server.rosterSeq = 3;
    expect((await rosterState()).problem).toBe("older");
    const list = await loadServerRoster();
    expect(list.entries.map((r) => [r.entry.id, r.entry.name, r.entry.email, r.wouldReturn])).toEqual([
      ["g1", "Sam", "g1@example.com", false],
      ["g2", "Eve", "g2@example.com", true],
    ]);
    // The master password first; then it is written one version above what this device saw, without g4.
    await expect(useServerRoster(list, "wrong")).rejects.toThrow("master password");
    expect(h.server.rosterSeq).toBe(3);
    await useServerRoster(list, "right");
    expect(serverRoster().version).toBe(6);
    expect(serverRoster().accesses).toEqual([await entry("g1", "Sam"), await entry("g2", "Eve")]);
    expect(serverRoster().removed.map((x) => x.id)).toEqual(["g4"]);
    expect((await rosterState()).problem).toBeNull();
    // A replay of a version in between is refused from then on.
    h.server.roster = sealRoster({ version: 5, accesses: [await entry("g1", "Sam")] });
    expect((await rosterState()).problem).toBe("older");
  });

  it("never writes a contact the user wasn't shown, when the server hides it during the review and lists it after", async () => {
    h.server.grants = [grantJson("g1")];
    h.server.roster = sealRoster({ version: 5, accesses: [await entry("g1", "Sam")] });
    h.server.rosterSeq = 5;
    await rosterState();
    // The restored list has C, but the server hides C's access while the dialog loads…
    h.server.roster = sealRoster({ version: 3, accesses: [await entry("g1", "Sam"), await entry("gc", "Carol")] });
    h.server.rosterSeq = 3;
    const list = await loadServerRoster();
    expect(list.entries.map((r) => r.entry.id)).toEqual(["g1"]);
    // …and lists it again when the list is written.
    h.server.grants = [grantJson("g1"), grantJson("gc")];
    await useServerRoster(list, "right");
    expect(serverRoster().accesses.map((e) => e.id)).toEqual(["g1"]);
    expect(serverRoster().removed.map((x) => x.id)).toEqual(["gc"]);
    await fillEmergencyKeys();
    expect(h.server.fills).not.toContain("gc");
    expect((await rosterState()).removed.has("gc")).toBe(true);
  });

  it("starts a new list when the server's doesn't open, keeping who was removed; the others need confirming again", async () => {
    h.server.grants = [grantJson("g1"), grantJson("g0")];
    h.server.roster = sealRoster({ version: 4, accesses: [await entry("g1", "Name g1")], removed: [{ id: "g0", grantorKeyHash: "h-g0" }] });
    h.server.rosterSeq = 4;
    expect((await rosterState()).problem).toBeNull();
    h.server.roster = "garbage written by someone else";
    h.server.rosterSeq = 5;
    expect((await rosterState()).problem).toBe("unreadable");
    await fillEmergencyKeys();
    expect(h.server.fills).toEqual([]);
    await expect(startNewRoster("wrong")).rejects.toThrow("master password");
    await startNewRoster("right");
    expect(serverRoster()).toEqual({ version: 5, accesses: [], removed: [{ id: "g0", grantorKeyHash: "h-g0" }] });
    const state = await rosterState();
    expect(state.problem).toBeNull();
    expect([state.confirmAgain.has("g1"), state.removed.has("g0"), state.confirmAgain.has("g0")]).toEqual([true, true, false]);
  });
});

describe("the newest list this device saw", () => {
  const SEEN = "pa.emergency-roster.https://vault.example.test|me";
  const COPY = "pa.emergency-roster-copy.https://vault.example.test|me";
  const serve = (version: number) => {
    h.server.roster = sealRoster({ version, accesses: [] });
    h.server.rosterSeq = version;
  };

  it("is kept per server and account", async () => {
    serve(3);
    expect((await rosterState()).problem).toBeNull();
    expect([...store.keys()].sort()).toEqual([COPY, SEEN]);
    expect(store.get(SEEN)).toBe("3");
    serve(2);
    expect((await rosterState()).problem).toBe("older");
    // Another server's account with the same id starts from nothing.
    vi.stubGlobal("location", new URL("https://other.example.test/"));
    expect((await rosterState()).problem).toBeNull();
  });

  it("takes over what was remembered without the server, and never goes down", async () => {
    store.set("pa.roster.me", "5");
    store.set("pa.roster-trusted.me", "R:old");
    serve(4);
    expect((await rosterState()).problem).toBe("older");
    expect(Object.fromEntries(store)).toEqual({ [SEEN]: "5", [COPY]: "R:old" });
    // An older app in another tab wrote its own again: the higher one counts.
    store.set("pa.roster.me", "2");
    expect((await rosterState()).problem).toBe("older");
    expect(Object.fromEntries(store)).toEqual({ [SEEN]: "5", [COPY]: "R:old" });
  });

  it("still counts what can't be stored under the new name", async () => {
    store.set("pa.roster.me", "5");
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: () => {
        throw new Error("full");
      },
      removeItem: (k: string) => void store.delete(k),
    });
    serve(4);
    expect((await rosterState()).problem).toBe("older");
    expect(store.get("pa.roster.me")).toBe("5");
  });

  it("the desktop app takes over every account's before it leaves the server", () => {
    store.set("pa.roster.me", "5");
    store.set("pa.roster.you", "7");
    store.set("pa.roster-trusted.you", "R:you");
    store.set("pa.theme", "dark");
    adoptOldRosters("https://vault.example.test", [...store.keys()]);
    expect(Object.fromEntries(store)).toEqual({
      [SEEN]: "5",
      "pa.emergency-roster.https://vault.example.test|you": "7",
      "pa.emergency-roster-copy.https://vault.example.test|you": "R:you",
      "pa.theme": "dark",
    });
  });
});
