/**
 * Saving items through `vault.ts` against a small fake server (real core): a save whose answer got lost is never taken
 * for another device's change and never makes a second item, and on the desktop app a change the server didn't take is
 * sent again although nothing else happens.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { loadCore } from "./test-core";

type Opts = { method?: string; body?: unknown };
const h = vi.hoisted(() => ({
  api: null as null | ((path: string, opts: Opts) => Promise<unknown>),
  tokens: null as null | { access: string; refresh: string },
  bundle: null as unknown,
}));

vi.mock("../wasm/passauth_core", async (importOriginal) => {
  const orig = await importOriginal<typeof import("../wasm/passauth_core")>();
  return {
    ...orig,
    opaqueRegisterStart: () => ({ state: "s", message: "m" }),
    opaqueRegisterFinish: () => "upload",
    opaqueLoginStart: () => ({ state: "s", message: "m" }),
    opaqueLoginFinish: () => "fin",
  };
});
vi.mock("./api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("./api")>();
  const config = { features: ["signed_sharing"] };
  return {
    ...orig,
    api: (path: string, opts?: Opts) => h.api!(path, opts ?? {}),
    getTokens: () => h.tokens,
    setTokens: (t: typeof h.tokens) => {
      h.tokens = t;
    },
    signOutSession: async () => {},
    knownPublicConfig: () => config,
    loadPublicConfig: async () => config,
    refreshPublicConfig: async () => config,
  };
});

class FakeSocket {
  close() {}
}
const storage = new Map<string, string>();
vi.stubGlobal("WebSocket", FakeSocket);
vi.stubGlobal("location", new URL("https://vault.example.test/"));
vi.stubGlobal("localStorage", {
  getItem: (k: string) => storage.get(k) ?? null,
  setItem: (k: string, v: string) => void storage.set(k, v),
  removeItem: (k: string) => void storage.delete(k),
});

import { ApiError, UnreachableError } from "./api";
import { RETRY_EVERY_MS } from "./offline-changes";
import { registerDesktop, type DesktopHooks } from "./platform";
import { ItemChanged } from "./trash";
import { emptyItem, type Item } from "./types";
import { createItem, defaultVaultId, discardChange, getState, login, logout, newItemId, register, restoreItem, sync, trashItem, updateItem, type OwnTries } from "./vault";

const EMAIL = "ada@example.com";
const PASSWORD = "correct horse battery staple";
const ACCOUNT = "00000000-0000-4000-8000-0000000000a1";
interface Row {
  id: string;
  vault_id: string;
  item_key: string;
  data: string;
  revision: number;
  deleted_at: number | null;
  created_at: number;
  updated_at: number;
}
let rows: Map<string, Row>;
let world: { bundle: unknown; vault: Record<string, unknown> | null; identity: unknown; pins: { key_pins: string | null; seq: number }; revision: number };
let calls: string[];
/** What happens to the next item writes, first one first: `lost` = stored, but the answer never arrives. */
let writes: ({ lost: true } | { error: Error })[];

const conflict = () => new ApiError(409, "revision_conflict", "changed");
function write(method: string, id: string, body: Record<string, unknown>): unknown {
  const old = rows.get(id);
  const revision = ++world.revision;
  if (method === "DELETE") {
    rows.set(id, { ...old!, deleted_at: 5, revision });
    return { revision };
  }
  if (method === "POST" && old) throw new ApiError(409, "item_exists", "exists");
  if (method === "PUT" && old?.revision !== body.revision) throw conflict();
  rows.set(id, { id, vault_id: String(body.vault_id), item_key: String(body.key), data: String(body.data), revision, deleted_at: old?.deleted_at ?? null, created_at: 1, updated_at: 1 });
  return { revision };
}
function handle(path: string, method: string, body: Record<string, unknown>): unknown {
  if (path === "/items" || path.startsWith("/items/")) {
    const [, , id = String(body.id), rest] = path.split("?")[0]!.split("/");
    if (rest === "restore") {
      rows.set(id, { ...rows.get(id)!, deleted_at: null, revision: ++world.revision });
      return { revision: world.revision };
    }
    return write(method, id, body);
  }
  switch (path) {
    case "/auth/register/init":
      return { account_id: ACCOUNT, registration_id: "r" };
    case "/auth/register/start":
      return { message: "m" };
    case "/auth/register/finish":
      world.bundle = body.bundle;
      world.vault = body.vault as Record<string, unknown>;
      return { email_verification_required: false };
    case "/auth/prelogin":
      return { account_id: ACCOUNT, kdf: (world.bundle as { kdf: unknown }).kdf, secret_key_required: false };
    case "/auth/login/start":
      return { login_id: "l", message: "m" };
    case "/auth/login/finish":
      return { user_id: ACCOUNT, email: EMAIL, access_token: "a", refresh_token: "r", bundle: world.bundle };
    case "/account":
      return {};
    case "/account/identity":
      world.identity = { ...body };
      return { ok: true, created: true };
    case "/account/key-pins":
      if (body.key_pins) world.pins = body as typeof world.pins;
      return world.pins;
    case "/sync":
      return {
        revision: world.revision,
        user: { id: ACCOUNT, email: EMAIL, name: "Ada", email_verified: true, identity: world.identity, key_pins_seq: world.pins.seq },
        bundle: world.bundle,
        vaults: [{ ...world.vault, role: "owner", key_kind: "account", rotation_pending: 0, key_epoch: 0, member_roster: null, member_roster_seq: 0, share: null }],
        items: [...rows.values()],
        invitations: [],
      };
  }
  throw new ApiError(404, "not_found", path);
}

const isWrite = (path: string, method: string) => path.startsWith("/items") && method !== "GET";
const sent = () => calls.filter((c) => c.includes("/items"));
const entry = (id: string) => getState().items.find((e) => e.id === id)!;
const loginItem = (password: string, over: Partial<Item> = {}): Item => {
  const item = emptyItem("login");
  return { ...item, name: "Bank", login: { ...item.login!, username: "ada", password }, ...over };
};
/** The item changed on another device: other content under a new revision. */
async function elsewhere(id: string, over: Partial<Item>) {
  const e = entry(id);
  const v = getState().vaults.find((x) => x.id === e.vaultId)!;
  const enc = v.key.updateItem(e.enc, { ...e.item, ...over }) as { key: string; data: string };
  rows.set(id, { ...rows.get(id)!, item_key: enc.key, data: enc.data, revision: ++world.revision });
}

/** The item as the user sees it now. */
const shown = (id: string) => getState().items.find((e) => e.id === id)!;

beforeAll(() => loadCore());
afterAll(() => vi.unstubAllGlobals());

async function signedIn() {
  rows = new Map();
  world = { bundle: null, vault: null, identity: null, pins: { key_pins: null, seq: 0 }, revision: 1 };
  calls = [];
  writes = [];
  h.api = async (path, opts) => {
    const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
    calls.push(`${method} ${path.split("?")[0]}`);
    const fate = isWrite(path, method) ? writes.shift() : undefined;
    if (fate && "error" in fate) throw fate.error;
    const answer = structuredClone(handle(path, method, structuredClone((opts.body ?? {}) as Record<string, unknown>)));
    if (fate) throw new UnreachableError();
    return answer;
  };
  await logout();
  storage.clear();
  await register(EMAIL, "Ada", PASSWORD, false);
  await login(EMAIL, PASSWORD, null);
  expect(getState().status).toBe("unlocked");
}

describe("the web vault: a save whose answer got lost", () => {
  beforeEach(signedIn);

  it("saved again after more typing: no other device's change, and no password is lost", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const base = entry(id);
    const tries: OwnTries = new Set();
    writes = [{ lost: true }];
    await expect(updateItem(base, loginItem("second"), base.vaultId, tries)).rejects.toBeInstanceOf(UnreachableError);
    await updateItem(base, loginItem("third", { notes: "more" }), base.vaultId, tries);
    expect(entry(id).item).toMatchObject({ notes: "more", login: { password: "third" } });
    expect(entry(id).item.password_history.map((p) => p.password).sort()).toEqual(["first", "second"]);
  });

  it("the same when live sync brought the stored try first and the editor took it as its base", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const base = entry(id);
    const tries: OwnTries = new Set();
    writes = [{ lost: true }];
    await expect(updateItem(base, loginItem("second"), base.vaultId, tries)).rejects.toBeInstanceOf(UnreachableError);
    await sync();
    expect(tries.has(entry(id).enc.data)).toBe(true);
    await updateItem(entry(id), loginItem("third"), base.vaultId, tries);
    expect(entry(id).item.password_history.map((p) => p.password).sort()).toEqual(["first", "second"]);
  });

  it("another device's change after the lost answer is still one", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const base = entry(id);
    const tries: OwnTries = new Set();
    writes = [{ lost: true }];
    await expect(updateItem(base, loginItem("second"), base.vaultId, tries)).rejects.toBeInstanceOf(UnreachableError);
    await sync();
    await elsewhere(id, { notes: "from the phone" });
    await expect(updateItem(base, loginItem("third"), base.vaultId, tries)).rejects.toThrow(/changed/);
    expect(entry(id).item.notes).toBe("from the phone");
  });

  it("another save here goes on top of the lost one, unless it would take something of it back unseen", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const base = entry(id);
    writes = [{ lost: true }];
    await expect(updateItem(base, loginItem("second"), base.vaultId, new Set())).rejects.toBeInstanceOf(UnreachableError);
    // A star on the item as it was still shown would bring "first" back.
    await expect(updateItem(base, { ...base.item, favorite: true })).rejects.toBeInstanceOf(ItemChanged);
    expect(entry(id).item.login?.password).toBe("second");
    await updateItem(base, loginItem("third"));
    expect(entry(id).item.login?.password).toBe("third");
    expect(entry(id).item.password_history.map((p) => p.password).sort()).toEqual(["first", "second"]);
  });

  it("a new item saved again under its id is there once, with what was typed last", async () => {
    const id = newItemId();
    writes = [{ lost: true }];
    await expect(createItem(defaultVaultId(), loginItem("first"), id)).rejects.toBeInstanceOf(UnreachableError);
    await createItem(defaultVaultId(), loginItem("second"), id);
    expect(getState().items.map((e) => [e.id, e.item.login?.password])).toEqual([[id, "second"]]);
  });

  it("nothing waits in a browser: the error is thrown to the page, and nothing is kept as if it were saved", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    for (const error of [new UnreachableError(), new UnreachableError(503), new ApiError(500, "internal", "no")]) {
      writes = [{ error }, { error }, { error }];
      await expect(updateItem(entry(id), loginItem("second"))).rejects.toBe(error);
      await expect(trashItem(shown(id))).rejects.toBe(error);
      await expect(createItem(defaultVaultId(), loginItem("x"))).rejects.toBe(error);
    }
    expect(getState().offlineChanges).toEqual([]);
    expect(getState().items).toHaveLength(1);
    expect(entry(id)).toMatchObject({ deletedAt: null, item: { login: { password: "first" } } });
  });
});

// Last: a platform once registered stays for this file.
describe("the desktop app: a change the server didn't take", () => {
  const lists = new Map<string, string>();
  beforeEach(async () => {
    lists.clear();
    registerDesktop({
      secrets: { get: async () => null, set: async () => {}, delete: async () => {} },
      offlineChanges: { get: async (id: string) => lists.get(id) ?? null, set: async (id: string, v: string | null) => void (v ? lists.set(id, v) : lists.delete(id)) },
    } as unknown as DesktopHooks);
    await signedIn();
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });
  const settled = () => new Promise((r) => setTimeout(r, 30));
  /** The clock goes on by `minutes`, with what its timers start. */
  async function wait(minutes: number) {
    for (let n = 0; n < minutes; n++) {
      vi.advanceTimersByTime(RETRY_EVERY_MS);
      await settled();
    }
  }

  it("no answer, or a 503: sent within a minute, without anything else happening", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    writes = [{ error: new UnreachableError() }, { error: new UnreachableError(503) }];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    expect(getState().offlineChanges).toMatchObject([{ state: "waiting" }]);
    await wait(1);
    expect(getState().offlineChanges).toEqual([]);
    expect(entry(id).item.login?.password).toBe("second");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a 500 while sending: held with its reason, and tried again by the clock, less and less often", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const broken = () => ({ error: new ApiError(500, "internal", "no") });
    writes = [{ error: new UnreachableError() }, broken(), broken(), broken()];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    expect(getState().offlineChanges).toMatchObject([{ state: "held" }]);
    calls = [];
    await wait(3);
    // After 1 and 2 more minutes.
    expect(sent()).toHaveLength(2);
    await wait(3);
    expect(sent()).toHaveLength(2);
    await wait(1);
    expect(getState().offlineChanges).toEqual([]);
    expect(entry(id).item.login?.password).toBe("second");
  });

  it("refused for another reason: held until something changes, not asked again and again", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    writes = [{ error: new UnreachableError() }, { error: new ApiError(403, "quota_exceeded", "full") }];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    expect(getState().offlineChanges).toMatchObject([{ state: "held" }]);
    calls = [];
    await wait(5);
    expect(calls).toEqual([]);
  });

  it("once nothing waits any more, Restore isn't refused as offline", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    const other = await createItem(defaultVaultId(), loginItem("x"));
    await trashItem(shown(other));
    writes = [{ error: new UnreachableError() }, { error: new UnreachableError() }];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    await discardChange(id);
    await restoreItem(shown(other));
    expect(entry(other).deletedAt).toBeNull();
  });

  it("an editor opened on a waiting change: saved after that change was sent, online or not, it is no conflict", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    writes = [{ error: new UnreachableError() }, { error: new UnreachableError() }];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    const open = entry(id);
    await wait(1);
    expect(getState().offlineChanges).toEqual([]);
    await updateItem(open, { ...open.item, notes: "online" });
    expect(entry(id).item.notes).toBe("online");

    writes = [{ error: new UnreachableError() }, { error: new UnreachableError() }];
    await updateItem(entry(id), { ...entry(id).item, notes: "waits" });
    await settled();
    const again = entry(id);
    await wait(1);
    vi.stubGlobal("navigator", { onLine: false });
    await updateItem(again, { ...again.item, notes: "offline" });
    vi.stubGlobal("navigator", { onLine: true });
    await wait(1);
    expect(getState().offlineChanges).toEqual([]);
    expect(entry(id).item.notes).toBe("offline");
  });

  it("a new item whose answer got lost, once or again and again, is there once", async () => {
    writes = [{ lost: true }];
    calls = [];
    const id = await createItem(defaultVaultId(), loginItem("first"));
    await settled();
    // Looked up, not sent again.
    expect(sent()).toEqual(["POST /items"]);
    expect(getState().offlineChanges).toEqual([]);
    expect(getState().items.map((e) => e.id)).toEqual([id]);
  });

  it("an edit whose answer got lost is no conflict, whichever of its tries arrived", async () => {
    const id = await createItem(defaultVaultId(), loginItem("first"));
    writes = [{ lost: true }];
    await updateItem(entry(id), loginItem("second"));
    await settled();
    expect(getState().offlineChanges).toEqual([]);
    // The first try arrives only after the second one was sent and got no answer either.
    const late: (() => void)[] = [];
    const before = h.api!;
    h.api = async (path, opts) => {
      if (opts.method !== "PUT" || late.length === 2) return before(path, opts);
      calls.push(`PUT ${path}`);
      late.push(() => handle(path, "PUT", structuredClone(opts.body) as Record<string, unknown>));
      throw new UnreachableError();
    };
    await updateItem(entry(id), loginItem("third"));
    await settled();
    expect(late).toHaveLength(2);
    late[0]!();
    await wait(1);
    expect(getState().offlineChanges).toEqual([]);
    expect(entry(id).item.login?.password).toBe("third");
  });

  it("an item created without a connection and edited in the form that was open: one item", async () => {
    writes = [{ error: new UnreachableError() }, { error: new UnreachableError() }];
    const id = await createItem(defaultVaultId(), loginItem("first"));
    await settled();
    const open = entry(id);
    expect(open.enc.key).toBe("");
    await wait(1);
    await updateItem(open, { ...open.item, notes: "later" });
    expect(getState().offlineChanges).toEqual([]);
    expect(getState().items.map((e) => [e.id, e.item.notes])).toEqual([[id, "later"]]);
  });
});
