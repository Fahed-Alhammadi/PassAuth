// Random lives of a few items (ARCHITECTURE "Lost answers"), written apart from the table in lost-answers.test.ts and
// checked another way: every write that reaches the server is compared, field by field, with the version it replaces.
// A write may only take away what the user was shown and gave up. Several requests are on their way at once (two forms,
// the star, "Move to trash", the save prompt, passkeys), another device acts in the middle of them, a request that got no
// answer can arrive much later, the worker stops in the middle of anything, the vault locks, and its key is replaced
// (every item encrypted again, as the server's rekey does).
//
// Every life is a number: PASSAUTH_SEEDS="1200" runs that one and prints it, "0-20000" a range. Without it a few hundred.

import { AsyncLocalStorage } from "node:async_hooks";
import { emptyItem, type Item } from "@web/lib/types";
import { expect, test, vi } from "vitest";
import { b64uEncode } from "../src/background/passkeys";
import { EXTENSION_ID, type FakeChrome, installChrome, storageQuiet } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, type ServerItem, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());
const w = vi.hoisted(() => ({ opened: [] as string[] }));
vi.mock("../src/shared/windows", () => ({
  openUnderToolbar: async (url: string) => {
    w.opened.push(url);
    return { id: 77 };
  },
}));

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const range = (env.PASSAUTH_SEEDS ?? "0-300").split("-").map(Number);
const [FROM, TO] = [range[0]!, range[1] ?? range[0]! + 1];
const LOUD = range.length === 1;

/** Which start of the worker the running code belongs to: one that stopped reads and stores nothing any more. */
const running = new AsyncLocalStorage<number>();

/** The worker: its modules as one start of it loaded them. */
async function startWorker() {
  const vault = await import("../src/background/vault");
  const { dispatch } = await import("../src/background/router");
  const { setReachHandler } = await import("../src/background/api");
  const { dropSaves } = await import("../src/background/save-prompt");
  const { handlePasskey, decide } = await import("../src/background/passkey-handler");
  setReachHandler(vault.noteReach);
  vault.setKeysDroppedHandler((_id, why) => void dropSaves(why));
  return { vault, dispatch, handlePasskey, decide };
}
type Worker = Awaited<ReturnType<typeof startWorker>>;
let worker: Worker;

const SITE = "https://www.example.com";
type Files = { id: string; name: string; size: number; key: string }[];
type Stored = Item & { rev?: number; attachments?: Files };
const read = (i: Pick<ServerItem, "data">): Stored => JSON.parse(i.data);
const passwords = (i: Item | null | undefined): string[] => (i ? [i.login?.password ?? "", ...i.password_history.map((h) => h.password)] : []);
const files = (i: Item | null | undefined): string[] => ((i as Stored | null)?.attachments ?? []).map((f) => f.name);
const keys = (i: Item | null | undefined): string[] => (i?.login?.passkeys ?? []).map((p) => p.credential_id);
/** What a person sees of a version. */
const look = (i: Item) => JSON.stringify([i.notes, i.favorite, i.login?.password, keys(i).sort(), files(i).sort()]);
/** The same without the files: those are never the price of an answer. */
const lookAt = (i: Item) => look({ ...i, attachments: [] } as Item);
/** Typed passwords carry the order they were typed in. */
const age = (password: string | undefined) => Number(/#(\d+)$/.exec(password ?? "")?.[1] ?? -1);
/** The login a version belongs to (nobody changes the user name). */
const line = (i: Item) => i.login?.username ?? "";

interface Form {
  /** null: a new item's. */
  id: string | null;
  newId: string;
  item: Item;
  stamp: string;
  name: string;
  busy?: boolean;
}
type Reply = { ok: boolean; code?: string; message?: string; data: any };

class Life {
  fake!: FakeChrome;
  server!: FakeServer;
  log: string[] = [];
  wrong: string[] = [];
  n = 0;
  /** How likely a request ends badly now. */
  trouble = 0;
  intrusion = 0;
  online = true;
  late: (() => void)[] = [];
  /** The requests of the workers before the running one end here. */
  start = 0;
  died: Promise<Reply> = new Promise(() => {});
  die: () => void = () => {};
  dead = false;
  forms: (Form | null)[] = [null, null];
  pages: { id: string; item: Item; shown: string }[] = [];
  /** Versions the user was shown and said may go, by item. */
  agreed = new Map<string, Set<string>>();
  /** What the user moved to the trash, as it was shown; another device's restore ends it. */
  trashed = new Map<string, Set<string>>();
  /**
   * A trash that never went out when another device restored the item, with a new vault key: the item holds what it held,
   * so it still goes to the trash (without the key it asks).
   */
  unsent = new Map<string, Set<string>>();
  trashRequests = new Set<string>();
  rekeyed = false;
  ours = new Map<string, Set<string>>();
  /** Saves the app called saved: they are somewhere at the end. */
  saved = new Set<string>();
  stars = new Set<string>();
  binned = new Set<string>();
  binning = new Set<string>();
  /** Saves of a prompt into an item that the user was told had failed (the password may be saved elsewhere by now). */
  toldFailed = new Set<string>();
  backMeanwhile = new Set<string>();
  givenUp = new Set<string>();
  passkeys = new Map<string, string>();
  /** Tried in one login and then saved in another one: the user's choice. */
  elsewherePasskeys = new Set<string>();
  /** Passkeys whose save failed since the last lock: asked for again, there is still one. */
  failedPasskeys = new Set<string>();
  /** How many items one login may have by now. */
  copies = new Map<string, number>();
  lastTab = 100;

  /** How often the vault was locked, and the browser closed; the passwords that went out in a request. */
  locks = 0;
  closes = 0;
  out = "";

  constructor(readonly seed: number) {}

  // ------------------------------------------------------------------ chance

  state = 0;
  random() {
    this.state = (this.state + 0x6d2b79f5) | 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  chance = (p: number) => this.random() < p;
  pick = <T>(list: readonly T[]): T => list[Math.floor(this.random() * list.length)]!;
  note(text: string) {
    this.log.push(text);
  }
  bad(why: string) {
    this.wrong.push(why);
    this.log.push(`!! ${why}`);
  }
  add(map: Map<string, Set<string>>, id: string, value: string) {
    map.set(id, (map.get(id) ?? new Set()).add(value));
  }

  // ------------------------------------------------------------------ the server, and the check of every write

  row = (id: string) => this.server.items.find((i) => i.id === id);

  async apply(input: string, init: RequestInit, late = false): Promise<Response> {
    const method = init.method ?? "GET";
    if (method === "GET") return this.server.fetch(input, init);
    const before = new Map(this.server.items.map((i) => [i.id, { data: i.data, trashed: !!i.deleted_at, vault: i.vault_id }]));
    const reply = await this.server.fetch(input, init);
    for (const i of this.server.items) {
      const old = before.get(i.id);
      if (!old) {
        this.add(this.ours, i.id, look(read(i)));
        this.note(`   stored ${line(read(i))} ${i.id.slice(0, 4)} ${look(read(i))}`);
        continue;
      }
      if (old.data === i.data && old.trashed === !!i.deleted_at) continue;
      const was = read(old);
      const now = read(i);
      const name = `${line(was)} ${i.id.slice(0, 4)}`;
      if (old.trashed !== !!i.deleted_at) {
        this.note(`   trashed ${name}`);
        const seen = look(was);
        if (late) continue;
        const wanted = this.trashed.get(i.id)?.size ? this.trashed.get(i.id) : this.rekeyed ? this.unsent.get(i.id) : undefined;
        if (!wanted?.size) this.bad(`${name} went to the trash, and nobody here wanted that (any more)`);
        else if (!wanted.has(seen) && !this.ours.get(i.id)?.has(seen)) this.bad(`${name} went to the trash as nobody here saw it: ${seen}`);
        continue;
      }
      this.note(`   written ${name} ${look(was)} -> ${look(now)}${late ? " (late)" : ""}`);
      this.add(this.ours, i.id, look(now));
      if (old.trashed) this.bad(`${name} was written in the trash`);
      for (const p of passwords(was)) if (p && !passwords(now).includes(p)) this.bad(`${name}: password ${p} left the history`);
      for (const f of files(was)) if (!files(now).includes(f)) this.bad(`${name}: file ${f} is gone`);
      // (Also with a password over it that never counted as saved: the user was told so.)
      const agreed = [...(this.agreed.get(i.id) ?? [])];
      if (agreed.includes(lookAt(was))) continue;
      if (
        (!this.saved.has(was.login!.password) || this.toldFailed.has(`${i.id} ${was.login!.password}`)) &&
        was.password_history.some((h) => agreed.includes(lookAt({ ...was, login: { ...was.login!, password: h.password } })))
      )
        continue;
      if (was.notes !== now.notes) this.bad(`${name}: the other device's notes "${was.notes}" were replaced by "${now.notes}"`);
      if (was.favorite && !now.favorite) this.bad(`${name}: the star went`);
      for (const k of keys(was)) if (!keys(now).includes(k)) this.bad(`${name}: a passkey went`);
      // (One that never counted as saved, or that the user was shown, may go to the history.)
      const older = age(now.login?.password) < age(was.login?.password);
      if (older && this.saved.has(was.login!.password) && !this.agreed.get(i.id)?.has(was.login!.password)) this.bad(`${name}: password ${was.login?.password} was set back to ${now.login?.password}`);
    }
    return reply;
  }

  wire = async (start: number, input: string, init: RequestInit = {}): Promise<Response> => {
    const gone = () => new TypeError("Failed to fetch");
    const never = () => new Promise<Response>(() => {});
    // A worker that stopped sends nothing and hears nothing.
    if (start !== this.start) return never();
    if (init.method === "DELETE") this.trashRequests.add(/items\/([^?/]+)/.exec(String(input))?.[1] ?? "");
    if (init.body) this.out += String(init.body);
    if (!this.online) throw gone();
    const url = String(input);
    const method = init.method ?? "GET";
    const what = `${method} ${url.replace(this.server.base, "").replace(/\?.*/, "")}`;
    const failed = (status: number) => new Response(status === 500 ? JSON.stringify({ error: "internal", message: "no" }) : "<html>", { status });
    if (this.chance(this.intrusion)) this.elsewhere();
    if (!this.chance(this.trouble)) {
      const reply = await this.apply(url, init);
      if (start !== this.start) return never();
      if (method !== "GET") this.note(`   ${what}: ${reply.status}`);
      if (this.chance(this.intrusion)) this.elsewhere();
      return reply;
    }
    const end = this.pick(["error", "proxy", "gateway", "cut", "gone", "late", "stop"] as const);
    const arrives = end === "late" ? false : this.chance(0.5);
    this.note(`   ${what}: ${end}${arrives ? ", but it arrived" : ""}`);
    let refused: Response | null = null;
    if (arrives) {
      const reply = await this.apply(url, init);
      if (!reply.ok) refused = reply;
    }
    if (end === "late" && method !== "GET") this.late.push(() => void this.apply(url, init, true));
    if (end === "stop") {
      this.dead = true;
      this.start++;
      this.die();
      return never();
    }
    if (end === "error") return refused ?? failed(500);
    if (end === "proxy") return failed(524);
    if (end === "gateway") return failed(502);
    if (end === "cut") return { ok: true, status: 200, headers: new Headers(), text: () => Promise.reject(gone()), json: () => Promise.reject(gone()) } as unknown as Response;
    throw gone();
  };

  // ------------------------------------------------------------------ the browser

  async open() {
    this.state = this.seed * 7919 + 17;
    vi.unstubAllGlobals();
    const later = globalThis.setTimeout;
    const soon = (globalThis as unknown as { setImmediate: (fn: () => void) => void }).setImmediate;
    vi.stubGlobal("setTimeout", ((fn: () => void, ms?: number, ...rest: unknown[]) => (ms ? later(fn, ms, ...rest) : soon(fn))) as unknown as typeof setTimeout);
    this.fake = installChrome();
    for (const area of [this.fake.local, this.fake.session] as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>[])
      for (const name of ["get", "set", "remove"]) {
        const real = area[name]!.bind(area);
        area[name] = async (...args) => {
          const by = running.getStore();
          if (by !== undefined && by !== this.start) return new Promise(() => {});
          return real(...args);
        };
      }
    const life = this;
    vi.stubGlobal("navigator", {
      get onLine() {
        return life.online;
      },
    });
    this.server = fakeServer();
    const manifest = this.chance(0.5);
    if (this.chance(0.85) || manifest) this.server.features.push("delta_sync");
    if (manifest) this.server.features.push("vault_manifest");
    this.server.vaults.push({ ...this.server.vaults[0]!, id: "v-two", wrapped_key: "two-1", meta: JSON.stringify({ name: "Other" }) });
    if (manifest) for (const v of this.server.vaults) this.server.startManifestElsewhere(v.id);
    this.note(`life ${this.seed}${manifest ? ", with manifests" : ""}${this.server.features.includes("delta_sync") ? "" : ", no delta sync"}`);
    await this.fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
    await this.fake.session.set({ "unlocked:a1": sessionKeys() });
    await this.restart();
  }

  async restart() {
    this.start++;
    this.dead = false;
    await storageQuiet();
    this.died = new Promise((r) => {
      this.die = () => r({ ok: false, code: "stopped", message: "the worker stopped", data: null });
    });
    const start = this.start;
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => this.wire(start, input, init));
    vi.resetModules();
    const loaded = await running.run(start, startWorker);
    // Everything the worker does carries its number.
    worker = Object.fromEntries(
      Object.entries(loaded).map(([name, value]) =>
        typeof value === "function"
          ? [name, (...args: unknown[]) => running.run(start, () => (value as (...a: unknown[]) => unknown)(...args))]
          : [
              name,
              new Proxy(value, {
                get: (module, key) => {
                  const it = Reflect.get(module, key);
                  return typeof it === "function" ? (...args: unknown[]) => running.run(start, () => it(...args)) : it;
                },
              }),
            ],
      ),
    ) as unknown as Worker;
    // Often the first thing a new worker hears is what the user does next.
    if (this.chance(0.5)) await Promise.race([worker.vault.ensureUnlocked().catch(() => {}), this.died]);
  }

  async ask(msg: Record<string, unknown>): Promise<Reply> {
    if (this.dead) return this.died;
    const r = worker.dispatch(msg, { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` } as chrome.runtime.MessageSender) as Promise<Reply>;
    const reply = await Promise.race([r, this.died]);
    if (!reply.ok && /undefined|not a function|Cannot read|doesn't fit/.test(reply.message ?? "")) this.bad(`${msg.type} broke: ${reply.message}`);
    return reply;
  }

  async waiting(): Promise<{ kind: string; state: string; item: Item | null; item_id: string }[]> {
    const sealed = ((await this.fake.local.get("offlineChanges:a1"))["offlineChanges:a1"] as { sealed: string } | undefined)?.sealed;
    return sealed ? JSON.parse(sealed.slice(sealed.indexOf(":", "offline:".length) + 1)).changes : [];
  }

  /** Every item there is, with those that wait here. */
  async known(): Promise<string[]> {
    return [...new Set([...this.server.items.map((i) => i.id), ...(await this.waiting()).map((c) => c.item_id)])];
  }

  // ------------------------------------------------------------------ what the user does

  typed(what: string) {
    return `${what}#${this.n++}`;
  }

  async openForm(at: number) {
    if (this.forms[at]?.busy) return;
    const ids = await this.known();
    if (!ids.length || this.chance(0.3)) {
      const name = `user-${this.n++}`;
      this.copies.set(name, 1);
      this.forms[at] = { id: null, newId: crypto.randomUUID(), item: loginOf(name, this.typed("new")), stamp: "", name };
      return this.note(`form ${at}: new item ${name}`);
    }
    const id = this.pick(ids);
    const r = await this.ask({ type: "item", id });
    if (!r.ok) return;
    this.forms[at] = { id, newId: crypto.randomUUID(), item: structuredClone(r.data.item), stamp: r.data.stamp, name: line(r.data.item) };
    this.note(`form ${at}: ${line(r.data.item)} ${id.slice(0, 4)} ${look(r.data.item)}`);
  }

  async saveForm(at: number) {
    const f = this.forms[at];
    if (!f || f.busy) return;
    f.busy = true;
    await this.save(at, f).finally(() => {
      f.busy = false;
    });
  }

  async save(at: number, f: Form) {
    if (this.chance(0.75) && f.item.login) f.item = { ...f.item, login: { ...f.item.login, password: this.typed("form") } };
    const password = f.item.login!.password;
    const { locks, closes } = this;
    // The first thing a new worker hears: until it has opened the vault, there is nothing to keep the form in.
    const asleep = !this.dead && !worker.vault.allEntries().length;
    this.note(`form ${at}: save ${f.name} ${password}`);
    const r = f.id ? await this.ask({ type: "updateItem", id: f.id, item: f.item, base: f.stamp }) : await this.ask({ type: "createItem", item: f.item, id: f.newId });
    if (!r.ok && asleep && this.locks > locks && r.code === "locked" && !this.out.includes(password)) return this.note(`locked before the vault was open: ${password}`);
    if (!r.ok && this.cutOff(f.name, password, r, locks, closes)) return;
    await this.saveEnded(at, f, r, f.id ?? f.newId, password);
  }

  /**
   * The vault was locked, or the browser closed after the request was made, while this save was on its way: nobody is told
   * that it failed, so it must be somewhere. (An answer that came before the lock was seen.)
   */
  cutOff(name: string, password: string, r: Reply, locks: number, closes: number): boolean {
    const closed = this.closes > closes && r.code === "stopped" && this.out.includes(JSON.stringify(JSON.stringify(password)).slice(1, -1));
    const locked = this.locks > locks && r.code !== "stopped" && r.code !== "revision_conflict" && r.code !== "item_gone";
    // Cut off over something else that waits, it becomes an item of its own.
    if (this.locks > locks || this.closes > closes) this.copies.set(name, (this.copies.get(name) ?? 0) + 1);
    if (!closed && !locked) return false;
    this.note(`cut off: ${password} (${r.code} ${r.message})`);
    this.stored(password);
    return true;
  }

  /** The editor's questions (popup/editor.tsx `ask`). */
  async saveEnded(at: number, f: Form, r: Reply, itemId: string, password: string): Promise<void> {
    this.note(`form ${at}: ${r.ok ? "saved" : `${r.code} ${r.message}`}`);
    if (r.ok) {
      this.stored(password);
      if (this.forms[at] === f) this.forms[at] = null;
      return;
    }
    if (r.code === "stopped" || (r.code !== "revision_conflict" && r.code !== "item_gone")) return;
    if (r.code === "revision_conflict") {
      const theirs = await this.ask({ type: "item", id: itemId });
      if (theirs.ok) {
        if (this.chance(0.4)) {
          this.forms[at] = null;
          return this.note(`form ${at}: the newer version`);
        }
        if (this.chance(0.3)) return this.note(`form ${at}: keep editing`);
        // Another change may still wait under what was shown: the server's version is in it.
        const under = JSON.parse(String((await this.copyOf(itemId)) ?? "null")) as Item | null;
        for (const v of [theirs.data.item, under]) if (v) this.giveUp(itemId, v);
        this.note(`form ${at}: mine over ${look(theirs.data.item)}`);
        const again = await this.ask({ type: "updateItem", id: itemId, item: f.item, base: theirs.data.stamp });
        return this.saveEnded(at, f, again, itemId, password);
      }
      if (theirs.code === "stopped") return;
    }
    // Gone: a new item, with an id of its own from now on.
    if (itemId === f.newId) f.newId = crypto.randomUUID();
    this.note(`form ${at}: as a new item ${f.newId.slice(0, 4)}`);
    if (!this.seenCopies.has(f.newId)) this.copies.set(f.name, (this.copies.get(f.name) ?? 0) + 1);
    this.seenCopies.add(f.newId);
    f.id = null;
    const made = await this.ask({ type: "createItem", item: f.item, id: f.newId });
    return this.saveEnded(at, f, made, f.newId, password);
  }
  seenCopies = new Set<string>();

  async star() {
    const id = this.pick(await this.known());
    if (!id) return;
    this.givenUp.delete(id);
    const r = await this.ask({ type: "favorite", id, favorite: true });
    this.note(`star ${id.slice(0, 4)}: ${r.ok ? "ok" : r.message}`);
    if (r.ok && !this.givenUp.has(id)) this.stars.add(id);
  }

  async openPage() {
    const id = this.pick(await this.known());
    if (!id) return;
    const r = await this.ask({ type: "item", id });
    if (r.ok) this.pages.push({ id, item: r.data.item, shown: r.data.shown });
  }

  async trash() {
    if (this.chance(0.6)) await this.openPage();
    const page = this.pages.length ? this.pick(this.pages) : null;
    if (!page) return;
    const wanted = new Set(this.trashed.get(page.id));
    const there = worker.vault.getEntry(page.id);
    this.add(this.trashed, page.id, look(page.item));
    this.binning.add(page.id);
    this.backMeanwhile.delete(page.id);
    const r = await this.ask({ type: "trashItem", id: page.id, shown: page.shown });
    this.binning.delete(page.id);
    this.note(`trash ${page.id.slice(0, 4)} as ${look(page.item)}: ${r.ok ? "ok" : r.message}`);
    if (r.ok && there && this.trashed.has(page.id) && !this.backMeanwhile.has(page.id)) this.binned.add(page.id);
    // Refused: nothing was asked for.
    else if (r.code === "revision_conflict" && !wanted.has(look(page.item))) this.trashed.get(page.id)?.delete(look(page.item));
  }

  async takeBack() {
    const c = this.pick(await this.waiting());
    if (!c) return;
    const r = await this.ask({ type: "offline:discard", itemId: c.item_id, trash: c.kind === "trash" });
    this.note(`take back the ${c.kind} of ${c.item_id.slice(0, 4)}: ${r.ok ? "ok" : r.message}`);
    // A worker that stopped may have done it first.
    if (!r.ok && r.code !== "stopped") return;
    this.backMeanwhile.add(c.item_id);
    this.binned.delete(c.item_id);
    if (c.kind === "trash") {
      this.unsent.delete(c.item_id);
      if (r.ok && !this.binning.has(c.item_id)) this.trashed.delete(c.item_id);
      return;
    }
    this.stars.delete(c.item_id);
    this.drop(c.item);
  }

  /** Deleted for good elsewhere, maybe before anybody here heard that it was saved. */
  purged = new Set<string>();
  stored(password: string) {
    if (password && !this.purged.has(password)) this.saved.add(password);
  }

  /** The user was shown `theirs` and saves something else over it: its passwords stay in the history, the rest may go. */
  giveUp(id: string, theirs: Item) {
    this.add(this.agreed, id, lookAt(theirs));
    if (theirs.login) this.add(this.agreed, id, theirs.login.password);
    this.stars.delete(id);
    this.givenUp.add(id);
    for (const k of keys(theirs)) {
      this.passkeys.delete(k);
      // The website may hear of it only after this.
      this.purged.add(k);
    }
  }

  /** The user gave this version up: only what is there of it anyway still counts. */
  drop(i: Item | null) {
    const there = this.server.items.flatMap((x) => passwords(read(x)));
    for (const p of passwords(i)) if (!there.includes(p)) this.saved.delete(p);
    for (const k of keys(i)) if (!this.server.items.some((x) => keys(read(x)).includes(k))) this.passkeys.delete(k);
  }

  async decide(choice?: string) {
    const c = this.pick((await this.waiting()).filter((x) => x.state === "conflict"));
    if (!c) return;
    const id = c.item_id;
    const sheet = await this.ask({ type: "offline:conflict", itemId: id });
    if (!sheet.ok) return;
    const row = this.row(id);
    const how = choice ?? this.pick(sheet.data.choices as { id: string }[]).id;
    const r = await this.ask({ type: "offline:resolve", itemId: id, choice: how, seen: sheet.data.seen });
    this.note(`decide ${id.slice(0, 4)} (${sheet.data.kind}): ${how}: ${r.ok ? "ok" : r.message}`);
    if (!r.ok && r.code !== "stopped") return;
    // What the sheet named as the other version: the browser's copy of it.
    const other = JSON.parse(String((await this.copyOf(id)) ?? "null")) as Item | null;
    if (how === "mine" || how === "trash") for (const v of [other, row ? read(row) : null]) if (v) this.giveUp(id, v);
    // A trash takes the other version as it is, with the passwords saved here.
    if (how === "trash") for (const k of keys(c.item)) this.passkeys.delete(k);
    if (how === "trash") for (const v of [other, row ? read(row) : null]) if (v) this.add(this.trashed, id, look(v));
    if (how === "both" || how === "new") {
      const name = line(c.item!);
      this.copies.set(name, (this.copies.get(name) ?? 0) + 1);
    }
    if (how !== "mine") this.stars.delete(id);
    if (how !== "trash") {
      this.binned.delete(id);
      this.unsent.delete(id);
      if (!this.binning.has(id)) this.trashed.delete(id);
    }
    if (how === "other" || how === "discard") this.drop(c.item);
  }

  /** The other version, as this browser holds it. */
  async copyOf(id: string): Promise<string | undefined> {
    const { syncCache } = await import("../src/background/storage");
    const copy = await syncCache.get("a1");
    return (copy?.items as { id: string; data?: string }[] | undefined)?.find((i) => i.id === id)?.data;
  }

  async savePrompt() {
    const tab = ++this.lastTab;
    const page = { id: EXTENSION_ID, url: `${SITE}/login`, origin: SITE, frameId: 0, documentId: `d${tab}`, tab: { id: tab, url: `${SITE}/login` } } as chrome.runtime.MessageSender;
    this.fake.tabs.set(tab, { id: tab, url: "https://elsewhere.test/", windowId: 1, active: true });
    const names = [...this.copies.keys()];
    const name = names.length && this.chance(0.7) ? this.pick(names) : `user-${this.n++}`;
    const password = this.typed("prompt");
    if (!this.copies.has(name)) this.copies.set(name, 0);
    if (this.dead) return;
    await Promise.race([worker.dispatch({ type: "page:submitted", username: name, password }, page), this.died]);
    let offer = (await this.ask({ type: "saves:offer", tabId: tab })).data;
    let counted = false;
    for (let tries = 0; offer && tries < 5; tries++) {
      const target = this.chance(0.85) ? offer.selected : "new";
      if (target === "new" && !counted) {
        counted = true;
        this.copies.set(name, this.copies.get(name)! + 1);
      }
      const { locks, closes } = this;
      const r = await this.ask({ type: "saves:answer", id: offer.id, accept: "save", target });
      // Locked in the very moment of the click, before the worker looked at it: like a prompt nobody answered.
      if (!r.ok && r.code === "locked") return;
      if (r.ok && this.locks > locks && r.data.error && !r.data.retry) return; // Offered again after the unlock.
      if ((!r.ok || r.data.retry) && this.cutOff(name, password, r, locks, closes)) return;
      this.note(`prompt ${name} ${password} into ${String(target).slice(0, 4)}: ${JSON.stringify(r.ok ? { ...r.data, again: undefined } : r.message)}`);
      if (r.ok && (r.data.done === "saved" || r.data.done === "updated")) this.stored(password);
      if (r.ok && r.data.again) {
        // Told that the login changed: saving into it now is the user's word.
        for (const x of this.server.items) if (line(read(x)) === name) this.add(this.agreed, x.id, lookAt(read(x)));
        for (const e of worker.vault.allEntries()) if (line(e.item) === name) this.add(this.agreed, e.id, e.item.login!.password);
        // Another login under another id, if the user says "new" again.
        counted = false;
        offer = r.data.again;
      } else if (!r.ok || !r.data.retry) return;
      if (r.ok && r.data.retry) this.toldFailed.add(`${target} ${password}`);
      if (this.chance(0.3)) this.elsewhere();
      if (this.chance(0.2)) return;
    }
  }

  /** One at a time: with two windows opening at once, this couldn't tell which one is whose. */
  asking = false;
  async passkey() {
    if (this.asking) return;
    this.asking = true;
    await this.newPasskey().finally(() => {
      this.asking = false;
    });
  }

  async newPasskey() {
    const user = `user-${this.pick([1, 2])}-passkey`;
    const options = {
      rp: { id: "www.example.com", name: "Example" },
      user: { id: b64uEncode(new TextEncoder().encode(user)), name: user, displayName: user },
      challenge: b64uEncode(new Uint8Array(32).fill(7)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "discouraged" },
    };
    if (this.dead) return;
    const before = w.opened.length;
    const { handlePasskey, decide } = worker;
    const reply = Promise.race([
      handlePasskey({ type: "passkey:create", options: options as never, origin: SITE, topLevel: true, tabId: ++this.lastTab, frameId: 0, bridgeId: "b", activated: true }) as Promise<any>,
      this.died,
    ]);
    // Until its window is there, or it is over without one. (A worker that just started takes its time.)
    let over = false;
    void reply.finally(() => {
      over = true;
    });
    while (w.opened.length === before && !over && !this.dead) await new Promise((r) => setTimeout(r, 0));
    if (w.opened.length === before) return;
    const logins = this.server.items.filter((i) => !i.deleted_at);
    const into = logins.length && this.chance(0.5) ? this.pick(logins).id : "new";
    try {
      await Promise.race([decide(/#passkey=(.+)$/.exec(w.opened.at(-1)!)![1]!, true, into), this.died]);
    } catch (e) {
      // Locked meanwhile: the window waits for the master password, and the user leaves it.
      return this.note(`passkey ${user}: ${e}`);
    }
    const r = await reply;
    this.note(`passkey ${user} into ${into.slice(0, 4)}: ${r.result ? r.result.id.slice(0, 5) : JSON.stringify(r.error ?? r.code)}`);
    if (!r.result) {
      // Saved, and the worker stopped before the website heard of it: the next one is another passkey.
      if (r.code === "stopped" && !JSON.stringify(this.fake.session.data.get("passkeyTry:a1") ?? "").includes(user)) this.copies.set(user, (this.copies.get(user) ?? 0) + 1);
      else if (r.error || r.code) this.failedPasskeys.add(user);
      if (into !== "new") this.elsewherePasskeys.add(user);
      return;
    }
    this.copies.set(user, (this.copies.get(user) ?? 0) + 1);
    this.failedPasskeys.delete(user);
    if (!this.purged.has(r.result.id)) this.passkeys.set(r.result.id, user);
  }

  // ------------------------------------------------------------------ what happens around it

  elsewhere() {
    const i = this.pick(this.server.items);
    if (!i) return;
    const now = read(i);
    const rev = (now.rev ?? 0) + 1;
    const name = `${line(now)} ${i.id.slice(0, 4)}`;
    const what = this.pick(["edit", "edit", "file", "trash", "restore", "restore", "move", "delete", "rekey"] as const);
    if (what === "rekey") {
      this.server.rotate(i.vault_id);
      this.rekeyed = true;
      // Everything is encrypted again: the same content in other bytes.
      for (const x of this.server.items) if (x.vault_id === i.vault_id) x.data += " ";
      this.server.bump(i.vault_id);
      this.server.follow(i.vault_id);
      return this.note(`   elsewhere: new key for ${i.vault_id}`);
    }
    if (what === "delete") {
      if (!i.deleted_at && this.chance(0.5)) return;
      for (const p of [...passwords(now), ...keys(now)]) this.purged.add(p);
      for (const p of passwords(now)) this.saved.delete(p);
      for (const k of keys(now)) this.passkeys.delete(k);
      this.stars.delete(i.id);
      this.server.deleteElsewhere(i.id);
      return this.note(`   elsewhere: ${name} deleted`);
    }
    if (what === "restore") {
      if (!i.deleted_at) return;
      this.server.restoreElsewhere(i.id);
      this.binned.delete(i.id);
      // One that is on its way right now is still meant.
      if (this.binning.has(i.id)) this.backMeanwhile.add(i.id);
      else {
        const mine = this.trashed.get(i.id);
        if (mine && !this.trashRequests.has(i.id)) this.unsent.set(i.id, mine);
        this.trashed.delete(i.id);
      }
      return this.note(`   elsewhere: ${name} restored`);
    }
    if (i.deleted_at) return;
    if (what === "trash") {
      this.server.trashElsewhere(i.id);
      this.stars.delete(i.id);
    } else if (what === "move") this.server.moveElsewhere(i.id, i.vault_id === "v-own" ? "v-two" : "v-own");
    else if (what === "file") {
      this.server.editElsewhere(i.id, { rev, attachments: [...(now.attachments ?? []), { id: crypto.randomUUID(), name: this.typed("file"), size: 1, key: "k" }] });
    } else {
      const password = this.typed("theirs");
      this.server.editElsewhere(i.id, {
        rev,
        notes: `note ${password}`,
        login: { ...now.login!, password },
        password_history: [{ password: now.login!.password, changed_at: 1 }, ...now.password_history],
      });
      this.saved.add(password);
    }
    this.note(`   elsewhere: ${name} ${what} ${look(read(this.row(i.id)!))}`);
  }

  async sync() {
    if (this.dead) return;
    const { vault } = worker;
    await Promise.race([
      (async () => {
        await vault.ensureUnlocked().catch(() => {});
        await vault.sync().catch(() => {});
        await vault.sendOfflineChanges();
      })(),
      this.died,
    ]);
    this.note("synced");
  }

  async lock() {
    if (this.dead) return;
    this.note("locked and unlocked");
    this.locks++;
    // Forms go with the lock screen.
    this.forms = [null, null];
    this.pages = [];
    for (const user of this.failedPasskeys) this.copies.set(user, (this.copies.get(user) ?? 0) + 1);
    this.failedPasskeys.clear();
    await Promise.race([worker.vault.lockAll(), this.died]);
    await storageQuiet();
    await this.fake.session.set({ "unlocked:a1": sessionKeys() });
    await Promise.race([worker.vault.ensureUnlocked().catch(() => {}), this.died]);
  }

  /** Everything stops, and the session of the browser goes with the keys. */
  async closeBrowser() {
    if (this.dead) return;
    this.note("the browser was closed");
    this.closes++;
    this.forms = [null, null];
    this.pages = [];
    for (const user of ["user-1-passkey", "user-2-passkey"]) this.copies.set(user, (this.copies.get(user) ?? 0) + 1);
    this.failedPasskeys.clear();
    this.dead = true;
    this.start++;
    this.die();
    await storageQuiet();
    this.fake.session.data.clear();
    await this.fake.session.set({ "unlocked:a1": sessionKeys() });
  }

  async step() {
    const act = (): Promise<unknown> => {
      const r = this.random();
      if (r < 0.14) return this.openForm(this.pick([0, 1]));
      if (r < 0.4) return this.saveForm(this.pick([0, 1]));
      if (r < 0.47) return this.star();
      if (r < 0.51) return this.openPage();
      if (r < 0.6) return this.trash();
      if (r < 0.65) return this.takeBack();
      if (r < 0.72) return this.decide();
      if (r < 0.8) return this.savePrompt();
      if (r < 0.85) return this.passkey();
      if (r < 0.94) return this.sync();
      if (r < 0.96) return this.closeBrowser();
      return this.lock();
    };
    // The weather changes.
    if (this.chance(0.3)) {
      this.online = this.chance(0.7);
      this.trouble = this.pick([0, 0, 0.2, 0.5]);
      this.intrusion = this.pick([0, 0, 0.15]);
      this.note(`${this.online ? "online" : "offline"}, trouble ${this.trouble}`);
    }
    if (this.chance(0.35)) this.elsewhere();
    if (this.late.length && this.chance(0.3)) {
      this.note("a late request arrives");
      this.late.splice(Math.floor(this.random() * this.late.length), 1)[0]!();
    }
    // Two windows at once.
    if (this.chance(0.25)) await Promise.all([act(), act()]);
    // Locked, or the browser closed, while something is on its way.
    else if (this.chance(0.08)) {
      const first = act();
      for (let i = Math.floor(this.random() * 40); i > 0; i--) await new Promise((r) => setTimeout(r, 0));
      await Promise.all([first, this.chance(0.6) ? this.lock() : this.closeBrowser()]);
    } else await act();
    if (this.dead || this.chance(0.04)) {
      this.note("the worker starts again");
      await storageQuiet();
      await this.restart();
    }
  }

  async settle() {
    this.online = true;
    this.trouble = 0;
    this.intrusion = 0;
    for (const go of this.late.splice(0)) go();
    while (this.dead) await this.restart();
    for (let i = 0; i < 3; i++) {
      await this.sync();
      await storageQuiet();
    }
  }

  async run() {
    await this.open();
    for (let i = 0; i < 2; i++) {
      const name = `user-${this.n++}`;
      this.copies.set(name, 1);
      this.server.addElsewhere(crypto.randomUUID(), "v-own", JSON.stringify({ ...loginOf(name, this.typed("old")), created_at: 5, updated_at: 5, rev: 1 }));
    }
    await this.sync();
    const steps = 3 + Math.floor(this.random() * 10);
    for (let i = 0; i < steps; i++) await this.step();
    await this.settle();
    await this.check("at the end");
    for (let i = 0; i < 6 && (await this.waiting()).some((c) => c.state === "conflict"); i++) {
      await this.decide();
      await this.settle();
    }
    await this.check("after every answer");
  }

  async check(when: string) {
    const changes = await this.waiting();
    const items = this.server.items.map(read);
    const all = [...items, ...changes.flatMap((c) => (c.item ? [c.item] : []))];
    // (A request that went out before the app knew the server and arrives after the vault got a new key: nobody can open that.)
    for (const c of changes)
      if (c.state !== "conflict" && !/can't open the server's/.test((c as { reason?: string }).reason ?? ""))
        this.bad(`${when}: ${c.kind} of ${c.item_id.slice(0, 4)} is ${c.state}: ${(c as { reason?: string }).reason}`);
    for (const p of this.saved) if (!all.some((i) => passwords(i).includes(p))) this.bad(`${when}: password ${p} is gone`);
    for (const [k, user] of this.passkeys) if (!all.some((i) => keys(i).includes(k))) this.bad(`${when}: the passkey of ${user} is gone`);
    const mine = (id: string) => changes.some((c) => c.item_id === id);
    for (const id of this.stars) if (this.row(id) && !mine(id) && !read(this.row(id)!).favorite) this.bad(`${when}: the star of ${id.slice(0, 4)} is gone`);
    for (const id of this.binned) if (this.row(id) && !mine(id) && !this.row(id)!.deleted_at) this.bad(`${when}: ${id.slice(0, 4)} isn't in the trash`);
    for (const [name, asked] of this.copies) {
      const most = asked + (this.failedPasskeys.has(name) ? 1 : 0);
      const there = items.filter((i) => line(i) === name).length;
      if (there > most) this.bad(`${when}: ${there} items of ${name}, at most ${most} were asked for`);
    }
    const seen = new Map<string, number>();
    for (const i of this.server.items.filter((x) => !x.deleted_at).map(read)) for (const k of keys(i)) seen.set(k, (seen.get(k) ?? 0) + 1);
    for (const [k, times] of seen)
      if (times > 1 && ![...this.elsewherePasskeys].includes(this.passkeys.get(k) ?? "") && !items.some((i) => keys(i).includes(k) && (this.copies.get(line(i)) ?? 1) > 1))
        this.bad(`${when}: passkey ${k.slice(0, 5)} is there ${times} times`);
    if (this.server.manifestErrors.length) this.bad(this.server.manifestErrors.splice(0).join("; "));
  }
}

const loginOf = (username: string, password: string): Item => ({
  ...emptyItem("login"),
  name: "Item",
  login: { username, password, urls: [{ url: SITE, match: "default" }], totp: null, passkeys: [] },
});

test(
  "nothing disappears unseen in any order of changes, failures and stops",
  async () => {
    const say = console.log.bind(console);
    if (!LOUD) for (const m of ["warn", "error", "debug", "log", "info"] as const) vi.spyOn(console, m).mockImplementation(() => {});
    const wrong: string[] = [];
    let bad = 0;
    for (let seed = FROM; seed < TO; seed++) {
      const life = new Life(seed);
      try {
        const slow = new Promise<never>((_, no) => globalThis.setTimeout(() => no(new Error("hangs")), 20_000));
        slow.catch(() => {});
        await Promise.race([life.run(), slow]);
      } catch (e) {
        life.bad(e instanceof Error ? (e.stack ?? e.message).split("\n").slice(0, 4).join(" | ") : String(e));
      }
      if (life.wrong.length) {
        bad++;
        wrong.push(`${seed}: ${life.wrong.join(" ;; ")}`);
        if (LOUD || env.PASSAUTH_TELL) say(life.log.join("\n"));
      }
    }
    vi.restoreAllMocks();
    expect(wrong.slice(0, 60), `${bad} of ${TO - FROM} lives`).toEqual([]);
  },
  60 * 60_000,
);
