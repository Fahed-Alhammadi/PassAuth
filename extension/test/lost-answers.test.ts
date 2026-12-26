// Every pair of changes made in this browser, with every way an answer can go missing and every change another device
// can make in between (ARCHITECTURE "Lost answers"; the phones' LostAnswerMatrixTest). Whatever happens, nothing
// disappears without a question or an error: no password, no star, no file and no change of the other device; nothing
// goes to the trash that nobody here has seen, or again after another device restored it; and no item is there twice.
//
// A new vault key encrypts every item again, under another revision: nobody changed anything, so nothing is asked that
// wouldn't be asked without it ("newKey"; each such case with a question is played once more without the key).
//
// Everything goes through the popup's own requests, as the pages send them. Restore, delete for good, move and attaching
// files exist only on the other device: the extension can't do them. "Undo" takes a waiting trash back.
//
// All cases take many minutes, so a run takes every 41st (a prime, so every kind comes up). PASSAUTH_ALL_CASES=1 runs
// all of them (do that after a change to the offline changes); PASSAUTH_CASES="2/8" the second of eight parts.

import { emptyItem, type Item } from "@web/lib/types";
import { expect, test, vi } from "vitest";
import { EXTENSION_ID, type FakeChrome, installChrome, storageQuiet } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
const { dispatch } = await import("../src/background/router");
const { forgetServerFeatures, setReachHandler } = await import("../src/background/api");

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const all = env.PASSAUTH_ALL_CASES === "1";
const [part, parts] = (env.PASSAUTH_CASES ?? "1/1").split("/").map(Number) as [number, number];
const STEP = 41;

type Op = "nothing" | "create" | "edit" | "sameForm" | "star" | "trash" | "trashOldPage" | "undo";
/** fine; stored, then a 500; the same, and the look at the vault after it fails too; stored, no answer; not stored, no answer; known to be offline. */
type Answer = "fine" | "failedButArrived" | "failedBlind" | "lost" | "neverArrived" | "offline";
type Other = "nothing" | "edit" | "file" | "trash" | "restore" | "delete" | "restoreAndEdit" | "move" | "newKey";
type Choice = "mine" | "other" | "both" | "new" | "discard" | "trash";

const ANSWERS: Answer[] = ["fine", "failedButArrived", "failedBlind", "lost", "neverArrived", "offline"];
const OTHERS: Other[] = ["nothing", "edit", "file", "trash", "restore", "delete", "restoreAndEdit", "move", "newKey"];

let fake: FakeChrome;
let server: FakeServer;
let online = true;
let how: Answer = "fine";
let told = 0;
let cases = 0;
let lostKind = 0;
const wrong: string[] = [];

const popup = () => ({ id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` }) as chrome.runtime.MessageSender;
const ask = async (msg: Record<string, unknown>) => (await dispatch(msg, popup())) as { ok: boolean; code?: string; message?: string; data: any };
const passwords = (i: Item | null | undefined): string[] => (i ? [i.login?.password ?? "", ...i.password_history.map((h) => h.password)] : []);
const files = (i: Item | null | undefined): string[] => ((i as { attachments?: { name: string }[] } | null)?.attachments ?? []).map((f) => f.name);
const loginOf = (password: string): Item => ({ ...emptyItem("login"), name: "Item", login: { username: "alex", password, urls: [], totp: null, passkeys: [] } });

/** The server behind a connection that ends every write as `how` says. */
async function wire(input: string | URL | Request, init: RequestInit = {}): Promise<Response> {
  const gone = () => Promise.reject(new TypeError("Failed to fetch"));
  const write = (init.method ?? "GET") !== "GET";
  const failed = () => new Response(JSON.stringify({ error: "internal", message: "no" }), { status: 500 });
  if (how === "offline") return gone();
  if (!write) return how === "failedBlind" && String(input).includes("/sync") ? failed() : server.fetch(input, init);
  if (how === "neverArrived") return gone();
  const reply = await server.fetch(input, init);
  if (how === "failedButArrived" || how === "failedBlind") return failed();
  if (how !== "lost") return reply;
  // No answer in all its forms: the connection ends before it or in the middle of it, or a proxy says 502.
  lostKind++;
  if (lostKind % 3 === 1) return new Response("<html>", { status: 502 });
  if (lostKind % 3 === 2) return { ok: true, status: 200, headers: new Headers(), text: gone } as unknown as Response;
  return gone();
}

function answer(a: Answer) {
  how = a;
  online = a !== "offline";
}

async function open(manifest: boolean) {
  vi.unstubAllGlobals();
  await vault.lockAll().catch(() => {});
  fake = installChrome();
  // The storage's round trips without the timer's millisecond.
  const later = globalThis.setTimeout;
  const soon = (globalThis as unknown as { setImmediate: (fn: () => void) => void }).setImmediate;
  vi.stubGlobal("setTimeout", ((fn: () => void, ms?: number, ...rest: unknown[]) => (ms ? later(fn, ms, ...rest) : soon(fn))) as unknown as typeof setTimeout);
  vi.stubGlobal("navigator", {
    get onLine() {
      return online;
    },
  });
  server = fakeServer();
  server.features.push("delta_sync", ...(manifest ? ["vault_manifest"] : []));
  server.vaults.push({ ...server.vaults[0]!, id: "v-two", wrapped_key: "two-1", meta: JSON.stringify({ name: "Other" }) });
  if (manifest) for (const v of server.vaults) server.startManifestElsewhere(v.id);
  vi.stubGlobal("fetch", wire);
  forgetServerFeatures();
  setReachHandler(vault.noteReach);
  answer("fine");
  await fake.local.set({ accounts: { a1: accountRecord() }, active: "a1" });
  await fake.session.set({ "unlocked:a1": sessionKeys() });
  expect(await vault.ensureUnlocked()).toBe(true);
}

interface Waiting {
  kind: string;
  state: string;
  item: Item | null;
  item_id: string;
}

async function waiting(): Promise<Waiting[]> {
  const sealed = ((await fake.local.get("offlineChanges:a1"))["offlineChanges:a1"] as { sealed: string } | undefined)?.sealed;
  return sealed ? JSON.parse(sealed.slice(sealed.indexOf(":", "offline:".length) + 1)).changes : [];
}

/** One item's life: what was typed or added where, and what must be found at the end. */
class Story {
  id = crypto.randomUUID();
  /** The form that is open, as it was loaded (null: a new item's). */
  form: { item: Item; stamp: string } | null = null;
  /** The item's page as it was opened first. */
  page: { item: Item; shown: string } | null = null;
  formOpen = false;
  typed = new Set<string>();
  added = new Set<string>();
  /** The other device's note: gone means its change was overwritten. */
  note: string | null = null;
  starred = false;
  asked = false;
  deleted = false;
  /** The other device restored it after the last trash here (and did not trash it again). */
  restored = false;
  undone = false;
  /** What the page showed when the item went to the trash here (null: it wasn't trashed here). */
  trashedAs: Item | null = null;
  n = 0;
  items = 1;

  constructor(
    readonly what: string,
    readonly isNew: boolean,
  ) {}

  row = () => server.items.find((i) => i.id === this.id);
  there = (): Item | null => (this.row() ? JSON.parse(this.row()!.data) : null);
  inTrash = () => !!this.row()?.deleted_at;

  async look() {
    const r = await ask({ type: "item", id: this.id });
    return r.ok ? (r.data as { item: Item; stamp: string; shown: string }) : null;
  }

  async act(op: Op, a: Answer) {
    answer(a);
    const password = `${op}-${this.n++}`;
    const withPassword = (i: Item): Item => ({ ...i, login: { ...i.login!, password } });
    let r: { ok: boolean; code?: string; message?: string } | null = null;
    if (op === "create" || (op === "sameForm" && !this.form && this.formOpen)) r = await ask({ type: "createItem", item: loginOf(password), id: this.id });
    else if (op === "sameForm" && this.form) r = await ask({ type: "updateItem", id: this.id, item: withPassword(this.form.item), base: this.form.stamp });
    else if (op === "edit") {
      const now = await this.look();
      if (now) {
        this.form = { item: now.item, stamp: now.stamp };
        r = await ask({ type: "updateItem", id: this.id, item: withPassword(now.item), base: now.stamp });
      }
    } else if (op === "star") {
      if (await this.look()) r = await ask({ type: "favorite", id: this.id, favorite: true });
      if (r?.ok) this.starred = true;
    } else if (op === "trash" || op === "trashOldPage") {
      const page = op === "trash" ? await this.look() : this.page;
      if (page) {
        // A page of an item that is gone already: nothing was done by it.
        const live = !!(await this.look());
        r = await ask({ type: "trashItem", id: this.id, shown: page.shown });
        // Also one that seemed to fail: the user asked for it.
        if (r.code !== "revision_conflict" && live) {
          this.trashedAs = page.item;
          this.restored = false;
          this.undone = false;
        }
      }
    } else if (op === "undo") {
      if ((await waiting()).some((c) => c.item_id === this.id && c.kind === "trash")) {
        r = await ask({ type: "offline:discard", itemId: this.id, trash: true });
        if (r.ok) this.undone = true;
      }
    }
    if (r?.ok && ["create", "sameForm", "edit"].includes(op)) this.typed.add(password);
    if (!this.form) this.formOpen = !!r && !r.ok && (op === "create" || op === "sameForm");
    if (r?.code === "revision_conflict" || r?.code === "item_gone") this.asked = true;
    if (r && !r.ok && /undefined|not a function|Cannot read/.test(r.message ?? "")) this.bad(`${op} broke: ${r.message}`);
    await storageQuiet();
  }

  elsewhere(o: Other) {
    if (o === "newKey") {
      for (const v of server.vaults) {
        server.rotate(v.id);
        for (const i of server.items) if (i.vault_id === v.id) i.data = JSON.stringify({ ...JSON.parse(i.data), rev: ((JSON.parse(i.data) as { rev?: number }).rev ?? 0) + 1 });
        server.bump(v.id);
        server.follow(v.id);
      }
      return;
    }
    const now = this.there();
    const row = this.row();
    if (o === "nothing" || !now || !row) return;
    const rev = ((now as { rev?: number }).rev ?? 0) + 1;
    if (o === "restore" || o === "restoreAndEdit") {
      if (!this.inTrash()) return;
      server.restoreElsewhere(this.id);
      this.restored = true;
      if (o === "restore") return;
    }
    if (o === "delete") {
      for (const p of passwords(now)) this.typed.delete(p);
      for (const f of files(now)) this.added.delete(f);
      this.note = null;
      this.deleted = true;
      server.deleteElsewhere(this.id);
      return;
    }
    if (this.inTrash()) return;
    if (o === "edit" || o === "restoreAndEdit") {
      const p = `theirs-${this.n++}`;
      this.note = `note ${p}`;
      this.typed.add(p);
      server.editElsewhere(this.id, { rev, notes: this.note, login: { ...now.login, password: p }, password_history: [{ password: now.login!.password, changed_at: 1 }, ...now.password_history] });
    } else if (o === "file") {
      const name = `theirs-${this.n++}`;
      this.added.add(name);
      server.editElsewhere(this.id, { rev, attachments: [...((now as { attachments?: unknown[] }).attachments ?? []), { id: crypto.randomUUID(), name, size: 1, key: "k" }] });
    } else if (o === "trash") {
      server.trashElsewhere(this.id);
      this.trashedAs = null;
      this.restored = false;
    } else if (o === "move") server.moveElsewhere(this.id, row.vault_id === "v-own" ? "v-two" : "v-own");
  }

  /** A sync that sends what waits; the sender's requests end like `a`. */
  async sending(a: Answer) {
    if (a === "offline") return;
    answer(a);
    await vault.sync().catch(() => {});
    await vault.sendOfflineChanges();
    await storageQuiet();
  }

  async settle() {
    for (let i = 0; i < 2; i++) await this.sending("fine");
    if ((await waiting()).some((c) => c.state === "waiting")) this.bad("still waits");
  }

  /** The user's answer to the question that is open; false: there is none, or not this answer. */
  async decide(choice: Choice, a: Answer): Promise<boolean> {
    const view = await ask({ type: "offline:conflict", itemId: this.id });
    if (!view.ok || !view.data.choices.some((c: { id: string }) => c.id === choice)) return false;
    const mine = (await waiting()).find((c) => c.item_id === this.id)!.item;
    if (choice === "mine") this.note = null;
    if (choice === "other" || choice === "discard") {
      const kept = passwords(this.there());
      for (const p of passwords(mine)) if (!kept.includes(p)) this.typed.delete(p);
      if (view.data.kind === "trash") this.trashedAs = null;
    }
    if (choice === "both" || choice === "new") this.items = 2;
    if (choice !== "mine") this.starred = false;
    if (choice === "trash") {
      // Both versions were on the sheet.
      this.trashedAs = this.there();
      this.restored = false;
    }
    answer(a);
    const r = await ask({ type: "offline:resolve", itemId: this.id, choice, seen: view.data.seen });
    if (!r.ok) this.bad(`${choice}: ${r.message}`);
    await this.sending(a);
    return true;
  }

  bad(why: string) {
    const at = this.there();
    wrong.push(`${this.what}: ${why} (server ${at ? passwords(at).join(",") : "nothing"}${this.inTrash() ? ", in the trash" : ""})`);
  }

  /** Something was asked, or is still asked, along the way. */
  question = false;

  /** Everything there is of the item: on the server and waiting here. */
  async check() {
    cases++;
    const at = this.there();
    const changes = await waiting();
    const c = changes.find((x) => x.item_id === this.id);
    const question = this.asked || !!c;
    this.question = question;
    const everywhere = [...server.items.map((i) => JSON.parse(i.data) as Item), ...changes.flatMap((x) => (x.item ? [x.item] : []))].flatMap(passwords);
    for (const p of this.typed) if (!everywhere.includes(p)) this.bad(`password ${p} is gone`);
    for (const f of this.added) if (!files(at).includes(f)) this.bad(`file ${f} is gone`);
    if (this.note !== null && at?.notes !== this.note) this.bad("the other device's note is gone");
    if (this.starred && !question && !this.deleted && at?.favorite !== true) this.bad("the star is gone");
    if (server.items.length > this.items) this.bad(`${server.items.length} items`);
    if (this.deleted && !this.isNew && !question && at) this.bad("deleted for good and there again");
    if (this.inTrash() && this.trashedAs) {
      if (this.note !== null && this.trashedAs.notes !== this.note) this.bad("the other device's change went to the trash unseen");
      if (this.restored) this.bad("in the trash again after the other device restored it");
      if (this.undone && !question) this.bad("taken back, and in the trash");
    }
    if (server.manifestErrors.length) this.bad(server.manifestErrors.splice(0).join("; "));
  }

  async clear() {
    answer("fine");
    for (const c of await waiting()) for (let i = 0; i < 2; i++) await ask({ type: "offline:discard", itemId: c.item_id });
    server.items = [];
    server.revision++;
    server.requests.length = 0;
    for (const v of server.vaults) {
      server.bump(v.id);
      server.follow(v.id);
    }
    await vault.sync();
    await storageQuiet();
  }
}

/** `calm`: the same story without the new vault key; what this one asks, that one must ask too. */
async function story(what: string, isNew: boolean, body: (s: Story) => Promise<unknown>, calm?: (s: Story) => Promise<unknown>) {
  const at = told++;
  if (!all && at % STEP) return;
  if (at % parts !== part - 1 && (all || (at / STEP) % parts !== part - 1)) return;
  const s = await play(what, isNew, body);
  if (calm && s.question && !(await play(`${what}, without the new key`, isNew, calm)).question) wrong.push(`${what}: a question only because of the new key`);
}

async function play(what: string, isNew: boolean, body: (s: Story) => Promise<unknown>): Promise<Story> {
  const s = new Story(what, isNew);
  try {
    if (!isNew) {
      server.addElsewhere(s.id, "v-own", JSON.stringify({ ...loginOf("old"), created_at: 5, updated_at: 5, rev: 1 }));
      await vault.sync();
      const now = (await s.look())!;
      s.form = { item: now.item, stamp: now.stamp };
      s.page = { item: now.item, shown: now.shown };
      s.typed.add("old");
    }
    await body(s);
    await s.settle();
    await s.check();
  } catch (e) {
    wrong.push(`${what}: ${e instanceof Error ? (e.stack ?? e.message).split("\n").slice(0, 3).join(" | ") : e}`);
  }
  const gone = server.items.map((i) => i.id);
  await s.clear();
  for (const id of gone) server.tombstones.push({ id, vault_id: "v-own", seq: server.bump("v-own") }, { id, vault_id: "v-two", seq: server.bump("v-two") });
  for (const v of server.vaults) server.follow(v.id);
  await vault.sync();
  return s;
}

/**
 * Whether this browser knows what became of a change that ended like `a`: else what the item holds under the new key may
 * be its own try or another device's change, and a trash may have been undone by another device.
 */
const known = (op: Op, a: Answer) => a !== "lost" && a !== "failedBlind" && !(a === "neverArrived" && (op === "trash" || op === "trashOldPage"));

/** Two changes here, the other device's in between, seen before the second one or not. */
async function pairs(first: Op) {
  const seconds: Op[] = ["nothing", "edit", "sameForm", "star", "trash", "trashOldPage", "undo"];
  for (const h1 of ANSWERS)
    for (const other of OTHERS)
      for (const synced of [false, true])
        for (const second of seconds)
          for (const h2 of second === "nothing" ? (["fine"] as Answer[]) : ANSWERS) {
            if (synced && h1 === "offline" && other === "nothing") continue;
            const body = (o: Other) => async (s: Story) => {
              await s.act(first, h1);
              s.elsewhere(o);
              if (synced) await s.sending("fine");
              await s.act(second, h2);
            };
            const calm = other === "newKey" && known(first, h1) && (!second.startsWith("trash") || known(second, h2)) ? body("nothing") : undefined;
            await story(`${first}/${h1}, other ${other}, synced ${synced}, ${second}/${h2}`, first === "create", body(other), calm);
          }
}

/**
 * Three changes: the first waits here, the sender's request for it ends in every way, and the form that was opened
 * before or after it is saved.
 */
async function sentLater(first: Op) {
  const seconds: Op[] = ["nothing", "edit", "sameForm", "star", "trash", "undo"];
  for (const h1 of ANSWERS)
    for (const second of seconds)
      for (const h2 of (second === "nothing" ? ["fine"] : ["fine", "offline"]) as Answer[])
        for (const other of OTHERS)
          for (const late of [false, true])
            for (const third of [...seconds, "trashOldPage"] as Op[]) {
              const body = (o: Other) => async (s: Story) => {
                await s.act(first, "offline");
                if (first === "create") s.form = await s.look();
                if (!late) s.elsewhere(o);
                await s.sending(h1);
                await s.act(second, h2);
                if (late) {
                  s.elsewhere(o);
                  await s.sending("fine");
                }
                await s.act(third, "fine");
              };
              const calm = other === "newKey" && ((!late && first !== "trash") || known(first, h1)) ? body("nothing") : undefined;
              await story(`${first}/offline, sent ${h1}, ${second}/${h2}, other ${other}, synced ${late}, ${third}`, first === "create", body(other), calm);
            }
}

/** A question, every answer to it, every end of that answer's request, and another change of the other device before or after. */
async function answers() {
  const here: Op[][] = [["create"], ["edit"], ["star"], ["trash"], ["edit", "trash"], ["create", "edit", "trash"], ["star", "edit"], ["edit", "trash", "undo"]];
  const there: Other[][] = [["edit"], ["file"], ["edit", "file"], ["trash"], ["edit", "trash"], ["delete"], ["move"], ["edit", "move"], ["trash", "restore"], ["edit", "newKey"]];
  for (const ops of here)
    for (const o1 of there)
      for (const choice of ["mine", "other", "both", "new", "discard", "trash"] as Choice[])
        for (const a of ANSWERS)
          for (const o2 of ["nothing", "edit", "file", "trash", "delete", "move", "newKey"] as Other[])
            for (const before of [false, true])
              await story(`${ops}, other ${o1}, ${choice}/${a}, then ${o2}, before ${before}`, ops[0] === "create", async (s) => {
                // A new item arrived without an answer.
                await s.act(ops[0]!, ops[0] === "create" ? "lost" : "offline");
                for (const op of ops.slice(1)) await s.act(op, "offline");
                for (const o of o1) s.elsewhere(o);
                await s.settle();
                if (before) {
                  s.elsewhere(o2);
                  await s.sending("fine");
                }
                if (!(await s.decide(choice, a))) return;
                if (!before) s.elsewhere(o2);
                await s.settle();
                // Asked once more: the same answer, this time without trouble.
                const again = await s.decide(choice, "fine");
                if (again && o2 === "newKey" && !o1.includes("newKey") && (a === "offline" || a === "fine")) s.bad("asked again only because of the new key");
              });
}

const tables: [string, () => Promise<void>][] = [
  ["a new item, then anything", () => pairs("create")],
  ["an edit, then anything", () => pairs("edit")],
  ["a star, then anything", () => pairs("star")],
  ["a trash, then anything", () => pairs("trash")],
  ["a new item sent later", () => sentLater("create")],
  ["an edit sent later", () => sentLater("edit")],
  ["a star sent later", () => sentLater("star")],
  ["a trash sent later", () => sentLater("trash")],
  ["every answer to a question", answers],
];

const quiet = () => {
  for (const m of ["warn", "error", "debug", "log", "info"] as const) vi.spyOn(console, m).mockImplementation(() => {});
};

test.each([...tables.map((t) => [...t, false] as const), ...tables.map((t) => [`${t[0]}, in a vault with a manifest`, t[1], true] as const)])(
  "%s",
  async (_name, run, manifest) => {
    quiet();
    wrong.length = 0;
    cases = 0;
    told = 0;
    await open(manifest);
    await run();
    vi.restoreAllMocks();
    if (all) console.log(`${_name}: ${cases} of ${told} cases, ${wrong.length} wrong`);
    expect(cases).toBeGreaterThan(0);
    expect(wrong.slice(0, 40), `${wrong.length} of ${cases} cases`).toEqual([]);
  },
  60 * 60_000,
);
