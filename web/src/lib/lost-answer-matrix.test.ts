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
import type { ApiHooks, Opts } from "./test-server";

const h = vi.hoisted((): ApiHooks => ({ handler: null, config: { features: [], limits: {} } }));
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
// The pauses between tries of a file's listing take no time here.
const realTimeout = globalThis.setTimeout;
vi.stubGlobal("setTimeout", (fn: () => void, _ms?: number) => realTimeout(fn, 0));

import { readAttachments, addAttachments } from "./attachments";
import { listedAfterAll, listInItem } from "./files";
import { asNewItem, formQuestion, goOnFrom, openForm, sameAsForm, saveForm, type ItemForm } from "./item-form";
import { RESOLUTIONS, type Resolution } from "./offline-changes";
import { registerDesktop, type DesktopHooks } from "./platform";
import { ANSWERS, A, B, elsewhere, ends, filesGone, items, newKey, plain, there, useServer, world, type Answer } from "./test-server";
import { ItemChanged } from "./trash";
import { emptyItem, type Attachment, type Item, type VaultEntry } from "./types";
import { conflictView, discardChange, getState, purgeItem, resolveChange, restoreItem, senderIdle, sync, trashItem, updateItem } from "./vault";

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env;
const ALL = env.PASSAUTH_ALL_CASES === "1";
const STEP = ALL ? 1 : 41;
/** `PASSAUTH_CASE="text"`: only the cases whose name holds it. */
const ONLY = env.PASSAUTH_CASE ?? "";
const TIMEOUT = 1_800_000;

// ------------------------------------------------------------- the stories

const OPS = ["Nothing", "Create", "Edit", "SameForm", "Star", "Trash", "Restore", "Purge", "File", "Move"] as const;
type Op = (typeof OPS)[number];
const OTHERS = ["Nothing", "Edit", "File", "Trash", "Restore", "Delete", "RestoreAndEdit", "Move", "NewKey"] as const;
type Other = (typeof OTHERS)[number];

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
  /** Another device changed the item. A new vault key is no change. */
  others = false;
  /** A request here failed, so nobody knows whether it arrived. */
  unsure = false;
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
    this.unsure ||= as !== "Fine" && as !== "Offline";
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
    if (failed instanceof ItemChanged) {
      this.asked = true;
      // The form of the start may be older than what this device itself saved since.
      if (op !== "SameForm" && !this.others && !this.unsure) wrong.push(`${this.what}: ${op} is refused although nobody else changed the item`);
    }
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
    if (o === "NewKey") return newKey(items.get(this.id)!.vault_id);
    this.others = true;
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
    if (c && !this.others && !this.unsure) bad(`asked although nobody else changed it (${c.reason})`);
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
    // The pages open no form of an item in the trash; saving one is a question by itself.
    s.unsure = trashed;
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
                  s.unsure ||= h1 !== "Fine";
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

const BEFORE: Other[][] = [["Edit"], ["File"], ["Edit", "File"], ["Trash"], ["Edit", "Trash"], ["Delete"], ["Move"], ["Edit", "NewKey"], ["NewKey", "Trash"]];
const AFTER: Other[] = ["Nothing", "Edit", "File", "Trash", "Delete", "NewKey"];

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

beforeAll(() => useServer(h));
afterAll(() => vi.unstubAllGlobals());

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
