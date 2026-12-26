// Offline changes, the pure rules (background/offline-rules.ts; ARCHITECTURE "Offline changes"): reading the list,
// one change per item (every merge rule), the 500 limit, the overlay on the offline copy and its markers, the status
// line, which failures wait, the send decision for each kind, what an error means, conflict kinds and every choice.

import type { Item } from "@web/lib/types";
import { expect, test } from "vitest";
import {
  afterSendError,
  CHANGED_REASON,
  choicesFor,
  compareItems,
  conflictKind,
  DELETED_REASON,
  decideSend,
  isOfflineError,
  keepPasswords,
  lostText,
  MAX_OFFLINE_CHANGES,
  markerText,
  mergeChange,
  type NewChange,
  type OfflineChange,
  OfflineRuleError,
  overlay,
  parseList,
  RESOLUTIONS,
  resolveConflict,
  type ServerRow,
  sending,
  serializeList,
  statusOf,
  TOO_MANY_TEXT,
  takeBack,
  wasSent,
} from "../src/background/offline-rules";

const item = (name: string, over: Partial<Item> = {}): Item => ({
  name,
  notes: "",
  favorite: false,
  folder: null,
  tags: [],
  login: { username: "u", password: "p", urls: [], totp: null, passkeys: [] },
  card: null,
  identity: null,
  ssh_key: null,
  fields: [],
  password_history: [],
  created_at: 1,
  updated_at: 1,
  ...over,
});

let ids = 0;
const newId = () => `c${++ids}`;
const change = (over: Partial<OfflineChange> = {}): OfflineChange => ({
  id: "c0",
  kind: "edit",
  vault_id: "v1",
  item_id: "i1",
  base_revision: 5,
  item: item("A"),
  sent: null,
  created_at: 100,
  state: "waiting",
  reason: null,
  ...over,
});
const incoming = (over: Partial<NewChange> = {}): NewChange => ({ kind: "edit", vault_id: "v1", item_id: "i1", base_revision: 5, item: item("B"), ...over });
const row = (over: Partial<ServerRow> = {}): ServerRow => ({ revision: 5, trashed: false, vault_id: "v1", ...over });
const sent = { key: "k", data: "mine", key_epoch: 1 };
const never = () => {
  throw new Error("not asked");
};
/** What the server's row holds, against the change. */
const other = () => ({ same: false, landed: false });
const own = () => ({ same: false, landed: true });
const same = () => ({ same: true, landed: false });
const hash = (data: string) => `h:${data}`;

// ------------------------------------------------------------ the list

test("the list round-trips; malformed changes, a second change for the same item and unknown states are dropped", () => {
  const list = { version: 1, changes: [change(), change({ id: "c9", kind: "trash", item: null, item_id: "i2", sent })] };
  expect(parseList(serializeList(list))).toEqual(list);
  const raw = JSON.stringify({
    version: 1,
    changes: [
      change(),
      change({ id: "dup" }),
      { ...change({ item_id: "i3" }), state: "sending" },
      { ...change({ item_id: "i4" }), kind: "trash", item: "x" },
      { ...change({ item_id: "i5" }), sent: { key: 1 } },
      "x",
    ],
  });
  expect(parseList(raw)?.changes.map((c) => c.id)).toEqual(["c0"]);
  expect(parseList("not json"), "not readable: kept, not an empty list").toBeNull();
  expect(parseList("{}")).toBeNull();
  expect(parseList(JSON.stringify({ version: 2, changes: [] })), "a newer version").toBeNull();
});

// ------------------------------------------------------------ one change per item

test("a first change is added as waiting, with the attempt's body when one may have reached the server", () => {
  const out = mergeChange([], incoming({ kind: "create", base_revision: null }), 7, () => "n1", sent);
  expect(out).toEqual([{ id: "n1", kind: "create", vault_id: "v1", item_id: "i1", base_revision: null, item: item("B"), sent, created_at: 7, state: "waiting", reason: null }]);
});

test("create + edit = create with the new item", () => {
  const out = mergeChange([change({ kind: "create", base_revision: null, sent })], incoming({ item: item("New") }), 9, newId);
  expect(out).toHaveLength(1);
  expect(out[0]).toMatchObject({ kind: "create", base_revision: null, item: { name: "New" }, sent, created_at: 100 });
});

test("edit + edit = edit with the first base revision and the newest item", () => {
  const out = mergeChange([change({ base_revision: 5 })], incoming({ base_revision: 8, item: item("Newest") }), 9, newId);
  expect(out[0]).toMatchObject({ kind: "edit", base_revision: 5, item: { name: "Newest" } });
});

test("edit + trash = trash with the first base revision, and what was saved before it", () => {
  const out = mergeChange([change({ base_revision: 5, item: item("Typed") })], incoming({ kind: "trash", base_revision: 8, item: null }), 9, newId);
  expect(out[0]).toMatchObject({ kind: "trash", base_revision: 5, item: { name: "Typed" } });
  // "Typed" is sent first, over the attempts it knew only.
  const over = mergeChange([change({ earlier: ["a"] })], incoming({ kind: "trash", item: null, earlier: ["b"] }), 9, newId);
  expect(over[0]?.earlier).toEqual(["a"]);
});

test("create + trash: a trash with no base that keeps the new item, sent before or not", () => {
  const trash = incoming({ kind: "trash", base_revision: 0, item: null });
  expect(mergeChange([change({ kind: "create", base_revision: null, item: item("New") })], trash, 9, newId)[0]).toMatchObject({
    kind: "trash",
    base_revision: null,
    item: { name: "New" },
    sent: null,
  });
  expect(mergeChange([change({ kind: "create", base_revision: null, sent })], trash, 9, newId)[0]).toMatchObject({ kind: "trash", base_revision: null, sent });
});

test("the attempts of both stay known, each once; the one before the last is remembered when another goes out", () => {
  const out = mergeChange([change({ earlier: ["a", "b"] })], incoming({ earlier: ["b", "c"] }), 9, newId);
  expect(out[0]?.earlier).toEqual(["a", "b", "c"]);
  expect(mergeChange([], incoming({ earlier: [] }), 9, newId)[0]).not.toHaveProperty("earlier");
  const first = sending(change(), sent, hash);
  expect([first.sent, first.earlier]).toEqual([sent, undefined]);
  const second = sending(first, { ...sent, data: "next" }, hash);
  expect([second.sent?.data, second.earlier]).toEqual(["next", ["h:mine"]]);
  expect(["mine", "next", "theirs"].map((d) => wasSent(second, hash(d), hash))).toEqual([true, true, false]);
  expect(wasSent(second, null, hash)).toBe(false);
  // They survive the store; anything else in their place doesn't.
  expect(parseList(serializeList({ version: 1, changes: [second] }))?.changes).toEqual([second]);
  expect(parseList(JSON.stringify({ version: 1, changes: [{ ...change(), earlier: [1, "x"], trash_sent: true }] }))?.changes).toEqual([change({ earlier: ["x"] })]);
});

test("a waiting trash taken back: what was saved before it waits again; one that may have arrived waits as an edit of what is shown", () => {
  const trash = (over: Partial<OfflineChange> = {}) => [change({ kind: "trash", item: null, ...over })];
  expect(takeBack(trash(), "i1", item("Shown"))).toEqual([]);
  expect(takeBack(trash({ item: item("Typed"), state: "held", reason: "x" }), "i1", item("Shown"))).toEqual([change({ item: item("Typed") })]);
  expect(takeBack(trash({ item: item("New"), base_revision: null, sent }), "i1", null)).toEqual([change({ kind: "create", base_revision: null, item: item("New"), sent })]);
  expect(takeBack(trash({ trash_sent: true }), "i1", item("Shown"))).toEqual([change({ item: item("Shown") })]);
  // As it is shown goes over no own attempt: that one may hold a star or a password the copy doesn't show yet.
  expect(takeBack(trash({ trash_sent: true, sent, earlier: ["a"] }), "i1", item("Shown"))).toEqual([change({ item: item("Shown") })]);
  expect(takeBack(trash({ item: item("Typed"), earlier: ["a"] }), "i1", item("Shown"))).toEqual([change({ item: item("Typed"), earlier: ["a"] })]);
  // Anything else is discarded, and only the item asked for.
  expect(takeBack([change(), change({ id: "c2", item_id: "i2" })], "i1", item("Shown")).map((c) => c.id)).toEqual(["c2"]);
});

test("keepPasswords: the replaced password and the other version's history join, each once, newest first", () => {
  const login = (password: string, ...history: [string, number][]) =>
    item("A", { login: { username: "u", password, urls: [], totp: null, passkeys: [] }, password_history: history.map(([p, at]) => ({ password: p, changed_at: at })) });
  const names = (i: Item) => i.password_history.map((h) => h.password);
  expect(names(keepPasswords(login("mine", ["old", 5]), login("theirs", ["older", 3], ["old", 5]), 9))).toEqual(["theirs", "old", "older"]);
  const nothing = login("mine", ["theirs", 5]);
  expect(keepPasswords(nothing, login("theirs"), 9), "nothing to add: the same item").toBe(nothing);
  expect(names(keepPasswords(login("same"), login("same", ["same", 1]), 9))).toEqual([]);
});

test("a trashed item can't be edited offline; trash + trash changes nothing", () => {
  const trashed = change({ kind: "trash", item: null });
  expect(() => mergeChange([trashed], incoming(), 9, newId)).toThrow(OfflineRuleError);
  expect(mergeChange([trashed], incoming({ kind: "trash", item: null }), 9, newId)).toEqual([trashed]);
});

test("a merged change is decided again: held or in conflict becomes waiting", () => {
  const out = mergeChange([change({ state: "held", reason: "x" }), change({ id: "c2", item_id: "i2", state: "conflict", reason: CHANGED_REASON })], incoming(), 9, newId);
  expect(out[0]).toMatchObject({ state: "waiting", reason: null });
  const out2 = mergeChange(out, incoming({ item_id: "i2" }), 9, newId);
  expect(out2[1]).toMatchObject({ state: "waiting", reason: null });
});

test("at most 500 changes: the next new one is refused with the contract's words; merges still work", () => {
  const full = Array.from({ length: MAX_OFFLINE_CHANGES }, (_, n) => change({ id: `c${n}`, item_id: `i${n}` }));
  try {
    mergeChange(full, incoming({ item_id: "new" }), 9, newId);
    throw new Error("no throw");
  } catch (e) {
    expect(e).toBeInstanceOf(OfflineRuleError);
    expect((e as Error).message).toBe(TOO_MANY_TEXT);
  }
  expect(mergeChange(full, incoming({ item_id: "i3" }), 9, newId)).toHaveLength(MAX_OFFLINE_CHANGES);
});

// ------------------------------------------------------------ showing it

test("overlay: created items appear, edits show the new content, trashed items go, an edit of an item the copy lost is shown", () => {
  const entries = [
    { id: "i1", vaultId: "v1", item: item("Old") },
    { id: "i2", vaultId: "v1", item: item("Bin") },
    { id: "i3", vaultId: "v1", item: item("Same") },
  ];
  const changes = [
    change({ item_id: "i1", item: item("Edited") }),
    change({ id: "c2", item_id: "i2", kind: "trash", item: null }),
    change({ id: "c3", item_id: "n1", kind: "create", base_revision: null, item: item("Created") }),
    change({ id: "c4", item_id: "gone", item: item("Lost"), state: "conflict", reason: DELETED_REASON }),
  ];
  const { entries: shown, markers } = overlay(entries, changes, (c) => ({ id: c.item_id, vaultId: c.vault_id, item: c.item as Item }));
  expect(shown.map((e) => [e.id, e.item.name])).toEqual([
    ["i1", "Edited"],
    ["i3", "Same"],
    ["n1", "Created"],
    ["gone", "Lost"],
  ]);
  expect(markers.get("i1")?.text).toBe("Waiting to sync");
  expect(markers.get("i2")?.kind).toBe("trash");
  expect(markers.get("gone")?.text).toBe("Changed on another device");
  expect(markers.has("i3")).toBe(false);
  // A trash that waits for the user, or whose content the server refused: the item is still there.
  const trash = (over: Partial<OfflineChange>) => overlay(entries, [change({ item_id: "i2", kind: "trash", item: null, ...over })], () => null).entries.find((e) => e.id === "i2")?.item.name;
  expect([trash({}), trash({ state: "conflict", item: item("Typed") }), trash({ state: "held", item: item("Typed") }), trash({ state: "held" })]).toEqual([undefined, "Bin", "Typed", undefined]);
  // An item whose vault isn't open isn't shown.
  expect(overlay([], [changes[2] as OfflineChange], () => null).entries).toEqual([]);
});

test("markers: waiting, held with its reason, conflict", () => {
  expect(markerText({ state: "waiting", reason: null })).toBe("Waiting to sync");
  expect(markerText({ state: "held", reason: "The vault is gone." })).toBe("Not sent: The vault is gone.");
  expect(markerText({ state: "conflict", reason: CHANGED_REASON })).toBe("Changed on another device");
});

test("the sync status counts waiting (held included) and decisions; the leaving warning", () => {
  expect(statusOf([]).text).toBeNull();
  expect(statusOf([change()]).text).toBe("1 change waiting to sync");
  expect(statusOf([change(), change({ state: "held" }), change({ state: "conflict" }), change({ state: "conflict" })])).toEqual({
    waiting: 2,
    decide: 2,
    text: "2 changes waiting to sync · 2 changes need your decision",
  });
  expect(statusOf([change({ state: "conflict" })]).text).toBe("1 change needs your decision");
  expect(lostText(1)).toBe("1 change hasn't been sent and will be lost.");
  expect(lostText(3)).toBe("3 changes haven't been sent and will be lost.");
});

// ------------------------------------------------------------ when a change waits

test("only failures without an answer (and 502/503/504) wait; every other answer is shown", () => {
  expect(isOfflineError({ code: "unreachable" })).toBe(true);
  for (const status of [502, 503, 504]) expect(isOfflineError({ code: "unavailable", status })).toBe(true);
  for (const status of [400, 403, 404, 409, 429, 500, 507]) expect(isOfflineError({ code: "x", status })).toBe(false);
  expect(isOfflineError(new Error("boom"))).toBe(false);
  expect(isOfflineError(null)).toBe(false);
});

// ------------------------------------------------------------ sending

test("the vault decides first: not checked yet → wait; gone, read-only or with a warning → held; a conflict waits for the user", () => {
  expect(decideSend(change(), "wait", row(), never)).toEqual({ do: "wait" });
  expect(decideSend(change(), { hold: "gone" }, row(), never)).toEqual({ do: "hold", reason: "gone" });
  expect(decideSend(change({ state: "conflict" }), "ok", row({ revision: 9 }), other)).toEqual({ do: "wait" });
});

test("a change that waits for the user goes when nothing is left to decide", () => {
  expect(decideSend(change({ state: "conflict" }), "ok", row({ revision: 9 }), other)).toEqual({ do: "wait" });
  expect(decideSend(change({ state: "conflict" }), "ok", row({ revision: 9 }), same)).toEqual({ do: "done" });
  expect(decideSend(change({ state: "conflict", kind: "trash", item: null }), "ok", row({ trashed: true }), other)).toEqual({ do: "done" });
  expect(decideSend(change({ state: "conflict" }), "wait", row(), never)).toEqual({ do: "wait" });
});

test("create: no row → create; there already → done; an own attempt → an edit over it; another one now → conflict, whatever is known of an attempt", () => {
  const c = change({ kind: "create", base_revision: null });
  const s = change({ kind: "create", base_revision: null, sent });
  const e = change({ kind: "create", base_revision: null, earlier: ["h"] });
  expect(decideSend(c, "ok", null, never)).toEqual({ do: "create" });
  expect(decideSend(s, "ok", null, never)).toEqual({ do: "create" });
  expect(decideSend(s, "ok", row({ revision: 3 }), same)).toEqual({ do: "done" });
  expect(decideSend(s, "ok", row({ revision: 3 }), own)).toEqual({ do: "update", revision: 3 });
  for (const x of [s, e]) expect(decideSend(x, "ok", row(), other)).toEqual({ do: "conflict", reason: CHANGED_REASON });
  // Nothing is known of an attempt (a list of version 0.20.4, or a save that worked since forgot it): never a second item.
  expect(decideSend(c, "ok", row(), other)).toEqual({ do: "conflict", reason: CHANGED_REASON });
  expect(decideSend(c, "ok", row({ trashed: true }), other)).toEqual({ do: "conflict", reason: DELETED_REASON });
  // Moved to the trash on another device: only what is there already needs no answer.
  expect(decideSend(s, "ok", row({ trashed: true }), same)).toEqual({ do: "done" });
  for (const x of [own, other]) expect(decideSend(s, "ok", row({ trashed: true }), x)).toEqual({ do: "conflict", reason: DELETED_REASON });
});

test("edit: gone or trashed → conflict 'deleted'; at the base revision or an own attempt → update; there already → done; else conflict", () => {
  expect(decideSend(change(), "ok", null, never)).toEqual({ do: "conflict", reason: DELETED_REASON });
  expect(decideSend(change(), "ok", row({ trashed: true }), other)).toEqual({ do: "conflict", reason: DELETED_REASON });
  expect(decideSend(change({ base_revision: 5 }), "ok", row({ revision: 5 }), other)).toEqual({ do: "update", revision: 5 });
  expect(decideSend(change(), "ok", row({ revision: 6 }), same)).toEqual({ do: "done" });
  expect(decideSend(change(), "ok", row({ revision: 6 }), own)).toEqual({ do: "update", revision: 6 });
  expect(decideSend(change(), "ok", row({ revision: 6 }), other)).toEqual({ do: "conflict", reason: CHANGED_REASON });
});

test("trash: gone or already trashed → done; at the base revision (or an own attempt) → trash; else conflict", () => {
  const t = change({ kind: "trash", item: null });
  expect(decideSend(t, "ok", null, never)).toEqual({ do: "done" });
  expect(decideSend(t, "ok", row({ trashed: true }), other)).toEqual({ do: "done" });
  expect(decideSend(t, "ok", row({ revision: 5 }), other)).toEqual({ do: "trash", revision: 5 });
  expect(decideSend(change({ kind: "trash", item: null, base_revision: null, sent }), "ok", row({ revision: 9 }), own)).toEqual({ do: "trash", revision: 9 });
  expect(decideSend(t, "ok", row({ revision: 7 }), other)).toEqual({ do: "conflict", reason: CHANGED_REASON });
  // It went out and may have arrived: live at another revision, another device may have restored it.
  expect(decideSend({ ...t, trash_sent: true }, "ok", row({ revision: 7 }), own)).toEqual({ do: "conflict", reason: CHANGED_REASON });
  expect(decideSend({ ...t, trash_sent: true }, "ok", row({ revision: 5 }), own)).toEqual({ do: "trash", revision: 5 });
});

test("trash with something unsent: that goes first; gone or trashed elsewhere → asked about", () => {
  const t = change({ kind: "trash", item: item("Typed") });
  expect(decideSend(t, "ok", row({ revision: 5 }), other)).toEqual({ do: "item-first", revision: 5 });
  expect(decideSend(t, "ok", row({ revision: 6 }), own)).toEqual({ do: "item-first", revision: 6 });
  expect(decideSend(t, "ok", row({ revision: 6 }), () => ({ same: true, landed: true }))).toEqual({ do: "trash", revision: 6 });
  expect(decideSend(t, "ok", null, never)).toEqual({ do: "conflict", reason: DELETED_REASON });
  expect(decideSend(t, "ok", row({ trashed: true }), other)).toEqual({ do: "conflict", reason: DELETED_REASON });
  expect(decideSend({ ...t, base_revision: null }, "ok", null, never), "a new item").toEqual({ do: "item-first", revision: null });
});

test("after an error: no answer stops; revision conflict decides again; manifest/key refusals retry; item_exists on a create; else held", () => {
  expect(afterSendError({ code: "unreachable" }, false, "m")).toEqual({ do: "stop" });
  expect(afterSendError({ code: "x", status: 503 }, false, "m")).toEqual({ do: "stop" });
  expect(afterSendError({ code: "revision_conflict", status: 409 }, false, "m")).toEqual({ do: "redecide" });
  for (const code of ["manifest_conflict", "manifest_required", "vault_key_changed"]) expect(afterSendError({ code, status: 409 }, false, "m")).toEqual({ do: "retry" });
  expect(afterSendError({ code: "item_exists", status: 409 }, true, "m")).toEqual({ do: "exists" });
  expect(afterSendError({ code: "not_found", status: 404 }, false, "m")).toEqual({ do: "redecide" });
  expect(afterSendError({ code: "not_found", status: 404 }, true, "m")).toEqual({ do: "hold", reason: "m" });
  expect(afterSendError({ code: "item_exists", status: 409 }, false, "m")).toEqual({ do: "hold", reason: "m" });
  expect(afterSendError({ code: "quota_exceeded", status: 403 }, true, "Storage limit.")).toEqual({ do: "hold", reason: "Storage limit." });
  expect(afterSendError({ code: "error", status: 500 }, true, "Server.")).toEqual({ do: "hold", reason: "Server." });
});

// ------------------------------------------------------------ conflicts

test("conflict kinds: edit, edit of a deleted (or trashed) item, trash", () => {
  expect(conflictKind({ kind: "edit", item: null }, row())).toBe("edit");
  expect(conflictKind({ kind: "edit", item: null }, null)).toBe("deleted");
  expect(conflictKind({ kind: "edit", item: null }, row({ trashed: true }))).toBe("deleted");
  expect(conflictKind({ kind: "trash", item: null }, row())).toBe("trash");
  // A trash with something unsent of an item that is gone is about that content.
  expect(conflictKind({ kind: "trash", item: item("Typed") }, null)).toBe("deleted");
  expect(conflictKind({ kind: "trash", item: item("Typed") }, row())).toBe("trash");
  expect(choicesFor("trash", { kind: "trash", item: item("Typed") })[1]?.sub).toContain("dropped");
  expect(choicesFor("trash", { kind: "trash", item: null })).toBe(RESOLUTIONS.trash);
  expect(RESOLUTIONS.edit.map((r) => r.title)).toEqual(["Keep mine", "Keep the other", "Keep both"]);
  expect(RESOLUTIONS.deleted.map((r) => r.title)).toEqual(["Save mine as a new item", "Discard mine"]);
  expect(RESOLUTIONS.trash.map((r) => r.title)).toEqual(["Move to trash anyway", "Keep the other"]);
});

test("Keep mine: an edit over the server's current row; Keep the other: removed; Keep both: a new item '(offline copy)'", () => {
  const c = change({ state: "conflict", reason: CHANGED_REASON, sent, item: item("Mine") });
  expect(resolveConflict(c, "mine", row({ revision: 9 }), newId)).toMatchObject({ kind: "edit", base_revision: 9, state: "waiting", reason: null, item_id: "i1" });
  // What was sent before stays known as this browser's own, should it still arrive.
  expect(resolveConflict(c, "mine", row({ revision: 9, vault_id: "v2" }), newId)).toMatchObject({ sent, vault_id: "v2" });
  expect(resolveConflict(c, "other", row({ revision: 9 }), newId)).toBeNull();
  const both = resolveConflict(c, "both", row({ revision: 9 }), () => "fresh");
  expect(both).toMatchObject({ kind: "create", item_id: "fresh", vault_id: "v1", base_revision: null, sent: null, state: "waiting", item: { name: "Mine (offline copy)" } });
  // A choice of another sheet is refused.
  expect(() => resolveConflict(c, "trash", row(), newId)).toThrow();
});

test("attached files belong to their item: a new item lists none, Keep mine lists those the server's item has now", () => {
  const file = (id: string) => ({ id, name: `${id}.pdf`, size: 1, key: "k" });
  const mine = { ...item("Mine"), attachments: [file("a"), file("b")] };
  const c = change({ state: "conflict", reason: CHANGED_REASON, sent, item: mine });
  expect(resolveConflict(c, "both", row(), () => "fresh")?.item).not.toHaveProperty("attachments");
  expect(resolveConflict({ ...c, reason: DELETED_REASON }, "new", null, () => "fresh")?.item).not.toHaveProperty("attachments");
  const stored = { ...item("Theirs"), attachments: [file("b"), file("c")] };
  expect(resolveConflict(c, "mine", row(), newId, stored)?.item).toMatchObject({ name: "Mine", attachments: [{ id: "b" }, { id: "c" }] });
  // The change itself isn't touched: another choice may still follow a failed store.
  expect(mine.attachments).toHaveLength(2);
});

test("deleted on another device: Save mine as a new item / Discard mine", () => {
  const c = change({ state: "conflict", reason: DELETED_REASON, item: item("Mine") });
  expect(resolveConflict(c, "new", null, () => "fresh")).toMatchObject({ kind: "create", item_id: "fresh", item: { name: "Mine" }, state: "waiting" });
  expect(resolveConflict(c, "discard", null, newId)).toBeNull();
  expect(() => resolveConflict(c, "mine", null, newId)).toThrow();
});

test("trash: Move to trash anyway at the current revision / Keep the other", () => {
  const c = change({ kind: "trash", item: null, state: "conflict", reason: CHANGED_REASON });
  expect(resolveConflict(c, "trash", row({ revision: 12 }), newId)).toMatchObject({ kind: "trash", base_revision: 12, state: "waiting" });
  expect(resolveConflict(c, "other", row({ revision: 12 }), newId)).toBeNull();
  // With something unsent: the other version goes to the trash, with the password saved here in its history.
  const login = (password: string) => item("A", { login: { username: "u", password, urls: [], totp: null, passkeys: [] } });
  const typed = resolveConflict({ ...c, item: login("mine"), trash_sent: true }, "trash", row({ revision: 12 }), newId, login("theirs"), 7);
  expect(typed).toMatchObject({ kind: "trash", item: { login: { password: "theirs" }, password_history: [{ password: "mine", changed_at: 7 }] } });
  expect(typed).not.toHaveProperty("trash_sent");
});

test("the comparison marks the differing fields and hides secrets; empty on both sides is left out", () => {
  const mine = item("Bank", { login: { username: "me", password: "new", urls: [{ url: "https://bank.example", match: "default" }], totp: null, passkeys: [] } });
  const theirs = item("Bank", { notes: "pin in drawer", login: { username: "me", password: "old", urls: [{ url: "https://bank.example", match: "default" }], totp: null, passkeys: [] } });
  const diff = compareItems(mine, theirs);
  expect(diff.find((d) => d.label === "Password")).toEqual({ label: "Password", mine: "new", theirs: "old", secret: true, differs: true });
  expect(diff.find((d) => d.label === "User name")?.differs).toBe(false);
  expect(diff.find((d) => d.label === "Notes")).toMatchObject({ mine: "", theirs: "pin in drawer", differs: true });
  expect(diff.some((d) => d.label === "Folder")).toBe(false);
  // Only the server's side (a trash conflict): every field is "different".
  expect(compareItems(null, theirs).every((d) => d.differs)).toBe(true);
});
