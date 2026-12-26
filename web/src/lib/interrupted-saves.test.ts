/**
 * Saves that something cuts short: the vault is locked while the request is on its way, two changes of one item are on
 * their way at once, a move to the trash is taken back before anyone knows whether it arrived. Real core, fake server.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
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

import * as core from "../wasm/passauth_core";
import { addAttachments, readAttachments } from "./attachments";
import { openForm, saveForm } from "./item-form";
import { MAX_CHANGES, OFFLINE_COPY_SUFFIX } from "./offline-changes";
import { registerDesktop, type DesktopHooks } from "./platform";
import { A, elsewhere, ends, holdWrites, items, newKey, there, unlock, useServer, world } from "./test-server";
import { ItemChanged } from "./trash";
import { emptyItem, type Item, type Passkey, type VaultEntry } from "./types";
import { createItem, discardChange, getState, lock, LOCKED_WHILE_SAVING, purgeItem, resolveChange, restoreItem, senderIdle, sync, trashItem, updateItem } from "./vault";

const login = (password: string): Item => {
  const i = emptyItem("login");
  return { ...i, name: "Item", login: { ...i.login!, password } };
};
const passwords = (i: Item | null | undefined) => (i ? [i.login!.password, ...i.password_history.map((p) => p.password)] : []);
const typed = (e: VaultEntry, password: string): Item => ({ ...e.item, login: { ...e.item.login!, password } });
const shown = (id: string) => getState().items.find((e) => e.id === id)!;
const waiting = () => getState().offlineChanges;
const soon = () => new Promise((r) => setTimeout(r, 0));
const quiet = (p: Promise<unknown>) => p.catch(() => {});

async function stored(password = "old"): Promise<VaultEntry> {
  const id = core.newId();
  elsewhere(id, { item: login(password) });
  await sync();
  return shown(id);
}
/** Everything that waits has been sent, or is asked about. */
async function settle() {
  ends("Fine");
  for (let i = 0; i < 3; i++) {
    await sync();
    await senderIdle();
  }
}

/** Two forms of the same item, saved at the same moment: the second asks, and nothing of the first is gone. */
async function twoForms() {
  const e = await stored();
  const [one, two] = [openForm(e), openForm(e)];
  const open = holdWrites("PUT");
  const first = saveForm(one, typed(e, "one"), A());
  await soon();
  const both = Promise.allSettled([first, saveForm(two, typed(e, "two"), A())]);
  await soon();
  open();
  const done = await both;
  expect(done.map((d) => d.status)).toEqual(["fulfilled", "rejected"]);
  expect((done[1] as PromiseRejectedResult).reason).toBeInstanceOf(ItemChanged);
  await sync();
  expect(passwords(there(e.id))).toEqual(["one", "old"]);
  // Its own failed try is no other form's: saved again, it goes over it.
  const three = openForm(shown(e.id));
  ends("FailedButArrived");
  await expect(saveForm(three, typed(shown(e.id), "three"), A())).rejects.toThrow();
  ends("Fine");
  await saveForm(three, typed(three.base!, "four"), A());
  expect(passwords(there(e.id)).sort()).toEqual(["four", "old", "one", "three"]);
}

beforeAll(() => useServer(h));
afterAll(() => vi.unstubAllGlobals());

describe("the browser", () => {
  beforeEach(() => world(false));

  it("says on the unlock page that a save was cut short by a lock", async () => {
    const open = holdWrites("POST");
    const form = openForm();
    const save = quiet(saveForm(form, login("typed"), A()));
    await soon();
    lock();
    expect(getState()).toMatchObject({ status: "locked", lockedReason: LOCKED_WHILE_SAVING });
    ends("NeverArrived");
    open();
    await save;
    ends("Fine");
    await unlock();
    expect(getState()).toMatchObject({ status: "unlocked", lockedReason: null });
    lock();
    expect(getState().lockedReason).toBeNull();
  });

  it("asks in the second of two forms saved at the same moment", twoForms);

  it("a new vault key is no question for an open form or a move to the trash", async () => {
    const e = await stored();
    const form = openForm(e);
    newKey(A());
    await saveForm(form, typed(e, "new"), A());
    expect(passwords(there(e.id))).toEqual(["new", "old"]);
    const page = shown(e.id);
    newKey(A());
    await trashItem(page);
    expect(items.get(e.id)!.deleted_at).not.toBeNull();
  });

  it("says nothing about a move to the trash or a save that is done", async () => {
    const e = await stored();
    await updateItem(e, typed(e, "new"));
    const open = holdWrites("DELETE");
    const trash = quiet(trashItem(shown(e.id)));
    await soon();
    lock();
    expect(getState().lockedReason).toBeNull();
    open();
    await trash;
  });
});

describe.each([
  ["with manifests", false],
  ["without", true],
] as const)("the desktop app, a server %s", (_name, old) => {
  /** The shell's store: as slow as a disk (`disk`). */
  let disk = true;
  const lists = new Map<string, string>();
  beforeAll(() => {
    const slow = () => new Promise((r) => setTimeout(r, 5));
    registerDesktop({
      secrets: { get: async () => null, set: async () => {}, delete: async () => {} },
      offlineChanges: {
        get: async (id: string) => lists.get(id) ?? null,
        set: async (id: string, x: string | null) => {
          if (disk) await slow();
          if (x) lists.set(id, x);
          else lists.delete(id);
        },
      },
    } as unknown as DesktopHooks);
  });
  beforeEach(async () => {
    lists.clear();
    await world(old);
  });

  // The request arrives and is answered to nobody, its answer gets lost, it never arrives.
  for (const how of ["Fine", "Lost", "NeverArrived"] as const) {
    /** Start `write`, lock while its request is on the line, unlock, and go on as with a good connection. */
    async function lockedDuring(method: "POST" | "PUT" | "DELETE", write: () => Promise<unknown>, meanwhile: () => void = () => {}) {
      const open = holdWrites(method);
      const done = quiet(write());
      await soon();
      lock();
      ends(how);
      open();
      await done;
      meanwhile();
      ends("Fine");
      await unlock();
      await settle();
    }

    it(`a new item survives a lock (${how})`, async () => {
      const form = openForm();
      await lockedDuring("POST", () => saveForm(form, login("typed"), A()));
      expect([...items.keys()]).toEqual([form.id]);
      expect(there(form.id)!.login!.password).toBe("typed");
      expect(waiting()).toEqual([]);
    });

    it(`an edit survives a lock (${how})`, async () => {
      const e = await stored();
      await lockedDuring("PUT", () => updateItem(e, typed(e, "typed")));
      expect(passwords(there(e.id))).toEqual(["typed", "old"]);
      expect(waiting()).toEqual([]);
    });

    it(`an edit is asked about when another device changed the item before the unlock (${how})`, async () => {
      const e = await stored();
      await lockedDuring(
        "PUT",
        () => updateItem(e, typed(e, "typed")),
        () => elsewhere(e.id, { item: { ...typed(e, "theirs"), password_history: [{ password: there(e.id)!.login!.password, changed_at: 1 }] } }),
      );
      expect(there(e.id)!.login!.password).toBe("theirs");
      expect(waiting()).toMatchObject([{ kind: "edit", state: "conflict", item: { login: { password: "typed" } } }]);
    });

    it(`a listed file and a move to the trash survive a lock (${how})`, async () => {
      const e = await stored();
      const file = { id: core.newId(), name: "a.txt", size: 1, key: "k" };
      await lockedDuring("PUT", () => updateItem(e, addAttachments(e.item, [file])));
      expect(readAttachments(there(e.id)).map((a) => a.id)).toEqual([file.id]);
      await lockedDuring("DELETE", () => trashItem(shown(e.id)));
      expect(items.get(e.id)!.deleted_at).not.toBeNull();
      expect(waiting()).toEqual([]);
    });
  }

  it("says on the unlock page when the list has no room for a save cut short by a lock", async () => {
    disk = false;
    const e = await stored();
    const open = holdWrites("PUT");
    const done = quiet(updateItem(e, typed(e, "typed")));
    await soon();
    ends("Offline");
    const full = Array.from({ length: MAX_CHANGES }, (_, i) => createItem(A(), login(`p${i}`)));
    await Promise.all(full);
    expect(waiting()).toHaveLength(MAX_CHANGES);
    lock();
    expect(getState().lockedReason).toBe(LOCKED_WHILE_SAVING);
    open();
    await done;
    disk = true;
  });

  it("a save that fails only after the next unlock is not saved a second time", async () => {
    const e = await stored();
    const open = holdWrites("PUT");
    const done = quiet(updateItem(e, typed(e, "typed")));
    await soon();
    lock();
    await unlock();
    ends("NeverArrived");
    open();
    await done;
    await senderIdle();
    await settle();
    // Changed again since, on this device.
    await updateItem(shown(e.id), typed(shown(e.id), "newer"));
    await settle();
    expect(passwords(there(e.id))).toEqual(["newer", "typed", "old"]);
    expect(waiting()).toEqual([]);
  });

  it("a save cut short by a lock never replaces another waiting change of the item", async () => {
    const e = await stored();
    const open = holdWrites("PUT");
    const first = quiet(updateItem(e, typed(e, "from the form")));
    await soon();
    ends("Offline");
    await updateItem(e, typed(e, "autofill"));
    lock();
    open();
    await first;
    ends("Fine");
    await unlock();
    await settle();
    expect(passwords(there(e.id))).toEqual(["autofill", "old"]);
    const copies = [...items.keys()].filter((id) => id !== e.id).map((id) => there(id)!);
    expect(copies).toMatchObject([{ name: `Item${OFFLINE_COPY_SUFFIX}`, login: { password: "from the form" } }]);
  });

  it("an unlock right after a lock reads the list as it was saved last", async () => {
    const form = openForm();
    ends("Offline");
    const save = saveForm(form, login("typed"), A());
    const trash = save.then(() => trashItem(shown(form.id)));
    await save;
    await soon();
    // The store is still writing.
    lock();
    ends("Fine");
    await unlock();
    await quiet(trash);
    await settle();
    expect(there(form.id)!.login!.password).toBe("typed");
    expect(items.get(form.id)!.deleted_at).not.toBeNull();
  });

  it("a move to the trash that joins a change being sent is not lost with it", async () => {
    const e = await stored();
    const openTrash = holdWrites("DELETE");
    const trash = trashItem(e);
    await soon();
    ends("NeverArrived");
    await updateItem(e, { ...e.item, favorite: true });
    await senderIdle();
    const openPut = holdWrites("PUT");
    ends("Fine");
    await sync();
    // The star is on the line now; the move to the trash fails and joins the list.
    ends("NeverArrived");
    openTrash();
    await trash;
    expect(waiting()).toMatchObject([{ kind: "trash" }]);
    ends("Fine");
    openPut();
    await senderIdle();
    await settle();
    expect(there(e.id)!.favorite).toBe(true);
    expect(items.get(e.id)!.deleted_at).not.toBeNull();
    expect(waiting()).toEqual([]);
  });

  it("asks in the second of two forms saved at the same moment", twoForms);

  it("asks in an older form after a save whose answer got lost was found done", async () => {
    const e = await stored();
    const [one, two] = [openForm(e), openForm(e)];
    ends("LostAndDown");
    await saveForm(one, typed(e, "one"), A());
    await settle();
    expect(waiting()).toEqual([]);
    await expect(saveForm(two, typed(e, "two"), A())).rejects.toBeInstanceOf(ItemChanged);
    expect(passwords(there(e.id))).toEqual(["one", "old"]);
  });

  it("the end of a request says nothing about what joined the change meanwhile", async () => {
    for (const how of ["FailedButArrived", "Fine"] as const) {
      const e = await stored();
      const openTrash = holdWrites("DELETE", true);
      const trash = trashItem(e);
      await soon();
      ends("Offline");
      await updateItem(e, typed(e, "typed"));
      const openPut = holdWrites("PUT", true);
      ends("Fine");
      await sync();
      ends("NeverArrived");
      openTrash();
      await trash;
      expect(waiting()).toMatchObject([{ kind: "trash", state: "waiting", item: { login: { password: "typed" } } }]);
      // The edit's own request ends now, well or with an error, which says nothing about the move to the trash.
      ends(how);
      const states = new Set<string>();
      const seen = setInterval(() => states.add(waiting()[0]?.state), 0);
      openPut();
      await senderIdle();
      clearInterval(seen);
      expect(states).not.toContain("held");
      await settle();
      // The first request for the trash may have arrived, so it asks once the item has another revision.
      if (how !== "Fine") {
        expect(waiting()).toMatchObject([{ kind: "trash", state: "conflict" }]);
        await resolveChange(e.id, "trash-anyway");
        await settle();
      }
      expect(passwords(there(e.id))).toEqual(["typed", "old"]);
      expect(items.get(e.id)!.deleted_at).not.toBeNull();
      expect(waiting()).toEqual([]);
    }
  });

  it("a change taken back just before its request goes out isn't sent", async () => {
    const e = await stored();
    const revision = () => items.get(e.id)!.revision;
    const before = revision();
    ends("Offline");
    await updateItem(e, typed(e, "typed"));
    ends("Fine");
    // The sender stores what it is about to send first.
    await sync();
    expect(await discardChange(e.id)).toBe(true);
    await senderIdle();
    expect(waiting()).toEqual([]);
    ends("Offline");
    await trashItem(shown(e.id));
    ends("Fine");
    await sync();
    await restoreItem(shown(e.id));
    await settle();
    expect(waiting()).toEqual([]);
    expect(revision()).toBe(before);
    // An edit and the trash after it: only the trash is taken back.
    ends("Offline");
    await updateItem(shown(e.id), typed(shown(e.id), "kept"));
    await trashItem(shown(e.id));
    ends("Fine");
    await sync();
    await restoreItem(shown(e.id));
    await settle();
    expect(passwords(there(e.id))).toEqual(["kept", "old"]);
    expect(items.get(e.id)!.deleted_at).toBeNull();
    expect(waiting()).toEqual([]);
    // Out already: it says so.
    ends("Offline");
    await updateItem(shown(e.id), typed(shown(e.id), "sent"));
    ends("Fine");
    const open = holdWrites("PUT", true);
    await sync();
    for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 5));
    const discarded = discardChange(e.id);
    open();
    expect(await discarded).toBe(false);
    expect(there(e.id)!.login!.password).toBe("sent");
  });

  it("a newer version hidden under a discarded change is never trashed or saved over unseen", async () => {
    const e = await stored();
    ends("Offline");
    await updateItem(e, typed(e, "mine"));
    elsewhere(e.id, { item: typed(e, "theirs") });
    await settle();
    expect(waiting()).toMatchObject([{ state: "conflict" }]);
    // The page still shows this device's version when another window discards it.
    const page = shown(e.id);
    const form = openForm(page);
    await discardChange(e.id);
    ends("Offline");
    await expect(saveForm(form, typed(page, "more"), A())).rejects.toBeInstanceOf(ItemChanged);
    await trashItem(page);
    await settle();
    expect(items.get(e.id)!.deleted_at).toBeNull();
    expect(there(e.id)!.login!.password).toBe("theirs");
    expect(waiting()).toMatchObject([{ kind: "trash", state: "conflict" }]);
  });

  it("a second passkey doesn't push out the first one, which arrived without an answer", async () => {
    const e = await stored();
    const withKey = (id: string): Item => ({ ...e.item, login: { ...e.item.login!, passkeys: [{ credential_id: id } as Passkey] } });
    ends("FailedButArrived");
    await expect(updateItem(e, withKey("one"))).rejects.toThrow();
    ends("Offline");
    await updateItem(e, withKey("two")).catch(() => {});
    await settle();
    expect(there(e.id)!.login!.passkeys!.map((k) => k.credential_id)).toEqual(["one"]);
    expect(waiting()).toMatchObject([{ state: "conflict" }]);
  });

  it("a new vault key is no question for what waits, but another device's change is", async () => {
    const e = await stored();
    ends("Offline");
    await updateItem(e, typed(e, "typed"));
    newKey(A());
    newKey(A());
    await settle();
    expect(passwords(there(e.id))).toEqual(["typed", "old"]);
    ends("Offline");
    await updateItem(shown(e.id), { ...shown(e.id).item, favorite: true });
    await trashItem(shown(e.id));
    newKey(A());
    lock();
    ends("Fine");
    await unlock();
    await settle();
    expect(there(e.id)!.favorite).toBe(true);
    expect(items.get(e.id)!.deleted_at).not.toBeNull();
    expect(waiting()).toEqual([]);
    // Changed there as well, before or after the new key.
    for (const first of [true, false]) {
      const x = await stored();
      ends("Offline");
      await updateItem(x, typed(x, "typed"));
      if (first) newKey(A());
      elsewhere(x.id, { item: typed(x, "theirs") });
      if (!first) newKey(A());
      await settle();
      expect(there(x.id)!.login!.password).toBe("theirs");
      expect(waiting()).toMatchObject([{ kind: "edit", state: "conflict" }]);
      await discardChange(x.id);
    }
    // A move to the trash that may have arrived: another device may have taken it out again.
    const y = await stored();
    ends("LostAndDown");
    await trashItem(y);
    elsewhere(y.id, { trashed: false });
    newKey(A());
    await settle();
    expect(items.get(y.id)!.deleted_at).toBeNull();
    expect(waiting()).toMatchObject([{ kind: "trash", state: "conflict" }]);
  });

  it("a new vault key while a move into or out of the trash is on the line is no question either", async () => {
    /** Send what waits; `then` happens while its request is on the line. */
    const during = async (method: "DELETE" | "POST", then: () => void) => {
      ends("Fine");
      const open = holdWrites(method, true);
      await sync();
      for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 5));
      then();
      open();
      await senderIdle();
      await settle();
    };
    const e = await stored();
    ends("Offline");
    await trashItem(e);
    await during("DELETE", () => newKey(A()));
    expect(waiting()).toEqual([]);
    expect(items.get(e.id)!.deleted_at).not.toBeNull();
    // Undo of one that arrived.
    const x = await stored();
    ends("LostAndDown");
    await trashItem(x);
    await restoreItem(shown(x.id));
    await during("POST", () => newKey(A()));
    expect(waiting()).toEqual([]);
    expect(items.get(x.id)!.deleted_at).toBeNull();
    // Changed there as well: that is asked about.
    const y = await stored();
    ends("Offline");
    await trashItem(y);
    await during("DELETE", () => {
      newKey(A());
      elsewhere(y.id, { item: typed(y, "theirs") });
    });
    expect(waiting()).toMatchObject([{ kind: "trash", state: "conflict" }]);
    expect(items.get(y.id)!.deleted_at).toBeNull();
  });

  it("discarding a change never drops a file that joined it meanwhile", async () => {
    const e = await stored();
    ends("Offline");
    await updateItem(e, typed(e, "typed"));
    ends("Fine");
    const open = holdWrites("PUT", true);
    await sync();
    for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 5));
    const discarded = expect(discardChange(e.id)).rejects.toThrow("nothing was discarded");
    const file = updateItem(shown(e.id), addAttachments(shown(e.id).item, [{ id: core.newId(), name: "scan.pdf", size: 1, key: "k" }]));
    ends("NeverArrived");
    open();
    await file;
    await discarded;
    await settle();
    expect(readAttachments(there(e.id))).toHaveLength(1);
    expect(waiting()).toEqual([]);
  });

  it("a new item that arrived while the list was full is saved again without a question", async () => {
    disk = false;
    ends("Offline");
    await Promise.all(Array.from({ length: MAX_CHANGES }, (_, i) => createItem(A(), login(`${i}`))));
    disk = true;
    ends("Fine");
    const form = openForm();
    const open = holdWrites("POST", true);
    const save = saveForm(form, login("first"), A());
    await soon();
    ends("LostAndDown");
    open();
    await expect(save).rejects.toThrow("Too many changes");
    await settle();
    await saveForm(form, login("second"), A());
    expect(passwords(there(form.id))).toEqual(["second", "first"]);
  }, 60_000);

  it("Undo of a move to the trash that arrived asks nothing about what another device did since", async () => {
    const e = await stored();
    ends("LostAndDown");
    await trashItem(e);
    elsewhere(e.id, { trashed: false, item: typed(e, "theirs") });
    await restoreItem(shown(e.id));
    await settle();
    expect(there(e.id)!.login!.password).toBe("theirs");
    expect(waiting()).toEqual([]);
    // Nothing of the other device in between: the item is out of the trash again.
    ends("LostAndDown");
    await trashItem(shown(e.id));
    await restoreItem(shown(e.id));
    await settle();
    expect(items.get(e.id)!.deleted_at).toBeNull();
    expect(waiting()).toEqual([]);
    // Deleted for good there: nothing was typed here, so there is nothing to ask.
    ends("LostAndDown");
    await trashItem(shown(e.id));
    await restoreItem(shown(e.id));
    ends("Offline");
    await trashItem(shown(e.id));
    elsewhere(e.id, null);
    await settle();
    expect(waiting()).toEqual([]);
    expect(items.size).toBe(0);
  });

  it("Undo goes on until it arrived, and leaves what another device trashed after it", async () => {
    const e = await stored();
    ends("LostAndDown");
    await trashItem(e);
    await restoreItem(shown(e.id));
    for (const how of ["NeverArrived", "FailedButArrived", "Lost"] as const) {
      ends(how);
      await sync();
      await senderIdle();
    }
    expect(items.get(e.id)!.deleted_at).toBeNull();
    elsewhere(e.id, { trashed: true });
    await settle();
    expect(items.get(e.id)!.deleted_at).not.toBeNull();
    expect(waiting()).toEqual([]);
  });

  it("an item taken out of the trash offline and changed keeps the change", async () => {
    const e = await stored();
    ends("LostAndDown");
    await trashItem(e);
    await restoreItem(shown(e.id));
    ends("Offline");
    await updateItem(shown(e.id), typed(shown(e.id), "typed"));
    await settle();
    expect(items.get(e.id)!.deleted_at).toBeNull();
    expect([...passwords(there(e.id)), ...passwords(waiting()[0]?.item)]).toContain("typed");
    for (const c of waiting()) await discardChange(c.item_id);
    await trashItem(shown(e.id));
    await purgeItem(shown(e.id));
    expect(items.size).toBe(0);
  });
});
