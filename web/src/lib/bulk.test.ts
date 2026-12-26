import { beforeEach, describe, expect, it, vi } from "vitest";
import { emptyItem, type VaultEntry } from "./types";

const h = vi.hoisted(() => {
  Object.assign(globalThis, { location: new URL("https://vault.example.test/") });
  return { status: "unlocked", items: [] as unknown[], calls: [] as string[], fail: new Map<string, unknown>() };
});
vi.mock("./vault", () => {
  const call = (kind: string) => async ({ id }: { id: string }) => {
    if (h.fail.has(id)) throw h.fail.get(id);
    h.calls.push(`${kind} ${id}`);
  };
  return {
    getState: () => ({ status: h.status, items: h.items }),
    trashItem: call("trash"),
    restoreItem: call("restore"),
    purgeItem: call("purge"),
    updateItem: async (e: VaultEntry, item: VaultEntry["item"], vaultId = e.vaultId) => {
      if (h.fail.has(e.id)) throw h.fail.get(e.id);
      h.calls.push(`update ${e.id} ${vaultId} ${item.folder}`);
    },
  };
});

import { UnreachableError } from "./api";
import { forGood, GONE, outOfTrash, runBulk, toFolder, toTrash, toVault } from "./bulk";
import { NOT_IN_TRASH } from "./trash";
import { partialText } from "../components/BulkItems";

const entry = (id: string, over: Partial<VaultEntry> = {}): VaultEntry => ({ id, item: { ...emptyItem("login"), name: `Item ${id}`, folder: "Job" }, vaultId: "me", revision: 1, deletedAt: null, enc: { id, vault_id: "me", key: "", data: "" }, ...over });

beforeEach(() => {
  h.status = "unlocked";
  h.items = ["a", "b", "c"].map((id) => entry(id));
  h.calls = [];
  h.fail.clear();
});

describe("one change to several items", () => {
  it("goes through the single-item writes, in order, and skips what is already so", async () => {
    h.items = [entry("a"), entry("b", { deletedAt: 5 }), entry("c", { vaultId: "family" })];
    await runBulk(["a", "b", "c"], toTrash);
    await runBulk(["a", "b", "c"], outOfTrash);
    await runBulk(["a", "b", "c"], toVault("family"));
    await runBulk(["a"], toFolder("Work"));
    await runBulk(["a"], toFolder("Job"));
    await runBulk(["a"], toFolder(null));
    expect(h.calls).toEqual(["trash a", "trash c", "restore b", "update a family Job", "update b family Job", "update a me Work", "update a me null"]);
  });

  it("trashes, restores, moves and deletes the items as they were when the user was asked", async () => {
    const asked = new Map([["a", entry("a", { revision: 7 })]]);
    const seen: number[] = [];
    await runBulk(["a", "b"], async (_now, shown) => void seen.push(shown.revision), { shown: asked });
    expect(seen).toEqual([7, 1]);
  });

  it("names the items that failed and goes on with the rest", async () => {
    h.fail.set("b", new Error("Changed elsewhere."));
    const tried: number[] = [];
    const r = await runBulk(["a", "b", "gone", "c"], toTrash, { progress: (n) => tried.push(n) });
    expect(r).toEqual({
      done: ["a", "c"],
      failed: [
        { id: "b", name: "Item b", reason: "Changed elsewhere." },
        { id: "gone", name: "Untitled", reason: GONE },
      ],
      left: [],
      ended: null,
    });
    expect(tried).toEqual([1, 2, 3, 4]);
    expect(partialText(r, 4)).toBe("2 of 4 items done. 2 items couldn't be changed.");
  });

  it("deletes for good only what is still in the trash", async () => {
    h.items = [entry("a", { deletedAt: 5 }), entry("b")];
    const r = await runBulk(["a", "b"], forGood);
    expect(h.calls).toEqual(["purge a"]);
    expect(r.failed.map((f) => f.reason)).toEqual([NOT_IN_TRASH]);
  });

  it("stops at a lock, a lost connection or Stop, and says what wasn't tried", async () => {
    const locked = await runBulk(["a", "b", "c"], async () => {
      h.status = "locked";
    });
    expect(locked).toMatchObject({ done: ["a"], left: ["b", "c"] });
    expect(partialText(locked, 3)).toBe("1 of 3 items done. PassAuth was locked. 2 items were not tried.");
    h.status = "unlocked";
    h.fail.set("b", new UnreachableError());
    const offline = await runBulk(["a", "b", "c"], toTrash);
    expect(offline).toMatchObject({ done: ["a"], failed: [], left: ["b", "c"] });
    expect(offline.ended).toBeTruthy();
    let n = 0;
    expect(await runBulk(["a", "c"], toTrash, { stopped: () => n++ > 0 })).toMatchObject({ done: ["a"], left: ["c"], ended: null });
  });
});
