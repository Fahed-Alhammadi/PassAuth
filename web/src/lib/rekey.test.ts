/** Replacing a large vault's key in parts, against fake steps (the hashes are the real core's). */
import { beforeAll, describe, expect, it } from "vitest";
import * as core from "../wasm/passauth_core";
import { ApiError, UnreachableError } from "./api";
import {
  BaseMoved,
  PART_BYTES,
  PART_ITEMS,
  REKEY_BUSY,
  REKEY_CANCELLED,
  REKEY_GONE,
  REKEY_NO_ANSWER,
  REKEY_NO_SPACE,
  REKEY_PART_TOO_LARGE,
  ROUNDS,
  RekeyStopped,
  RekeyUnknown,
  itemDigest,
  replaceInParts,
  stageCheck,
  type PartItem,
  type Steps,
} from "./rekey";
import { KEY_REPLACEMENTS_LIMIT } from "./signing";
import { loadCore } from "./test-core";

beforeAll(loadCore);
const sha = (s: string) => core.manifestDataHash(s);
const err = (status: number, code: string, retryAfter?: number) => new ApiError(status, code, code, retryAfter);

interface Row {
  revision: number;
  text: string;
  /** The app's own edit counter (a newer copy it kept). */
  rev?: number;
}

/** A server and an app around `replaceInParts`: the vault's items, one stage at a time, and what was asked. */
class World {
  items = new Map<string, Row>();
  epoch = 4;
  key = 0;
  stages = new Map<string, { epoch: number; items: Map<string, PartItem>; done: boolean }>();
  parts: PartItem[][] = [];
  commits: string[] = [];
  bases = 0;
  cancels: string[] = [];
  shown: [number, number, string][] = [];
  time = 0;
  waits: number[] = [];
  locked = false;
  stop = false;
  members = ["alice", "bob"];
  finished = 0;
  /** Run before the next call of a step: throw, or change the world. */
  before: { step: "base" | "begin" | "put" | "commit"; run: (n: number) => unknown }[] = [];
  private calls = { base: 0, begin: 0, put: 0, commit: 0 };

  constructor(n: number, size = 40) {
    for (let i = 0; i < n; i++) this.items.set(`id-${String(i).padStart(5, "0")}`, { revision: 1, text: "x".repeat(size) });
  }

  private async on(step: "base" | "begin" | "put" | "commit"): Promise<unknown> {
    this.calls[step]++;
    for (const b of this.before) if (b.step === step) {
      const answer = await b.run(this.calls[step]);
      if (answer !== undefined) return answer;
    }
    return undefined;
  }

  store(id: string) {
    const s = this.stages.get(id);
    if (!s || s.done) throw err(409, "rekey_gone");
    if (s.epoch !== this.epoch) throw err(409, "vault_key_changed");
    return s;
  }

  /** The server's commit. */
  apply(id: string, body: Record<string, unknown>) {
    const s = this.stages.get(id);
    if (s?.done) return { key_epoch: s.epoch + 1 };
    const stage = this.store(id);
    const rows = [...this.items].map(([item, row]) => {
      const p = stage.items.get(item);
      if (p?.revision !== row.revision) throw err(409, "revision_conflict");
      return { id: item, revision: p.revision, digest: itemDigest(sha, p.key, p.data) };
    });
    if (body.check !== stageCheck(sha, rows)) throw err(409, "rekey_gone");
    // The manifest was made from the hashes of what is stored now.
    expect(body.rows).toEqual([...this.items.keys()].map((item) => [item, sha((stage.items.get(item) as PartItem).data)]));
    stage.done = true;
    this.epoch++;
    return { key_epoch: this.epoch };
  }

  steps: Steps = {
    base: async () => {
      this.bases++;
      await this.on("base");
      const epoch = this.epoch;
      return {
        epoch,
        items: [...this.items].map(([id, r]) => ({
          id,
          revision: r.revision,
          source: `${sha(r.text)} ${r.rev ?? 0}`,
          deletedAt: null,
          encrypt: () => ({ key: `k${this.key}`, data: `${this.key}:${r.rev ?? 0}:${r.text}` }),
        })),
        recipients: [...this.members],
        head: (rows) => ({ keys: [`k${this.key}`], members: [...this.members], rows: rows.map((r) => [r.id, r.data_sha256]) }),
        done: () => {
          this.finished++;
        },
      };
    },
    newKey: () => {
      this.key++;
    },
    begin: async (epoch) => {
      await this.on("begin");
      if (epoch !== this.epoch) throw err(409, "vault_key_changed");
      const id = `s${this.key}-${this.calls.begin}`;
      this.stages.clear();
      this.stages.set(id, { epoch, items: new Map(), done: false });
      return id;
    },
    put: async (id, items) => {
      this.parts.push([...items]);
      await this.on("put");
      const s = this.store(id);
      const stale: string[] = [];
      for (const i of items) {
        if (this.items.get(i.id)?.revision === i.revision) s.items.set(i.id, i);
        else stale.push(i.id);
      }
      return stale;
    },
    commit: async (id, body) => {
      this.commits.push(JSON.stringify(body));
      const instead = await this.on("commit");
      return instead ?? this.apply(id, body);
    },
    cancel: async (id) => {
      this.cancels.push(id);
      if (!this.stages.get(id)?.done) this.stages.delete(id);
    },
    sha256: sha,
    alive: () => {
      if (this.locked) throw new Error("locked");
    },
    cancelled: () => this.stop,
    progress: (...p) => this.shown.push(p),
    sleep: async (ms) => {
      this.waits.push(ms);
      this.time += ms;
    },
    now: () => this.time,
  };
}

const failure = (w: World) =>
  replaceInParts(w.steps).then(
    () => {
      throw new Error("it went through");
    },
    (e) => e as Error,
  );

describe("the hashes", () => {
  it("are the server's (the same vector is in crates/server/src/tests/rekey.rs)", () => {
    expect(itemDigest(sha, "a2V5", "ZGF0YQ")).toBe("udJ7ImCwtTZ1SdPLvpyK02C-s2rRVHgNdAElGctQnRc");
    const rows = [
      { id: "b0000000-0000-4000-8000-000000000000", revision: 1_766_000_000_001, digest: itemDigest(sha, "a2V5", "ZGF0YQ") },
      { id: "0b000000-0000-4000-8000-000000000000", revision: 7, digest: itemDigest(sha, "k", "") },
      { id: "B0000000-0000-4000-8000-000000000000", revision: 12, digest: itemDigest(sha, "", "d") },
    ];
    expect(stageCheck(sha, rows)).toBe("v5H7oV2W5tYXZ0ck_ixU4b40GTe1dJlzZHlhpzzBMEo");
    expect(stageCheck(sha, [])).toBe("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
  });
});

describe("uploading", () => {
  it("cuts parts by items and by bytes, a larger item alone", async () => {
    const w = new World(600);
    w.items.set("id-00100", { revision: 1, text: "y".repeat(PART_BYTES * 2) });
    w.items.set("id-00400", { revision: 1, text: "y".repeat(PART_BYTES - 50) });
    w.items.set("id-00401", { revision: 1, text: "y".repeat(PART_BYTES - 50) });
    await replaceInParts(w.steps);
    const size = (p: PartItem[]) => p.reduce((n, i) => n + i.key.length + i.data.length, 0);
    for (const p of w.parts) expect(p.length === 1 || (p.length <= PART_ITEMS && size(p) <= PART_BYTES)).toBe(true);
    expect(w.parts.find((p) => p.some((i) => i.id === "id-00100"))).toHaveLength(1);
    expect(w.parts.flat()).toHaveLength(600);
    expect([w.epoch, w.finished, w.commits.length, w.cancels]).toEqual([5, 1, 1, []]);
    expect(w.shown[0]).toEqual([0, 600, "items"]);
    expect(w.shown.at(-1)).toEqual([600, 600, "finishing"]);
  });

  it("sends a part whose answer got lost again, byte for byte, with growing waits", async () => {
    const w = new World(3);
    w.before.push({ step: "put", run: (n) => { if (n <= 4) throw n % 2 ? new UnreachableError() : err(500, "internal"); } });
    await replaceInParts(w.steps);
    expect(w.parts).toHaveLength(5);
    expect(new Set(w.parts.map((p) => JSON.stringify(p))).size).toBe(1);
    expect(w.time).toBe(1000 + 2000 + 4000 + 8000);
  });

  it("gives up after ten minutes without an answer, and says nothing was changed", async () => {
    const w = new World(3);
    w.before.push({ step: "put", run: () => { throw new UnreachableError(); } });
    const e = await failure(w);
    expect([e.message, (e as RekeyStopped).removeNow]).toEqual([REKEY_NO_ANSWER, true]);
    expect(w.time).toBeGreaterThan(9 * 60_000);
    expect(w.time).toBeLessThanOrEqual(10 * 60_000);
    expect([w.commits.length, w.cancels.length]).toEqual([0, 1]);
  });

  it.each([
    [507, "insufficient_storage", REKEY_NO_SPACE],
    [413, "too_large", REKEY_PART_TOO_LARGE],
  ])("stops at once on %i", async (status, code, text) => {
    const w = new World(3);
    w.before.push({ step: "put", run: () => { throw err(status, code); } });
    const e = await failure(w);
    expect([e.message, (e as RekeyStopped).removeNow, w.time, w.parts.length, w.cancels.length]).toEqual([text, true, 0, 1, 1]);
  });

  it("doesn't wait for an hourly limit", async () => {
    const w = new World(3);
    w.before.push({ step: "begin", run: () => { throw err(429, "rate_limited", 1800); } });
    expect([(await failure(w)).message, w.time]).toEqual([KEY_REPLACEMENTS_LIMIT, 0]);
  });
});

describe("a vault that changes meanwhile", () => {
  it("uploads only what differs again, and leaves out what is gone", async () => {
    const w = new World(400);
    // During the first part: an edit in it (stale), one not sent yet, a new item, and one deleted.
    w.before.push({
      step: "put",
      run: (n) => {
        if (n !== 1) return;
        w.items.set("id-00003", { revision: 2, text: "edited" });
        w.items.set("id-00390", { revision: 2, text: "edited" });
        w.items.set("new", { revision: 1, text: "new" });
        w.items.delete("id-00007");
      },
    });
    await replaceInParts(w.steps);
    expect(w.parts.map((p) => p.length)).toEqual([250, 150, 3]);
    expect(w.parts[2].map((i) => i.id).sort()).toEqual(["id-00003", "id-00390", "new"]);
    expect([w.epoch, w.key, w.commits.length]).toEqual([5, 1, 1]);
  });

  it("re-encrypts the newer copy this app kept, at the same stored revision", async () => {
    const w = new World(2);
    w.before.push({ step: "base", run: (n) => { if (n === 2) w.items.set("id-00001", { ...(w.items.get("id-00001") as Row), rev: 9 }); } });
    await replaceInParts(w.steps);
    expect(w.parts.map((p) => p.map((i) => i.data.slice(0, 4)))).toEqual([["1:0:", "1:0:"], ["1:9:"]]);
  });

  it.each(["revision_conflict", "manifest_conflict", "member_roster_changed"])("commits again after %s, and never the same body for another state", async (code) => {
    const w = new World(5);
    w.before.push({ step: "commit", run: (n) => { if (n < 3) { w.items.set("id-00001", { revision: 1 + n, text: `edit ${n}` }); throw err(409, code); } } });
    await replaceInParts(w.steps);
    expect([w.commits.length, new Set(w.commits).size, w.parts.length, w.key]).toEqual([3, 3, 3, 1]);
  });

  it("makes a new key once someone it was sealed to in a refused commit has left", async () => {
    const w = new World(3);
    w.before.push({ step: "commit", run: (n) => { if (n === 1) { w.members = ["alice"]; throw err(409, "member_roster_changed"); } } });
    await replaceInParts(w.steps);
    expect([w.epoch, w.key, w.commits.length, w.finished]).toEqual([5, 2, 2, 1]);
    const [first, last] = w.commits.map((c) => JSON.parse(c) as { keys: string[]; members: string[] });
    expect([first.keys, first.members, last.keys, last.members]).toEqual([["k1"], ["alice", "bob"], ["k2"], ["alice"]]);
    // Someone who left before any commit never got it, and someone new is no reason either.
    const early = new World(3);
    early.before.push({ step: "put", run: () => { early.members = ["alice"]; } });
    early.before.push({ step: "commit", run: (n) => { if (n === 1) { early.members = ["alice", "carol"]; throw err(409, "member_roster_changed"); } } });
    await replaceInParts(early.steps);
    expect([early.key, early.commits.length]).toEqual([1, 2]);
    // Again and again: it stops, and says so.
    const churn = new World(1);
    churn.before.push({ step: "commit", run: (n) => { churn.members = ["alice", `m${n}`]; throw err(409, "member_roster_changed"); } });
    expect((await failure(churn)).message).toBe(REKEY_BUSY);
    expect([churn.epoch, churn.key, churn.cancels.length]).toEqual([4, 2, 2]);
  });

  it("waits for a lost connection before a commit too, and keeps what was uploaded", async () => {
    const w = new World(300);
    w.before.push({ step: "base", run: (n) => { if (n > 1 && n < 5) throw new UnreachableError(); } });
    await replaceInParts(w.steps);
    expect([w.epoch, w.parts.length, w.key, w.time]).toEqual([5, 2, 1, 7000]);
  });

  it("can be stopped between two commits", async () => {
    const w = new World(1);
    w.before.push({ step: "commit", run: () => { throw err(409, "revision_conflict"); } });
    w.before.push({ step: "base", run: (n) => { if (n === 3) { expect(w.shown.at(-1)).toEqual([1, 1, "items"]); w.stop = true; } } });
    expect((await failure(w)).message).toBe(REKEY_CANCELLED);
    expect([w.commits.length, w.cancels.length]).toEqual([1, 1]);
  });

  it("stops after ten rounds and offers to remove access without a new key", async () => {
    const w = new World(2);
    w.before.push({ step: "commit", run: () => { throw err(409, "revision_conflict"); } });
    const e = await failure(w);
    expect([e.message, (e as RekeyStopped).removeNow, w.commits.length, w.cancels.length]).toEqual([REKEY_BUSY, true, ROUNDS, 1]);
  });

  it("reads the vault again when it moved while it was read, and stops when its key was replaced", async () => {
    const w = new World(2);
    w.before.push({ step: "base", run: (n) => { if (n === 1 || n === 3) throw new BaseMoved(); } });
    await replaceInParts(w.steps);
    expect(w.epoch).toBe(5);
    const other = new World(2);
    other.before.push({ step: "base", run: (n) => { if (n === 2) other.epoch++; } });
    expect(await failure(other)).toMatchObject({ code: "vault_key_changed" });
    expect([other.commits.length, other.cancels.length]).toEqual([0, 1]);
  });

  it("hands a member review on, with the stage given up", async () => {
    const w = new World(2);
    const review = new Error("review");
    w.before.push({ step: "base", run: (n) => { if (n === 2) throw review; } });
    expect(await failure(w)).toBe(review);
    expect([w.commits.length, w.cancels.length]).toEqual([0, 1]);
  });
});

describe("the commit's answer", () => {
  it("is waited for: running, then no connection, then done, always the same body", async () => {
    const w = new World(3);
    w.before.push({
      step: "commit",
      run: (n) => {
        if (n === 1) return { state: "running" };
        if (n === 2) throw new UnreachableError();
        if (n === 3) throw err(500, "internal");
      },
    });
    await replaceInParts(w.steps);
    expect([w.commits.length, new Set(w.commits).size, w.finished, w.cancels]).toEqual([4, 1, 1, []]);
    expect(w.waits.every((ms) => ms <= 1000)).toBe(true);
  });

  it("when it got lost: the same commit again finds it done", async () => {
    const w = new World(3);
    const apply = w.apply.bind(w);
    let lost = false;
    w.apply = (id, body) => {
      const a = apply(id, body);
      if (!lost) {
        lost = true;
        throw new UnreachableError();
      }
      return a;
    };
    await replaceInParts(w.steps);
    expect([w.epoch, w.finished, w.commits.length]).toEqual([5, 1, 2]);
  });

  it("a page in place of the answer, or a broken one, is no answer: asked again", async () => {
    const w = new World(1);
    const apply = w.apply.bind(w);
    // Carried out, and only then: a proxy's page with 200, seven of its 502 pages, and an error nobody expected.
    const odd = [err(200, "bad_response"), ...Array.from({ length: 7 }, () => err(502, "bad_response")), new TypeError("broken")];
    w.apply = (id, body) => {
      const a = apply(id, body);
      const e = odd.shift();
      if (e) throw e;
      return a;
    };
    await replaceInParts(w.steps);
    expect([w.epoch, w.finished, new Set(w.commits).size, w.commits.length]).toEqual([5, 1, 1, 10]);
  });

  it("a limit in front of the server after a lost answer: not known", async () => {
    const w = new World(1);
    w.before.push({ step: "commit", run: (n) => { throw n === 1 ? new UnreachableError() : err(429, "bad_response"); } });
    expect(await failure(w)).toBeInstanceOf(RekeyUnknown);
    const first = new World(1);
    first.before.push({ step: "commit", run: () => { throw err(429, "rate_limited", 1800); } });
    expect((await failure(first)).message).toBe(KEY_REPLACEMENTS_LIMIT);
  });

  it("never comes: says it isn't known, never that nothing was changed", async () => {
    for (const run of [() => ({ state: "running" }), () => { throw new UnreachableError(); }, () => { throw err(500, "internal"); }, () => ({ hello: 1 })]) {
      const w = new World(1);
      w.before.push({ step: "commit", run });
      const e = await failure(w);
      expect(e).toBeInstanceOf(RekeyUnknown);
      expect(e.message).not.toContain("Nothing was changed");
      expect(w.time).toBeLessThanOrEqual(15 * 60_000 + 2000);
      expect(w.cancels).toHaveLength(1);
    }
  });

  it("refused outright: the server's reason, nothing unknown about it", async () => {
    for (const [status, code] of [[409, "members_changed"], [403, "forbidden"], [400, "bad_signature"]] as const) {
      const w = new World(1);
      w.before.push({ step: "commit", run: () => { throw err(status, code); } });
      expect(await failure(w)).toMatchObject({ code });
    }
    const full = new World(1);
    full.before.push({ step: "commit", run: () => { throw err(507, "insufficient_storage"); } });
    expect((await failure(full)).message).toBe(REKEY_NO_SPACE);
  });

  it("signed out after a lost answer: not known", async () => {
    const w = new World(1);
    w.before.push({ step: "commit", run: (n) => { throw n === 1 ? new UnreachableError() : err(401, "unauthorized"); } });
    expect(await failure(w)).toBeInstanceOf(RekeyUnknown);
  });
});

describe("a stage the server dropped", () => {
  it("starts once from the beginning, with a new key", async () => {
    const w = new World(300);
    w.before.push({ step: "put", run: (n) => { if (n === 2) w.stages.clear(); } });
    await replaceInParts(w.steps);
    expect([w.epoch, w.key, w.finished]).toEqual([5, 2, 1]);
    const last = [...w.stages.values()][0];
    expect([...last.items.values()].every((i) => i.key === "k2")).toBe(true);
  });

  it("then stops", async () => {
    const w = new World(3);
    w.before.push({ step: "commit", run: () => { throw err(409, "rekey_gone"); } });
    const e = await failure(w);
    expect([e.message, w.key, w.cancels.length]).toEqual([REKEY_GONE, 2, 2]);
  });
});

describe("stopping", () => {
  it("Stop between parts: nothing was changed, nothing more is sent", async () => {
    const w = new World(600);
    w.before.push({ step: "put", run: (n) => { if (n === 2) w.stop = true; } });
    expect((await failure(w)).message).toBe(REKEY_CANCELLED);
    expect([w.parts.length, w.commits.length, w.cancels.length, w.epoch]).toEqual([2, 0, 1, 4]);
  });

  it("Stop ends a wait for the server too", async () => {
    const w = new World(1);
    w.before.push({ step: "put", run: () => { throw new UnreachableError(); } });
    const sleep = w.steps.sleep;
    w.steps.sleep = async (ms) => {
      await sleep(ms);
      if (w.time >= 20_000) w.stop = true;
    };
    expect((await failure(w)).message).toBe(REKEY_CANCELLED);
    expect(w.time).toBe(20_000);
  });

  it("a lock during the upload commits nothing; one during the commit leaves the end unknown", async () => {
    const w = new World(600);
    w.before.push({ step: "put", run: (n) => { if (n === 1) w.locked = true; } });
    expect((await failure(w)).message).toBe("locked");
    expect([w.parts.length, w.commits.length, w.cancels.length]).toEqual([1, 0, 1]);
    const later = new World(1);
    later.before.push({ step: "commit", run: () => { later.locked = true; return { state: "running" }; } });
    expect(await failure(later)).toBeInstanceOf(RekeyUnknown);
    // Too late for Stop as well: the commit is finished instead.
    const stop = new World(1);
    stop.before.push({ step: "commit", run: (n) => { stop.stop = true; return n === 1 ? { state: "running" } : undefined; } });
    await replaceInParts(stop.steps);
    expect(stop.epoch).toBe(5);
  });
});
