import { beforeEach, describe, expect, it, vi } from "vitest";
import { KeychainStore } from "./desktop-keychain";

const KEYS = "vault.example.com|pa.keys";
const SESSION = "vault.example.com|pa.session";
const SECRET_KEY = "vault.example.com|pa.sk.ada@example.com";

/** The OS keychain: `error` makes every call fail, `failing` only the next so many. */
const os = {
  entries: new Map<string, string>(),
  error: null as string | null,
  failing: 0,
  calls: [] as string[],
  run<T>(call: string, fn: () => T): Promise<T> {
    os.calls.push(call);
    if (os.failing > 0) {
      os.failing--;
      return Promise.reject("no-access");
    }
    return os.error ? Promise.reject(os.error) : Promise.resolve(fn());
  },
  get: (n: string) => os.run(`get ${n}`, () => os.entries.get(n) ?? null),
  set: (n: string, v: string) => os.run(`set ${n}`, () => void os.entries.set(n, v)),
  delete: (n: string) => os.run(`delete ${n}`, () => void os.entries.delete(n)),
};
let owed: string[];
const start = (onMemory = () => {}) =>
  new KeychainStore(os, { owed: { load: () => owed, save: (names) => (owed = names) }, onMemory, wait: async () => {} });

beforeEach(() => {
  os.entries.clear();
  os.error = null;
  os.failing = 0;
  os.calls = [];
  owed = [];
});

describe("the desktop app's keychain", () => {
  it("stays with the keychain after one refused call", async () => {
    const onMemory = vi.fn();
    const store = start(onMemory);
    os.failing = 1;
    await store.set(SESSION, "s1");
    expect(os.entries.get(SESSION)).toBe("s1");
    expect(store.available).toBe(true);
    expect(onMemory).not.toHaveBeenCalled();
  });

  it("tells a computer without a keychain from one that is locked or refuses access", async () => {
    const store = start();
    expect(store.noKeychain).toBe(false);
    os.error = "no-access";
    await store.set(SESSION, "s1");
    expect([store.available, store.noKeychain]).toEqual([false, false]);
    os.error = null;
    expect(await store.recover()).toBe(true);
    os.error = "unavailable";
    await store.set(SESSION, "s2");
    expect([store.available, store.noKeychain]).toEqual([false, true]);
  });

  it("a lock in memory mode still removes the keys from the keychain", async () => {
    const store = start();
    await store.set(KEYS, "keys");
    os.failing = 2;
    await store.set(SESSION, "s2");
    expect(store.available).toBe(false);
    await store.delete(KEYS);
    expect(os.entries.has(KEYS)).toBe(false);
  });

  it("a delete that failed is done later, and until then the entry reads as empty, also after a restart", async () => {
    const store = start();
    await store.set(KEYS, "keys");
    os.error = "no-access";
    await store.delete(KEYS);
    expect(os.entries.get(KEYS)).toBe("keys");
    expect(owed).toEqual([KEYS]);

    const next = start();
    expect(await next.get(KEYS)).toBeNull();
    os.error = null;
    const later = start();
    expect(await later.get(KEYS)).toBeNull();
    expect(os.entries.has(KEYS)).toBe(false);
    expect(owed).toEqual([]);
  });

  it("a refused delete is remembered before it is tried again: the app may be closed in between", async () => {
    os.entries.set(KEYS, "keys");
    os.failing = 1;
    let duringWait: string[] = [];
    const store = new KeychainStore(os, {
      owed: { load: () => owed, save: (names) => (owed = names) },
      wait: async () => void (duringWait = [...owed]),
    });
    await store.delete(KEYS);
    expect(duringWait).toEqual([KEYS]);
    expect(os.entries.has(KEYS)).toBe(false);
    expect(owed).toEqual([]);
  });

  it("keys written while going back are not removed by a delete that failed just before", async () => {
    const store = start();
    os.failing = 2;
    await store.set(SECRET_KEY, "A3");
    expect(store.available).toBe(false);
    // While the first entry is written: a delete that fails, then new keys.
    const set = os.set;
    os.set = async (n, v) => {
      os.set = set;
      os.failing = 1;
      await store.delete(KEYS);
      void store.set(KEYS, "new keys");
      return set(n, v);
    };
    try {
      expect(await store.recover()).toBe(true);
    } finally {
      os.set = set;
    }
    expect(owed).toEqual([]);
    expect(await store.get(KEYS)).toBe("new keys");
  });

  it("goes back to the keychain with everything of this run, the tokens last", async () => {
    os.entries.set(SESSION, "old");
    const store = start();
    await store.get(SESSION);
    os.error = "no-access";
    await store.set(SESSION, "new");
    await store.set(SECRET_KEY, "A3");
    expect(await store.recover()).toBe(false);
    os.error = null;
    os.calls = [];
    expect(await store.recover()).toBe(true);
    expect(store.available).toBe(true);
    expect(Object.fromEntries(os.entries)).toEqual({ [SESSION]: "new", [SECRET_KEY]: "A3" });
    expect(os.calls).toEqual([`delete ${SESSION}`, `set ${SECRET_KEY}`, `set ${SESSION}`]);
  });

  it("stops halfway without old tokens beside newer secrets", async () => {
    os.entries.set(SESSION, "old");
    const store = start();
    await store.get(SESSION);
    os.error = "no-access";
    await store.set(SESSION, "new");
    await store.set(SECRET_KEY, "A3");
    os.error = null;
    const set = os.set;
    os.set = () => Promise.reject("no-access");
    try {
      expect(await store.recover()).toBe(false);
    } finally {
      os.set = set;
    }
    expect(store.available).toBe(false);
    expect(os.entries.has(SESSION)).toBe(false);
    expect(await store.get(SESSION)).toBe("new");
  });

  it("keys that couldn't be read are known to be uncertain, and go when the keychain is back", async () => {
    os.entries.set(KEYS, "keys");
    os.error = "no-access";
    const store = start();
    expect(await store.get(KEYS)).toBeNull();
    expect(store.unsure(KEYS)).toBe(true);
    os.error = null;
    expect(await store.recover()).toBe(true);
    expect(os.entries.has(KEYS)).toBe(false);
    expect(store.unsure(KEYS)).toBe(false);
  });

  it("without a keychain everything stays in memory for the run", async () => {
    const onMemory = vi.fn();
    os.error = "unavailable";
    const store = start(onMemory);
    await store.set(SESSION, "s1");
    expect(await store.get(SESSION)).toBe("s1");
    expect(onMemory).toHaveBeenCalledTimes(1);
    os.error = null;
    expect(await store.recover()).toBe(false);
    expect(store.available).toBe(false);
  });

  it("a delete right after a set is never overtaken by it", async () => {
    const store = start();
    let release = () => {};
    const set = os.set;
    os.set = (n, v) => new Promise<void>((done) => (release = done)).then(() => set(n, v));
    const writing = store.set(KEYS, "keys");
    const deleting = store.delete(KEYS);
    await new Promise((done) => setTimeout(done));
    os.set = set;
    release();
    await Promise.all([writing, deleting]);
    expect(os.entries.has(KEYS)).toBe(false);
  });
});
