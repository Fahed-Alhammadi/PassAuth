/** Moving what a device keeps under the account's address (`adopt-email.ts`): the browser's storage and the desktop keychain. */
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const storage = new Map<string, string>();
/** Keys this browser's storage refuses. */
let full: string[] = [];
vi.stubGlobal("localStorage", {
  getItem: (k: string) => storage.get(k) ?? null,
  setItem: (k: string, v: string) => {
    if (full.includes(k)) throw new Error("quota");
    storage.set(k, v);
  },
  removeItem: (k: string) => void storage.delete(k),
});

import { EMAIL_KEY, adoptEmail, dropMoved, forgetNames, rememberKey, secretKeyKey } from "./adopt-email";
import { KeychainStore } from "./desktop-keychain";
import { pendingKeyKey } from "./pending-key";
import { forgetSecrets, loadSecrets, registerDesktop, secretStore, type DesktopHooks } from "./platform";

const OLD = "ada@old.example";
const NEW = "ada@new.example";
const seed = { [EMAIL_KEY]: OLD, [secretKeyKey(OLD)]: "PA1-KEY", [rememberKey(OLD)]: "remember", [pendingKeyKey(OLD)]: '[{"key":"PA1-NEXT","wrapped":"w","at":1}]' };
const moved = { [EMAIL_KEY]: NEW, [secretKeyKey(NEW)]: "PA1-KEY", [rememberKey(NEW)]: "remember", [pendingKeyKey(NEW)]: seed[pendingKeyKey(OLD)] };
const yes = () => true;

beforeEach(() => {
  storage.clear();
  full = [];
});
afterEach(() => registerDesktop(null as never));
afterAll(() => vi.unstubAllGlobals());

describe("in the browser", () => {
  const put = (o: Record<string, string>) => Object.entries(o).forEach(([k, v]) => storage.set(k, v));

  it("moves the Secret Key, the remember token and a pending key, and nothing else the second time", async () => {
    put({ ...seed, "pa.sk.someone@else.example": "PA1-OTHER" });
    const switched = vi.fn();
    expect(await adoptEmail(OLD, NEW, yes, switched)).toBe(true);
    const after = { ...moved, "pa.sk.someone@else.example": "PA1-OTHER" };
    expect(Object.fromEntries(storage)).toEqual(after);
    expect(switched).toHaveBeenCalledTimes(1);
    await adoptEmail(OLD, NEW, yes, switched);
    expect(Object.fromEntries(storage)).toEqual(after);
  });

  it("replaces a stale entry under the new address, and leaves it alone without an old one", async () => {
    put({ ...seed, [secretKeyKey(NEW)]: "PA1-STALE" });
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(storage.get(secretKeyKey(NEW))).toBe("PA1-KEY");
    storage.clear();
    put({ [EMAIL_KEY]: OLD, [secretKeyKey(NEW)]: "PA1-THERE" });
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(Object.fromEntries(storage)).toEqual({ [EMAIL_KEY]: NEW, [secretKeyKey(NEW)]: "PA1-THERE" });
  });

  it("deletes nothing when a copy, or the new address, couldn't be stored", async () => {
    put(seed);
    full = [secretKeyKey(NEW)];
    const switched = vi.fn();
    expect(await adoptEmail(OLD, NEW, yes, switched)).toBe(false);
    expect(switched).not.toHaveBeenCalled();
    expect(Object.fromEntries(storage)).toMatchObject(seed);
    full = [EMAIL_KEY];
    await adoptEmail(OLD, NEW, yes, switched);
    expect(Object.fromEntries(storage)).toMatchObject(seed);
  });

  it("stops when the account changed meanwhile", async () => {
    put(seed);
    expect(await adoptEmail(OLD, NEW, () => false, () => {})).toBe(false);
    expect(Object.fromEntries(storage)).toMatchObject(seed);
  });

  it("copies again what changed while it was copying", async () => {
    put(seed);
    let first = true;
    await adoptEmail(
      OLD,
      NEW,
      () => {
        if (first) storage.set(secretKeyKey(OLD), "PA1-NEWER");
        first = false;
        return true;
      },
      () => {},
    );
    expect(storage.get(secretKeyKey(NEW))).toBe("PA1-NEWER");
  });
});

describe("in the desktop app's keychain", () => {
  let keychain: Map<string, string>;
  let log: string[];
  /** The app is gone from here on: writes don't happen any more. */
  let dead: (op: string) => boolean;
  beforeEach(async () => {
    keychain = new Map(Object.entries(seed));
    log = [];
    dead = () => false;
    forgetSecrets();
    const write = (op: string, fn: () => void) =>
      new Promise<void>((done, fail) =>
        setTimeout(() => {
          if (dead(op)) return fail(new Error("gone"));
          log.push(op);
          fn();
          done();
        }),
      );
    const secrets = {
      get: async (k: string) => keychain.get(k) ?? null,
      set: (k: string, v: string) => write(`set ${k}`, () => keychain.set(k, v)),
      delete: (k: string) => write(`delete ${k}`, () => keychain.delete(k)),
    };
    registerDesktop({ secrets } as unknown as DesktopHooks);
    await loadSecrets(Object.keys(seed));
  });

  it("writes the copies, then the address, and only then deletes", async () => {
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(Object.fromEntries(keychain)).toEqual(moved);
    const at = log.indexOf(`set ${EMAIL_KEY}`);
    expect(log.slice(0, at).every((l) => l.startsWith("set ") && l.endsWith(NEW))).toBe(true);
    expect(log.slice(0, at)).toHaveLength(3);
    expect(log.slice(at + 1).every((l) => l.startsWith("delete ") && l.endsWith(OLD))).toBe(true);
    expect(secretStore.get(secretKeyKey(NEW))).toBe("PA1-KEY");
  });

  it("quit between the write and the delete: the next start finds the key, and both sets are kept", async () => {
    dead = (op) => op.startsWith("delete");
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(Object.fromEntries(keychain)).toEqual({ ...seed, ...moved });
    // The next start reads the entries of the stored address.
    forgetSecrets();
    await loadSecrets([EMAIL_KEY]);
    const email = secretStore.get(EMAIL_KEY)!;
    await loadSecrets([secretKeyKey(email)]);
    expect(secretStore.get(secretKeyKey(email))).toBe("PA1-KEY");
  });

  it("the address isn't stored: nothing is deleted, and the next start is as before", async () => {
    dead = (op) => op === `set ${EMAIL_KEY}`;
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(Object.fromEntries(keychain)).toMatchObject(seed);
  });

  it("an entry under the new address that only the keychain has stays usable", async () => {
    keychain = new Map([
      [EMAIL_KEY, OLD],
      [secretKeyKey(NEW), "PA1-THERE"],
    ]);
    forgetSecrets();
    await loadSecrets([EMAIL_KEY, secretKeyKey(OLD)]);
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(secretStore.get(secretKeyKey(NEW))).toBe("PA1-THERE");
  });

  it("a keychain that refuses for a while: the old entries stay in it until it holds the copies", async () => {
    let locked = false;
    let owed: string[] = [];
    const guard = async <T>(fn: () => T): Promise<T> => {
      if (locked) throw "no-access";
      return fn();
    };
    const store = new KeychainStore(
      {
        get: (k) => guard(() => keychain.get(k) ?? null),
        set: (k, v) => guard(() => void keychain.set(k, v)),
        delete: (k) => guard(() => void keychain.delete(k)),
      },
      { owed: { load: () => owed, save: (names) => (owed = names) }, wait: async () => {} },
    );
    const secrets = { get: (k: string) => store.get(k), set: (k: string, v: string) => store.set(k, v), delete: (k: string) => store.delete(k), persistent: () => store.available };
    registerDesktop({ secrets } as unknown as DesktopHooks);
    forgetSecrets();
    await loadSecrets(Object.keys(seed));

    locked = true;
    expect(await adoptEmail(OLD, NEW, yes, () => {})).toBe(true);
    // The new address is used in this run, and quitting now loses nothing: no delete waits for the next start.
    expect(secretStore.get(secretKeyKey(NEW))).toBe("PA1-KEY");
    expect([Object.fromEntries(keychain), owed]).toEqual([seed, []]);

    // It answers again, but this run hasn't gone back to it yet.
    locked = false;
    await dropMoved(NEW);
    expect(Object.fromEntries(keychain)).toEqual(seed);
    expect(await store.recover()).toBe(true);
    await dropMoved(NEW);
    expect(Object.fromEntries(keychain)).toEqual(moved);
  });

  it("Change server and a deleted account also forget old entries that still waited for the keychain", async () => {
    // A keychain that takes deletes, while new values stay in memory.
    const memory = new Map<string, string>();
    const secrets = {
      get: async (k: string) => memory.get(k) ?? keychain.get(k) ?? null,
      set: async (k: string, v: string) => void memory.set(k, v),
      delete: async (k: string) => void keychain.delete(k),
      persistent: () => false,
    };
    registerDesktop({ secrets } as unknown as DesktopHooks);
    forgetSecrets();
    await loadSecrets(Object.keys(seed));
    await adoptEmail(OLD, NEW, yes, () => {});
    expect(Object.fromEntries(keychain)).toEqual(seed);

    // Change server: a new Secret Key that isn't confirmed as saved stays.
    for (const k of forgetNames(NEW, true)) await secretStore.set(k, null);
    expect(Object.fromEntries(keychain)).toEqual({ [pendingKeyKey(OLD)]: seed[pendingKeyKey(OLD)] });
    for (const k of forgetNames(NEW, false)) await secretStore.set(k, null);
    expect(keychain.size).toBe(0);
    expect(forgetNames("", true)).toEqual([EMAIL_KEY]);
  });
});
