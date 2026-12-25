/**
 * The desktop app's secrets in the OS keychain, and in memory while the keychain can't be used (desktop/src/secrets.ts
 * wires it to the shell; here so it is unit-tested).
 * - Calls for one entry run in order: the shell's commands run on a thread pool, so a delete issued right after a set
 *   must not overtake it (unlock, then Lock would otherwise leave live keys behind).
 * - "unavailable" (no keychain on this computer) keeps everything in memory for the run. "no-access" (locked, refused,
 *   restarting) is tried once more first, and `recover` moves back to the keychain later.
 * - A delete always goes to the OS keychain, also in memory mode. One that fails is remembered, also over a restart, and
 *   until it is done the entry reads as empty: a lock never leaves keys that open the vault by themselves later.
 */

/** Calls reject with "unavailable", "no-access" or another text. */
export interface OsKeychain {
  get(name: string): Promise<string | null>;
  set(name: string, value: string): Promise<void>;
  delete(name: string): Promise<void>;
}

/** Where the names of entries that still have to be deleted are kept (names only, never a value). */
export interface OwedDeletes {
  load(): string[];
  save(names: string[]): void;
}

export interface KeychainOptions {
  owed: OwedDeletes;
  /** The keychain can't be used: secrets are in memory from now on. */
  onMemory?(): void;
  wait?(ms: number): Promise<void>;
}

const RETRY_MS = 1000;
/** The sign-in tokens: an old one must not come back beside newer entries. */
const isSession = (name: string) => name.endsWith("|pa.session");
/** The account keys kept for "Never". */
const isKeys = (name: string) => name.endsWith("|pa.keys");
const refused = (e: unknown) => String(e) === "unavailable" || String(e) === "no-access";

export class KeychainStore {
  private inMemory = false;
  /** No keychain at all: nothing to go back to in this run. */
  private missing = false;
  /** The latest value of every entry read or written in this run. */
  private readonly known = new Map<string, string | null>();
  /** Entries whose read failed: what the keychain holds for them isn't known. */
  private readonly unread = new Set<string>();
  private readonly owed: Set<string>;
  private readonly chains = new Map<string, Promise<unknown>>();
  private recovering: Promise<boolean> | null = null;

  constructor(
    private readonly os: OsKeychain,
    private readonly options: KeychainOptions,
  ) {
    this.owed = new Set(options.owed.load());
  }

  /** False while secrets live in memory only (gone at quit). */
  get available(): boolean {
    return !this.inMemory;
  }

  /** While in memory: this computer has no keychain at all, not one that is locked or refused access (`recover` goes back to that one). */
  get noKeychain(): boolean {
    return this.inMemory && this.missing;
  }

  /** Whether the keychain may hold something for `name` that couldn't be read. */
  unsure(name: string): boolean {
    return this.unread.has(name);
  }

  get(name: string): Promise<string | null> {
    return this.serial(name, async () => {
      await this.payOne(name);
      if (this.inMemory || this.owed.has(name)) {
        if (!this.known.has(name)) this.unread.add(name);
        return this.known.get(name) ?? null;
      }
      const read = await this.attempt(() => this.os.get(name));
      if (!read.done) {
        this.unread.add(name);
        return this.known.get(name) ?? null;
      }
      this.known.set(name, read.value);
      this.unread.delete(name);
      return read.value;
    });
  }

  set(name: string, value: string): Promise<void> {
    this.known.set(name, value);
    return this.serial(name, async () => {
      if (this.inMemory) return;
      if ((await this.attempt(() => this.os.set(name, value))).done) this.settled(name);
    });
  }

  delete(name: string): Promise<void> {
    this.known.set(name, null);
    return this.serial(name, async () => {
      // Owed from the first refusal on, not only after the second try: the app may be closed in between.
      const remove = () =>
        this.os.delete(name).catch((e) => {
          this.owe(name);
          throw e;
        });
      if ((await this.attempt(remove)).done) this.settled(name);
    });
  }

  /**
   * Try the deletes that are still owed, and go back to the keychain if the run switched to memory: resolves true when
   * it did. Called when the vault opens or closes.
   */
  recover(): Promise<boolean> {
    this.recovering ??= this.goBack().finally(() => {
      this.recovering = null;
    });
    return this.recovering;
  }

  private async goBack(): Promise<boolean> {
    for (const name of [...this.owed]) await this.serial(name, () => this.payOne(name));
    if (!this.inMemory || this.missing || this.owed.size) return false;
    const written = new Map<string, string | null>();
    const write = (name: string, value: string | null) =>
      this.serial(name, async () => {
        await (value === null ? this.os.delete(name) : this.os.set(name, value));
        written.set(name, value);
        // A delete that failed meanwhile is done with too: left owed, it would remove what was just written.
        this.settled(name);
      });
    try {
      // The tokens go first and come back last: if this stops halfway, the next start signs in again instead of using
      // old tokens beside newer secrets. Keys nobody could read were meant to go with the last lock.
      for (const name of new Set([...this.known.keys(), ...this.unread]))
        if (isSession(name) || (isKeys(name) && !this.known.get(name))) await write(name, null);
      for (;;) {
        // Read again after every write: the app goes on changing them meanwhile.
        const open = [...this.known].filter(([name, value]) => !written.has(name) || written.get(name) !== value);
        const next = open.find(([name]) => !isSession(name)) ?? open[0];
        if (!next) break;
        await write(...next);
      }
      this.inMemory = false;
      return true;
    } catch {
      for (const [name, value] of written) if (value !== null && (isKeys(name) || isSession(name))) this.owe(name);
      return false;
    }
  }

  /** One call to the keychain, tried again once if it was refused; `done: false` = the run is in memory mode now. */
  private async attempt<T>(call: () => Promise<T>): Promise<{ done: true; value: T } | { done: false }> {
    try {
      return { done: true, value: await call() };
    } catch (e) {
      if (!refused(e)) throw e;
      if (this.inMemory) return { done: false };
      if (String(e) === "unavailable") return this.toMemory(true);
    }
    await (this.options.wait ?? ((ms) => new Promise((done) => setTimeout(done, ms))))(RETRY_MS);
    try {
      return { done: true, value: await call() };
    } catch (e) {
      if (!refused(e)) throw e;
      return this.toMemory(String(e) === "unavailable");
    }
  }

  private toMemory(missing: boolean): { done: false } {
    this.missing ||= missing;
    if (!this.inMemory) {
      this.inMemory = true;
      this.options.onMemory?.();
    }
    return { done: false };
  }

  /** Inside the entry's own chain. */
  private async payOne(name: string) {
    if (!this.owed.has(name)) return;
    try {
      await this.os.delete(name);
      this.settled(name);
    } catch {
      /* still owed */
    }
  }

  private owe(name: string) {
    this.owed.add(name);
    this.options.owed.save([...this.owed]);
  }

  private settled(name: string) {
    this.unread.delete(name);
    if (this.owed.delete(name)) this.options.owed.save([...this.owed]);
  }

  /** Run `fn` after every earlier call for the same entry has finished (whatever their outcome). */
  private serial<T>(name: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.chains.get(name) ?? Promise.resolve();
    const next = previous.catch(() => {}).then(fn);
    this.chains.set(name, next);
    const done = () => {
      if (this.chains.get(name) === next) this.chains.delete(name);
    };
    next.then(done, done);
    return next;
  }
}
