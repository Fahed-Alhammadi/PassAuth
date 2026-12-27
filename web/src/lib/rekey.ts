/**
 * Replacing a vault's key in parts (servers with `staged_rekey`), for vaults too large for one request: the items are
 * encrypted again with the new key and uploaded a few at a time to a place the server serves to nobody, then one small
 * commit puts everything in place or nothing. Members keep working in the vault meanwhile, so before each commit the
 * vault is synced and only what differs is uploaded again, under the same new key.
 *
 * Written against small steps, so the order of requests, the retries and every way it can end are tested with fakes
 * (`rekey.test.ts`); `vault.ts` wires them to the core, the session and the network.
 *
 * Rules: the new key lives only in memory and belongs to one vault and one starting key epoch; a commit body is sent
 * again exactly as it was, never changed except as a new round; a key that was sealed to someone in a refused commit is
 * not used once they are out of the vault (the server has seen that commit); and "nothing was changed" is said only when the server
 * refused the commit or none was sent.
 */
import { ApiError, UnreachableError, hasErrorCode, isOutOfStorage } from "./api";
import type { LeaveQuestion } from "./leave-guard";
import { KEY_REPLACEMENTS_LIMIT } from "./signing";

/** Vaults up to this stored size (item keys and data) are sent in one request, as ever. */
export const STAGE_ABOVE = 8 * 1024 * 1024;
/** What one request may hold: servers take 64 MiB, and may close the connection on more before they can say so. */
export const ONE_REQUEST_MAX = 60 * 1024 * 1024;
/** Ciphertext and items in one part: below the 1 MB that proxies often allow, and quick enough on slow lines. */
export const PART_BYTES = 768 * 1024;
export const PART_ITEMS = 250;
/** Commits tried when the vault keeps changing. */
export const ROUNDS = 10;
/** How long a part is sent again while the server doesn't take it, and how long an unanswered commit is asked about. */
const UPLOAD_PATIENCE = 10 * 60_000;
const COMMIT_PATIENCE = 15 * 60_000;
const COMMIT_EVERY = 2000;
/** Answers in a row with an internal error before the commit's end counts as unknown. */
const COMMIT_ERRORS = 5;

/** Asked before Lock, Sign out, Change server and quitting, which end the replacement. */
export const STOP_REKEY: LeaveQuestion = {
  title: "Stop replacing the key?",
  body: "A vault is still getting its new key. If you stop now, you may have to start again.",
  action: "Stop replacing the key",
  cancel: "Keep going",
};
export const REKEY_CANCELLED = "Stopped. Nothing was changed.";
export const REKEY_LOCKED = "The vault was locked, so the key wasn't replaced. Nothing was changed. Unlock it and start again.";
export const REKEY_UNKNOWN = "PassAuth couldn't confirm whether the key was replaced. Check this vault again in a moment.";
export const REKEY_NO_SPACE = "Your server doesn't have enough free disk space to encrypt this vault again. Nothing was changed. Ask your server's admin.";
export const REKEY_BUSY = "This vault keeps changing, so its key couldn't be replaced. Nothing was changed. Try again when fewer people are using it.";
export const REKEY_NO_ANSWER = "Your server stopped answering, so the key wasn't replaced. Nothing was changed. Check your connection, then try again.";
export const REKEY_GONE = "Your server dropped this key replacement, maybe because another one was started. Nothing was changed. Try again.";
export const REKEY_PART_TOO_LARGE =
  "An item in this vault is larger than your server, or a proxy in front of it, takes. The key wasn't replaced and nothing was changed. Ask your server's admin.";
export const REKEY_RUNNING = "PassAuth is replacing a vault's key already. Wait until that is done, then try again.";

/** The replacement stopped for a reason of its own. `removeNow`: for a removal, taking the access away without a new key is offered. */
export class RekeyStopped extends Error {
  readonly removeNow: boolean;
  constructor(message: string, removeNow = false) {
    super(message);
    this.removeNow = removeNow;
  }
}

/** The commit was sent and its end isn't known: never "nothing was changed". */
export class RekeyUnknown extends Error {
  constructor() {
    super(REKEY_UNKNOWN);
  }
}

/** Thrown by `Steps.base` when the vault moved while it was being read: that round is lost, another follows. */
export class BaseMoved extends Error {}

/** One item as the vault shows it now. */
export interface RekeyItem {
  id: string;
  /** The stored revision it is re-encrypted from. */
  revision: number;
  /** Names what is encrypted: the stored `data` and the edit counter (this app may keep a newer copy than the server's). */
  source: string;
  deletedAt: number | null;
  encrypt(): { key: string; data: string };
}

/** What a manifest needs of an item that was uploaded before. */
export interface StagedRow {
  id: string;
  deleted_at: number | null;
  data_sha256: string;
}

/** The vault as one sync verified it. */
export interface Base {
  /** Epoch of the key being replaced. */
  epoch: number;
  items: readonly RekeyItem[];
  /** Whom `head` seals the new key to. */
  recipients: readonly string[];
  /** The commit's body for exactly these items, except `check` (keys, name, roster and manifest under the new key). */
  head(rows: readonly StagedRow[]): Record<string, unknown>;
  /** After the commit: remember what was signed and the new key. */
  done(): void;
}

export type RekeyPhase = "items" | "finishing";

export interface Steps {
  /** Sync and check the vault; throws `BaseMoved` when it moved meanwhile, or a member review the user has to confirm. */
  base(): Promise<Base>;
  /** A new vault key for this attempt (the one before is freed); `Base.encrypt` and `head` use it from then on. */
  newKey(): void;
  begin(epoch: number): Promise<string>;
  /** Upload a part; returns the ids the server no longer has at that revision. */
  put(stage: string, items: readonly PartItem[]): Promise<string[]>;
  commit(stage: string, body: Record<string, unknown>): Promise<unknown>;
  cancel(stage: string): Promise<void>;
  /** base64url SHA-256 of a text. */
  sha256(text: string): string;
  /** Throws once the vault was locked. Called after every wait. */
  alive(): void;
  /** Whether the user asked to stop. */
  cancelled(): boolean;
  progress(done: number, total: number, phase: RekeyPhase): void;
  sleep(ms: number): Promise<void>;
  now(): number;
}

export interface PartItem {
  id: string;
  key: string;
  data: string;
  revision: number;
}

interface Staged {
  revision: number;
  source: string;
  digest: string;
  dataSha: string;
}

/** What the server knows a staged item by: a hash over its key, a zero byte and its data. */
export const itemDigest = (sha256: Steps["sha256"], key: string, data: string): string => sha256(`${key}\0${data}`);

const byBytes = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The hash over a whole stage: every item's id, revision and digest, by id in byte order (ids are ASCII, so comparing
 * code units is the same). The server computes it from what it holds and refuses the commit when they differ.
 */
export function stageCheck(sha256: Steps["sha256"], rows: readonly { id: string; revision: number; digest: string }[]): string {
  const sorted = [...rows].sort((a, b) => byBytes(a.id, b.id));
  return sha256(sorted.map((r) => `${r.id}\0${r.revision}\0${r.digest}\n`).join(""));
}

/** No answer, a failure of the server or "later": the same request may be sent again. Never a full disk. */
const passing = (e: unknown): boolean =>
  e instanceof UnreachableError || (e instanceof ApiError && !isOutOfStorage(e) && (e.status === 429 || e.status === 408 || e.status >= 500 || e.status < 400));

/** The commit was refused because the vault moved: sync, upload what differs, and commit again. */
const moved = (e: unknown): boolean =>
  ["revision_conflict", "manifest_conflict", "manifest_required", "member_roster_changed"].some((code) => hasErrorCode(e, code));

/** The stage is gone from the server: once more from the start, with a new key. */
class StageGone extends Error {}

/**
 * Someone a refused commit had sealed the key to is out of the vault now: once more from the start, with a new key.
 * Emergency access relies on this: a member list that names only the owner at a new key epoch is its proof that nobody
 * else ever got that key (`soleOwnerKey` in the core).
 */
class KeySpent extends StageGone {}

/** What a refused request says here; the rest stays as it came. */
function inWords(e: unknown): unknown {
  if (isOutOfStorage(e)) return new RekeyStopped(REKEY_NO_SPACE, true);
  if (e instanceof ApiError && e.status === 413) return new RekeyStopped(REKEY_PART_TOO_LARGE, true);
  if (e instanceof ApiError && e.status === 429) return new RekeyStopped(KEY_REPLACEMENTS_LIMIT);
  if (hasErrorCode(e, "rekey_gone")) return new StageGone();
  return e;
}

/**
 * Replace the key. Returns once the server said it is done; everything else throws: `RekeyStopped` and `RekeyUnknown`
 * with their own words, a member review and the server's other refusals as they came. `first`: the base just read.
 */
export async function replaceInParts(steps: Steps, first?: Base): Promise<void> {
  /** A commit may have been carried out although no answer said so. */
  const sent = { maybe: false };
  try {
    try {
      await oneStage(steps, sent, first);
    } catch (e) {
      if (!(e instanceof StageGone) || sent.maybe) throw e;
      await oneStage(steps, sent);
    }
  } catch (e) {
    if (sent.maybe) throw new RekeyUnknown();
    if (e instanceof KeySpent) throw new RekeyStopped(REKEY_BUSY, true);
    throw e instanceof StageGone ? new RekeyStopped(REKEY_GONE, true) : e;
  }
}

async function oneStage(steps: Steps, sent: { maybe: boolean }, first?: Base): Promise<void> {
  const go = () => {
    steps.alive();
    if (steps.cancelled()) throw new RekeyStopped(REKEY_CANCELLED);
  };
  /** The vault as it is now; null when it moved while it was read. A lost connection is waited for, as for a part. */
  const read = async (): Promise<Base | null> => {
    try {
      return await patiently(steps, go, () => steps.base());
    } catch (e) {
      if (e instanceof BaseMoved) return null;
      throw e;
    }
  };
  let base = first ?? null;
  for (let i = 0; !base && i < ROUNDS; i++) base = await read();
  if (!base) throw new RekeyStopped(REKEY_BUSY, true);
  const epoch = base.epoch;
  steps.newKey();
  const stage = await patiently(steps, go, () => steps.begin(epoch));
  let finished = false;
  try {
    const staged = new Map<string, Staged>();
    /** Everyone a commit sent so far sealed this key to. */
    const sealedTo = new Set<string>();
    await upload(steps, go, stage, base.items, staged);
    for (let round = 1; round <= ROUNDS; round++) {
      base = await read();
      if (!base) continue;
      // One new key belongs to one starting epoch.
      if (base.epoch !== epoch) throw new ApiError(409, "vault_key_changed", "the vault's key was replaced");
      // A refused commit was seen by the server all the same: whoever left since must not hold the key that comes.
      const now = new Set(base.recipients);
      if ([...sealedTo].some((r) => !now.has(r))) throw new KeySpent();
      if (!(await upload(steps, go, stage, base.items, staged))) continue;
      const rows = base.items.map((i) => ({ ...(staged.get(i.id) as Staged), id: i.id, deleted_at: i.deletedAt }));
      const body = {
        ...base.head(rows.map((r) => ({ id: r.id, deleted_at: r.deleted_at, data_sha256: r.dataSha }))),
        key_epoch: epoch,
        check: stageCheck(steps.sha256, rows),
      };
      go();
      steps.progress(rows.length, rows.length, "finishing");
      now.forEach((r) => sealedTo.add(r));
      try {
        await commit(steps, stage, body, epoch, sent);
      } catch (e) {
        if (sent.maybe || !moved(e)) throw e;
        // Stop is there again until the next commit.
        steps.progress(rows.length, rows.length, "items");
        continue;
      }
      finished = true;
      base.done();
      return;
    }
    throw new RekeyStopped(REKEY_BUSY, true);
  } finally {
    // Also after an unknown end: this only ever takes away a stage that wasn't committed.
    if (!finished) void steps.cancel(stage).catch(() => {});
  }
}

/**
 * Encrypt and upload those of `items` the stage doesn't hold as they are now. False when some of them had changed on
 * the server already.
 */
async function upload(steps: Steps, go: () => void, stage: string, items: readonly RekeyItem[], staged: Map<string, Staged>): Promise<boolean> {
  const todo = items.filter((i) => {
    const have = staged.get(i.id);
    return have?.revision !== i.revision || have.source !== i.source;
  });
  let done = items.length - todo.length;
  steps.progress(done, items.length, "items");
  for (const part of parts(todo)) {
    go();
    const stale = new Set(await patiently(steps, go, () => steps.put(stage, part.map((p) => p.sent))));
    for (const { item, sent } of part) {
      if (stale.has(item.id)) continue;
      staged.set(item.id, {
        revision: item.revision,
        source: item.source,
        digest: itemDigest(steps.sha256, sent.key, sent.data),
        dataSha: steps.sha256(sent.data),
      });
      done++;
    }
    steps.progress(done, items.length, "items");
  }
  return done === items.length;
}

/** `items` encrypted part by part, only when the part before was sent: at most `PART_BYTES` and `PART_ITEMS`, a larger item alone. */
function* parts(items: readonly RekeyItem[]): Generator<{ item: RekeyItem; sent: PartItem }[]> {
  let part: { item: RekeyItem; sent: PartItem }[] = [];
  let bytes = 0;
  for (const item of items) {
    const { key, data } = item.encrypt();
    const size = key.length + data.length;
    if (part.length && (bytes + size > PART_BYTES || part.length >= PART_ITEMS)) {
      yield part;
      part = [];
      bytes = 0;
    }
    part.push({ item, sent: { id: item.id, key, data, revision: item.revision } });
    bytes += size;
  }
  if (part.length) yield part;
}

/** Wait `ms` in short steps, so a lock or Cancel ends it at once. */
async function pause(steps: Steps, go: () => void, ms: number) {
  for (let left = ms; left > 0; left -= 1000) {
    await steps.sleep(Math.min(left, 1000));
    go();
  }
}

/** Send a request, and the same again with growing waits while the server doesn't answer or can't take it now. */
async function patiently<T>(steps: Steps, go: () => void, send: () => Promise<T>): Promise<T> {
  const until = steps.now() + UPLOAD_PATIENCE;
  for (let wait = 1000; ; wait = Math.min(wait * 2, 30_000)) {
    try {
      const answer = await send();
      go();
      return answer;
    } catch (e) {
      go();
      if (!passing(e)) throw inWords(e);
      const asked = e instanceof ApiError && e.retryAfter ? e.retryAfter * 1000 : 0;
      // An hourly limit isn't waited for.
      if (asked > 120_000) throw inWords(e);
      if (steps.now() + Math.max(wait, asked) > until) throw new RekeyStopped(REKEY_NO_ANSWER, true);
      await pause(steps, go, Math.max(wait, asked));
    }
  }
}

/** A proxy's own page for "the server doesn't answer". */
const fromProxy = (e: ApiError): boolean => e.code === "bad_response" && e.status >= 502 && e.status <= 504;

/**
 * Send the commit until the server says how it ended, always the same body: it runs on by itself and isn't done twice.
 * `sent.maybe` is true whenever this ends without knowing.
 */
async function commit(steps: Steps, stage: string, body: Record<string, unknown>, epoch: number, sent: { maybe: boolean }): Promise<void> {
  const until = steps.now() + COMMIT_PATIENCE;
  let errors = 0;
  /** An earlier try of this body may have been carried out. */
  let unclear = false;
  for (;;) {
    sent.maybe = true;
    let answer: unknown;
    try {
      answer = await steps.commit(stage, body);
    } catch (e) {
      if (isOutOfStorage(e) || (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408)) {
        // Refused, and a finished commit would have answered with success: nothing was changed. Only an answer that
        // doesn't look at the commit (no session, no such stage, a proxy's limit) says nothing about an earlier try.
        const blind = e instanceof ApiError && ([401, 403, 404, 413, 429].includes(e.status) || e.code === "rekey_gone");
        sent.maybe = unclear && blind;
        throw inWords(e);
      }
      // No answer, or none that says how it ended (an internal error, a page in place of the answer).
      unclear = true;
      const waiting = e instanceof UnreachableError || (e instanceof ApiError && (e.status === 408 || fromProxy(e)));
      errors = waiting ? 0 : errors + 1;
      if (errors >= COMMIT_ERRORS) throw e;
      answer = undefined;
    }
    steps.alive();
    if (answer !== undefined) {
      const a = (answer ?? {}) as { key_epoch?: unknown; state?: unknown };
      if (a.key_epoch === epoch + 1) {
        sent.maybe = false;
        return;
      }
      // Anything but "still running" is no answer PassAuth knows.
      if (a.state !== "running") throw new RekeyUnknown();
      unclear = true;
    }
    if (steps.now() >= until) throw new RekeyUnknown();
    await pause(steps, steps.alive, COMMIT_EVERY);
  }
}
