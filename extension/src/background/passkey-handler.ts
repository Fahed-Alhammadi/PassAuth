/**
 * Routes WebAuthn requests from pages to the authenticator, asking the user
 * to confirm in a small PassAuth window first (user presence). User
 * verification (the UV flag) is reported only when the master password was
 * entered for this request, or in this browser session within the last
 * VERIFIED_MS (unlock, sign-in, reauth), or the vault timeout is "never" (the
 * unlocked vault counts, also with keys restored from disk; `passkeyVerified`).
 * A site that requires it gets a master-password field in that window when
 * neither holds; "preferred" gets UV only when one holds; "discouraged" never.
 *
 * A page can ask to sign in without a user gesture (a two-step page asks as it
 * loads), but not over and over against the user: after the user cancels in a
 * tab (Cancel, closing the window, letting it time out) or the page aborts its
 * own request, sign-in requests from that tab without a fresh click or key
 * press are refused at once for a while (30 s, doubling with every further
 * cancel up to 10 minutes; `backedOff`). A request that comes with a gesture
 * always opens the window.
 *
 * While PassAuth is locked (an account is signed in), a request that comes with a user gesture opens the same window
 * with an unlock step first: the master password or the PIN, or "Use the browser instead". Until then the window knows
 * and says nothing about the vault, not whether it has a passkey for the site. After the unlock the request goes on in
 * that window, or to the browser when there is nothing for the site here. A PIN unlock is no user verification, so a
 * site that requires it still gets the master-password field. Without a gesture a locked vault stays out of it: the
 * browser answers. One request at a time per tab, from the moment it is taken up (`slots`).
 *
 * A sign-in the site keeps open behind its user name field (conditional mediation) never opens a window by itself. The
 * page's bridge keeps it (content/passkey-bridge.ts); while PassAuth is open the inline menu lists the passkeys for it
 * (`menuPasskeys`), and choosing one there is the user's yes (`signInFromMenu`). The window comes only when the site
 * requires user verification and it isn't recent. Whatever else happens, the site's request just stays open.
 */
import type { Item, Passkey } from "@web/lib/types";
import { isSafari } from "../shared/browser";
import { AppError, CANT_FILL, codeOf, EXPIRED, INSUFFICIENT_STORAGE, ITEM_GONE, lockedError, PASSWORD_REQUIRED, QUOTA_EXCEEDED } from "../shared/errors";
import { capPasskeyNames, PASSKEY_SEARCH_FROM } from "../shared/limits";
import { log, logged, loggedAs } from "../shared/log";
import { pageText } from "../shared/page-text";
import type { CreateRequest, GetRequest, PasskeyRuntimeReply, WaitingPasskeyRequest } from "../shared/passkey-types";
import type { PasskeyRequestInfo } from "../shared/types";
import { openUnderToolbar } from "../shared/windows";
import { iconsShown } from "./api";
import { isRecord } from "./checks";
import { initCore } from "./core";
import { lastUsedMap, markUsed, passkeyUseKey } from "./last-used";
import {
  createPasskey,
  effectiveRpId,
  errorReply,
  excludedPasskeyExists,
  getAssertion,
  madeFor,
  matchingPasskeys,
  PasskeyError,
  supportsCreateRequest,
  type UserVerification,
  userVerification,
} from "./passkeys";
import { NEW_LOGIN, type PasskeyTarget, passkeyDefaultTarget, passkeySaveTargets } from "./site";
import { accountKey, deviceUnlocks, local, passkeyTryKey, pinCopies, quickUnlockAllowed, scratch } from "./storage";
import { type FrameTarget, toBridge } from "./tabs";
import { notifyTab } from "./toast";
import { isKeyPageRequest } from "./two-step-key";
import {
  allEntries,
  canWrite,
  changeItem,
  createItem,
  type Entry,
  ensureUnlocked,
  getEntry,
  isPersonal,
  lockStatus,
  owner,
  passkeyVerified,
  stillOwner,
  sync,
  vaultName,
  verifyMasterPassword,
} from "./vault";

/** The confirmation window has closed by the time the passkey is saved: the storage limit is said inside the page (PassAuth's own words, no vault data). */
const QUOTA_NOTE = pageText`PassAuth couldn't save the passkey. You've reached this server's storage limit. Delete items or ask the server's admin.`;
/** The same when the server is running out of disk space (507 `insufficient_storage`). */
const STORAGE_NOTE = pageText`PassAuth couldn't save the passkey. Your server is running out of storage space. Ask the server's admin.`;

/**
 * `credentialId`: for sign-in the chosen passkey; for creation the login to save it in (an item id, or `NEW_LOGIN`).
 * `verified`: the user was verified (the UV flag): master password entered now or recently enough.
 */
type Decision = {
  accept: boolean;
  credentialId?: string;
  fallback?: boolean;
  verified: boolean;
  /**
   * Why a request wasn't accepted: the user cancelled (or closed the window), it timed out, the page aborted it, or
   * the page went away (navigated, reloaded, closed; another document's request replaced it). The first three hold
   * the tab back (`backedOff`).
   */
  why?: "user" | "timeout" | "page" | "gone";
};

type Reply = PasskeyRuntimeReply;

export interface PasskeyMessage {
  type: "passkey:create" | "passkey:get";
  /** As the page sent them (checked by passkeys.ts before anything is created or signed). */
  options: CreateRequest | GetRequest;
  origin: string;
  topLevel: boolean;
  tabId: number;
  frameId: number;
  /** The page bridge's request id, so an abort on the page can cancel the confirmation. */
  bridgeId: string;
  /** The requesting document (`sender.documentId`): a request from a page that has gone since doesn't block its tab. */
  documentId?: string;
  /** The page had transient user activation when it asked (a click or key press just before). */
  activated: boolean;
}

interface Pending {
  /** The unlock step: accepting it is only possible through `unlockedRequest`. */
  unlock?: true;
  kind: "create" | "get";
  origin: string;
  rpId: string;
  userName: string;
  /**
   * Sign-in: matching passkeys. Creation: logins to save in (`preferred` = the user's own login for this exact
   * site, preselected; `vault` = the shared vault a login lives in, shown on its row). Sign-in: the passkey last
   * used comes first, marked `lastUsed`.
   */
  candidates: { credentialId: string; userName: string; itemName: string; preferred?: boolean; vault?: string; lastUsed?: boolean }[];
  /** Creation: the choice preselected under "Save in" (a candidate's id, or `NEW_LOGIN`). */
  selected?: string;
  /** What the site asked for about user verification. */
  uv: UserVerification;
  /** The window asks for the master password: the site requires user verification and it wasn't entered recently. */
  needsPassword: boolean;
  /** Chosen in the inline menu: the browser's own list is still open for the site, so there is nothing to hand over. */
  fromMenu?: true;
  /** The page had a user gesture when it asked. */
  activated: boolean;
  tabId: number;
  frameId: number;
  bridgeId: string;
  documentId?: string;
  decide: (d: Decision) => void;
}

// Same bounds as the page shim (page/webauthn.ts), so the window never outlives the page's own timeout.
// At most 4 minutes: the request belongs to the account that was unlocked when it came in.
const DEFAULT_TIMEOUT_MS = 120_000;
const MIN_TIMEOUT_MS = 10_000;
export const MAX_TIMEOUT_MS = 240_000;

const pending = new Map<string, Pending>();

/** The request a tab is busy with, from the check until its answer (its window may not be open yet). */
interface Slot {
  documentId?: string | undefined;
  frameId: number;
  bridgeId: string;
  /** It ended before its window opened: another document's request took its place, the page aborted it, or the tab closed. */
  over?: true;
}
const slots = new Map<number, Slot>();
/** Requests that arrived but aren't taken up yet (the worker is starting, the vault opening): an abort must find them too. */
const arriving = new Set<{ tabId: number; slot: Slot }>();

/** One request's window, kept from the unlock step to the confirmation. */
interface RequestWindow {
  /** The request's id in the window's address. */
  id: string;
  winId?: number | undefined;
  /** The user closed it, or it couldn't be opened. */
  closed?: true;
  opened?: true;
  /**
   * PassAuth was unlocked in it: it stays open until the passkey is saved or used, because with the vault timeout
   * "Immediately" closing it locks the vault again.
   */
  keep?: true;
  /** While a step is waiting for the user: it ended by the window closing. */
  onClosed?: ((why: "user" | "gone") => void) | undefined;
}
/** Windows whose unlock step went through: told when the next step is there, or that none comes (`unlockedRequest`). */
const nextStep = new Map<string, () => void>();
const FALLBACK = { fallback: true } as const;
const notAllowed = (message = "The request was cancelled.") => ({ error: { name: "NotAllowedError", message } });

/** The first hold after a cancel, and the longest (each further cancel doubles it). */
export const BACKOFF_MS = 30_000;
export const MAX_BACKOFF_MS = 10 * 60_000;
/** Per tab: how many cancels in a row, and until when requests without a user gesture are refused. */
const holds = new Map<number, { strikes: number; until: number }>();

/** A request in `tabId` ended without the user's yes (see the file comment): the tab is held back, longer each time. */
function holdBack(tabId: number, now = Date.now()) {
  const h = holds.get(tabId);
  // Cancels long after the last hold ended start again from the first step.
  const strikes = h && now - h.until < MAX_BACKOFF_MS ? h.strikes + 1 : 1;
  holds.set(tabId, { strikes, until: now + Math.min(BACKOFF_MS * 2 ** (strikes - 1), MAX_BACKOFF_MS) });
}

/** Whether requests without a user gesture from `tabId` are refused right now. */
export function backedOff(tabId: number, now = Date.now()): boolean {
  const h = holds.get(tabId);
  return !!h && now < h.until;
}

/** How a request ended, for the tab's hold: a yes (or handing it to the browser) clears it; a cancel adds to it. */
function noteOutcome(tabId: number, d: Decision) {
  if (d.accept) holds.delete(tabId);
  else if (!d.fallback && (d.why === "user" || d.why === "timeout" || d.why === "page")) holdBack(tabId);
}

/** The confirmation window waits for the page's own timeout, within 10 s … 4 min. */
export function timeoutOf(options: unknown): number {
  const timeout = (options as { timeout?: unknown } | null | undefined)?.timeout;
  const t = typeof timeout === "number" && Number.isFinite(timeout) ? timeout : DEFAULT_TIMEOUT_MS;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, t));
}

/**
 * passkey:available: whether an account is signed in. The same answer locked or unlocked, so a website can't tell which;
 * that an account is there it could already see from the icon in its fields.
 */
export const passkeysOffered = async (): Promise<boolean> => !!(await local.get()).tokens;

/**
 * One request per tab: a page can't stack windows or steal focus repeatedly. A request left behind by a page that has
 * gone since (the tab reloaded or navigated) is closed instead of blocking the tab until it times out; one that is over
 * already doesn't block it either. False: the tab is busy with another request of the same page.
 */
function takeSlot(tabId: number, slot: Slot): boolean {
  const busy = slots.get(tabId);
  if (busy && !busy.over) {
    if (!busy.documentId || !slot.documentId || busy.documentId === slot.documentId) return false;
    busy.over = true;
    for (const p of [...pending.values()]) if (p.tabId === tabId) p.decide({ accept: false, verified: false, why: "gone" });
  }
  slots.set(tabId, slot);
  return true;
}
const slotOf = (r: Pick<PasskeyMessage, "frameId" | "bridgeId"> & { documentId?: string | undefined }): Slot => ({ documentId: r.documentId, frameId: r.frameId, bridgeId: r.bridgeId });

/** The request is through: its window closes, and the tab is free again (unless another request took over: it has the slot by now). */
function release(tabId: number, slot: Slot, win: RequestWindow) {
  if (slots.get(tabId) === slot) slots.delete(tabId);
  closeWindow(win);
}

const BUSY = "Another passkey request is already open in this tab.";

export async function handlePasskey(msg: PasskeyMessage): Promise<Reply> {
  // Known before anything is awaited: the page may abort it at once.
  const mine = { tabId: msg.tabId, slot: slotOf(msg) };
  arriving.add(mine);
  try {
    return await takeUp(msg, mine.slot);
  } finally {
    arriving.delete(mine);
  }
}

async function takeUp(msg: PasskeyMessage, slot: Slot): Promise<Reply> {
  // The user just cancelled in this tab (or the page aborted): no window again without a fresh click or key press.
  if (!msg.activated && backedOff(msg.tabId)) return notAllowed();
  // The server's key page in PassAuth's security-key window (two-step-key.ts; top-level frame, key page origin): the
  // account signing in there is never unlocked, so the browser's own security key / passkey UI answers.
  if (await isKeyPageRequest(msg)) return FALLBACK;
  // The RP ID rules and "Save in" targets are the core's.
  await initCore();
  // Before the user has seen anything, any problem (server down, odd request) hands the request to the browser's own
  // authenticators; so does a locked vault, unless the user just asked for this (see the file comment).
  if (!msg.topLevel) return FALLBACK;
  const open = await ensureUnlocked().catch(loggedAs(false, "Opening the vault for a passkey"));
  const locked = !open && msg.activated && (await lockStatus().catch(() => null)) === "locked";
  if (!open && !locked) return FALLBACK;
  // Aborted meanwhile: it never takes the tab, which the page's next request may need.
  if (slot.over) return notAllowed();
  // Checked and taken in one go: requests that arrive together can't all pass it.
  if (!takeSlot(msg.tabId, slot)) return notAllowed(BUSY);
  const win: RequestWindow = { id: crypto.randomUUID() };
  try {
    return await handle(msg, slot, win, locked);
  } catch (e) {
    if (!(e instanceof PasskeyError)) log.debug("A passkey request failed:", e);
    return errorReply(e);
  } finally {
    release(msg.tabId, slot, win);
  }
}

/** Locked, signed out or switched accounts while the window was open: nothing is written or signed for the new state. */
const CHANGED = "PassAuth was locked or switched accounts while you decided. Try again on the website.";

async function handle(msg: PasskeyMessage, slot: Slot, win: RequestWindow, locked: boolean): Promise<Reply> {
  let rpId: string;
  try {
    // Whatever the page put there (effectiveRpId checks it is a string).
    const requested = msg.type === "passkey:create" ? (msg.options as Partial<CreateRequest>).rp?.id : (msg.options as Partial<GetRequest>).rpId;
    rpId = effectiveRpId(requested as string | undefined, msg.origin);
  } catch (e) {
    if (e instanceof PasskeyError) return { error: { name: e.name, message: e.message } };
    return FALLBACK;
  }
  const kind = msg.type === "passkey:create" ? "create" : "get";
  // Something PassAuth can't create goes to the browser before anyone is asked to unlock.
  if (kind === "create" && !supportsCreateRequest(capPasskeyNames(msg.options as CreateRequest))) return FALLBACK;
  const until = Date.now() + timeoutOf(msg.options);
  const from = { origin: msg.origin, rpId, tabId: msg.tabId, frameId: msg.frameId, bridgeId: msg.bridgeId, documentId: msg.documentId, activated: msg.activated };
  if (locked) {
    win.keep = true;
    const d = await confirm({ ...from, kind, unlock: true, userName: "", candidates: [], uv: "discouraged", needsPassword: false }, until - Date.now(), slot, win);
    if (!d.accept) return d.fallback ? FALLBACK : notAllowed();
  }
  // The request belongs to the account unlocked now: re-checked after the window, before anything is signed or saved.
  const who = owner();
  const uv = userVerification(kind, msg.options);
  const needsPassword = uv === "required" && !(await passkeyVerified());
  const base = { ...from, uv, needsPassword };
  const ask = (p: Pick<Pending, "userName" | "candidates" | "selected">) => confirm({ ...base, kind, ...p }, until - Date.now(), slot, win);

  if (kind === "create") {
    // Page-supplied names are cut to 256 characters before they are shown or stored.
    const req = capPasskeyNames(msg.options as CreateRequest);
    const host = new URL(msg.origin).hostname.toLowerCase();
    const targets = saveTargets(host, rpId, req.user?.name ?? "", req.user?.displayName ?? "");
    const candidates = targets.map((t) => ({
      credentialId: t.id,
      userName: clip(t.username),
      itemName: clip(t.name || host),
      preferred: t.preferred,
      vault: t.vault && clip(t.vault, 40),
    }));
    // Preselected: the user's own login for this exact host, else a new login (the core's choice).
    const decision = await ask({ userName: clip(req.user?.name ?? ""), candidates, selected: passkeyDefaultTarget(targets) });
    if (!decision.accept) return decision.fallback ? FALLBACK : notAllowed();
    if (!stillOwner(who)) return notAllowed(CHANGED);
    // Checked after the user's consent so a site can't silently probe the vault.
    if (
      excludedPasskeyExists(
        req,
        msg.origin,
        allPasskeys().map((x) => x.passkey),
      )
    ) {
      return { error: { name: "InvalidStateError", message: "A passkey for this account is already saved in PassAuth." } };
    }
    // Asked again after a save that failed: the same passkey, in the same new login. Its first save may have arrived.
    const before = (await failedPasskeys(who.id)).find((f) => madeFor(f.passkey, rpId, req));
    const { passkey, response } = await createPasskey(req, msg.origin, { uv: decision.verified, again: before?.passkey });
    if (before) await sync().catch(logged("Syncing before a passkey is saved again"));
    if (!stillOwner(who)) return notAllowed(CHANGED);
    const itemId = before?.itemId ?? crypto.randomUUID();
    try {
      // Known before it goes out: this worker may be stopped while it waits for the answer.
      await keepFailed(who.id, passkey, itemId);
      if (!stillOwner(who)) throw lockedError();
      if (!allPasskeys().some((x) => x.passkey.credential_id === passkey.credential_id)) await storePasskey(passkey, host, decision.credentialId ?? NEW_LOGIN, itemId);
      await keepFailed(who.id, passkey, null);
    } catch (e) {
      if (!stillOwner(who)) await keepFailed(who.id, passkey, null);
      else if (codeOf(e) === ITEM_GONE) await keepFailed(who.id, passkey, crypto.randomUUID());
      const note = codeOf(e) === QUOTA_EXCEEDED ? QUOTA_NOTE : codeOf(e) === INSUFFICIENT_STORAGE ? STORAGE_NOTE : null;
      if (note) await notifyTab(msg.tabId, note).catch(logged("Showing a note in the page"));
      throw e;
    }
    return { result: response };
  }

  const req = msg.options as GetRequest;
  let ranked: Awaited<ReturnType<typeof rankedPasskeys>>;
  try {
    ranked = await rankedPasskeys(req, msg.origin, who.id);
  } catch (e) {
    if (e instanceof PasskeyError) return { error: { name: e.name, message: e.message } };
    return FALLBACK;
  }
  const { found, marked } = ranked;
  if (!found.length) return FALLBACK;
  const candidates = found.map((f, i) => ({ ...candidate(f), ...(i === 0 && marked ? { lastUsed: true } : {}) }));
  const decision = await ask({ userName: "", candidates });
  if (!decision.accept) return decision.fallback ? FALLBACK : notAllowed();
  // The keys in `found` were read before the window opened: after a lock they must not sign anything.
  if (!stillOwner(who)) return notAllowed(CHANGED);
  const chosen = found.find((f) => f.passkey.credential_id === decision.credentialId) ?? found[0];
  if (!chosen) return FALLBACK;
  const { response } = await getAssertion(req, msg.origin, chosen.passkey, { uv: decision.verified });
  noteUsed(who.id, chosen);
  return { result: response };
}

interface Found {
  entry: Entry;
  passkey: Passkey;
}

/**
 * Every passkey for the request, whichever login it is saved in. The passkey signed in with last comes first (one login
 * can hold several passkeys for a site), else the login used last (filled or copied), so the likely one is preselected.
 * `marked`: that really tells the first passkey apart from the next one ("Last used"). Throws like `matchingPasskeys`.
 */
async function rankedPasskeys(req: GetRequest, origin: string, accountId: string): Promise<{ found: Found[]; marked: boolean }> {
  const all = allPasskeys();
  const matches = matchingPasskeys(
    req,
    origin,
    all.map((x) => x.passkey),
  );
  const found = matches.flatMap((p) => all.find((x) => x.passkey === p) ?? []);
  const used = await lastUsedMap(accountId).catch(() => ({}) as Record<string, number>);
  const ordered = found.map((f, i) => ({ f, i, own: used[passkeyUseKey(f.passkey.credential_id)] ?? 0, login: used[f.entry.id] ?? 0 })).sort((a, b) => b.own - a.own || b.login - a.login || a.i - b.i);
  const [top, next] = ordered;
  const marked = !!top && !!next && (top.own > next.own || (top.own === next.own && top.login > next.login));
  return { found: ordered.map(({ f }) => f), marked };
}

/** A passkey as a row shows it. */
const candidate = ({ entry, passkey }: Found) => ({
  credentialId: passkey.credential_id,
  userName: clip(passkey.user_name || passkey.user_display_name),
  itemName: clip(entry.item.name),
});

/** The login and this passkey were used now (only ids and the time are kept: last-used.ts). */
function noteUsed(accountId: string, { entry, passkey }: Found) {
  void (async () => {
    const at = Date.now();
    await markUsed(accountId, entry.id, at);
    await markUsed(accountId, passkeyUseKey(passkey.credential_id), at);
  })().catch(logged("Noting the passkey as used"));
}

// ------------------------------------------------------------ conditional sign-in, from the inline menu

/** The document whose field opened the inline menu (`origin`: as the browser reported it then). */
export interface MenuPage extends FrameTarget {
  tabId: number;
  origin: string;
}

/**
 * The sign-in the menu's page keeps open, if PassAuth may answer it: the same pages as for any other request (a tab's
 * top page, not the server's key page in PassAuth's security-key window). Safari has no bridge (passkeys are the
 * system's there). The bridge answers only while its document still has `origin`.
 */
async function waitingRequest(page: MenuPage): Promise<WaitingPasskeyRequest | null> {
  if (page.frameId !== 0 || isSafari() || (await isKeyPageRequest({ ...page, topLevel: true }))) return null;
  const w = await toBridge(page.tabId, { type: "passkey:waiting", origin: page.origin }, page);
  return isRecord(w) && typeof w.bridgeId === "string" && isRecord(w.options) ? w : null;
}

/** The passkeys the inline menu lists for the page's open sign-in (the vault must be open). Any problem: none, and nobody is told. */
export async function menuPasskeys(page: MenuPage): Promise<{ id: string; userName: string; entry: Entry }[]> {
  const w = await waitingRequest(page);
  if (!w) return [];
  const { found } = await rankedPasskeys(w.options, page.origin, owner().id).catch(() => ({ found: [] as Found[] }));
  return found.map((f) => ({ id: f.passkey.credential_id, userName: candidate(f).userName, entry: f.entry }));
}

/**
 * The user chose passkey `credentialId` in the inline menu: answer the page's open sign-in with it. The request is read
 * again (the site may have started a new one since the menu opened) and everything is checked again for it: RP ID,
 * origin, allowed passkeys. User verification follows the same rule as in the window (see the file comment); when the
 * site requires it and it isn't recent, the window asks for the master password. If the user cancels there, the site's
 * request stays open, as it would with the browser's own list. Throws when it couldn't answer.
 */
export async function signInFromMenu(page: MenuPage, credentialId: string): Promise<void> {
  if (!(await ensureUnlocked())) throw lockedError();
  const w = await waitingRequest(page);
  if (!w) throw notWaiting();
  const { bridgeId, options } = w;
  const at = { origin: page.origin, tabId: page.tabId, frameId: page.frameId, bridgeId, documentId: page.documentId, activated: true };
  const slot = slotOf(at);
  if (!takeSlot(page.tabId, slot)) throw new AppError(CANT_FILL, BUSY);
  // Closing the window locks PassAuth with the timeout "Immediately": it stays until the passkey has signed.
  const win: RequestWindow = { id: crypto.randomUUID(), keep: true };
  try {
    const who = owner();
    const chosen = (await rankedPasskeys(options, page.origin, who.id)).found.find((f) => f.passkey.credential_id === credentialId);
    if (!chosen) throw notWaiting();
    const uv = userVerification("get", options);
    let verified = uv !== "discouraged" && (await passkeyVerified());
    if (uv === "required" && !verified) {
      const rpId = effectiveRpId(options.rpId, page.origin);
      // The site's own timeout doesn't count for a request like this one: the window waits the usual two minutes.
      const d = await confirm({ ...at, kind: "get", rpId, userName: "", candidates: [candidate(chosen)], uv, needsPassword: true, fromMenu: true }, DEFAULT_TIMEOUT_MS, slot, win);
      if (!d.accept) return;
      verified = d.verified;
    }
    // Locked, signed out or switched meanwhile: the key read above must not sign anything.
    if (!stillOwner(who)) throw new AppError(CANT_FILL, CHANGED);
    if (slot.over) return;
    const { response } = await getAssertion(options, page.origin, chosen.passkey, { uv: verified });
    if (!(await toBridge(page.tabId, { type: "passkey:answer", origin: page.origin, bridgeId, result: response }, page))) throw notWaiting();
    noteUsed(who.id, chosen);
  } finally {
    release(page.tabId, slot, win);
  }
}

const notWaiting = () => new AppError(EXPIRED, "The website isn't waiting for a passkey any more. Click the field again.");

/**
 * Names in the confirmation window come from the website (the passkey's user
 * name) or were once given by one: shown shortened, so a page can't blow the
 * window up or push its real content out of view. What is saved is never cut.
 */
const clip = (text: string, max = 64) => {
  const chars = [...text.replace(/\s+/g, " ").trim()];
  return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : chars.join("");
};

function allPasskeys(): { entry: Entry; passkey: Passkey }[] {
  return allEntries().flatMap((entry) => (entry.item.login?.passkeys ?? []).map((passkey) => ({ entry, passkey })));
}

/** The logins a new passkey can be saved in, best first (the core's rule: site.ts `passkeySaveTargets`). */
function saveTargets(host: string, rpId: string, userName: string, displayName: string): PasskeyTarget[] {
  const logins = allEntries()
    .filter((e) => e.item.login)
    .map((e) => ({
      id: e.id,
      name: e.item.name,
      username: e.item.login!.username,
      urls: e.item.login!.urls.map((u) => u.url).filter((u): u is string => typeof u === "string"),
      writable: canWrite(e),
      personal: isPersonal(e),
      vault: vaultName(e.vaultId),
    }));
  return passkeySaveTargets(logins, host, rpId, userName, displayName);
}

/** A new passkey that isn't saved yet, or whose save failed. The website was told so, and never got it; asked again, it gets this one. */
interface FailedPasskey {
  passkey: Passkey;
  /** Of the new login it was to be saved in. */
  itemId: string;
  expires: number;
}
const TRY_AGAIN_MS = 10 * 60_000;

const MAX_FAILED = 5;

/** Those of the account, in the session next to its keys (a lock removes them). */
async function failedPasskeys(accountId: string): Promise<FailedPasskey[]> {
  const list = await scratch.get<FailedPasskey[]>(passkeyTryKey(accountId));
  return Array.isArray(list) ? list.filter((f) => f.expires > Date.now()) : [];
}

/** Keep `passkey` with the id of its new login until it is saved (`itemId` null: it is, or the vault was locked). */
async function keepFailed(accountId: string, passkey: Passkey, itemId: string | null): Promise<void> {
  try {
    const others = (await failedPasskeys(accountId)).filter((f) => f.passkey.credential_id !== passkey.credential_id);
    const list = itemId ? [...others, { passkey, itemId, expires: Date.now() + TRY_AGAIN_MS }].slice(-MAX_FAILED) : others;
    if (list.length) await scratch.set(passkeyTryKey(accountId), list);
    else await scratch.remove(passkeyTryKey(accountId));
  } catch (e) {
    log.warn("Keeping a passkey until it is saved failed:", e);
  }
}

/**
 * Save the passkey in the login the user chose (still one they can edit for this site), or in a new login in
 * their own vault, named after the site's host (never the page-supplied `rp.name`).
 */
async function storePasskey(passkey: Passkey, host: string, targetId: string, itemId: string) {
  // (Not kept over a lock: the website is told that it failed, so nobody could ever use the passkey.)
  // Only a login that is (still) one of the choices for this site; anything else becomes a new login in the user's own vault.
  const target = targetId !== NEW_LOGIN && saveTargets(host, passkey.rp_id, "", "").some((t) => t.id === targetId) ? getEntry(targetId) : undefined;
  if (target?.item.login) {
    await changeItem(
      target.id,
      ({ login, ...item }) => ({
        ...item,
        login: login && !login.passkeys.some((p) => p.credential_id === passkey.credential_id) ? { ...login, passkeys: [...login.passkeys, passkey] } : login,
      }),
      false,
    );
    return;
  }
  const now = Math.floor(Date.now() / 1000);
  const item: Item = {
    name: host.replace(/^www\./, "") || passkey.rp_id,
    notes: "",
    favorite: false,
    folder: null,
    tags: [],
    login: { username: passkey.user_name, password: "", urls: [{ url: `https://${host}`, match: "default" }], totp: null, passkeys: [passkey] },
    card: null,
    identity: null,
    ssh_key: null,
    fields: [],
    password_history: [],
    created_at: now,
    updated_at: now,
  };
  await createItem(item, undefined, itemId, false);
}

/**
 * Page size of the confirmation sheet, from its layout in popup.css ("decision
 * sheet"), so the window opens at its final size; the window still measures
 * the real sheet and corrects itself if a line wraps differently (Passkey.tsx).
 */
function sheetSize(p: Omit<Pending, "decide">): { width: number; height: number } {
  // The unlock step: its sentence (two lines) and one field.
  if (p.unlock) return { width: 380, height: SHEET.base + SHEET.gap + 2 * SHEET.line + SHEET.gap + SHEET.password };
  const creating = p.kind === "create";
  const rows = creating ? (p.candidates.length ? p.candidates.length + 1 : 0) : p.candidates.length;
  // The note is ~50 characters to a line (see the text in Passkey.tsx).
  const note = creating ? SHEET.gap + SHEET.line * Math.ceil((84 + (p.userName ? 23 + p.userName.length : 0)) / 50) : 0;
  const list = rows ? SHEET.gap + (rows > 1 ? SHEET.legend : 0) + Math.min(rows * SHEET.row + 2, SHEET.listMax) : 0;
  // Several passkeys to sign in with: a search field above the list (Passkey.tsx).
  const search = !creating && rows >= PASSKEY_SEARCH_FROM ? SHEET.gap + SHEET.search : 0;
  const password = p.needsPassword ? SHEET.gap + SHEET.password : 0;
  return { width: 380, height: SHEET.base + note + search + list + password };
}
/**
 * Heights in px, pinned in popup.css (`.sheet`). `base`: brand bar 48 + body padding 4 and 16 + context row 40 +
 * gap 16 + actions 80 (button 40, gap 4, quiet row 36) − 8 the quiet row gives back. `listMax`: 4½ rows, then the list scrolls.
 */
const SHEET = { base: 196, gap: 16, line: 20, row: 56, legend: 28, listMax: 254, password: 91, search: 40 };

/** The request is through with its window: close it, and tell a page of it that waits for a next step that none comes. */
function closeWindow(win: RequestWindow) {
  win.onClosed = undefined;
  nextStep.get(win.id)?.();
  // Closed by the user already, or never opened: nothing to close.
  if (win.winId !== undefined && !win.closed) chrome.windows.remove(win.winId).catch(() => {});
  win.closed = true;
}

/** Open the request's window (once: the confirmation after an unlock uses the same one), at the size of `p`'s sheet. */
function openWindow(win: RequestWindow, p: Omit<Pending, "decide">) {
  if (win.opened) return;
  win.opened = true;
  const ended = (why: "user" | "gone") => {
    win.closed = true;
    chrome.windows.onRemoved.removeListener(onRemoved);
    win.onClosed?.(why);
  };
  // The user closed the window: a cancel.
  const onRemoved = (windowId: number) => {
    if (windowId === win.winId) ended("user");
  };
  chrome.windows.onRemoved.addListener(onRemoved);
  // At the top right of the browser window that holds the requesting tab, under its toolbar (and so on that
  // window's display): the page stays in view, as with the extension's own popup.
  openUnderToolbar(chrome.runtime.getURL(`popup.html#passkey=${win.id}`), sheetSize(p), { tabId: p.tabId }).then(
    (opened) => {
      win.winId = opened?.id;
      // The request ended while the window was opening.
      if (win.closed && win.winId !== undefined) chrome.windows.remove(win.winId).catch(() => {});
    },
    () => ended("gone"),
  );
}

/**
 * Ask the user in the request's window: the unlock step, or the confirmation. The window keeps a port to this worker
 * (with a heartbeat), so the worker stays awake while the user decides.
 */
async function confirm(p: Omit<Pending, "decide">, timeoutMs: number, slot: Slot, win: RequestWindow): Promise<Decision> {
  // The request ended before anything was shown (another document's took its place, the page aborted it, the tab closed).
  if (slot.over) return { accept: false, verified: false, why: "gone" };
  // Closed between the unlock and this step: a cancel.
  if (win.closed) {
    noteOutcome(p.tabId, { accept: false, verified: false, why: "user" });
    return { accept: false, verified: false, why: "user" };
  }
  // Registered before the window opens, so the window can always find the request.
  return new Promise<Decision>((resolve) => {
    const finish = (d: Decision) => {
      if (pending.get(win.id) !== entry) return;
      clearTimeout(timer);
      win.onClosed = undefined;
      pending.delete(win.id);
      // The unlock step is no yes to the request: it leaves a hold as it is.
      if (!(p.unlock && d.accept)) noteOutcome(p.tabId, d);
      if (!(d.accept && win.keep)) closeWindow(win);
      resolve(d);
    };
    const timer = setTimeout(() => finish({ accept: false, verified: false, why: "timeout" }), Math.max(0, timeoutMs));
    const entry: Pending = { ...p, decide: finish };
    pending.set(win.id, entry);
    win.onClosed = (why) => finish({ accept: false, verified: false, why });
    openWindow(win, p);
    // The page of the unlock step waits for this one.
    nextStep.get(win.id)?.();
  });
}

/**
 * passkey:unlocked: the window's unlock step went through (the page unlocked PassAuth with the usual requests; the router
 * has checked that it is open). The request goes on, and the answer is what the window shows next, or null when nothing
 * comes: there is no passkey for the site here, and the browser took over (this window closes).
 */
export async function unlockedRequest(id: string): Promise<PasskeyRequestInfo | null> {
  const p = pending.get(id);
  if (!p) throw new AppError(EXPIRED, "This request has expired. Try again on the website.");
  if (p.unlock) {
    const next = new Promise<void>((resolve) => nextStep.set(id, resolve));
    p.decide({ accept: true, verified: false });
    await next;
    nextStep.delete(id);
  }
  return pendingRequest(id);
}

export async function pendingRequest(id: string): Promise<PasskeyRequestInfo | null> {
  const p = pending.get(id);
  if (!p) return null;
  const { server, settings, email, secretKeys, activeId } = await local.get();
  if (p.unlock) {
    // Nothing but what the page itself said, and what this account needs to unlock.
    const secretKey = (await local.account()).data?.secretKeyEnabled === true && !secretKeys[accountKey(server, email)];
    const pin = settings.vaultTimeout !== "never" && !!(await pinCopies.get(activeId));
    const device = quickUnlockAllowed(settings) ? await deviceUnlocks.get(activeId) : null;
    const deviceUnlock = device ? { deviceUnlock: { accountId: activeId, credentialId: device.credentialId } } : {};
    return { kind: p.kind, origin: p.origin, rpId: p.rpId, userName: "", candidates: [], needsPassword: false, server, showIcons: false, unlock: { email, pin, secretKey, ...deviceUnlock } };
  }
  const { unlock: _u, decide: _decide, tabId: _t, frameId: _f, bridgeId: _b, documentId: _d, uv: _uv, activated: _a, ...info } = p;
  // The site icon comes from the user's server, which fetches it from the site. Only for a site the vault
  // already has a login for: before the user has agreed to anything, a page must not be able to make
  // the server fetch an icon for whatever host it names.
  return { ...info, server, showIcons: (p.kind === "get" || p.candidates.length > 0) && (await iconsShown(server, settings.showIcons)) };
}

/**
 * The user's answer in the window. User verification is worked out here, at the
 * moment of the decision: the master password typed in the window (checked
 * locally against the account's keys), or an entry recent enough. When the site
 * requires it and neither holds (the few minutes ran out while the window was
 * open), the window is asked to show the password field.
 */
export async function decide(id: string, accept: boolean, credentialId?: string, fallback?: boolean, password?: string) {
  const p = pending.get(id);
  if (!p) throw new AppError(EXPIRED, "This request has expired. Try again on the website.");
  // The unlock step is only over once PassAuth is open (`unlockedRequest`).
  if (p.unlock && accept) throw lockedError();
  let verified = false;
  if (accept && p.uv !== "discouraged") {
    if (p.needsPassword && password) {
      await verifyMasterPassword(password);
      verified = true;
    } else verified = await passkeyVerified();
    if (p.uv === "required" && !verified) {
      p.needsPassword = true;
      throw new AppError(PASSWORD_REQUIRED, "Enter your master password to continue.");
    }
  }
  p.decide({ accept, credentialId, fallback, verified, ...(accept ? {} : { why: "user" as const }) });
}

/** The tab's requests: the one it is busy with and those not taken up yet. */
function slotsIn(tabId: number): Slot[] {
  const busy = slots.get(tabId);
  return [...(busy ? [busy] : []), ...[...arriving].filter((a) => a.tabId === tabId).map((a) => a.slot)];
}

/**
 * The page aborted or timed out its request (`gone`: the page itself went away): close the window without creating
 * or using anything. An abort holds the tab back like a cancel (a page can't open, abort and reopen the window in a
 * loop); a page that went away doesn't.
 */
export function cancelPasskey(tabId: number, frameId: number, bridgeId: string, gone = false) {
  for (const slot of slotsIn(tabId)) if (slot.frameId === frameId && slot.bridgeId === bridgeId) slot.over = true;
  for (const p of [...pending.values()]) if (p.tabId === tabId && p.frameId === frameId && p.bridgeId === bridgeId) p.decide({ accept: false, verified: false, why: gone ? "gone" : "page" });
}

/** The tab closed: its requests' windows close too (nobody is waiting for them), and its hold goes. */
export function cancelPasskeysInTab(tabId: number) {
  for (const slot of slotsIn(tabId)) slot.over = true;
  for (const p of [...pending.values()]) if (p.tabId === tabId) p.decide({ accept: false, verified: false, why: "gone" });
  holds.delete(tabId);
}
