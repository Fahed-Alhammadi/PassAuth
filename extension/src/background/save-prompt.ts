/**
 * Offering to save what the user typed into a login form (the save rule is the core's: site.ts `planSave`). The prompt is an
 * extension page in a frame the content script places in the top-right corner of the page (like the inline menu),
 * so the website can read neither the logins listed in it nor what the user picks. The pending save's nonce ties
 * the frame to the tab; the first frame to use it owns it (nonces.ts).
 *
 * When the prompt shows: after a page load the background shows it itself (`onTabUpdated`; content scripts don't
 * ask on every load; `showIfLoaded` when the page was faster than the save), and in single-page apps when the submitted form goes away (page:formDone). It takes the
 * keyboard focus only after a keyboard submit. A password PassAuth generated ("Use a strong password", inline
 * menu) is kept as a pending save from the moment it is filled (`rememberGenerated`, 10 minutes), so its prompt
 * follows the sign-up even when PassAuth doesn't see the submit.
 *
 * The popup offers what no page can (`popupOffer`, `answerFromPopup`), always naming the site it was typed on, and the
 * toolbar icon shows a dot meanwhile (`saveWaiting`):
 * - a login whose tab went on to another site (the prompt only ever shows on the site it was typed on). While the tab is
 *   still on that site only the page offers it, which waits until the sign-in seems to have worked: a mistyped password
 *   must not be offered as an update. A generated password is offered wherever its tab is;
 * - a login typed while PassAuth was locked. Nothing in the page tells (a page must not learn the lock state): it stays
 *   in this worker's memory only, for at most SAVE_MS, bound to the account, and is offered after the unlock. Sign-out,
 *   an account switch or another server drop it; a lock doesn't (it was typed while locked). Whether the vault has it
 *   already is only looked up after the unlock, and it isn't offered while its page asks for a password again. One typed
 *   in a private window shows its dot and is offered only there.
 *
 * A tab keeps one pending save per site, so a login for one site never pushes out one that waits for another.
 */

import { siteHost } from "@web/lib/types";
import { AppError, codeOf, EXPIRED, INSUFFICIENT_STORAGE, ITEM_GONE, messageOf, notAllowed, QUOTA_EXCEEDED, REVISION_CONFLICT } from "../shared/errors";
import { credentialsFit, MAX_USERNAME } from "../shared/limits";
import { log, logged, loggedAs } from "../shared/log";
import { hostText, pageText } from "../shared/page-text";
import { clampPromptHeight, promptHeight } from "../shared/save-layout";
import type { AddSiteTarget, PopupSave, PopupSaveAnswer, SaveAnswer, SaveDetails, SaveEdits, SaveOffer, SavePrompt } from "../shared/types";
import { touch } from "./activity";
import { siteOrigin, withSite } from "./add-site";
import { QUOTA_TEXT, STORAGE_TEXT } from "./api";
import { initCore } from "./core";
import { loginStamp } from "./item-stamp";
import { matching } from "./matching";
import { forgetNonce, ownsNonce, thisFrame } from "./nonces";
import { type Expiring, store } from "./pending";
import { sameSiteAsTab, senderUrl } from "./senders";
import { applyToLogin, baseDomain, chosenTarget, NEW_LOGIN, parse, planSave, type SaveTarget } from "./site";
import { isWebVault, webFrame } from "./sites";
import { getSettings, local } from "./storage";
import { type FrameTarget, isPrivate, TOP_FRAME, toTab, toTabQuietly } from "./tabs";
import { notifyTab } from "./toast";
import * as vault from "./vault";

type Sender = chrome.runtime.MessageSender;

interface PendingSave extends Expiring {
  /** The account that was active when this was typed: it is never saved into another account's vault. */
  accountId: string;
  url: string;
  username: string;
  password: string;
  /** Preselected under "Save in": the login to update, or `NEW_LOGIN`. */
  target: string;
  /** The logins the user may pick instead (their own ones for this site, and shared ones under the typed user name; the save rule). */
  targets: SaveTarget[];
  /** What those logins held when they were offered (item-stamp.ts `loginStamp`): one changed since is asked about again. */
  seen?: Record<string, string>;
  /** Nothing saved for this site: own logins for other sites with the same user name and password ("add this site to"). */
  addTo?: AddSiteTarget[];
  /** Ties the prompt the user sees to this pending save. */
  nonce: string;
  /** The prompt frame that used the nonce first: the only one that may answer. */
  frame?: FrameTarget;
  /** Id of the new login, kept so that "Save" after a failed try can't create two. */
  itemId: string;
  /** Submitted from the keyboard: the prompt takes the focus. */
  keyboard?: boolean;
  /** A password PassAuth generated for this page: kept longer, and its prompt doesn't go away by itself. */
  generated?: boolean;
  /** When it was submitted: the popup offers the newest first. */
  at: number;
}

/** How long a typed login waits for the user's answer, and a generated password (a sign-up takes longer). */
const SAVE_MS = 120_000;
const GENERATED_MS = 10 * 60_000;

/** One record per tab and site (`save:<tabId>:<base domain>`), and the user name typed on the first step of an identifier-first login (`user:<tabId>`). */
const saves = store<PendingSave>("save:");
const lastUsers = store<{ site: string; username: string } & Expiring>("user:");

/** The site a login was typed on, as saves are kept and compared: the base domain ("" for no web address). */
const saveSite = (url: string | undefined) => baseDomain(parse(url ?? "")?.hostname ?? "");
const saveId = (tabId: number, url: string) => `${tabId}:${saveSite(url)}`;
const tabOf = (id: string) => Number(id.split(":", 1)[0]);
/** At most this many sites wait per tab (the one that would run out first goes). */
const MAX_SITES = 5;

/** Told when a login starts or stops waiting (main.ts: the toolbar icon). */
let savesChanged: () => void = () => {};
export function setSavesChangedHandler(fn: () => void) {
  savesChanged = fn;
}

/** Where a login can be saved. */
type Plan = Pick<PendingSave, "target" | "targets" | "seen" | "addTo">;

/** A login typed while PassAuth was locked. `plan`: what the popup was shown for it, after the unlock. */
interface LockedSave extends Expiring {
  id: string;
  /** As `PendingSave.itemId`, once it isn't `id` any more. */
  itemId?: string;
  accountId: string;
  url: string;
  tabId: number;
  username: string;
  password: string;
  /** Typed in a private window: only private tabs show the dot and offer it. */
  incognito: boolean;
  plan?: Plan;
}

/** At most this many logins typed while locked are kept (the oldest goes first). */
const MAX_LOCKED = 5;
/** Oldest first; in memory only, never in any storage. */
let lockedSaves: LockedSave[] = [];
let lockedTimer: ReturnType<typeof setTimeout> | undefined;

/** The ones still waiting (what ran out is forgotten, with its password). */
function liveLocked(): LockedSave[] {
  const now = Date.now();
  lockedSaves = lockedSaves.filter((s) => s.expires > now);
  return lockedSaves;
}

function removeLocked(id?: string) {
  lockedSaves = id === undefined ? [] : lockedSaves.filter((s) => s.id !== id);
  savesChanged();
}

/**
 * While something waits: drop it on time, and keep the worker running until then (Chrome stops an idle worker after 30 s,
 * and the memory goes with it; calling an extension API counts as activity). Ends by itself after SAVE_MS.
 */
function watchLocked() {
  clearTimeout(lockedTimer);
  const next = Math.min(...liveLocked().map((s) => s.expires - Date.now()), KEEP_AWAKE_MS);
  if (!lockedSaves.length) return savesChanged();
  lockedTimer = setTimeout(() => {
    void chrome.runtime.getPlatformInfo().catch(() => {});
    watchLocked();
  }, next);
}
const KEEP_AWAKE_MS = 20_000;

/** Forget the ones `gone` names. */
function dropLocked(gone: (s: LockedSave) => boolean) {
  const kept = liveLocked().filter((s) => !gone(s));
  if (kept.length === lockedSaves.length) return;
  lockedSaves = kept;
  savesChanged();
}

type Typed = Pick<LockedSave, "accountId" | "url" | "username" | "incognito">;
/** The same user name on the same site again (a wrong password first): only the last one counts. */
const sameLogin = (a: Typed, b: Typed) => a.accountId === b.accountId && a.incognito === b.incognito && a.username === b.username && saveSite(a.url) === saveSite(b.url);

/** Keep what was typed while PassAuth was locked, for the offer after the unlock. */
function keepLocked(s: Typed & Pick<LockedSave, "password" | "tabId">) {
  lockedSaves = [...liveLocked().filter((o) => !sameLogin(o, s)), { ...s, id: crypto.randomUUID(), expires: Date.now() + SAVE_MS }].slice(-MAX_LOCKED);
  savesChanged();
  watchLocked();
}

/**
 * Whether tab `tabId` still shows the site of `url` and its page asks for a password (again): the sign-in typed there
 * most likely failed. Asked only once PassAuth is unlocked; the page itself learns nothing. A page still loading, or one
 * that can't answer now (its own "Wrong password" dialog is open), may well ask: it counts as asking, and the time limit
 * keeps such a page from holding up the popup's offer and the toolbar icon.
 */
async function asksAgain(tabId: number, url: string): Promise<boolean> {
  const tab = await chrome.tabs.get(tabId).catch(() => undefined);
  if (!tab?.url || saveSite(tab.url) !== saveSite(url)) return false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<boolean>((r) => {
    timer = setTimeout(() => r(true), ANSWER_MS);
  });
  const answer = toTab(tabId, { type: "save:asksAgain" }, TOP_FRAME).then(
    (r) => r === true,
    () => tab.status === "loading",
  );
  return Promise.race([answer, late]).finally(() => clearTimeout(timer));
}
const ANSWER_MS = 1000;

/**
 * PassAuth filled the saved login `itemId` (`username`) on the site of `url` in tab `tabId` (fill.ts). The page still
 * asks for a password, so one typed there before for that user name was wrong: neither the next page nor the popup
 * offers it over the saved one any more. Generated passwords stay (nobody has them otherwise).
 */
export async function forgetMistyped(tabId: number, url: string, itemId: string, username: string) {
  const { activeId } = await local.get();
  const user = username.trim().toLowerCase();
  const same = (typed: string) => !typed || typed.trim().toLowerCase() === user;
  const locked = (s: LockedSave) => s.tabId === tabId && s.accountId === activeId && saveSite(s.url) === saveSite(url) && same(s.username);
  const p = await saves.get(saveId(tabId, url));
  const pending = p && !p.generated && (p.target === itemId || same(p.username)) ? p : undefined;
  // Not on a page that only wants a code: the password typed before it was right.
  if ((!pending && !liveLocked().some(locked)) || !(await asksAgain(tabId, url))) return;
  dropLocked(locked);
  if (pending) await inTab(tabId, pending).remove();
}

/** The pending saves of the account active now that the popup offers for tab `tabId`, which shows `tabUrl`: the newest first. */
async function forPopup(tabId: number | undefined, tabUrl: string | undefined): Promise<PendingSave[]> {
  const { activeId, neverSave } = await local.get();
  const here = saveSite(tabUrl);
  return (await saves.all())
    .filter(([id, p]) => tabOf(id) === tabId && usable(p, activeId) && (p.generated || (saveSite(p.url) !== here && !neverSave.includes(saveSite(p.url)))))
    .map(([, p]) => p)
    .sort((a, b) => b.at - a.at);
}

/**
 * Whether a login waits for the popup, for the toolbar icon: one typed while locked (whatever the tab, but a private
 * window's only for a private `tab`), or a pending save the popup offers for tab `tab.id` at `tab.url`. Only for the
 * account active now, `accountId`. `open`: PassAuth is unlocked, so a sign-in that failed no longer counts.
 */
export async function saveWaiting(accountId: string, tab: { id?: number | undefined; url?: string | undefined; incognito?: boolean; open?: boolean } = {}): Promise<boolean> {
  if (!accountId) return false;
  const typed = liveLocked().filter((s) => s.accountId === accountId && s.incognito === !!tab.incognito);
  if (typed.length) {
    const { neverSave } = await local.get();
    for (const s of typed) if (!neverSave.includes(saveSite(s.url)) && !(tab.open && (await asksAgain(s.tabId, s.url)))) return true;
  }
  const waiting = tab.id === undefined ? [] : (await forPopup(tab.id, tab.url)).filter((p) => p.accountId === accountId);
  if (!waiting.length) return false;
  goneAt(Math.min(...waiting.map((p) => p.expires)));
  return true;
}

let expiryTimer: ReturnType<typeof setTimeout> | undefined;
let expiryAt = Infinity;
/** The toolbar icon shows a pending save that runs out at `expires`: its dot goes then (the first one to run out counts). */
function goneAt(expires: number) {
  if (expiryAt > Date.now() && expiryAt <= expires) return;
  clearTimeout(expiryTimer);
  expiryAt = expires;
  expiryTimer = setTimeout(savesWentBy, Math.max(0, expires - Date.now()) + 50);
}
function savesWentBy() {
  expiryAt = Infinity;
  savesChanged();
}

/** `nonce`: only that prompt (default: whichever is open). */
const closePrompt = (tabId: number, nonce?: string) => toTabQuietly(tabId, { type: "save:close", ...(nonce ? { nonce } : {}) }, TOP_FRAME);

/** `p` becomes the tab's pending save for its site. A prompt still open for the one before could only answer "expired": it closes. */
async function keep(tabId: number, p: PendingSave, before: PendingSave | undefined) {
  await saves.put(saveId(tabId, p.url), p);
  const others = (await saves.all()).filter(([id, o]) => tabOf(id) === tabId && o.nonce !== p.nonce).sort(([, a], [, b]) => a.expires - b.expires);
  for (const [id, o] of others.slice(0, Math.max(0, others.length + 1 - MAX_SITES))) {
    await saves.remove(id);
    forgetNonce(o.nonce);
  }
  if (!before || before.nonce === p.nonce) return;
  forgetNonce(before.nonce);
  await closePrompt(tabId, before.nonce);
}

/**
 * Lock, sign-out, account switch: what was typed and not yet saved is forgotten, and open prompts close. `why` "lock":
 * logins typed while PassAuth was locked stay for the next unlock (see the file comment).
 */
export async function dropSaves(why?: "lock") {
  if (why !== "lock") removeLocked();
  for (const tabId of new Set((await saves.clear()).map(tabOf))) void closePrompt(tabId);
}

/** A tab closed: its pending saves and identifier-first user name go. */
export async function forgetTab(tabId: number) {
  for (const [id] of await saves.all()) if (tabOf(id) === tabId) await saves.remove(id);
  await lastUsers.remove(tabId);
}

/** The user name typed on the first step of an identifier-first login (page:identifier). */
export async function rememberUser(sender: Sender, username: string) {
  const frame = webFrame(sender);
  const tabId = sender.tab?.id;
  const host = senderUrl(frame)?.hostname;
  if (tabId === undefined || !host || !username || username.length > MAX_USERNAME || !sameSiteAsTab(frame)) return;
  await lastUsers.put(tabId, { site: baseDomain(host), username, expires: Date.now() + 10 * 60_000 });
}

const MAX_SAVE_TARGETS = 12;

/** The default target and the "Save in" choices for what was typed (the save rule, site.ts), or null when there is nothing to offer. */
async function planFor(url: string, username: string, password: string): Promise<Plan | null> {
  const host = parse(url)?.hostname ?? "";
  const candidates = (await matching(url)).flatMap((e) => {
    const login = e.item.login;
    if (!login) return [];
    return [
      {
        id: e.id,
        name: (e.item.name || host).slice(0, 120),
        username: login.username,
        password: login.password,
        writable: vault.canWrite(e),
        personal: vault.isPersonal(e),
        vault: vault.vaultName(e.vaultId).slice(0, 60),
      },
    ];
  });
  const plan = planSave(candidates, username, password);
  if (plan.action === "none") return null;
  // The prompt lists a handful; the preselected login is always among them.
  const targets = [...plan.targets.filter((t) => t.id === plan.target), ...plan.targets.filter((t) => t.id !== plan.target)]
    .slice(0, MAX_SAVE_TARGETS)
    .map((t) => ({ ...t, username: t.username.slice(0, 256) }));
  const addTo = targets.length ? [] : sameAccountElsewhere(username, password);
  const seen: Record<string, string> = {};
  for (const c of candidates) if (targets.some((t) => t.id === c.id)) seen[c.id] = await loginStamp(c);
  return { target: plan.target, targets, seen, ...(addTo.length ? { addTo } : {}) };
}

const MAX_ADD_TO = 3;

/**
 * The user's own logins (for other sites: nothing matched this one) saved with exactly this user name and password:
 * the same account, used on one more site. Both must be typed; a password alone says nothing about the account.
 */
function sameAccountElsewhere(username: string, password: string): AddSiteTarget[] {
  const user = username.trim().toLowerCase();
  if (!user || !password) return [];
  return vault
    .allEntries()
    .filter((e) => e.item.login && vault.isPersonal(e) && vault.canWrite(e) && e.item.login.password === password && e.item.login.username.trim().toLowerCase() === user)
    .slice(0, MAX_ADD_TO)
    .map((e) => {
      const site = siteHost(e.item).replace(/^www\./, "");
      return { id: e.id, name: (e.item.name || site || "Login").slice(0, 120), username: e.item.login!.username.slice(0, 256), site: site.slice(0, 120) };
    });
}

/** Whether `page` is the web vault of a server an account in this browser is on: the master password is typed there. */
export async function onWebVault(page: URL): Promise<boolean> {
  const { accounts } = await local.get();
  return isWebVault(
    Object.values(accounts).map((a) => a.server),
    page,
  );
}

/**
 * The page submitted a login form (page:submitted): keep what was typed for the prompt, if there is something to
 * offer. Page-supplied: at most 1 KiB of user name and 4 KiB of password; anything longer isn't offered at all.
 */
export async function onSubmitted(sender: Sender, username: string, password: string, keyboard = false): Promise<boolean> {
  const frame = webFrame(sender);
  const tabId = sender.tab?.id;
  const page = senderUrl(frame);
  if (tabId === undefined || !page || !credentialsFit(username, password) || !sameSiteAsTab(frame)) return false;
  if (await onWebVault(page)) return false;
  const unlocked = await vault.ensureUnlocked().catch(loggedAs(false, "Opening the vault for a save"));
  const host = page.hostname;
  const { neverSave, settings, activeId, tokens } = await local.get();
  if (!host) return false;
  // The submit of a password PassAuth generated here: its pending save is brought up to date (the user name is often
  // typed after the password), and like `rememberGenerated` that doesn't depend on "Ask to save".
  const before = await saves.get(saveId(tabId, page.href));
  const generated = !!before?.generated && before.password === password && before.accountId === activeId;
  if (!generated && (!settings.askToSave || neverSave.includes(baseDomain(host)))) return false;
  let user = username;
  if (!user) {
    // Identifier-first logins ask for the password on a second step without the username field.
    const last = await lastUsers.get(tabId);
    if (last && last.site === baseDomain(host)) user = last.username;
  }
  user = user.trim() || (generated && before ? before.username : "");
  const typed: Typed = { accountId: activeId, url: page.href, username: user, incognito: sender.tab?.incognito === true };
  if (!unlocked) {
    // Signed in but locked: offered in the popup after the unlock. The page gets the answer it gets when there is
    // nothing to offer.
    if (tokens && activeId) keepLocked({ ...typed, password, tabId });
    return false;
  }
  // An earlier try typed while PassAuth was locked: this one counts.
  dropLocked((s) => sameLogin(s, typed));
  // Update a login the vault already has for this site instead of saving a second one.
  const plan = await planFor(page.href, user, password);
  if (!plan) {
    // This one is saved already: an earlier try on this site with another password (a mistyped one) isn't offered over it any more.
    if (before && !before.generated) await inTab(tabId, before).remove();
    return false;
  }
  const next: PendingSave = {
    accountId: activeId,
    url: page.href,
    username: user,
    password,
    ...plan,
    nonce: crypto.randomUUID(),
    itemId: crypto.randomUUID(),
    // A generated password's save keeps the longer wait.
    expires: generated && before ? Math.max(before.expires, Date.now() + SAVE_MS) : Date.now() + SAVE_MS,
    ...(keyboard ? { keyboard: true } : {}),
    ...(generated ? { generated: true } : {}),
    at: Date.now(),
  };
  await keep(tabId, next, before);
  void showIfLoaded(tabId, sender, page.href);
  return true;
}

/**
 * The next page can finish loading while the login is still being looked up (a worker that just started, a fast page):
 * `onTabUpdated` then found nothing to show. So once it is kept: is the document it was typed in gone, and the tab done
 * loading? Then the prompt is shown now. Showing the same one twice does nothing.
 */
async function showIfLoaded(tabId: number, sender: Sender, submittedAt: string) {
  const tab = await chrome.tabs.get(tabId).catch(() => undefined);
  if (tab?.status !== "complete" || !tab.url) return;
  if (sender.documentId) {
    // Any command does as a question: only a document that is still there answers.
    const there = await toTab(tabId, { type: "save:close", nonce: "" }, { frameId: sender.frameId ?? 0, documentId: sender.documentId }).then(
      () => true,
      () => false,
    );
    if (there) return;
  } else if (withoutHash(tab.url) === withoutHash(submittedAt)) return;
  await onTabUpdated(tabId, { status: "complete" }, tab);
}

/**
 * "Use a strong password" filled `password` into a sign-up form at `url` (inline-menu.ts): keep it as a pending save
 * for the tab, so the prompt follows the sign-up (a later submit of the form replaces it with what was typed).
 * Kept even when "Ask to save" is off or the site is on the never-save list: a generated password nobody saved is lost.
 */
export async function rememberGenerated(tabId: number, url: string, username: string, password: string) {
  const page = parse(url);
  if (!page || !credentialsFit(username, password)) return;
  let user = username.trim();
  if (!user) {
    const last = await lastUsers.get(tabId);
    if (last && last.site === baseDomain(page.hostname)) user = last.username;
  }
  const plan = await planFor(page.href, user, password);
  if (!plan) return;
  const { activeId } = await local.get();
  const next: PendingSave = {
    accountId: activeId,
    url: page.href,
    username: user,
    password,
    ...plan,
    nonce: crypto.randomUUID(),
    itemId: crypto.randomUUID(),
    expires: Date.now() + GENERATED_MS,
    generated: true,
    at: Date.now(),
  };
  await keep(tabId, next, await saves.get(saveId(tabId, page.href)));
}

/** What the page side gets: the nonce for the prompt frame, a first height for it and whether it takes the focus. Nothing from the vault. */
const promptOf = (p: PendingSave): SavePrompt => ({ nonce: p.nonce, height: promptHeight(p.targets.length + (p.addTo?.length ?? 0)), ...(p.keyboard ? { focus: true } : {}) });

/** What is asked about `p`, wherever it is shown. */
function offerFields(p: Pick<PendingSave, "url" | "username" | "target" | "targets" | "addTo" | "generated">): Omit<SaveOffer, "theme"> {
  return {
    host: parse(p.url)?.hostname ?? "",
    username: p.username,
    targets: p.targets,
    ...(p.addTo?.length ? { addTo: p.addTo } : {}),
    selected: p.target,
    ...(p.generated ? { generated: true } : {}),
  };
}

/** What the prompt frame shows. */
const offerOf = async (p: PendingSave): Promise<SaveOffer> => ({ ...offerFields(p), theme: (await getSettings()).theme });

/** Typed under the account that is active now, and whole (an older version of the extension may have stored it). */
const usable = (p: PendingSave, activeId: string) => !!p.accountId && p.accountId === activeId && Array.isArray(p.targets) && typeof p.target === "string" && typeof p.itemId === "string";

/** The pending save of tab `tabId` for the site its top page (`tabUrl`) is on: what that page may be shown. */
async function pendingFor(tabId: number | undefined, tabUrl: string | undefined): Promise<PendingSave | undefined> {
  if (tabId === undefined || !tabUrl || !saveSite(tabUrl)) return undefined;
  const id = saveId(tabId, tabUrl);
  const p = await saves.get(id);
  if (!p || usable(p, (await local.get()).activeId)) return p;
  // Typed under another account: gone, not carried over.
  await saves.remove(id);
  return undefined;
}

const saveForTab = (sender: Sender) => pendingFor(sender.tab?.id, sender.tab?.url);

/** The login form went away without a page load (single-page apps, page:formDone): show the prompt in the top frame. */
export async function formDone(sender: Sender) {
  const tabId = sender.tab?.id;
  const p = sameSiteAsTab(webFrame(sender)) ? await saveForTab(sender) : undefined;
  if (tabId !== undefined && p) await toTabQuietly(tabId, { type: "showSave", ...promptOf(p) }, TOP_FRAME);
}

const withoutHash = (url: string) => url.replace(/#.*$/, "");

/**
 * A page finished loading (chrome.tabs.onUpdated, status "complete"; main.ts registers it): a pending save for its
 * tab and site is shown there, in the top frame. The content script holds it back when the page asks for a
 * password again (the sign-in most likely failed) — except for a generated password on a new page, which is
 * shown in any case (a sign-up often lands on a sign-in form). A content script that isn't there yet is asked
 * again twice, half a second apart.
 */
export async function onTabUpdated(tabId: number, change: { status?: string }, tab: { url?: string }) {
  if (change.status !== "complete" || !tab.url) return;
  await initCore();
  const p = await pendingFor(tabId, tab.url);
  if (!p) return;
  const afterLoad = !p.generated || withoutHash(tab.url) === withoutHash(p.url);
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await new Promise((r) => setTimeout(r, 500));
    if (
      await toTab(tabId, { type: "showSave", ...promptOf(p), afterLoad }, TOP_FRAME).then(
        () => true,
        () => false,
      )
    )
      return;
  }
}

/**
 * The pending save a request from the prompt frame is about: only from a frame inside a tab's page (never the
 * prompt opened as a page of its own), with the right nonce, from the frame that owns it.
 */
async function promptSave(sender: Sender, nonce: string): Promise<{ tabId: number; p: PendingSave }> {
  const tabId = sender.tab?.id;
  if (tabId === undefined || !sender.frameId) throw notAllowed();
  const p = await saveForTab(sender);
  // A wrong or old nonce is refused and nothing else happens: whoever sent it can't close the real prompt.
  if (!p || p.nonce !== nonce) throw new AppError(EXPIRED, "This prompt has expired.");
  if (!ownsNonce(p.nonce, sender, p.frame)) throw notAllowed();
  if (!p.frame) {
    p.frame = thisFrame(sender);
    await saves.put(saveId(tabId, p.url), p);
  }
  return { tabId, p };
}

/** save:offer: what the prompt shows. */
export async function offer(sender: Sender, nonce: string): Promise<SaveOffer> {
  return offerOf((await promptSave(sender, nonce)).p);
}

/**
 * save:details: the "Edit" button. The typed login (and the name a new one gets) for the form, to the prompt frame
 * that owns the nonce only: an extension page the website can't read, like the vault logins it already lists.
 */
export async function details(sender: Sender, nonce: string): Promise<SaveDetails> {
  const { p } = await promptSave(sender, nonce);
  return { name: (parse(p.url)?.hostname ?? "").replace(/^www\./, ""), username: p.username, password: p.password };
}

/** save:resize: the prompt's content changed height (the page side learns a number, nothing else). */
export async function resize(sender: Sender, nonce: string, height: number) {
  const { tabId } = await promptSave(sender, nonce);
  await toTabQuietly(tabId, { type: "save:size", height: clampPromptHeight(height) }, TOP_FRAME);
}

/**
 * save:touch: a finger or pen touched the prompt. Sent on to the top frame's content script (the frame never posts
 * to the page itself), which then checks the prompt in every animation frame.
 */
export async function touched(sender: Sender, nonce: string) {
  const { tabId, p } = await promptSave(sender, nonce);
  await toTabQuietly(tabId, { type: "save:touch", nonce: p.nonce }, TOP_FRAME);
}

/**
 * save:gone: the prompt's pending save is gone (expired, or replaced by a later one), so it can't be answered, only
 * taken away. No record to check the nonce against: the content script closes only the prompt that has this nonce,
 * which the website never sees.
 */
export async function gone(sender: Sender, nonce: string) {
  const tabId = sender.tab?.id;
  if (tabId === undefined || !sender.frameId) throw notAllowed();
  await closePrompt(tabId, nonce);
}

/** Saves being written right now, by nonce (or a locked one's id): a second click can't apply one twice. */
const applying = new Set<string>();

/** What applying an answer needs of a waiting login, wherever it is kept and asked about. */
interface Waiting {
  /** For `applying`. */
  key: string;
  itemId: string;
  p: Pick<PendingSave, "url" | "username" | "password" | "generated"> & Plan;
  /** Nothing to ask any more. */
  remove(): Promise<void>;
  /** Locked before the save could begin: what was typed is offered again in the popup after the unlock. */
  keepLocked(username: string, password: string): Promise<void>;
  /** The choices changed: keep these for the next answer (and the login as the user corrected it, and the id a new one gets). */
  replan(plan: Replan): Promise<void>;
}

type Replan = Plan & Partial<Pick<PendingSave, "itemId" | "username" | "password">>;

const CHANGED_TEXT = "That login was changed meanwhile. Check where to save, then try again.";

/** How applying ended; `again`: with the new choices, which `replan` stored. */
type Applied = { done: "saved" | "updated" | "added" | "none" } | { error: string; retry: boolean } | { again: Waiting["p"]; notice: string };

/**
 * Apply the user's answer. What is saved is the target that was displayed (`target`, which must be one this save
 * offered); the waiting login is removed on every way out except a failure the user can retry.
 */
async function apply(w: Waiting, accept: "save" | "never" | "dismiss", target: string | undefined, edits?: SaveEdits): Promise<Applied> {
  // "Edit": what the user changed in the prompt replaces what was typed (for this save only; nothing is stored).
  const p = edits && accept === "save" ? { ...w.p, username: edits.username, password: edits.password } : w.p;
  const host = siteOf(p.url);
  const finish = async (done: "saved" | "updated" | "added" | "none"): Promise<Applied> => {
    await w.remove();
    return { done };
  };
  /** Work the choices out again and ask again (or finish with `exact`: the vault has exactly this login, nothing is left to offer). `over`: what else changes for the next answer. */
  const again = async (notice: string, over: Pick<Replan, "itemId" | "username" | "password"> = {}, exact: "saved" | "none" = "none"): Promise<Applied> => {
    const typed = { ...w.p, ...over };
    const next = await planFor(typed.url, typed.username, typed.password);
    if (!next) return finish(exact);
    await w.replan({ ...next, ...over });
    const { addTo: _old, ...rest } = typed;
    return { again: { ...rest, ...next }, notice };
  };
  if (accept === "never") {
    const site = saveSite(p.url);
    await local.update((l) => ({ neverSave: [...new Set([...l.neverSave, site])] }));
    await dropSite(site, w.key);
    return finish("none");
  }
  if (accept !== "save") return finish("none");
  const addTo = typeof target === "string" ? p.addTo?.find((t) => t.id === target) : undefined;
  const choice = addTo ? addTo.id : chosenTarget(p, target);
  // Adding this site to a login changes nothing typed: the prompt offers no "Edit" for it.
  if (choice === null || (addTo && edits)) {
    await finish("none");
    throw notAllowed();
  }
  if (applying.has(w.key)) return { error: "Saving…", retry: true };
  applying.add(w.key);
  try {
    const locked = async (): Promise<Applied> => {
      await w.keepLocked(p.username, p.password);
      return { error: "PassAuth is locked, so the login isn't saved yet. Unlock PassAuth and open it to save the login.", retry: false };
    };
    if (!(await vault.ensureUnlocked().catch(loggedAs(false, "Opening the vault for a save")))) return await locked();
    const who = vault.owner();
    // Saving is the user at work in PassAuth: it restarts the vault timeout.
    await touch();
    // From the moment the save itself begins, the vault keeps it over a lock (vault.ts `overLock`).
    if (!vault.stillOwner(who)) return await locked();
    if (addTo) {
      const existing = vault.getEntry(addTo.id);
      const origin = siteOrigin(p.url);
      // Still the same account (nothing changed it since the prompt was shown); otherwise ask again.
      if (!origin || !existing?.item.login || !vault.canWrite(existing) || existing.item.login.password !== p.password) {
        return await again("That login changed. Check where to save, then try again.");
      }
      await vault.changeItem(existing.id, (item) => withSite(item, origin));
      return await finish("added");
    }
    if (choice !== NEW_LOGIN) {
      const existing = vault.getEntry(choice);
      // The login the prompt showed was removed or became read-only (a sync in between). Never save
      // somewhere the user didn't see: work the choices out again and ask again.
      if (!existing?.item.login || !vault.canWrite(existing)) return await again("That login isn't in your vault any more. Check where to save, then try again.");
      // Another password by now (another device or another window, brought in by a sync): the prompt was not about that one.
      const seen = p.seen?.[choice];
      const stamp = seen === undefined ? undefined : await loginStamp(existing.item.login);
      if (!vault.stillOwner(who)) return await locked();
      if (existing.item.login.password !== p.password && stamp !== seen) return await again(CHANGED_TEXT, { username: p.username, password: p.password });
      // updateItem moves the old password into the history; everything but the password (and a typed user name) stays.
      await vault.updateItem(existing, { ...existing.item, login: applyToLogin(existing.item.login, p.username, p.password) });
      return await finish("updated");
    }
    const origin = parse(p.url)?.origin;
    if (!origin) return await finish("none");
    // Same id on every try from this prompt: one that timed out but reached the server isn't saved twice.
    await vault.createItem(
      {
        name: edits?.name.trim() || host,
        notes: "",
        favorite: false,
        folder: null,
        tags: [],
        login: { username: p.username, password: p.password, urls: [{ url: origin, match: "default" }], totp: null, passkeys: [] },
        card: null,
        identity: null,
        ssh_key: null,
        fields: [],
        password_history: [],
        created_at: 0,
        updated_at: 0,
      },
      undefined,
      w.itemId,
    );
    return await finish("saved");
  } catch (e) {
    // Another device changed or trashed the login since (also a new one that an earlier try of this prompt saved): never
    // gone over unseen. Asked again with the choices as they are now; "New login" makes another one from here on.
    if (codeOf(e) === REVISION_CONFLICT || codeOf(e) === ITEM_GONE) {
      const notice = codeOf(e) === ITEM_GONE ? "That login was moved to the trash or deleted. Check where to save, then try again." : CHANGED_TEXT;
      return await again(notice, { itemId: crypto.randomUUID(), username: p.username, password: p.password }, "saved");
    }
    // The waiting login stays, so the user can try again from the same prompt; the reason is shown there (in PassAuth's own frame or popup), not in the page.
    log.warn("Saving a login failed:", e);
    // The server's storage limit, or its disk running out, in the words every PassAuth app uses (deleting items, then Save again, works).
    const code = codeOf(e);
    return { error: code === QUOTA_EXCEEDED ? QUOTA_TEXT : code === INSUFFICIENT_STORAGE ? STORAGE_TEXT : `PassAuth couldn't save this login. ${messageOf(e)}`, retry: true };
  } finally {
    applying.delete(w.key);
  }
}

/**
 * "Never for this site": what else waits there goes unasked, in every tab and what was typed while locked; `key`: the
 * one just answered. Generated passwords stay (nobody has them otherwise).
 */
async function dropSite(site: string, key: string) {
  const { activeId } = await local.get();
  dropLocked((s) => s.accountId === activeId && saveSite(s.url) === site && s.id !== key);
  for (const [id, p] of await saves.all()) {
    if (p.accountId === activeId && !p.generated && p.nonce !== key && saveSite(p.url) === site) await inTab(tabOf(id), p).remove();
  }
}

/** The host a login was typed on, as it is named to the user. */
const siteOf = (url: string) => (parse(url)?.hostname ?? "").replace(/^www\./, "");

/** The pending save of a tab, for `apply`. */
const inTab = (tabId: number, p: PendingSave): Waiting => ({
  key: p.nonce,
  itemId: p.itemId,
  p,
  // Saving can take a while: a login submitted in this tab meanwhile has its own record and prompt, which stay.
  async remove() {
    const id = saveId(tabId, p.url);
    if ((await saves.get(id))?.nonce === p.nonce) await saves.remove(id);
    forgetNonce(p.nonce);
    await closePrompt(tabId, p.nonce);
  },
  async keepLocked(username, password) {
    keepLocked({ accountId: p.accountId, url: p.url, username, password, tabId, incognito: await isPrivate(tabId) });
    await this.remove();
  },
  async replan(plan) {
    const id = saveId(tabId, p.url);
    if ((await saves.get(id))?.nonce !== p.nonce) return;
    const { addTo: _old, ...rest } = p;
    await saves.put(id, { ...rest, ...plan });
  },
});

/** save:answer: the user's answer in the prompt frame. */
export async function answer(sender: Sender, nonce: string, accept: "save" | "never" | "dismiss", target: string | undefined, edits?: SaveEdits): Promise<SaveAnswer> {
  const { tabId, p } = await promptSave(sender, nonce);
  const r = await apply(inTab(tabId, p), accept, target, edits);
  if ("error" in r) return r;
  if ("again" in r) return { again: { ...offerFields(r.again), theme: (await getSettings()).theme }, notice: r.notice };
  // Inside the page the confirmation names the site the login was typed on (the page's own address), never the vault item.
  const host = hostText(siteOf(p.url));
  if (accept === "never") await notifyTab(tabId, pageText`PassAuth won't ask to save on ${hostText(saveSite(p.url))}. You can change this in PassAuth's settings.`);
  if (r.done === "updated") await notifyTab(tabId, pageText`Login updated for ${host}.`);
  if (r.done === "saved") await notifyTab(tabId, pageText`Login saved for ${host}.`);
  if (r.done === "added") await notifyTab(tabId, pageText`${host} added to your login.`);
  return { done: true };
}

// ------------------------------------------------------------------ the popup's offer

const lockedOffer = (s: LockedSave, plan: NonNullable<LockedSave["plan"]>): PopupSave => ({ id: s.id, whileLocked: true, ...offerFields({ ...s, ...plan }) });

/** saves:offer: the login that waits for an answer in the popup (the vault is open): tab `tabId`'s own first, then the newest one typed while locked (in a private window: only there). */
export async function popupOffer(tabId?: number): Promise<PopupSave | null> {
  const tab = tabId === undefined ? undefined : await chrome.tabs.get(tabId).catch(() => undefined);
  // Reading them also removes one that ran out while the worker slept, and with it the dot on the toolbar icon.
  const p = (await forPopup(tabId, tab?.url))[0];
  if (p) return { id: p.itemId, ...offerFields(p) };
  const { activeId, neverSave } = await local.get();
  const incognito = await isPrivate(tabId);
  for (const s of [...liveLocked()].reverse()) {
    if (s.accountId !== activeId || s.incognito !== incognito || neverSave.includes(saveSite(s.url)) || (await asksAgain(s.tabId, s.url))) continue;
    const plan = await planFor(s.url, s.username, s.password);
    if (plan) {
      s.plan = plan;
      return lockedOffer(s, plan);
    }
    // The vault has exactly this login already: nothing to ask.
    removeLocked(s.id);
  }
  return null;
}

/** saves:answer: the user's answer to `popupOffer`. Nothing is said inside the page: the tab may be on another site by now. */
export async function answerFromPopup(id: string, accept: "save" | "never" | "dismiss", target?: string): Promise<PopupSaveAnswer> {
  const { activeId } = await local.get();
  const s = liveLocked().find((x) => x.id === id && x.accountId === activeId);
  let w: Waiting | undefined;
  let place: string | undefined;
  if (s?.plan) {
    w = {
      key: s.id,
      itemId: s.itemId ?? s.id,
      p: { ...s, ...s.plan },
      async remove() {
        removeLocked(s.id);
      },
      // It waits already.
      async keepLocked(username, password) {
        Object.assign(s, { username, password });
      },
      async replan({ itemId, username, password, ...plan }) {
        s.plan = plan;
        Object.assign(s, { ...(itemId ? { itemId } : {}), ...(username !== undefined ? { username } : {}), ...(password !== undefined ? { password } : {}) });
      },
    };
  } else {
    const found = (await saves.all()).find(([, p]) => p.itemId === id && p.accountId === activeId);
    if (found) w = inTab(tabOf(found[0]), found[1]);
    place = found?.[0];
  }
  if (!w) throw new AppError(EXPIRED, "This login waited too long, so it wasn't saved. Sign in on the site again.");
  const r = await apply(w, accept, target);
  if (!("again" in r)) return r;
  // Asked again, a new login may have got another id: the popup answers with that one.
  const now = place === undefined ? id : ((await saves.get(place))?.itemId ?? id);
  return { again: { id: now, ...(s ? { whileLocked: true } : {}), ...offerFields(r.again) }, notice: r.notice };
}

/** Log a failure to drop pending saves (they expire after two minutes anyway). */
export const dropSavesLogged = (why?: "lock") => void dropSaves(why).catch(logged("Dropping pending saves"));
