/**
 * Requests from PassAuth's popup page (popup.html: the toolbar popup, the pop-out window and the passkey
 * confirmation window). Extension pages are PassAuth's own code, so their messages arrive typed (no `parse`).
 */
import { fromBase64 } from "@web/lib/base64";
import type { LoginUrl } from "@web/lib/types";
import { AppError, NOT_FOUND, REVISION_CONFLICT } from "../../shared/errors";
import { logged, loggedAs } from "../../shared/log";
import type { PasskeyWindowApi, PopupApi } from "../../shared/protocol";
import { STATE_CHANGED_KEY, TIMEOUT_REPLACED_KEY } from "../../shared/storage-keys";
import type { ItemList, PopupState, Settings } from "../../shared/types";
import { touch } from "../activity";
import { addSite, addSiteTargets } from "../add-site";
import { forgetFailure, SERVER_UPDATE_TEXT, serverInfo } from "../api";
import { fileAccess, missingFiles, withoutFiles } from "../attachments";
import { copy } from "../clipboard";
import { afterUnlock, orderedMatches } from "../commands";
import { createDeviceRequest, discardDeviceSession, keyDeviceTwoStep, pollDeviceRequest, startDeviceSignIn, verifyDeviceTwoStep } from "../device-sign-in";
import { checkDevice, removeDevice, setDevice, unlockWithDevice } from "../device-unlock";
import { fill } from "../fill";
import { fillProblem } from "../fill-problems";
import { noteGenerated, recentPasswords } from "../generated";
import { ROLLBACK_ITEM_TEXT } from "../item-revs";
import { contentStamp, shownStamp } from "../item-stamp";
import { markUsed } from "../last-used";
import { ensureLive } from "../live-sync";
import { decide, pendingRequest, unlockedRequest } from "../passkey-handler";
import { removePin, setPin, unlockWithPin } from "../pin";
import { accountNotices, allowedTimeout, enforceTimeoutPolicy, type PolicySource, TIMEOUT_LOWERED_KEY } from "../policies";
import type { Handlers } from "../router";
import { answerFromPopup, popupOffer } from "../save-prompt";
import type { SenderKind } from "../senders";
import { answerSignIn, refreshSignInRequests, signInRequests } from "../sign-in-requests";
import { moveSignIn, openQuick } from "../sign-in-window";
import { baseDomain, parse, regexError } from "../site";
import { isHidden } from "../sites";
import { activeId, deviceUnlocks, getSettings, local, scratch } from "../storage";
import { cancelKeySignIn, keyPageOffered, keySignInStatus, resetKeySignIn, startKeySignIn } from "../two-step-key";
import * as vault from "../vault";

const POPUP: readonly SenderKind[] = ["popup"];

/**
 * The websites of a login that are used as regular expressions (match "regex", or "default" while the user's default
 * is regex) and that the core refuses, by index, with the reason: they never match.
 */
function refusedPatterns(urls: readonly LoginUrl[], defaultMatch: Settings["defaultMatch"]): Record<number, string> {
  const out: Record<number, string> = {};
  urls.forEach((u, n) => {
    const pattern = u.match === "regex" || (u.match === "default" && defaultMatch === "regex");
    const error = pattern && u.url ? regexError(u.url) : null;
    if (error) out[n] = error;
  });
  return out;
}

/** What the user turned off on the page's site (hidden there, or never asked to save): the vault list says so. */
async function siteOff(url: string): Promise<ItemList["siteOff"]> {
  const domain = baseDomain(parse(url)?.hostname ?? "");
  const { hiddenSites, neverSave, settings } = await local.get();
  const hidden = isHidden(hiddenSites, domain);
  const never = settings.askToSave && !!domain && neverSave.includes(domain);
  return hidden || never ? { domain, ...(hidden ? { hidden } : {}), ...(never ? { neverSave: never } : {}) } : undefined;
}

const entry = (id: string) => {
  const e = vault.getEntry(id);
  if (!e) throw new AppError(NOT_FOUND, "Item not found.");
  return e;
};

/** The servers' longest vault timeout: a saved choice above it is lowered now (and the timer follows). */
async function applyTimeoutPolicy(source: PolicySource) {
  if (!(await enforceTimeoutPolicy(source).catch(loggedAs(false, "Applying the vault timeout policy")))) return;
  await vault.persistForNever();
  await touch(true);
}

/** What the popup's state leaves out so it never waits: open the vault, and ask the servers for their policies and for changes. */
async function askServers() {
  const open = await vault.ensureUnlocked().catch(loggedAs(false, "Opening the vault"));
  await applyTimeoutPolicy("ask");
  // Signed out, no policy asks its server: what the sign-in screen offers comes from it too.
  const active = (await local.account()).data;
  if (active?.server && !active.tokens) await serverInfo(active.server).catch(loggedAs(null, "Asking the server what it offers"));
  if (!open) return;
  await vault.refreshIfStale().catch(logged("Checking for changes"));
  // Back to a live-sync socket if it was lost (cheap when it is up).
  void ensureLive().catch(logged("Starting live sync"));
  // Sign-ins waiting for approval (at most every 30 s; the socket says when one arrives).
  void refreshSignInRequests().catch(logged("Listing sign-in requests"));
}

/** Ask the servers after the popup got `shown`; when that changed something it shows, tell it (STATE_CHANGED_KEY). */
async function followUp(shown: PopupState) {
  const seen = async (state: PopupState) => JSON.stringify([state, await vault.serverNeedsUpdate()]);
  const before = await seen(shown);
  await askServers();
  if ((await seen(await vault.state())) !== before) await scratch.set(STATE_CHANGED_KEY, Date.now());
}

export const popupHandlers = {
  state: {
    from: POPUP,
    async run({ check }) {
      // Answered from what this browser knows: a server that doesn't answer (a home server without the VPN) must never
      // leave the popup empty.
      await applyTimeoutPolicy("known");
      if (check === "wait") await askServers();
      const state = await vault.state();
      if (check === undefined) void followUp(state).catch(logged("Asking the server for changes"));
      return state;
    },
  },
  setServer: { from: POPUP, run: ({ url }) => vault.setServer(url) },
  login: { from: POPUP, activity: "force", run: ({ email, password, secretKey }) => vault.login(email, password, secretKey) },
  verify2fa: { from: POPUP, activity: "force", run: ({ token, provider, code, remember }) => vault.verifyTwoFactor(token, provider, code, remember) },
  email2fa: { from: POPUP, run: ({ token }) => vault.sendTwoFactorEmail(token) },
  "signIn:pending": { from: POPUP, run: () => vault.pendingSignIn() },
  "signIn:window": { from: POPUP, run: ({ windowId }) => moveSignIn(typeof windowId === "number" ? windowId : undefined) },
  "signIn:cancel": {
    from: POPUP,
    async run() {
      vault.dropPendingSignIn();
      await resetKeySignIn();
    },
  },
  "twoStepKey:start": { from: POPUP, activity: "force", run: ({ email, challenge, remember }) => startKeySignIn(String(email), challenge, remember === true) },
  "twoStepKey:status": { from: POPUP, run: () => keySignInStatus() },
  "twoStepKey:cancel": { from: POPUP, run: () => cancelKeySignIn() },
  unlock: { from: POPUP, activity: "force", run: ({ password, secretKey }) => vault.unlock(password, secretKey) },
  // Every account, like the vault timeout.
  lock: { from: POPUP, run: () => vault.lock() },
  logout: { from: POPUP, run: () => vault.logout() },
  sync: {
    from: POPUP,
    activity: "restart",
    async run() {
      // Asked for by hand: the server is asked now, also if it didn't answer a moment ago.
      forgetFailure((await local.account()).data?.server);
      await vault.sync();
    },
  },
  items: {
    from: POPUP,
    unlock: true,
    async run({ url, tabId }) {
      // Suggestions: the login used last first.
      const suggested = url ? await orderedMatches(url) : [];
      const invitations = vault.invitations();
      const sharing = vault.sharingNotice();
      const rollback = vault.rollbackSummary();
      const manifest = vault.manifestSummary();
      const memory = vault.memoryNotice();
      const notChecked = vault.notCheckedSummary();
      const others = vault.otherItems();
      const outdated = await vault.serverNeedsUpdate();
      const problem = url && tabId !== undefined ? await fillProblem(tabId, url) : undefined;
      const off = url ? await siteOff(url) : undefined;
      const offline = vault.offlineSummary();
      const offlineNotice = vault.offlineNotice();
      return {
        suggested: suggested.map(vault.summarize),
        all: vault.allEntries().map(vault.summarize),
        ...(invitations.count ? { invitations } : {}),
        ...(sharing ? { sharing } : {}),
        ...(rollback ? { rollback } : {}),
        ...(manifest ? { manifest } : {}),
        ...(memory ? { memory } : {}),
        ...(notChecked ? { notChecked } : {}),
        ...(others.length ? { others } : {}),
        ...(outdated ? { serverProblem: SERVER_UPDATE_TEXT } : {}),
        ...(problem ? { fillProblem: problem } : {}),
        ...(off ? { siteOff: off } : {}),
        ...(offline ? { offline } : {}),
        ...(offlineNotice ? { offlineNotice } : {}),
      };
    },
  },
  item: {
    from: POPUP,
    unlock: true,
    async run({ id }) {
      const e = entry(id);
      const errors = refusedPatterns(e.item.login?.urls ?? [], (await getSettings()).defaultMatch);
      return {
        item: e.item,
        stamp: await contentStamp(e.item),
        shown: await shownStamp(e.item),
        vaultName: vault.vaultName(e.vaultId),
        vaultId: e.vaultId,
        ...vault.vaultTrust(e.vaultId),
        canWrite: vault.canWrite(e),
        weakPassword: vault.weakPassword(e.item.login?.password ?? ""),
        ...(Object.keys(errors).length ? { regexErrors: errors } : {}),
        ...(vault.rolledBack(e.id) ? { olderVersion: ROLLBACK_ITEM_TEXT } : {}),
        ...(vault.manifestWarned(e.vaultId) ? { vaultWarning: vault.manifestWarning(e.vaultId) ?? undefined } : {}),
        ...(vault.offlineMark(e.id) ? { offline: vault.offlineMark(e.id) } : {}),
      };
    },
  },
  totp: {
    from: POPUP,
    unlock: true,
    run({ id }) {
      const secret = vault.getEntry(id)?.item.login?.totp;
      if (!secret) throw new AppError(NOT_FOUND, "No setup key.");
      // The popup counts down to `expires` itself and asks again only then.
      return vault.totp(secret);
    },
  },
  fill: { from: POPUP, activity: "restart", run: ({ id, tabId }) => fill(id, tabId) },
  generate: { from: POPUP, activity: "restart", run: ({ mode, options }) => vault.generate(mode, options) },
  // A new item lists no files; an edit keeps the file list as last synced, never the draft's (vault.ts `edited`).
  createItem: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    hold({ item, vaultId, id }, open) {
      if (id) vault.holdForm(open, withoutFiles(item), id, false, vaultId);
    },
    run: ({ item, vaultId, id }, _sender, open) => vault.createItem(withoutFiles(item), vaultId, id, true, open),
  },
  updateItem: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    // The item as the editor loaded it, not merely the newest copy: a change that arrived since is never overwritten unseen.
    hold: ({ id, item, base }, open) => vault.holdForm(open, item, id, true, undefined, String(base)),
    run: ({ id, item, base }, _sender, open) => vault.saveForm(id, item, String(base), open),
  },
  // The star: only the flag, on the item as it is now.
  favorite: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    run: ({ id, favorite }) => vault.changeItem(entry(id).id, (item) => ({ ...item, favorite: favorite === true })),
  },
  "addSite:targets": { from: POPUP, unlock: true, run: ({ url }) => addSiteTargets(url) },
  addSite: { from: POPUP, unlock: true, activity: "restart", run: ({ id, url }) => addSite(id, url) },
  trashItem: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    async run({ id, shown }) {
      const e = vault.getEntry(id);
      // Trashed or deleted elsewhere since the page showed it: nothing is left to do.
      if (!e) return;
      // What the page showed is what goes to the trash, never a version nobody here has seen.
      if ((await shownStamp(e.item)) !== shown) throw new AppError(REVISION_CONFLICT, "Not moved to the trash: this item was changed since you opened it. Here is the latest version.");
      return vault.trashItem(e);
    },
  },
  editorInfo: { from: POPUP, unlock: true, run: () => vault.editorInfo() },
  // The editor asks while the user types (debounced): at most 50 patterns, each checked by the core.
  settings: {
    from: POPUP,
    activity: "force",
    async run({ patch }) {
      if (patch.vaultTimeout !== undefined) {
        // A choice the servers' policies allow (the popup offers only those), and the note about a lowered one goes.
        patch = { ...patch, vaultTimeout: await allowedTimeout(patch.vaultTimeout) };
        await chrome.storage.local.remove([TIMEOUT_LOWERED_KEY, TIMEOUT_REPLACED_KEY]);
      }
      const written = await local.update((l) => ({ settings: { ...l.settings, ...patch } }));
      // Again after saving: a new timeout length applies from now.
      await touch(true);
      await vault.persistForNever();
      // Quick unlock and what a PIN opens after a restart go too (with "Never": in `persistForNever`), after the setting is stored: a setup that finishes now sees it.
      if (patch.timeoutAction === "logout") {
        await deviceUnlocks.removeAll();
        await vault.endPinRecords();
      }
      return written?.settings ?? getSettings();
    },
  },
  "neverSave:remove": {
    from: POPUP,
    activity: "restart",
    async run({ domain }) {
      await local.update((l) => ({ neverSave: l.neverSave.filter((d) => d !== domain) }));
    },
  },
  copy: { from: POPUP, activity: "restart", run: ({ text }) => copy(text) },
  copyField: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    async run({ id, field }) {
      const { login, card } = vault.getEntry(id)?.item ?? {};
      const value =
        field === "totp"
          ? login?.totp
            ? vault.totp(login.totp).code
            : ""
          : ((field === "cardNumber" ? card?.number : field === "cardCode" ? card?.code : field === "username" || field === "password" ? login?.[field] : "") ?? "");
      if (!value) throw new AppError(NOT_FOUND, "Nothing to copy.");
      await copy(value);
      // Copying a login's field counts as using it (suggestions, the right-click menu and the fill shortcut put it first).
      void markUsed(await activeId(), id).catch(logged("Noting the login as used"));
    },
  },
  copyGenerated: {
    from: POPUP,
    unlock: true,
    activity: "restart",
    async run({ text, url }) {
      await copy(text);
      await noteGenerated(text, url).catch(logged("Keeping a generated password"));
    },
  },
  "generated:list": { from: POPUP, unlock: true, run: () => recentPasswords() },
  "account:add": { from: POPUP, activity: "restart", run: () => vault.addAccount() },
  "account:switch": { from: POPUP, activity: "restart", run: ({ id }) => vault.switchAccount(id) },
  "account:cancelAdd": { from: POPUP, activity: "restart", run: () => vault.cancelAddAccount() },
  "account:forgetBrowser": { from: POPUP, activity: "restart", run: () => vault.forgetBrowser() },
  "avatar:set": { from: POPUP, unlock: true, activity: "restart", run: ({ jpeg }) => vault.setAvatar(fromBase64(jpeg)) },
  "avatar:remove": { from: POPUP, unlock: true, activity: "restart", run: () => vault.removeAvatar() },
  securityKeys: { from: POPUP, unlock: true, run: () => vault.securityKeys() },
  "securityKeys:remove": { from: POPUP, unlock: true, activity: "restart", run: ({ id, password }) => vault.removeSecurityKey(id, password) },
  "hiddenSites:remove": {
    from: POPUP,
    activity: "restart",
    async run({ domain }) {
      await local.update((l) => (l.hiddenSites.includes(domain) ? { hiddenSites: l.hiddenSites.filter((d) => d !== domain) } : null));
    },
  },
  // Logins the page couldn't offer to save: typed while PassAuth was locked, or on a site the tab has left since.
  "saves:offer": { from: POPUP, unlock: true, run: ({ tabId }) => popupOffer(tabId) },
  "saves:answer": { from: POPUP, unlock: true, activity: "restart", run: ({ id, accept, target }) => answerFromPopup(String(id), accept, target) },
  afterUnlock: { from: POPUP, unlock: true, run: () => afterUnlock() },
  // Unlocking with a PIN is an unlock (the timer restarts at once); setting one needs the master password in the same request.
  "pin:set": { from: POPUP, unlock: true, activity: "force", run: ({ pin, password }) => setPin(pin, password) },
  "pin:unlock": { from: POPUP, activity: "force", run: ({ pin }) => unlockWithPin(pin) },
  "pin:remove": { from: POPUP, activity: "restart", run: () => removePin() },
  // Quick unlock: setting it up needs the master password in the request that writes the copy; unlocking restarts the timer at once.
  "device:check": { from: POPUP, unlock: true, activity: "force", run: ({ password }) => checkDevice(String(password)) },
  "device:set": { from: POPUP, unlock: true, activity: "force", run: ({ password, credentialId, prf }) => setDevice(String(password), credentialId, prf) },
  "device:unlock": { from: POPUP, activity: "force", run: ({ accountId, credentialId, prf }) => unlockWithDevice(accountId, credentialId, prf) },
  "device:remove": { from: POPUP, activity: "restart", run: () => removeDevice() },
  "device:window": { from: POPUP, run: ({ quick, windowId }) => openQuick(quick === "setup" ? "setup" : "unlock", typeof windowId === "number" ? windowId : undefined) },
  sharingIdentity: { from: POPUP, unlock: true, run: () => vault.sharingIdentity() },
  "sharing:trust": { from: POPUP, unlock: true, activity: "restart", run: ({ userId, fingerprint }) => vault.trustNewKey(userId, fingerprint) },
  "sharing:accept": { from: POPUP, unlock: true, activity: "restart", run: ({ vaultId, token }) => vault.acceptSharedVault(vaultId, token) },
  // "Use the server's copy" and "Reset on this device": the user's own decision, after the popup's confirmation.
  "manifest:accept": { from: POPUP, unlock: true, activity: "restart", run: ({ vaultId, forget }) => vault.acceptServerCopy(vaultId, forget === true) },
  "memory:reset": { from: POPUP, unlock: true, activity: "restart", run: () => vault.resetDeviceMemory() },
  policyNotices: { from: POPUP, run: () => accountNotices() },
  signInRequests: { from: POPUP, unlock: true, run: () => signInRequests() },
  // Answering is the user at work in PassAuth.
  "signInRequests:answer": {
    from: POPUP,
    unlock: true,
    activity: "restart",
    run: ({ id, approve, approval }) =>
      answerSignIn(
        String(id),
        approve === true,
        approval && typeof approval.publicKey === "string" && typeof approval.challenge === "string" && typeof approval.phrase === "string" ? approval : undefined,
      ),
  },
  "deviceSignIn:start": { from: POPUP, run: ({ email }) => startDeviceSignIn(String(email)) },
  "deviceSignIn:create": { from: POPUP, run: ({ account, body }) => createDeviceRequest(account, body) },
  "deviceSignIn:poll": { from: POPUP, run: ({ account, id, accessCode }) => pollDeviceRequest(account, String(id), String(accessCode)) },
  "deviceSignIn:verify2fa": {
    from: POPUP,
    run: ({ account, token, provider, code, remember }) => verifyDeviceTwoStep(account, String(token), String(provider), String(code), remember === true),
  },
  "deviceSignIn:keyPage": { from: POPUP, run: ({ account }) => keyPageOffered(String(account)) },
  "deviceSignIn:verifyKey": { from: POPUP, run: ({ account, token, remember }) => keyDeviceTwoStep(String(account), String(token), remember === true) },
  // Signing in is an unlock: the vault timeout starts from it.
  "deviceSignIn:finish": {
    from: POPUP,
    activity: "force",
    run: ({ account, signIn, typedEmail }) => vault.finishDeviceSignIn(account, signIn, typeof typedEmail === "string" ? typedEmail : undefined),
  },
  "deviceSignIn:discard": { from: POPUP, run: ({ account, accessToken }) => discardDeviceSession(account, String(accessToken)) },
  "offline:list": { from: POPUP, unlock: true, run: () => vault.offlineList() },
  "offline:discard": { from: POPUP, unlock: true, activity: "restart", run: ({ itemId, trash }) => vault.discardOfflineChange(String(itemId), trash === true) },
  "offline:conflict": { from: POPUP, unlock: true, run: ({ itemId }) => vault.offlineConflict(String(itemId)) },
  "offline:resolve": { from: POPUP, unlock: true, activity: "restart", run: ({ itemId, choice, seen }) => vault.resolveOfflineConflict(String(itemId), choice, String(seen)) },
  "files:missing": { from: POPUP, unlock: true, run: ({ id }) => missingFiles(String(id)) },
  // Downloading a file is the user at work in PassAuth.
  "files:access": { from: POPUP, unlock: true, activity: "restart", run: ({ itemId, attachmentId, renew }) => fileAccess(String(itemId), String(attachmentId), renew === true) },
} satisfies Handlers<PopupApi>;

/** The passkey confirmation window (popup.html#passkey=<id>): the same page, so the same sender. */
export const passkeyWindowHandlers = {
  "passkey:pending": { from: POPUP, run: ({ requestId }) => pendingRequest(requestId) },
  // The window's unlock step went through: the request goes on, in the same window.
  "passkey:unlocked": { from: POPUP, unlock: true, run: ({ requestId }) => unlockedRequest(requestId) },
  "passkey:decide": {
    from: POPUP,
    activity: "restart",
    run: ({ requestId, accept, credentialId, fallback, password }) => decide(requestId, accept, credentialId, fallback, password),
  },
} satisfies Handlers<PasskeyWindowApi>;
