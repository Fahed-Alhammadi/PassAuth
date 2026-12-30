/** What the web vault asks the desktop app to do for it (see web/src/lib/platform.ts). */
import { getVersion } from "@tauri-apps/api/app";
import { invoke } from "@tauri-apps/api/core";
import { toast } from "@web/components/ui";
import { forgetSecrets, type DesktopHooks } from "@web/lib/platform";
import { EMAIL_KEY, deleteOfflineChanges, getState, logout } from "@web/lib/vault";
import { secretStore } from "@web/lib/platform";
import { forgetNames } from "@web/lib/adopt-email";
import { adoptOldRosters } from "@web/lib/roster-memory";
import { server } from "@web/lib/server";
import { isTrustMemoryKey } from "@web/lib/signing";
import { confirmChangeServer, requestChangeServer } from "./Root";
import { secrets } from "./secrets";
import { clearPersistedKeys, loadSystemLock, vaultTimeoutHook } from "./timeout";
import { checkForUpdates, installUpdate } from "./updater";
import { appHook } from "./app";
import { clearAutofillHandoff } from "./handoff";
import { saveBytes } from "./transfers";
import { offlineChanges } from "./offline";

/** Why a save failed; "vault-locked" is the shell's word for a vault that locked while the save dialog was open. */
const notSaved = (e: unknown) =>
  e === "vault-locked" ? "The vault locked while the save dialog was open, so nothing was saved." : "Couldn't save the file. Choose another folder.";

const isMac = navigator.platform.startsWith("Mac");

/** Sign out and forget everything of this server kept in the WebView, so nothing of it is used on the next one. */
export async function changeServer() {
  if (getState().status !== "logged-out" && !(await confirmChangeServer())) return;
  clearPersistedKeys();
  // The dialog warned about changes that haven't been sent: they belong to this server and go with it.
  await deleteOfflineChanges();
  await logout();
  await clearAutofillHandoff();
  // The keychain entries are per server (`<host>|pa.*`): remove the old server's, or they'd pile up forever.
  // A new Secret Key the user hasn't confirmed as saved (`pending-key.ts`) stays in the keychain: it may be the only copy.
  await Promise.all(forgetNames(secretStore.get(EMAIL_KEY) ?? "", true).map((key) => secretStore.set(key, null)));
  forgetSecrets();
  // Signed sharing's trust memory stays: it is kept per server and account (`<server>|<account>`), so another server's
  // or account's never mixes in, and coming back to this server must not start from a device that remembers nothing.
  adoptOldRosters(server.origin(), Object.keys(localStorage));
  Object.keys(localStorage)
    .filter((k) => k.startsWith("pa.") && !isTrustMemoryKey(k))
    .forEach((k) => localStorage.removeItem(k));
  requestChangeServer();
}

/**
 * The account is gone and signed out: what a sign-out keeps for the next sign-in goes too, and the AutoFill and Safari
 * extensions no longer offer it. (Signed sharing's trust memory stays, as on Change server; it holds no secret.)
 */
async function accountDeleted(email: string) {
  await clearAutofillHandoff();
  // After an email change on another device, what is kept here may still be under the address from before.
  const keys = new Set([...forgetNames(email, false), ...forgetNames(secretStore.get(EMAIL_KEY) ?? email, false)]);
  await Promise.all([...keys].map((key) => secretStore.set(key, null)));
}

export async function hooks(): Promise<DesktopHooks> {
  await loadSystemLock();
  return {
    version: await getVersion(),
    lockShortcut: isMac ? "⌘L" : "Ctrl+L",
    changeServer,
    accountDeleted,
    checkForUpdates,
    installUpdate,
    async saveFile(filename, content) {
      try {
        const saved = await invoke<boolean>("save_file", { filename, content });
        if (saved) toast("Saved");
        return saved;
      } catch (e) {
        toast(notSaved(e));
        return false;
      }
    },
    async saveBytes(filename, blob) {
      try {
        const saved = await saveBytes(filename, blob);
        if (saved) toast("Saved");
        return saved;
      } catch (e) {
        toast(notSaved(e));
        return false;
      }
    },
    copySecret: (value) => invoke("copy_secret", { value }),
    openUrl: (url) => invoke("open_link", { url }),
    securityKeyHandOff: true,
    secrets,
    vaultTimeout: vaultTimeoutHook,
    app: await appHook(),
    offlineChanges,
  };
}
