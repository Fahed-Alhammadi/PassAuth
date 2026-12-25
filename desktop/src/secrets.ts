/**
 * Keychain entries for the web vault's secrets, one namespace per server so two servers never share a session. The
 * rules (order of calls, a keychain that refuses, deletes that must still happen) are in web/src/lib/desktop-keychain.ts.
 *
 * Without a keychain (no Secret Service on Linux, say) the app still works, but keeps the session, the Secret Key and
 * the rest in memory only: nothing secret is written to WebView storage, which any process of this user can read. The
 * user signs in again after a restart (Settings → Preferences → "This app" says why).
 */
import { invoke } from "@tauri-apps/api/core";
import { KeychainStore } from "@web/lib/desktop-keychain";
import type { DesktopHooks } from "@web/lib/platform";

/** Names of entries that still have to be deleted from the keychain (`<host>|pa.keys`): names, never a secret. */
const OWED_KEY = "desktop.keychainDeletes";

let host = "";

export function setSecretsHost(h: string) {
  host = h;
}

/** The connected server's host, which scopes what the app keeps per server. */
export const secretsHost = () => host;

const name = (key: string) => `${host}|${key}`;

/** Earlier versions kept the secrets in WebView storage without a keychain (`<host>|pa.*`): remove what is left. */
function sweepWebViewSecrets() {
  try {
    const old: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && /^[^|]+\|pa\./.test(k)) old.push(k);
    }
    for (const k of old) localStorage.removeItem(k);
  } catch {
    /* no WebView storage: nothing to remove */
  }
}

const store = new KeychainStore(
  {
    get: (name) => invoke<string | null>("secret_get", { name }),
    set: (name, value) => invoke<void>("secret_set", { name, value }),
    delete: (name) => invoke<void>("secret_delete", { name }),
  },
  {
    owed: {
      load() {
        try {
          const list: unknown = JSON.parse(localStorage.getItem(OWED_KEY) ?? "[]");
          return Array.isArray(list) ? list.filter((n): n is string => typeof n === "string") : [];
        } catch {
          return [];
        }
      },
      save(names) {
        try {
          if (names.length) localStorage.setItem(OWED_KEY, JSON.stringify(names));
          else localStorage.removeItem(OWED_KEY);
        } catch {
          /* storage unavailable: remembered for this run */
        }
      },
    },
    onMemory() {
      console.warn("Keychain unavailable; keeping secrets in memory only.");
      sweepWebViewSecrets();
    },
  },
);

/** False while the OS keychain can't be used and secrets live in memory instead (gone at quit). */
export const keychainAvailable = () => store.available;

/** This computer has no keychain; with `keychainAvailable` false and this too, it is locked or refuses access for now. */
export const keychainMissing = () => store.noKeychain;

/** Whether the keychain may hold something for `key` that couldn't be read. */
export const keychainUnsure = (key: string) => store.unsure(name(key));

/** See `KeychainStore.recover`: true when this run went back from memory to the keychain. */
export const recoverKeychain = () => store.recover();

export const secrets: DesktopHooks["secrets"] = {
  get: (key) => store.get(name(key)),
  set: (key, value) => store.set(name(key), value),
  delete: (key) => store.delete(name(key)),
  persistent: keychainAvailable,
  missing: keychainMissing,
};
