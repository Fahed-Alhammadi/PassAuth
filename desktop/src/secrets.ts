/**
 * Keychain entries for the web vault's secrets, one namespace per server so two servers never share a session.
 * Calls are serialised per entry name: the `secret_*` commands run on a blocking thread pool with no ordering,
 * so a delete issued right after a set must not overtake it (unlock → Ctrl+L would otherwise leave live keys behind).
 */
import { invoke } from "@tauri-apps/api/core";
import type { DesktopHooks } from "@web/lib/platform";

let host = "";
let inMemory = false;
/** Without a keychain: the secrets live only while the app runs (`<host>|<key>` → value). */
const memory = new Map<string, string>();

export function setSecretsHost(h: string) {
  host = h;
}

/** The connected server's host, which scopes what the app keeps per server. */
export const secretsHost = () => host;

/** False once the OS keychain turned out to be unavailable and secrets live in memory instead (gone at quit). */
export const keychainAvailable = () => !inMemory;

const name = (key: string) => `${host}|${key}`;

/**
 * Without a keychain (no Secret Service on Linux, say) the app still works, but keeps the session, the Secret Key and
 * the rest in memory only: nothing secret is written to WebView storage, which any process of this user can read. The
 * user signs in again after a restart (Settings → Preferences → "This app" says why).
 */
function fallback(error: unknown): boolean {
  if (String(error) !== "unavailable") return false;
  if (!inMemory) {
    console.warn("Keychain unavailable; keeping secrets in memory only.");
    sweepWebViewSecrets();
  }
  inMemory = true;
  return true;
}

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

const chains = new Map<string, Promise<unknown>>();

/** Run `fn` after every earlier call for the same entry has finished (whatever their outcome). */
function serial<T>(entry: string, fn: () => Promise<T>): Promise<T> {
  const previous = chains.get(entry) ?? Promise.resolve();
  const next = previous.catch(() => {}).then(fn);
  chains.set(entry, next);
  void next.finally(() => {
    if (chains.get(entry) === next) chains.delete(entry);
  });
  return next;
}

function run<T>(command: string, args: { name: string; value?: string }, local: () => T): Promise<T> {
  return serial(args.name, async () => {
    if (inMemory) return local();
    try {
      return await invoke<T>(command, args);
    } catch (e) {
      if (fallback(e)) return local();
      throw e;
    }
  });
}

export const secrets: DesktopHooks["secrets"] = {
  get: (key) => run("secret_get", { name: name(key) }, () => memory.get(name(key)) ?? null),
  set: (key, value) => run("secret_set", { name: name(key), value }, () => void memory.set(name(key), value)),
  delete: (key) => run("secret_delete", { name: name(key) }, () => void memory.delete(name(key))),
  persistent: keychainAvailable,
};
