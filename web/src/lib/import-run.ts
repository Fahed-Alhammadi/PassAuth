/**
 * The import that is running, or how the last one ended. It lives outside the Import page, so progress and a failure
 * are also seen after the user leaves that page (`ImportRunNotice` in Shell). It keeps counts, the vault's id and the
 * error text, never an item: those stay with the page that read the file.
 */
import { useSyncExternalStore } from "react";
import { errorMessage } from "./api";
import { holdPage } from "./leave-guard";
import type { Item } from "./types";
import { getState, importItems, onVaultChange, type ImportLimits } from "./vault";

export interface ImportRun {
  state: "running" | "stopped" | "done";
  vaultId: string;
  /** Items of the whole import, and how many the server has confirmed. */
  total: number;
  done: number;
  /** Why it stopped. */
  error: string | null;
}

/** An error or a core warning (terse lower-case notes) as a sentence. */
export function sentence(s: string) {
  const t = s.trim();
  if (!t) return t;
  const up = t[0].toUpperCase() + t.slice(1);
  return /[.!?]$/.test(up) ? up : `${up}.`;
}

let run: ImportRun | null = null;
const listeners = new Set<() => void>();
function set(next: ImportRun | null) {
  run = next;
  listeners.forEach((fn) => fn());
}
const subscribe = (fn: () => void) => {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
};
export const importRun = () => run;
export const useImportRun = () => useSyncExternalStore(subscribe, importRun, importRun);

/** Forget how the last import ended (a running one stays). */
export function dismissImport() {
  if (run?.state !== "running") set(null);
}

/**
 * Import `items` under `ids` (kept by the caller: trying the same items again under the same ids can't store them
 * twice). `before`: how many items of the same import were saved earlier. Never throws; the error thrown is in `cause`.
 */
export async function startImport(o: { vaultId: string; items: Item[]; ids: string[]; before?: number; limits?: ImportLimits }): Promise<ImportRun & { cause?: unknown }> {
  if (run?.state === "running") throw new Error("Another import is still running. Wait until it finishes.");
  const before = o.before ?? 0;
  let mine: ImportRun = { state: "running", vaultId: o.vaultId, total: before + o.items.length, done: before, error: null };
  /** Show `next`, unless this import was forgotten meanwhile (signed out). */
  const show = (next: ImportRun) => {
    if (run === mine) set(next);
    mine = next;
  };
  set(mine);
  const release = holdPage();
  try {
    await importItems(o.vaultId, o.items, (n) => show({ ...mine, done: before + n }), o.limits, o.ids);
    show({ ...mine, state: "done" });
    return mine;
  } catch (cause) {
    // Every item saved and only the sync after it failed: that is a finished import.
    if (mine.done >= mine.total) show({ ...mine, state: "done" });
    else show({ ...mine, state: "stopped", error: sentence(errorMessage(cause)) });
    return { ...mine, cause };
  } finally {
    release();
  }
}

// Another account may sign in next: it must not see this one's import.
onVaultChange(() => {
  if (run && getState().status === "logged-out") set(null);
});
