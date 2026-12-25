/**
 * Shortcuts and the web view's own menu.
 * - The app menu's shortcuts normally never reach the page. Some do: "+" typed with Shift or on the number pad, and on
 *   Windows possibly any while the web view has the keyboard. They are passed on to the shell, which runs the same menu
 *   item and counts one that came both ways once (`menu-key`, `EchoGuard` in shell.rs).
 * - The web view's context menu offers Reload, which locks the vault and loses what was typed: it stays only where it is
 *   useful, in text fields and on selected text.
 */
import { emit } from "@tauri-apps/api/event";

const platform = navigator.platform;
const mac = platform.startsWith("Mac");
const windows = platform.startsWith("Win");

/** The menu item a key press means when it reached the page; null: not one of ours. */
function menuItem(e: KeyboardEvent): string | null {
  if (e.altKey || !(mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey)) return null;
  if (e.key === "+") return "zoom-in";
  if (e.code === "NumpadSubtract") return "zoom-out";
  if (!windows || e.shiftKey) return null;
  return { "=": "zoom-in", "-": "zoom-out", "0": "zoom-actual", f: "find", n: "new-item", ",": "settings", l: "lock" }[e.key.toLowerCase()] ?? null;
}

const reloads = (e: KeyboardEvent) => e.key === "F5" || (e.key.toLowerCase() === "r" && (mac ? e.metaKey : e.ctrlKey) && !e.altKey);

export function installKeys() {
  window.addEventListener("keydown", (e) => {
    const id = menuItem(e);
    if (id) {
      e.preventDefault();
      void emit("menu-key", id);
    } else if (import.meta.env.PROD && reloads(e)) e.preventDefault();
  });
  if (!import.meta.env.PROD) return;
  window.addEventListener("contextmenu", (e) => {
    const field = e.target instanceof Element && e.target.closest("input, textarea, [contenteditable]");
    if (!field && !getSelection()?.toString()) e.preventDefault();
  });
}
