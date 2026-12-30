/** Per-browser display preferences for the web vault (not synced). */
import { useSyncExternalStore } from "react";
import { tidyGeneratorSettings, type GeneratorSettings } from "./generator";
import { localGet, localSet } from "./local-store";
import { WEB_LOCK_MINUTES } from "./policies";

const ICONS = "passauth.showIcons";
const listeners = new Set<() => void>();

export function getShowIcons() {
  try {
    return localStorage.getItem(ICONS) !== "0";
  } catch {
    return true;
  }
}

export function setShowIcons(show: boolean) {
  try {
    localStorage.setItem(ICONS, show ? "1" : "0");
  } catch {
    /* storage unavailable: keep the default */
  }
  listeners.forEach((l) => l());
}

export const useShowIcons = () =>
  useSyncExternalStore((cb) => {
    listeners.add(cb);
    return () => listeners.delete(cb);
  }, getShowIcons);

export type Theme = "system" | "light" | "dark";
const THEME = "passauth.theme";

export function getTheme(): Theme {
  try {
    const t = localStorage.getItem(THEME);
    return t === "light" || t === "dark" ? t : "system";
  } catch {
    return "system";
  }
}

let themeHook: ((theme: Theme) => void) | null = null;
/** Desktop app: follow the page theme with the native window (title bar, dialogs). */
export function onThemeChange(fn: (theme: Theme) => void) {
  themeHook = fn;
}

/** Apply the theme to the page (html[data-theme]); "system" follows the OS. */
export function applyTheme(theme: Theme = getTheme()) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
  themeHook?.(theme);
}

/**
 * Marks the page (html.wide-bars) when scrollbars take room of their own (Windows, a mouse on a Mac): app.css then
 * keeps them inside the panels' round corners. Where they lie over the content and hide by themselves, the system's stay.
 */
export function markScrollbars() {
  const box = document.createElement("div");
  box.style.cssText = "position:absolute;visibility:hidden;width:60px;height:60px;overflow:scroll";
  document.body.append(box);
  document.documentElement.classList.toggle("wide-bars", box.offsetWidth > box.clientWidth);
  box.remove();
}

export function setTheme(theme: Theme) {
  try {
    localStorage.setItem(THEME, theme);
  } catch {
    /* storage unavailable: applies to this page only */
  }
  applyTheme(theme);
  listeners.forEach((l) => l());
}

export const useTheme = () =>
  useSyncExternalStore((cb) => {
    listeners.add(cb);
    return () => listeners.delete(cb);
  }, getTheme);

const LOCK = "passauth.lockMinutes";

/** The idle lock chosen in this browser, in minutes (`webLockMinutes` applies the server's limit). */
export function getLockMinutes(): number {
  const n = Number(localGet(LOCK) ?? NaN);
  return Number.isInteger(n) && n >= 1 && n <= WEB_LOCK_MINUTES ? n : WEB_LOCK_MINUTES;
}
export function setLockMinutes(minutes: number) {
  localSet(LOCK, String(minutes));
  listeners.forEach((l) => l());
}
/** Also follows a change made in another tab, so a shorter time holds there too. */
export const useLockMinutes = () =>
  useSyncExternalStore((cb) => {
    listeners.add(cb);
    window.addEventListener("storage", cb);
    return () => {
      listeners.delete(cb);
      window.removeEventListener("storage", cb);
    };
  }, getLockMinutes);

const GENERATOR = "passauth.generator";

/** The generator's options as last used in this browser. Never a password it made. */
export function getGeneratorSettings(): GeneratorSettings {
  try {
    return tidyGeneratorSettings(JSON.parse(localGet(GENERATOR) ?? "null"));
  } catch {
    return tidyGeneratorSettings(null);
  }
}
export const setGeneratorSettings = (s: GeneratorSettings) => localSet(GENERATOR, JSON.stringify(tidyGeneratorSettings(s)));
