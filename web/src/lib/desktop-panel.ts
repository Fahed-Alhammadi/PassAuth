/**
 * What the desktop app's tray panel shows (desktop/src/panel.tsx). Built in the vault window and handed over whole, so
 * this is the one place that decides what leaves it: names, second lines and ids of a few favorites while the vault is
 * open, and nothing about the account or its items otherwise. Never a password or a code. Pure.
 */
import { initialsOf } from "./avatar";
import { subtitle } from "./item-subtitle";
import { isTrashed, type VaultEntry } from "./types";
import type { State } from "./vault";

/** Favorites the panel lists; the rest is one click away in the window. */
export const PANEL_ITEMS = 4;

export interface PanelItem {
  id: string;
  name: string;
  sub: string;
  /** It has a password to copy. */
  password: boolean;
}

export type PanelState = "starting" | "opening" | "unreachable" | "out" | "locked" | "two-step" | "open";

export interface PanelModel {
  state: PanelState;
  /** The keys are open (also behind the two-step screen): Lock is offered. */
  lockable: boolean;
  /** A downloaded update waits for a restart. */
  update: boolean;
  /** Only while the vault is open. */
  open?: { host: string; initials: string; items: PanelItem[]; more: boolean };
}

const STATES: Record<State["status"], PanelState> = {
  loading: "opening",
  unreachable: "unreachable",
  "logged-out": "out",
  locked: "locked",
  unlocked: "open",
  "two-step": "two-step",
};

const listItem = (e: VaultEntry): PanelItem => ({
  id: e.id,
  name: e.item.name || "Untitled",
  sub: subtitle(e.item),
  password: !!e.item.login?.password,
});

export function panelModel(
  vault: Pick<State, "status" | "opening" | "items" | "name" | "email"> | null,
  more: { host: string; holdsKeys: boolean; update: boolean },
): PanelModel {
  const update = more.update;
  if (!vault) return { state: "starting", lockable: false, update };
  const state = vault.opening && vault.status !== "unlocked" ? "opening" : STATES[vault.status];
  const lockable = vault.status === "unlocked" || vault.opening || (vault.status === "two-step" && more.holdsKeys);
  if (state !== "open") return { state, lockable, update };
  const favorites = vault.items.filter((e) => e.item.favorite && !isTrashed(e));
  return {
    state,
    lockable,
    update,
    open: {
      host: more.host,
      initials: initialsOf(vault.name, vault.email),
      items: favorites.slice(0, PANEL_ITEMS).map(listItem),
      more: favorites.length > PANEL_ITEMS,
    },
  };
}

/** The password the panel asked to copy, looked up now: null when the vault closed, or the item changed or went. */
export function panelPassword(vault: Pick<State, "status" | "items">, id: string | null): string | null {
  if (vault.status !== "unlocked") return null;
  const entry = vault.items.find((e) => e.id === id && e.item.favorite && !isTrashed(e));
  return entry?.item.login?.password || null;
}
