/**
 * The vault window's side of the tray panel (src-tauri/src/panel.rs, panel.tsx): it tells the panel what to show and
 * does what the panel asks for. The panel only ever gets `panelModel` (web/src/lib/desktop-panel.ts); a password it
 * asks to copy goes from here straight to the shell's clipboard, never to the panel.
 */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { panelModel, panelPassword, type PanelModel } from "@web/lib/desktop-panel";
import { askEnd } from "@web/lib/leave-guard";
import { filterPath } from "@web/lib/routes";
import { getState, holdsKeys, onVaultChange } from "@web/lib/vault";
import { blocked, lockNow, navigateTo } from "./bridge";
import { savedServer } from "./server";
import { lockIfExpired } from "./timeout";
import { checkForUpdates, installUpdate, onUpdatePhase, updateStaged } from "./updater";

/** A line the panel shows for a moment, with the item it is about. */
export type PanelNote = { text: string; item?: string } | null;
export type PanelView = PanelModel & { note: PanelNote };

const NOTE_MS = 4000;

let started = false;
let note: PanelNote = null;
let noteTimer: number | undefined;
let last = "";

/** `answer`: the shell asked whether this still holds, and waits for it even when nothing changed. */
function publish(answer?: string) {
  const base = savedServer();
  const model = panelModel(started && base ? getState() : base ? null : { ...getState(), status: "logged-out", opening: false }, {
    host: base ? new URL(base).host : "",
    holdsKeys: holdsKeys(),
    update: updateStaged(),
  });
  const view: PanelView = { ...model, note: note?.item && model.state !== "open" ? null : note };
  const text = JSON.stringify(view);
  if (text === last && !answer) return;
  last = text;
  void invoke("panel_publish", { model: view, answer }).catch(() => {
    last = "";
  });
}

function say(next: PanelNote, stays = false) {
  clearTimeout(noteTimer);
  note = next;
  publish();
  if (next && !stays) noteTimer = window.setTimeout(() => say(null), NOTE_MS);
}

/** Root: the saved session is loaded (`true`), or another server is being connected. */
export function panelStarted(on: boolean) {
  started = on;
  publish();
}

async function copy(id: string | null) {
  const password = panelPassword(getState(), id);
  if (!password || !id) return say({ text: "This password isn't available any more." });
  try {
    await invoke("copy_secret", { value: password });
    say({ text: "Password copied. Clipboard clears in 30 seconds.", item: id });
  } catch {
    say({ text: "Copying failed. Open the item and copy it there." });
  }
}

async function check() {
  say({ text: "Checking for updates…" }, true);
  try {
    // An update, or a check that failed, shows its dialog in the window.
    if (!(await checkForUpdates(false))) return say({ text: "You're on the latest version." });
  } catch {
    /* the dialog says it */
  }
  say(null);
  await invoke("panel_open_app");
}

const open = (path: string) => {
  if (!blocked()) navigateTo(path);
};

export function installPanelHost() {
  onVaultChange(() => publish());
  onUpdatePhase(() => publish());
  publish();
  void listen<{ what: string; id: string | null }>("panel-ask", ({ payload: { what, id } }) => {
    // This page's timers run late while its window is hidden.
    lockIfExpired();
    if (what === "fresh") publish(id ?? undefined);
    else if (what === "copy") void copy(id);
    else if (what === "check") void check();
    // Unsaved work in the window: the shell brought it to the front to ask.
    else if (what === "lock") askEnd("lock", () => void lockNow());
    else if (what === "restart") void installUpdate();
    else if (what === "item" && getState().items.some((e) => e.id === id)) open(`${filterPath("all")}/${encodeURIComponent(id!)}`);
    else if (what === "favorites") open(filterPath("favorites"));
    else if (what === "generator") open("/generator");
    else if (what === "account") open("/settings/account");
  });
}
