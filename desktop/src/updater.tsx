/**
 * App updates: checked 10 s after launch (at most once a day) and on demand. The daily check downloads a new
 * version in the background and then offers "Restart to update"; nothing is installed and the app never
 * restarts without the user choosing it. A check the user starts asks before downloading. The updater only
 * accepts downloads signed with the key in tauri.conf.json. The dialog is the web vault's Modal, not a native one.
 */
import { useState, useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { Modal, SheetActions } from "@web/components/ui";

const LAST_CHECK_KEY = "desktop.updateCheckedAt";
/** "off" when the user switched the daily check off (Settings → Preferences → "This app"); absent = on. */
const AUTO_KEY = "desktop.autoUpdate";
const AUTO_CHECK_DELAY_MS = 10_000;
const AUTO_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;

type Phase =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "current" }
  | { kind: "available"; version: string }
  /** downloaded and verified by the daily check: one click installs it and restarts */
  | { kind: "ready"; version: string }
  | { kind: "downloading"; version: string; downloaded: number; total: number | null }
  | { kind: "error"; message: string; detail: string };

let phase: Phase = { kind: "idle" };
let found: Update | null = null;
/** The update the daily check has downloaded, waiting for the user to restart. */
let staged: Update | null = null;
/** The background download while it runs. */
let fetching: Promise<void> | null = null;
let running = false;
const subs = new Set<() => void>();

function setPhase(p: Phase) {
  phase = p;
  subs.forEach((fn) => fn());
}

const detailOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Is the daily check (with its background download) on? A check the user starts always runs. */
export const autoUpdateEnabled = () => localStorage.getItem(AUTO_KEY) !== "off";

export function setAutoUpdate(on: boolean) {
  if (on) localStorage.removeItem(AUTO_KEY);
  else localStorage.setItem(AUTO_KEY, "off");
}

export function scheduleUpdateCheck() {
  if (!autoUpdateEnabled()) return;
  if (Date.now() - (Number(localStorage.getItem(LAST_CHECK_KEY)) || 0) < AUTO_CHECK_INTERVAL_MS) return;
  setTimeout(() => runCheck("silent").catch(() => {}), AUTO_CHECK_DELAY_MS);
}

/** Resolves with the available version or null; shows the dialog when an update exists or the check fails. */
export const checkForUpdates = (tellUpToDate: boolean) => runCheck(tellUpToDate ? "all" : "problems");

/** What the dialog reports: the daily check only an update, Settings also failures, the menus everything. */
async function runCheck(report: "silent" | "problems" | "all"): Promise<string | null> {
  if (running) return found?.version ?? null;
  running = true;
  if (report === "all") setPhase({ kind: "checking" });
  try {
    found = await check();
    localStorage.setItem(LAST_CHECK_KEY, String(Date.now()));
    if (found && staged?.version === found.version) {
      found = staged; // already downloaded: don't fetch it twice
      setPhase({ kind: "ready", version: found.version });
    } else if (found && report === "silent") downloadInBackground(found);
    else if (found) setPhase({ kind: "available", version: found.version });
    else setPhase({ kind: report === "all" ? "current" : "idle" });
    return found?.version ?? null;
  } catch (e) {
    if (report !== "silent") setPhase({ kind: "error", message: "Couldn't check for updates. Check your connection and try again.", detail: detailOf(e) });
    throw e;
  } finally {
    running = false;
  }
}

/**
 * The daily check found `update`: fetch it quietly, then offer the restart. A failed download stays quiet and
 * the next launch checks again.
 */
function downloadInBackground(update: Update) {
  if (fetching || staged?.version === update.version) return;
  fetching = update
    .download()
    .then(() => {
      staged = update;
      // Don't replace a dialog the user is looking at; the next check offers the restart.
      if (phase.kind === "idle") setPhase({ kind: "ready", version: update.version });
    })
    .catch(() => localStorage.removeItem(LAST_CHECK_KEY))
    .finally(() => {
      fetching = null;
    });
}

/** "Later" on the restart offer: keep the download for this run and ask again at the next launch. */
function postpone() {
  localStorage.removeItem(LAST_CHECK_KEY);
  setPhase({ kind: "idle" });
}

/** Download and install the update from the last check (checking first if there is none), then restart. */
export async function installUpdate() {
  if (fetching) await fetching;
  if (!found) {
    await runCheck("all");
    if (!found) return;
  }
  const update = found;
  let downloaded = 0;
  setPhase({ kind: "downloading", version: update.version, downloaded: 0, total: null });
  // The updater restarts the app with this run's arguments (on Windows the installer does): an app started by
  // the login item would come back hidden in the tray. Ask the shell to show the window once on the next launch.
  await invoke("prepare_relaunch", { show: true }).catch(() => {});
  try {
    if (update === staged) await update.install();
    else await update.downloadAndInstall((event) => {
      if (event.event === "Started") setPhase({ kind: "downloading", version: update.version, downloaded: 0, total: event.data.contentLength ?? null });
      else if (event.event === "Progress" && phase.kind === "downloading") {
        downloaded += event.data.chunkLength;
        setPhase({ ...phase, downloaded });
      }
    });
    await relaunch();
  } catch (e) {
    await invoke("prepare_relaunch", { show: false }).catch(() => {});
    found = null;
    staged = null;
    setPhase({ kind: "error", message: "Couldn't install the update. Try again later.", detail: detailOf(e) });
  }
}

const subscribe = (fn: () => void) => {
  subs.add(fn);
  return () => {
    subs.delete(fn);
  };
};

export function UpdateDialog() {
  const p = useSyncExternalStore(subscribe, () => phase);
  const [showDetail, setShowDetail] = useState(false);
  if (p.kind === "idle") return null;
  const close = () => {
    if (p.kind === "ready") postpone();
    else if (p.kind !== "downloading") setPhase({ kind: "idle" });
  };
  const title =
    p.kind === "checking"
      ? "Checking for updates…"
      : p.kind === "current"
        ? "You're on the latest version"
        : p.kind === "available"
          ? `PassAuth ${p.version} is available`
          : p.kind === "ready"
            ? `PassAuth ${p.version} is ready to install`
            : p.kind === "downloading"
            ? `Updating to PassAuth ${p.version}`
            : "Update check failed";
  const pct = p.kind === "downloading" && p.total ? Math.min(100, Math.round((p.downloaded / p.total) * 100)) : null;
  return (
    <Modal title={title} subtitle={p.kind === "available" || p.kind === "ready" || p.kind === "downloading" ? "App update" : undefined} icon={p.kind === "error" ? "info" : "download"} closable={p.kind !== "downloading"} onClose={close}>
      {p.kind === "checking" && <p className="card-text">Looking for a newer version.</p>}
      {p.kind === "current" && (
        <>
          <p className="card-text">PassAuth checks again once a day.</p>
          <SheetActions>
            <button type="button" className="btn btn-primary btn-block" onClick={close} data-autofocus="">
              Done
            </button>
          </SheetActions>
        </>
      )}
      {p.kind === "available" && (
        <>
          <p className="card-text">PassAuth closes and reopens when it's done.</p>
          <SheetActions
            quiet={
              <button type="button" className="btn btn-text" onClick={close}>
                Not now
              </button>
            }
          >
            <button type="button" className="btn btn-primary btn-block" onClick={() => void installUpdate()} data-autofocus="">
              Install and restart
            </button>
          </SheetActions>
        </>
      )}
      {p.kind === "ready" && (
        <>
          <p className="card-text">The update is downloaded. PassAuth closes and reopens to finish.</p>
          <SheetActions
            quiet={
              <button type="button" className="btn btn-text" onClick={close}>
                Later
              </button>
            }
          >
            <button type="button" className="btn btn-primary btn-block" onClick={() => void installUpdate()} data-autofocus="">
              Restart to update
            </button>
          </SheetActions>
        </>
      )}
      {p.kind === "downloading" && (
        <>
          <p className="card-text">PassAuth closes and reopens when it's done.</p>
          <progress className="update-bar" value={pct ?? undefined} max={100} aria-label="Download progress" />
          <p className="small muted">{pct === null ? (p.total === null && staged ? "Installing…" : "Downloading…") : `${pct}%`}</p>
        </>
      )}
      {p.kind === "error" && (
        <>
          <p className="card-text">{p.message}</p>
          <details className="update-detail" open={showDetail} onToggle={(e) => setShowDetail(e.currentTarget.open)}>
            <summary className="small muted">Details</summary>
            <pre className="small">{p.detail}</pre>
          </details>
          <SheetActions>
            <button type="button" className="btn btn-primary btn-block" onClick={close} data-autofocus="">
              Close
            </button>
          </SheetActions>
        </>
      )}
    </Modal>
  );
}
