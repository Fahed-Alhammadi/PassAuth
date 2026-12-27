/**
 * App updates: checked once a day while the app runs (10 s after launch, then an hourly look at whether a day has
 * passed, also after the computer wakes; about an hour after a failure) and on demand. The rules for that are in
 * web/src/lib/desktop-updates.ts. The daily check downloads a new version in the background and then offers "Restart to
 * update"; nothing is installed and the app never restarts without the user choosing it. "Later" is good for a day, or
 * until the next launch. A check the user starts asks before downloading. The updater only
 * accepts downloads signed with the key in tauri.conf.json. The dialog is the web vault's Modal, not a native one.
 */
import { useState, useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { Modal, SheetActions } from "@web/components/ui";
import { HOUR_MS, checkDue, mayOffer } from "@web/lib/desktop-updates";
import { confirmClosing } from "./closing";

const LAST_CHECK_KEY = "desktop.updateCheckedAt";
/** "Later" was chosen: the next launch looks again at once. */
const POSTPONED_KEY = "desktop.updatePostponed";
/** "off" when the user switched the daily check off (Settings → Preferences → "This app"); absent = on. */
const AUTO_KEY = "desktop.autoUpdate";
const AUTO_CHECK_DELAY_MS = 10_000;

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
/** The request for the newest version while it runs: a check started meanwhile waits for the same answer. */
let asking: Promise<Update | null> | null = null;
let installing = false;
/** The last check or download that failed, and the last "Later", in this run (ms). */
let failedAt = 0;
let postponedAt = 0;
let postponedBefore = false;
const subs = new Set<() => void>();

function setPhase(p: Phase) {
  phase = p;
  subs.forEach((fn) => fn());
}

/** For the tray panel: a downloaded update waits for the restart. */
export const updateStaged = () => staged !== null && !installing;
export const onUpdatePhase = (fn: () => void) => void subs.add(fn);

const detailOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Is the daily check (with its background download) on? A check the user starts always runs. */
export const autoUpdateEnabled = () => localStorage.getItem(AUTO_KEY) !== "off";

export function setAutoUpdate(on: boolean) {
  if (on) {
    localStorage.removeItem(AUTO_KEY);
    void runCheck("silent").catch(() => {});
  } else localStorage.setItem(AUTO_KEY, "off");
}

/** Every hour: offer a downloaded version again a day after "Later", and the daily check if it is time for it. */
function lookIfDue() {
  if (autoUpdateEnabled()) offerStaged();
  const checkedAt = Number(localStorage.getItem(LAST_CHECK_KEY)) || 0;
  if (checkDue(Date.now(), { auto: autoUpdateEnabled(), checkedAt, failedAt, postponedBefore })) runCheck("silent").catch(() => {});
}

export function installUpdateChecks() {
  postponedBefore = localStorage.getItem(POSTPONED_KEY) !== null;
  localStorage.removeItem(POSTPONED_KEY);
  // A moment after the launch and after the computer woke: the network may still be on its way.
  setTimeout(lookIfDue, AUTO_CHECK_DELAY_MS);
  setInterval(lookIfDue, HOUR_MS);
  void listen("system-wake", () => setTimeout(lookIfDue, AUTO_CHECK_DELAY_MS));
}

/** Resolves with the available version or null; shows the dialog when an update exists or the check fails. */
export const checkForUpdates = (tellUpToDate: boolean) => runCheck(tellUpToDate ? "all" : "problems");

/** Ask for the newest version, once for everyone who waits for it. */
function newest(): Promise<Update | null> {
  asking ??= check()
    .then((update) => {
      localStorage.setItem(LAST_CHECK_KEY, String(Date.now()));
      failedAt = 0;
      postponedBefore = false;
      // Already downloaded: don't fetch it twice.
      found = update && staged?.version === update.version ? staged : update;
      return found;
    })
    .catch((e) => {
      failedAt = Date.now();
      throw e;
    })
    .finally(() => {
      asking = null;
    });
  return asking;
}

/** What the dialog reports: the daily check only an update, Settings also failures, the menus everything. */
async function runCheck(report: "silent" | "problems" | "all"): Promise<string | null> {
  // The dialog shows the installation: nothing takes its place.
  if (installing) return found?.version ?? null;
  if (report === "all") setPhase({ kind: "checking" });
  try {
    const update = await newest();
    if (installing) return update?.version ?? null;
    if (report === "silent") {
      if (update === staged) offerStaged();
      else if (update) downloadInBackground(update);
    } else if (update) setPhase({ kind: update === staged ? "ready" : "available", version: update.version });
    else setPhase({ kind: report === "all" ? "current" : "idle" });
    return update?.version ?? null;
  } catch (e) {
    if (report !== "silent" && !installing)
      setPhase({ kind: "error", message: "Couldn't check for updates. Check your connection and try again.", detail: detailOf(e) });
    throw e;
  }
}

/** Offer the downloaded version, unless a dialog is open (then when it closes) or the user said "Later" today. */
function offerStaged() {
  if (staged && phase.kind === "idle" && mayOffer(Date.now(), postponedAt)) setPhase({ kind: "ready", version: staged.version });
}

/** The daily check found `update`: fetch it quietly, then offer the restart. A failed download is tried again later. */
function downloadInBackground(update: Update) {
  if (fetching || staged?.version === update.version) return;
  fetching = update
    .download()
    .then(() => {
      staged = update;
      subs.forEach((fn) => fn());
      offerStaged();
    })
    .catch(() => {
      failedAt = Date.now();
      localStorage.removeItem(LAST_CHECK_KEY);
    })
    .finally(() => {
      fetching = null;
    });
}

/** "Later" or "Not now": keep a download for this run and ask again in a day, or at the next launch. */
function postpone() {
  postponedAt = Date.now();
  localStorage.setItem(POSTPONED_KEY, "1");
  setPhase({ kind: "idle" });
}

/** Download and install the update from the last check (checking first if there is none), then restart. */
export async function installUpdate() {
  if (installing) return;
  found ??= staged;
  if (!found) {
    await runCheck("all");
    if (!found) return;
  }
  const wanted = found;
  setPhase({ kind: "idle" });
  if (!(await confirmClosing("update"))) return postpone();
  if (installing) return;
  installing = true;
  // Shown at once, also while the background download is still running.
  setPhase({ kind: "downloading", version: wanted.version, downloaded: 0, total: null });
  try {
    if (fetching) await fetching;
    const update = staged?.version === wanted.version ? staged : wanted;
    if (update !== staged) {
      let downloaded = 0;
      await update.download((event) => {
        if (event.event === "Started") setPhase({ kind: "downloading", version: update.version, downloaded: 0, total: event.data.contentLength ?? null });
        else if (event.event === "Progress" && phase.kind === "downloading") {
          downloaded += event.data.chunkLength;
          setPhase({ ...phase, downloaded });
        }
      });
      staged = update;
    }
    setPhase({ kind: "downloading", version: update.version, downloaded: 0, total: null });
    // The updater restarts the app with this run's arguments (on Windows the installer does, ending this process): an
    // app started by the login item would come back hidden in the tray. Ask the shell to show the window once on the
    // next launch; it also clears a copied secret now.
    await invoke("prepare_relaunch", { show: true }).catch(() => {});
    // Fedora's `rpm` refuses packages without an OpenPGP signature: the shell installs those itself.
    if (!(await invoke<boolean>("install_strict_rpm", { version: update.version }))) await update.install();
    await invoke("restart_after_update");
  } catch (e) {
    await invoke("prepare_relaunch", { show: false }).catch(() => {});
    found = null;
    staged = null;
    setPhase({ kind: "error", message: "Couldn't install the update. Try again later.", detail: detailOf(e) });
  } finally {
    installing = false;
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
    if (p.kind === "ready" || p.kind === "available") return postpone();
    if (p.kind === "downloading") return;
    setPhase({ kind: "idle" });
    offerStaged();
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
