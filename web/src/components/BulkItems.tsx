/** Changes to several items: confirm, then progress, then what couldn't be changed. The work itself is lib/bulk.ts. */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { matchPath, useLocation, useNavigate } from "react-router";
import { runBulk, toFolder, toVault, type BulkResult, type ItemAction } from "../lib/bulk";
import { holdPage, type LeaveQuestion } from "../lib/leave-guard";
import { filterPath } from "../lib/routes";
import { isTrashed } from "../lib/types";
import { getState, useVault } from "../lib/vault";
import { savedText } from "./OfflineChanges";
import { ErrorText, Icon, Modal, SheetActions, toast, type IconName } from "./ui";
import "../styles/tools.css";

/** How many failed items are named before "and N more". */
const NAMES_SHOWN = 20;
const fmt = (n: number) => n.toLocaleString();
export const itemsText = (n: number) => `${fmt(n)} ${n === 1 ? "item" : "items"}`;

const STOP_BULK: LeaveQuestion = {
  title: "Stop the changes?",
  body: "PassAuth is still changing the items you selected. What isn't done yet stays as it is if you stop now.",
  action: "Stop the changes",
  cancel: "Keep going",
};

/** What a run that didn't change everything says first. */
export function partialText(r: BulkResult, total: number): string {
  const parts = [`${fmt(r.done.length)} of ${itemsText(total)} done.`];
  if (r.failed.length) parts.push(`${itemsText(r.failed.length)} couldn't be changed.`);
  if (r.left.length) parts.push(`${r.ended ? `${r.ended} ` : ""}${itemsText(r.left.length)} ${r.left.length === 1 ? "was" : "were"} not tried.`);
  return parts.join(" ");
}

export function BulkDialog({
  title,
  subtitle,
  icon,
  danger = false,
  action,
  ids,
  act,
  ready = true,
  doneText,
  children,
  quiet,
  onDone,
  onClose,
}: {
  title: string;
  subtitle?: string;
  icon: IconName;
  danger?: boolean;
  /** The primary button. */
  action: string;
  ids: readonly string[];
  /** The change, asked for when the user confirms. */
  act: () => ItemAction;
  ready?: boolean;
  /** The message once every item is changed, e.g. "3 items moved to the trash". */
  doneText: (n: number) => string;
  children?: ReactNode;
  /** More quiet buttons beside Cancel. */
  quiet?: ReactNode;
  /** Everything was changed. */
  onDone?: () => void;
  onClose: () => void;
}) {
  const [run, setRun] = useState<{ ids: readonly string[]; tried: number } | null>(null);
  const [result, setResult] = useState<{ r: BulkResult; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  // The items as they were when the user was asked: one changed on another device since isn't trashed or deleted unseen.
  const shown = useRef(getState().items);
  const stop = useRef(false);
  const gone = useRef(false);
  // Gone from the screen (locked, signed out): nothing more is changed behind the user's back.
  useEffect(() => {
    stop.current = false;
    gone.current = false;
    return () => {
      stop.current = true;
      gone.current = true;
    };
  }, []);

  async function start() {
    if (run || !ready || !ids.length) return;
    // The list behind changes while the items do: this run keeps the ones that were confirmed.
    const all = [...ids];
    setRun({ ids: all, tried: 0 });
    const release = holdPage(STOP_BULK);
    try {
      const r = await runBulk(all, act(), { progress: (tried) => setRun({ ids: all, tried }), stopped: () => stop.current, shown: new Map(shown.current.map((e) => [e.id, e])) });
      // The answer says which ones changed: trying those again is about them as they are now.
      shown.current = getState().items;
      const complete = r.done.length === all.length;
      if (gone.current) {
        // Back or a lock took the dialog away: still say what was done.
        if (getState().status !== "logged-out") toast(complete ? doneText(all.length) : partialText(r, all.length));
      } else if (complete) {
        // Desktop, without a connection: the changes wait on this device.
        toast(r.done.map((id) => savedText(id, "")).find(Boolean) ?? doneText(all.length));
        onClose();
        onDone?.();
      } else setResult({ r, total: all.length });
    } catch (e) {
      setError(String(e));
      setRun(null);
    } finally {
      release();
    }
  }

  if (result) {
    const { r, total } = result;
    return (
      <Modal title={r.done.length ? "Not everything was changed" : "Nothing was changed"} subtitle={subtitle} icon="info" onClose={onClose}>
        <div className="alert alert-warn" role="alert" data-bulk-result>
          {partialText(r, total)}
        </div>
        {r.failed.length > 0 && (
          <ul className="bulk-failed" aria-label="Items that couldn't be changed">
            {r.failed.slice(0, NAMES_SHOWN).map((f) => (
              <li key={f.id}>
                <span className="row-title">{f.name}</span>
                <span className="row-sub">{f.reason}</span>
              </li>
            ))}
            {r.failed.length > NAMES_SHOWN && <li className="row-sub">and {fmt(r.failed.length - NAMES_SHOWN)} more</li>}
          </ul>
        )}
        <SheetActions>
          <button type="button" className="btn btn-primary btn-block" onClick={onClose} data-autofocus="">
            Close
          </button>
        </SheetActions>
      </Modal>
    );
  }

  if (run) {
    const total = run.ids.length;
    return (
      <Modal key="run" title={title} subtitle={subtitle} icon={icon} tone={danger ? "danger" : undefined} closable={false} onClose={() => {}}>
        <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={total} aria-valuenow={run.tried} aria-label="Progress">
          <i style={{ width: `${(run.tried / total) * 100}%` }} />
        </div>
        <p role="status">
          {fmt(run.tried)} of {itemsText(total)}
        </p>
        <SheetActions
          quiet={
            <button
              type="button"
              className="btn btn-text"
              disabled={stopping}
              onClick={() => {
                stop.current = true;
                setStopping(true);
              }}
            >
              {stopping ? "Stopping…" : "Stop"}
            </button>
          }
        />
      </Modal>
    );
  }

  return (
    <Modal title={title} subtitle={subtitle} icon={icon} tone={danger ? "danger" : undefined} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void start();
        }}
      >
        {children}
        <ErrorText error={error} />
        <SheetActions
          quiet={
            <>
              {quiet}
              <button type="button" className="btn btn-text" onClick={onClose} data-autofocus={danger ? "" : undefined}>
                Cancel
              </button>
            </>
          }
        >
          <button type="submit" className={`btn btn-block ${danger ? "btn-danger-solid" : "btn-primary"}`} disabled={!ready || !ids.length}>
            {action}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}

/** Pick one of the vaults the user can edit; `ids` move there. */
export function MoveToVaultDialog({ ids, vaults, chosen, onClose, onDone }: { ids: readonly string[]; vaults: { id: string; name: string; note: string | null }[]; chosen?: string; onClose: () => void; onDone?: () => void }) {
  const [vaultId, setVaultId] = useState(chosen ?? "");
  const target = vaults.find((v) => v.id === vaultId);
  return (
    <BulkDialog
      title="Move to another vault"
      subtitle={itemsText(ids.length)}
      icon="vault"
      action={target ? `Move to ${target.name}` : "Move"}
      ids={ids}
      act={() => toVault(vaultId)}
      ready={!!target}
      doneText={(n) => `${itemsText(n)} moved to ${target?.name ?? "the vault"}`}
      onClose={onClose}
      onDone={onDone}
    >
      <div className="choices choices-plain choices-scroll" role="radiogroup" aria-label="Vault">
        {vaults.map((v) => (
          <label key={v.id} className="choice">
            <input type="radio" name="bulk-vault" checked={vaultId === v.id} onChange={() => setVaultId(v.id)} />
            <span className="choice-text">
              <span className="choice-title">{v.name}</span>
              {v.note && <span className="choice-sub">{v.note}</span>}
            </span>
          </label>
        ))}
      </div>
      <p className="small muted">Everyone in that vault can see what you move there. The earlier versions of a moved item are deleted.</p>
    </BulkDialog>
  );
}

function FolderField({ value, onChange, folders }: { value: string; onChange: (v: string) => void; folders: string[] }) {
  return (
    <label className="field">
      <span>Folder name</span>
      <input className="input" list="bulk-folders" value={value} onChange={(e) => onChange(e.target.value)} autoComplete="off" />
      <datalist id="bulk-folders">
        {folders.map((f) => (
          <option key={f} value={f} />
        ))}
      </datalist>
    </label>
  );
}

export function MoveToFolderDialog({ ids, folders, onClose, onDone }: { ids: readonly string[]; folders: string[]; onClose: () => void; onDone?: () => void }) {
  const [name, setName] = useState("");
  const folder = name.trim() || null;
  return (
    <BulkDialog
      title="Move to a folder"
      subtitle={itemsText(ids.length)}
      icon="folder"
      action={folder ? `Move to ${folder}` : "Take out of their folders"}
      ids={ids}
      act={() => toFolder(folder)}
      doneText={(n) => (folder ? `${itemsText(n)} moved to ${folder}` : `${itemsText(n)} taken out of their folders`)}
      onClose={onClose}
      onDone={onDone}
    >
      <FolderField value={name} onChange={setName} folders={folders} />
      <p className="small muted">Type a new name to create a folder. Leave it empty to take the items out of their folders.</p>
    </BulkDialog>
  );
}

/** A part of the address as plain text. `matchPath` leaves it encoded, all but the slashes ("folder%3AWork/Clients"). */
function plain(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part; // typed by hand, with a lone "%"
  }
}

/**
 * Rename or remove a folder. A folder is only a name on each item, so both change every item in it, in the trash too,
 * in the vaults the user can edit.
 */
export function FolderDialog({ folder, onClose }: { folder: string; onClose: () => void }) {
  const { items, vaults } = useVault();
  const nav = useNavigate();
  const at = matchPath("/vault/:filter/*", useLocation().pathname)?.params.filter;
  const [removing, setRemoving] = useState(false);
  const [name, setName] = useState(folder);
  const writable = new Set(vaults.filter((v) => v.role !== "read").map((v) => v.id));
  const inside = items.filter((e) => e.item.folder === folder);
  const ids = inside.filter((e) => writable.has(e.vaultId)).map((e) => e.id);
  const kept = inside.length - ids.length;
  const trashed = inside.filter((e) => isTrashed(e) && writable.has(e.vaultId)).length;
  const next = name.trim();
  const folders = [...new Set(items.map((e) => e.item.folder).filter((f): f is string => !!f && f !== folder))].sort();
  const leave = (to: string) => () => {
    // The list that was open is empty now, unless items in view-only vaults keep the name.
    if (kept === 0 && at && plain(at) === `folder:${folder}`) nav(filterPath(to), { replace: true });
  };
  const scope = (
    <p className="small muted">
      This changes {itemsText(ids.length)}
      {trashed > 0 && `, ${fmt(trashed)} of them in the trash`}.{kept > 0 && ` ${itemsText(kept)} in vaults you can only view ${kept === 1 ? "keeps" : "keep"} the folder.`}
    </p>
  );
  if (removing)
    return (
      <BulkDialog
        key="remove"
        title="Remove this folder?"
        subtitle={folder}
        icon="folder"
        danger
        action="Remove folder"
        ids={ids}
        act={() => toFolder(null)}
        doneText={() => `Folder "${folder}" removed`}
        onClose={onClose}
        onDone={leave("all")}
      >
        <p className="card-text">Its items stay in your vault, without a folder.</p>
        {scope}
      </BulkDialog>
    );
  return (
    <BulkDialog
      key="rename"
      title="Rename folder"
      subtitle={folder}
      icon="folder"
      action="Rename folder"
      ids={ids}
      act={() => toFolder(next)}
      ready={!!next && next !== folder}
      doneText={() => `Folder renamed to "${next}"`}
      onClose={onClose}
      onDone={leave(`folder:${next}`)}
      quiet={
        <button type="button" className="btn btn-text btn-danger" disabled={!ids.length} onClick={() => setRemoving(true)}>
          <Icon name="trash" size={16} /> Remove folder…
        </button>
      }
    >
      <FolderField value={name} onChange={setName} folders={folders} />
      {folders.includes(next) && <p className="small muted">"{next}" exists already: the items join it.</p>}
      {scope}
    </BulkDialog>
  );
}
