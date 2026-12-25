import { useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent, type RefObject } from "react";
import { clientName, getDesktop, isDesktop } from "../lib/platform";
import { Link } from "react-router";
import { ErrorText, Icon, PasswordField } from "../components/ui";
import { errorMessage, isOutOfStorage, isQuotaExceeded, usePolicies, usePublicConfig } from "../lib/api";
import { importProblem, isCrash, isKeePass } from "../lib/import-problem";
import { dismissImport, lockNote, nothingConfirmed, sentence, startImport, useImportRun } from "../lib/import-run";
import { setLeaveQuestion, type LeaveQuestion } from "../lib/leave-guard";
import { clampTimeout, webLockMinutes } from "../lib/policies";
import { useLockMinutes } from "../lib/prefs";
import { formatBytes } from "../lib/sizes";
import { kindOf, type Item, type ItemKind } from "../lib/types";
import { getState, importFile, newItemId, oversizedForImport, useVault, writableVaults } from "../lib/vault";
import { filterPath, ImportRunNotice } from "./Shell";
import "../styles/tools.css";

type Step =
  | { kind: "choose" }
  | { kind: "reading" }
  | { kind: "password" }
  | { kind: "preview"; format: string; items: Item[]; warnings: string[] }
  | { kind: "importing" }
  /** `rest`: the items the server hasn't confirmed, after an import that stopped. */
  | { kind: "done"; count: number; skipped: number; vaultId: string; vaultName: string; rest: Item[] };

const LEAVE_RUNNING: LeaveQuestion = {
  title: "Leave this page?",
  body: "The import goes on, but if it stops you can only continue it from this page. Otherwise you'd have to import the file again and delete the items that are there twice.",
  action: "Leave the page",
  cancel: "Stay here",
};
const LEAVE_STOPPED: LeaveQuestion = {
  title: "Leave without the rest?",
  body: "Some items aren't imported yet. You can only continue from this page. Later you'd have to import the file again and delete the items that are there twice.",
  action: "Leave the page",
  cancel: "Stay here",
};

const FORMAT_LABEL: Record<string, string> = {
  pass_auth_json: "PassAuth export",
  bitwarden_json: "Bitwarden JSON",
  bitwarden_csv: "Bitwarden CSV",
  one_password1pux: "1Password (.1pux)",
  one_password_1pux: "1Password (.1pux)",
  one_password_csv: "1Password CSV",
  passbolt_csv: "Passbolt CSV",
  kdbx: "KeePass database",
  lastpass_csv: "LastPass CSV",
  chrome_csv: "Browser CSV (Chrome, Edge, Firefox or Safari)",
  generic_csv: "CSV file (columns matched by name)",
};

const KIND_PLURAL: Record<ItemKind, [string, string]> = {
  login: ["Login", "Logins"],
  note: ["Secure note", "Secure notes"],
  card: ["Card", "Cards"],
  identity: ["Identity", "Identities"],
  ssh_key: ["SSH key", "SSH keys"],
};

const ACCEPT = ".json,.zip,.csv,.1pux,.kdbx";
const fmt = (n: number) => n.toLocaleString();

function summarize(items: Item[]) {
  const counts = new Map<ItemKind, number>();
  const folders = new Set<string>();
  for (const it of items) {
    const k = kindOf(it);
    counts.set(k, (counts.get(k) ?? 0) + 1);
    if (it.folder) folders.add(it.folder);
  }
  const order: ItemKind[] = ["login", "note", "card", "identity", "ssh_key"];
  return {
    counts: order.filter((k) => counts.has(k)).map((k) => ({ kind: k, n: counts.get(k)! })),
    folders: [...folders].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" })),
  };
}

/** How many item names a notice lists before "and N more". */
const NAMES_SHOWN = 5;

export function ImportPage() {
  useVault(); // re-render when vaults change
  const vaults = writableVaults();
  const config = usePublicConfig();
  const webLock = webLockMinutes(usePolicies().maxVaultTimeoutMinutes, useLockMinutes());
  const appLock = getDesktop()?.vaultTimeout;
  const lockText = lockNote(appLock ? clampTimeout(appLock.get().vaultTimeout, appLock.maxMinutes?.() ?? 0) : webLock);
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [fileName, setFileName] = useState("");
  const [password, setPassword] = useState("");
  const [chosenVault, setVaultId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const bytes = useRef<Uint8Array | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  /** A KeePass database can need a key file besides or instead of its password. */
  const [keePass, setKeePass] = useState(false);
  const [keyName, setKeyName] = useState("");
  const keyBytes = useRef<Uint8Array | null>(null);
  const keyInput = useRef<HTMLInputElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  const clearKeyFile = () => {
    keyBytes.current?.fill(0);
    keyBytes.current = null;
  };
  const clearBytes = () => {
    bytes.current?.fill(0);
    bytes.current = null;
    clearKeyFile();
  };

  // The id each item is saved under, for one vault: trying again with the same ids can't save an item twice.
  const ids = useRef<{ vaultId: string; of: Map<Item, string> }>({ vaultId: "", of: new Map() });
  const idsFor = (vault: string, items: Item[]) => {
    if (ids.current.vaultId !== vault) ids.current = { vaultId: vault, of: new Map() };
    const of = ids.current.of;
    return items.map((it) => {
      const id = of.get(it) ?? newItemId();
      of.set(it, id);
      return id;
    });
  };

  // An import started here and left running shows its progress again.
  const run = useImportRun();
  const running = run?.state === "running";
  const unfinished = step.kind === "done" && step.rest.length > 0;
  useEffect(() => {
    setLeaveQuestion(step.kind === "importing" ? LEAVE_RUNNING : unfinished ? LEAVE_STOPPED : null);
    return () => setLeaveQuestion(null);
  }, [step.kind, unfinished]);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Never keep the plaintext export around after leaving the page.
  useEffect(() => clearBytes, []);

  const vaultId = vaults.some((v) => v.id === chosenVault) ? chosenVault : (vaults[0]?.id ?? "");

  // Items larger than the server takes (`max_item_kib`) can't be imported: they are left out and listed.
  const maxItemKib = config?.limits?.max_item_kib;
  const previewItems = step.kind === "preview" ? step.items : null;
  const tooLarge = useMemo(
    () => (previewItems && vaultId && typeof maxItemKib === "number" && maxItemKib > 0 ? oversizedForImport(vaultId, previewItems, maxItemKib) : []),
    [previewItems, vaultId, maxItemKib],
  );
  const sizeLimit = typeof maxItemKib === "number" && maxItemKib > 0 ? formatBytes(maxItemKib * 1024) : "";

  // Move focus to the new step's heading for keyboard and screen reader users.
  const firstStep = useRef(true);
  useEffect(() => {
    if (firstStep.current) {
      firstStep.current = false;
      return;
    }
    heading.current?.focus();
  }, [step.kind]);

  function reset() {
    clearBytes();
    setPassword("");
    setFileName("");
    setKeyName("");
    setError(null);
    ids.current = { vaultId: "", of: new Map() };
    dismissImport();
    setStep({ kind: "choose" });
  }

  async function parse(pw?: string) {
    if (!bytes.current) return reset();
    setError(null);
    setStep({ kind: "reading" });
    // Let the "Reading" state paint; KeePass key derivation can take a moment.
    await new Promise((r) => setTimeout(r, 30));
    // Left meanwhile: the file is wiped already.
    if (!mounted.current || !bytes.current) return;
    try {
      const res = importFile(bytes.current, pw, keyBytes.current) as { format: string; items: Item[]; warnings: string[] };
      clearBytes();
      setPassword("");
      setStep({ kind: "preview", format: res.format, items: res.items, warnings: res.warnings.map(sentence) });
    } catch (e) {
      if (e instanceof Error && e.message === "password_required") {
        setStep({ kind: "password" });
        return;
      }
      setPassword("");
      setError(importProblem(e, { keePass: isKeePass(bytes.current), keyFile: keyBytes.current !== null }));
      if (pw !== undefined && !isCrash(e)) {
        setStep({ kind: "password" });
      } else {
        clearBytes();
        setStep({ kind: "choose" });
      }
    }
  }

  async function takeFile(file: File | undefined) {
    if (!file) return;
    clearBytes();
    setFileName(file.name);
    setKeyName("");
    setError(null);
    try {
      const content = new Uint8Array(await file.arrayBuffer());
      // Left while the file was read: don't keep it.
      if (!mounted.current) return void content.fill(0);
      bytes.current = content;
      setKeePass(isKeePass(content));
    } catch {
      setStep({ kind: "choose" });
      setError("The browser could not read that file. Check that it still exists and that you have permission to open it, then choose it again.");
      return;
    }
    await parse();
  }

  async function takeKeyFile(file: File | undefined) {
    if (!file) return;
    setError(null);
    try {
      const content = new Uint8Array(await file.arrayBuffer());
      // Left, or another export chosen, while the file was read.
      if (!mounted.current || !bytes.current) return void content.fill(0);
      clearKeyFile();
      keyBytes.current = content;
      setKeyName(file.name);
    } catch {
      setError("The browser could not read that key file. Check that it still exists and that you have permission to open it, then choose it again.");
    }
  }

  function removeKeyFile() {
    clearKeyFile();
    setKeyName("");
    setError(null);
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setOver(false);
    takeFile(e.dataTransfer.files[0]);
  }

  function onPassword(e: FormEvent) {
    e.preventDefault();
    if (!password && !keyBytes.current) {
      return setError(keePass ? "Enter the database password, or choose its key file." : "Enter the password that protects this export.");
    }
    parse(password);
  }

  async function runImport() {
    if (step.kind !== "preview" || running) return;
    const target = vaults.find((v) => v.id === vaultId);
    if (!target) return setError("Choose a vault to import into.");
    const { items } = step;
    const skip = new Set(tooLarge);
    const fitting = skip.size ? items.filter((_, i) => !skip.has(i)) : items;
    if (fitting.length === 0) return;
    await send(target, fitting, 0, items.length - fitting.length, step);
  }

  /** Go on after an import that stopped, with the items the server hasn't confirmed. */
  async function continueImport() {
    if (step.kind !== "done" || !step.rest.length || running) return;
    await send({ id: step.vaultId, name: step.vaultName }, step.rest, step.count, step.skipped, step);
  }

  /** Import `items`; `before` items of the same file are saved already. `back`: the step to show again when nothing was saved. */
  async function send(target: { id: string; name: string }, items: Item[], before: number, skipped: number, back: Step) {
    const total = before + items.length;
    setError(null);
    setStep({ kind: "importing" });
    const r = await startImport({ vaultId: target.id, items, ids: idsFor(target.id, items), before, limits: config?.limits });
    // Left meanwhile: the notice above the item list says how it ended.
    if (!mounted.current) return;
    dismissImport();
    const done = { kind: "done", skipped, vaultId: target.id, vaultName: target.name } as const;
    if (r.state === "done") {
      setStep({ ...done, count: total, rest: [] });
      setFileName("");
      return;
    }
    const why = sentence(errorMessage(r.cause));
    // Trying again at once doesn't help when the server's storage limit is reached.
    const full = isQuotaExceeded(r.cause) || isOutOfStorage(r.cause);
    if (r.done === 0) {
      setStep(back);
      setError(nothingConfirmed(r.cause));
      return;
    }
    const rest = getState().status === "unlocked" ? items.slice(r.done - before) : [];
    setStep({ ...done, count: r.done, rest });
    setError(
      `The import stopped after ${fmt(r.done)} of ${fmt(total)} items. ${why} The ${fmt(r.done)} items already saved are in "${target.name}".` +
        (rest.length ? ` ${full ? "Once there is room again, continue" : "Continue"} with the rest here: nothing is saved twice.` : ""),
    );
  }

  // An import from an earlier visit to this page is still running: its progress comes first.
  const importing = step.kind === "importing" || (running && step.kind === "choose");
  const progress = run ?? { done: 0, total: 0 };
  const stepNo = importing ? 3 : step.kind === "choose" || step.kind === "reading" || step.kind === "password" ? 1 : step.kind === "preview" ? 2 : 3;

  return (
    <div className="page">
      <div className="page-inner">
        <header className="page-head">
          <h1>Import</h1>
          <p>Bring your passwords from another password manager into PassAuth.</p>
        </header>

        <div className="alert privacy-note">
          <Icon name="shield" />
          <span>
            Your file is read and encrypted in {clientName()}. Its contents are never uploaded unencrypted; only the encrypted items reach the server.
          </span>
        </div>

        <section className="card" aria-labelledby="import-step">
          <span className="step-label">Step {stepNo} of 3</span>

          {!importing && (step.kind === "choose" || step.kind === "reading") && (
            <>
              {!running && <ImportRunNotice onImportPage />}
              <h2 id="import-step" ref={heading} tabIndex={-1}>
                Choose your export file
              </h2>
              <div
                className={`dropzone${over ? " over" : ""}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setOver(true);
                }}
                onDragLeave={() => setOver(false)}
                onDrop={onDrop}
              >
                <span className="dz-icon">
                  <Icon name="upload" size={22} />
                </span>
                {step.kind === "reading" ? (
                  <p role="status">Reading {fileName}</p>
                ) : (
                  <>
                    <p>
                      <strong>Drop a file here</strong> or choose one from your computer.
                    </p>
                    <button type="button" className="btn btn-primary" onClick={() => fileInput.current?.click()}>
                      Choose file
                    </button>
                    <span className="small muted">.json, .zip, .csv, .1pux or .kdbx</span>
                  </>
                )}
                <input
                  ref={fileInput}
                  type="file"
                  accept={ACCEPT}
                  className="sr-only"
                  tabIndex={-1}
                  aria-hidden="true"
                  onChange={(e) => {
                    takeFile(e.target.files?.[0]);
                    e.target.value = "";
                  }}
                />
              </div>
              <ErrorText error={error} />
            </>
          )}

          {step.kind === "password" && (
            <form className="stack" onSubmit={onPassword}>
              <h2 id="import-step" ref={heading} tabIndex={-1}>
                Unlock {fileName}
              </h2>
              <p className="muted">
                {keePass
                  ? "Enter the password of this KeePass database. If it also uses a key file, choose that file too; without a password, the key file is enough."
                  : "This export is protected with a password. Enter the password you set when exporting it."}
              </p>
              <PasswordField id="import-password" label={keePass ? "Database password" : "Export password"} value={password} onChange={setPassword} autoComplete="off" autoFocus />
              {keePass && (
                <div className="row row-wrap">
                  {keyName && (
                    <span role="status">
                      Key file: <strong>{keyName}</strong>
                    </span>
                  )}
                  <button type="button" className="btn" onClick={() => keyInput.current?.click()}>
                    {keyName ? "Choose another key file" : "Choose key file"}
                  </button>
                  {keyName && (
                    <button type="button" className="btn btn-text" onClick={removeKeyFile}>
                      Remove key file
                    </button>
                  )}
                  <input
                    ref={keyInput}
                    type="file"
                    className="sr-only"
                    tabIndex={-1}
                    aria-hidden="true"
                    onChange={(e) => {
                      takeKeyFile(e.target.files?.[0]);
                      e.target.value = "";
                    }}
                  />
                </div>
              )}
              <ErrorText error={error} />
              <div className="card-actions">
                <button type="submit" className="btn btn-accent">
                  Unlock file
                </button>
                <button type="button" className="btn btn-text" onClick={reset}>
                  Choose a different file
                </button>
              </div>
            </form>
          )}

          {step.kind === "preview" && (
            <Preview
              step={step}
              fileName={fileName}
              vaults={vaults}
              vaultId={vaultId}
              setVaultId={setVaultId}
              tooLarge={tooLarge}
              sizeLimit={sizeLimit}
              error={error}
              onImport={runImport}
              onCancel={reset}
              headingRef={heading}
            />
          )}

          {importing && (
            <>
              <h2 id="import-step" ref={heading} tabIndex={-1}>
                Importing
              </h2>
              <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={progress.total} aria-valuenow={progress.done} aria-label="Import progress">
                <i style={{ width: `${progress.total ? (progress.done / progress.total) * 100 : 100}%` }} />
              </div>
              <p role="status" aria-live="polite">
                {progress.done < progress.total
                  ? `Encrypting and uploading ${fmt(progress.done)} of ${fmt(progress.total)}`
                  : "All items uploaded. Refreshing your vault."}
              </p>
              <p className="small muted">
                Keep {isDesktop() ? "PassAuth" : "this tab"} open until the import finishes.{lockText && ` ${lockText}`}
              </p>
            </>
          )}

          {step.kind === "done" && (
            <>
              <h2 id="import-step" ref={heading} tabIndex={-1}>
                {error ? "Import stopped" : "Import complete"}
              </h2>
              {error ? (
                <ErrorText error={error} />
              ) : (
                <div className="alert alert-ok" role="status">
                  {fmt(step.count)} {step.count === 1 ? "item was" : "items were"} encrypted and saved to "{step.vaultName}". The export file is no longer held in this page.
                </div>
              )}
              {step.skipped > 0 && (
                <p className="small muted">
                  {step.skipped === 1 ? "1 item was" : `${fmt(step.skipped)} items were`} left out because {step.skipped === 1 ? "it is" : "they are"} larger than this
                  server allows. To keep {step.skipped === 1 ? "it" : "them"}, add {step.skipped === 1 ? "it" : "them"} by hand with less content (a shorter note,
                  for example), or ask the server's admin to raise the limit.
                </p>
              )}
              {!error && <p className="small muted">You can now delete the export file from your computer; it holds your passwords unencrypted.</p>}
              <div className="row row-wrap">
                {step.rest.length > 0 && (
                  <button type="button" className="btn btn-primary" onClick={continueImport}>
                    Continue with the remaining {fmt(step.rest.length)} {step.rest.length === 1 ? "item" : "items"}
                  </button>
                )}
                <Link className={step.rest.length ? "btn btn-text" : "btn btn-primary"} to={filterPath(`vault:${step.vaultId}`)}>
                  Open {step.vaultName}
                </Link>
                <button type="button" className="btn btn-text" onClick={reset}>
                  Import another file
                </button>
              </div>
            </>
          )}
        </section>

        <section className="card" aria-labelledby="import-help">
          <h2 id="import-help">How to export from another password manager</h2>
          <ul className="help-list">
            <li>
              <b>Bitwarden or Vaultwarden:</b> in the web vault open Tools, choose Export vault and pick .json (a password-protected .json or a .zip with attachments works too; attached files are not imported).
            </li>
            <li>
              <b>1Password:</b> in the desktop app choose File, then Export, select your account and save the .1pux file.
            </li>
            <li>
              <b>Passbolt:</b> select the passwords, choose Export and pick CSV or KeePass (.kdbx).
            </li>
          </ul>
          <p className="small muted">KeePass databases, LastPass CSV and browser password CSV files also work.</p>
        </section>
      </div>
    </div>
  );
}

function Preview({
  step,
  fileName,
  vaults,
  vaultId,
  setVaultId,
  tooLarge,
  sizeLimit,
  error,
  onImport,
  onCancel,
  headingRef,
}: {
  step: { format: string; items: Item[]; warnings: string[] };
  fileName: string;
  vaults: { id: string; name: string }[];
  vaultId: string;
  setVaultId: (id: string) => void;
  /** Indexes of the items larger than the server takes. */
  tooLarge: number[];
  /** The server's largest item in plain words ("2 MB"). */
  sizeLimit: string;
  error: string | null;
  onImport: () => void;
  onCancel: () => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const { counts, folders } = summarize(step.items);
  const total = step.items.length;
  const fitting = total - tooLarge.length;
  const largeNames = tooLarge.slice(0, NAMES_SHOWN).map((i) => step.items[i].name || "Untitled");
  const shownFolders = folders.slice(0, 24);
  return (
    <>
      <h2 id="import-step" ref={headingRef} tabIndex={-1}>
        Review and choose a vault
      </h2>
      <div className="file-chip">
        <span className="tile" aria-hidden="true">
          <Icon name="note" />
        </span>
        <div className="grow">
          <div className="row-title">{fileName}</div>
          <div className="small muted">Detected as {FORMAT_LABEL[step.format] ?? "an export file"}</div>
        </div>
      </div>

      {total > 0 && (
        <div className="stat-grid">
          <div className="stat">
            <span className="num">{fmt(total)}</span>
            <span className="lbl">{total === 1 ? "Item in total" : "Items in total"}</span>
          </div>
          {counts.map((c) => (
            <div className="stat" key={c.kind}>
              <span className="num">{fmt(c.n)}</span>
              <span className="lbl">{KIND_PLURAL[c.kind][c.n === 1 ? 0 : 1]}</span>
            </div>
          ))}
        </div>
      )}

      {folders.length > 0 && (
        <div className="stack-s">
          <h3 className="section-title">
            {folders.length === 1 ? "1 folder found" : `${fmt(folders.length)} folders found`}
          </h3>
          <div className="tag-list">
            {shownFolders.map((f) => (
              <span className="badge" key={f}>
                {f}
              </span>
            ))}
            {folders.length > shownFolders.length && <span className="small muted">and {fmt(folders.length - shownFolders.length)} more</span>}
          </div>
        </div>
      )}

      {step.warnings.length > 0 && (
        <div className="alert alert-info">
          <strong>{step.warnings.length === 1 ? "1 note about this file" : `${step.warnings.length} notes about this file`}</strong>
          <ul className="warn-list">
            {step.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {tooLarge.length > 0 && (
        <div className="alert alert-warn" role="note">
          <strong>
            {tooLarge.length === 1 ? "1 item is" : `${fmt(tooLarge.length)} items are`} larger than this server allows ({sizeLimit} per item, once
            encrypted) and won't be imported:
          </strong>{" "}
          {largeNames.join(", ")}
          {tooLarge.length > largeNames.length ? ` and ${fmt(tooLarge.length - largeNames.length)} more.` : "."}
        </div>
      )}

      {total === 0 ? (
        <>
          <p>There is nothing to import from this file. Check that you exported the right account or vault, then choose the file again.</p>
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={onCancel}>
              Choose a different file
            </button>
          </div>
        </>
      ) : fitting === 0 ? (
        <>
          <ErrorText error="None of the items in this file fit this server's size limit. Ask the server's admin to raise it, or choose a different file." />
          <div className="row">
            <button type="button" className="btn btn-text" onClick={onCancel}>
              Choose a different file
            </button>
          </div>
        </>
      ) : vaults.length === 0 ? (
        <>
          <ErrorText error="You don't have a vault you can add items to. Create a vault, or ask the vault owner for write access, then come back here." />
          <div className="row">
            <button type="button" className="btn btn-text" onClick={onCancel}>
              Choose a different file
            </button>
          </div>
        </>
      ) : (
        <>
          <label className="field field-narrow">
            <span>Import into</span>
            <select className="select" value={vaultId} onChange={(e) => setVaultId(e.target.value)}>
              {vaults.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </select>
          </label>
          <ErrorText error={error} />
          <div className="row row-wrap">
            <button type="button" className="btn btn-accent" onClick={onImport}>
              Import {fmt(fitting)} {fitting === 1 ? "item" : "items"}
            </button>
            <button type="button" className="btn btn-text" onClick={onCancel}>
              Choose a different file
            </button>
          </div>
        </>
      )}
    </>
  );
}
