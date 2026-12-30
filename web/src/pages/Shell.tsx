import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { SignInRequestSheet } from "../components/DeviceSignIn";
import { RekeyNotice } from "../components/RekeyProgress";
import { SigningNotices } from "../components/SignedSharing";
import { StartNewListButton, UseServerListButton } from "../components/EmergencyRoster";
import { Wordmark } from "../components/Logo";
import { OfflineStatus, signOut } from "../components/OfflineChanges";
import { FolderDialog } from "../components/BulkItems";
import { LeaveGuard } from "../components/LeaveGuard";
import { ConfirmDialog, Icon, toast, type IconName } from "../components/ui";
import { SERVER_UPDATE_NEEDED, api, friendlyError, hasFeature, usePolicies, usePublicConfig } from "../lib/api";
import { clearDraft, keepDraftFor } from "../lib/drafts";
import { dismissImport, useImportRun } from "../lib/import-run";
import { askEnd } from "../lib/leave-guard";
import { filterPath, NEW_VAULT, VAULT_SETTINGS } from "../lib/routes";
import { invitationNotice, invitationsKey } from "../lib/invitations";
import { getDesktop, isDesktop } from "../lib/platform";
import {
  MEMORY_RESET,
  MEMORY_RESET_BODY,
  MEMORY_UNREADABLE,
  USE_SERVER_COPY,
  USE_SERVER_COPY_BODY,
  USE_SERVER_COPY_NO_RECORD_BODY,
  USE_SERVER_COPY_TITLE,
  VAULT_NOT_CHECKED,
  VAULT_UNOPENABLE,
  VAULT_WARNING,
  VAULT_WARNING_READER,
} from "../lib/manifest";
import { setTheme, useTheme, type Theme } from "../lib/prefs";
import { exportAllowed, policyNotices, violationsKey } from "../lib/policies";
import { ROSTER_ROLLED_BACK, ROSTER_UNREADABLE } from "../lib/emergency-client";
import { acceptServerCopy, dismissWarnings, lock, resetDeviceRecord, useVault } from "../lib/vault";
import { isTrashed, kindOf, type ItemKind } from "../lib/types";

const KINDS: [ItemKind, string, IconName][] = [
  ["login", "Logins", "globe"],
  ["note", "Secure notes", "note"],
  ["card", "Cards", "card"],
  ["identity", "Identities", "person"],
  ["ssh_key", "SSH keys", "terminal"],
];

export { filterPath };

/** Item counts for the sidebar, in one pass over the vault. */
function useCounts() {
  const { items } = useVault();
  const counts = { all: 0, favorites: 0, login: 0, note: 0, card: 0, identity: 0, ssh_key: 0 } as Record<string, number>;
  const folders = new Set<string>();
  for (const e of items) {
    if (isTrashed(e)) continue;
    counts.all++;
    if (e.item.favorite) counts.favorites++;
    counts[kindOf(e.item)]++;
    if (e.item.folder) folders.add(e.item.folder);
  }
  return { counts, folders: [...folders].sort() };
}

export function Shell() {
  const { vaults, invitations, emergencyWaiting } = useVault();
  const { counts, folders } = useCounts();
  const lockShortcut = getDesktop()?.lockShortcut;
  const canExport = exportAllowed(usePolicies());
  const sends = hasFeature(usePublicConfig(), "sends");
  /** What waits for an answer in Settings. */
  const waiting = invitations.length + emergencyWaiting;
  const waitingText = [
    invitations.length > 0 && (invitations.length === 1 ? "1 vault invitation" : `${invitations.length} vault invitations`),
    emergencyWaiting > 0 && (emergencyWaiting === 1 ? "1 request for emergency access" : `${emergencyWaiting} requests for emergency access`),
  ]
    .filter(Boolean)
    .join(", ");
  const [folder, setFolder] = useState<string | null>(null);
  // A prepared edit lives only while its item's route is open.
  const { pathname } = useLocation();
  useEffect(() => keepDraftFor(pathname), [pathname]);
  // Locked or signed out: it may hold a password, which must not wait in memory or meet the next account.
  useEffect(() => clearDraft, []);

  return (
    // data-passauth-ignore: the extension offers no fill and no save in PassAuth's own vault (item editor, Send,
    // settings): typing a login into the editor isn't a sign-in to this site.
    <div className="shell" data-shell data-passauth-ignore>
      <SkipLink />
      <LeaveGuard />
      <aside className="sidebar">
        <Wordmark />
        <div className="sidebar-scroll">
          <nav className="nav" aria-label="Items">
            <NavLink to={filterPath("all")} end>
              <Icon name="vault" /> <span className="label">All items</span> <span className="count">{counts.all}</span>
            </NavLink>
            <NavLink to={filterPath("favorites")}>
              <Icon name="star" /> <span className="label">Favorites</span> <span className="count">{counts.favorites}</span>
            </NavLink>
            {KINDS.map(([k, label, icon]) => (
              <NavLink key={k} to={filterPath(k)}>
                <Icon name={icon} /> <span className="label">{label}</span> <span className="count">{counts[k]}</span>
              </NavLink>
            ))}
          </nav>
          <nav className="nav" aria-label="Vaults">
            <div className="nav-title nav-row">
              <span className="label">Vaults</span>
              <Link to={VAULT_SETTINGS} state={NEW_VAULT} className="nav-side" aria-label="New vault" title="New vault">
                <Icon name="plus" size={16} />
              </Link>
            </div>
            {vaults.map((v) => (
              <NavLink key={v.id} to={filterPath(`vault:${v.id}`)}>
                <Icon name={v.kind === "sealed" ? "share" : "lock"} /> <span className="label">{v.name}</span>
              </NavLink>
            ))}
          </nav>
          {folders.length > 0 && (
            <nav className="nav" aria-label="Folders">
              <div className="nav-title">Folders</div>
              {folders.map((f) => (
                <div key={f} className="nav-row">
                  <NavLink to={filterPath(`folder:${f}`)}>
                    <Icon name="folder" /> <span className="label">{f}</span>
                  </NavLink>
                  <button type="button" className="nav-side" aria-label={`Rename or remove folder ${f}`} title="Rename or remove" onClick={() => setFolder(f)}>
                    <Icon name="more" size={16} />
                  </button>
                </div>
              ))}
            </nav>
          )}
          <nav className="nav" aria-label="Tools">
            <div className="nav-title">Tools</div>
            <NavLink to="/generator">
              <Icon name="dice" /> Generator
            </NavLink>
            <NavLink to="/health">
              <Icon name="shield" /> Password health
            </NavLink>
            {sends && (
              <NavLink to="/sends">
                <Icon name="send" /> Send
              </NavLink>
            )}
            <NavLink to="/import">
              <Icon name="upload" /> Import
            </NavLink>
            {canExport && (
              <NavLink to="/export">
                <Icon name="download" /> Export
              </NavLink>
            )}
            <NavLink to={filterPath("trash")}>
              <Icon name="trash" /> Trash
            </NavLink>
          </nav>
        </div>
        <nav className="nav sidebar-foot" aria-label="Account">
          <div className="nav-row">
            <NavLink to="/settings">
              <Icon name="settings" /> <span className="label">Settings</span>
              {waiting > 0 && (
                <span className="count" title={waitingText}>
                  {waiting}
                  <span className="sr-only"> waiting for you: {waitingText}</span>
                </span>
              )}
            </NavLink>
            <ThemeSwitch />
          </div>
          <button type="button" onClick={() => askEnd("lock", lock)}>
            <Icon name="lock" /> Lock
            {lockShortcut && <kbd className="nav-kbd">{lockShortcut}</kbd>}
          </button>
          <button type="button" onClick={() => askEnd("sign out", () => void signOut())}>
            <Icon name="logout" /> Sign out
          </button>
        </nav>
      </aside>
      <Outlet />
      {/* A device asking to sign in to this account: the approval sheet, on every page of the vault. */}
      <SignInRequestSheet />
      {folder !== null && <FolderDialog key={folder} folder={folder} onClose={() => setFolder(null)} />}
      <nav className="tabbar" aria-label="Main">
        <NavLink to="/vault">
          <Icon name="vault" size={22} /> Vault
        </NavLink>
        <NavLink to="/generator">
          <Icon name="dice" size={22} /> Generator
        </NavLink>
        <NavLink to="/settings">
          <Icon name="settings" size={22} /> Settings
        </NavLink>
        <NavLink to="/more">
          <Icon name="more" size={22} /> More
        </NavLink>
      </nav>
    </div>
  );
}

const THEMES: [Theme, string, IconName][] = [
  ["system", "Like the system", "desktop"],
  ["light", "Light", "sun"],
  ["dark", "Dark", "moon"],
];

/** The theme, one click away: the same choice as in Settings. */
function ThemeSwitch() {
  const theme = useTheme();
  return (
    <div className="theme-switch" role="group" aria-label="Theme">
      {THEMES.map(([value, label, icon]) => (
        <button key={value} type="button" aria-pressed={theme === value} aria-label={label} title={label} onClick={() => setTheme(value)}>
          <Icon name={icon} size={15} />
        </button>
      ))}
    </div>
  );
}

/** First stop of the Tab key: past the sidebar, to the open item, the list or the page. */
function SkipLink() {
  return (
    <button
      type="button"
      className="skip-link"
      onClick={() => {
        const to = [".detail-pane h1", ".list-pane h2", ".page h1"].map((s) => document.querySelector<HTMLElement>(s)).find((el) => el && el.getClientRects().length > 0);
        if (!to) return;
        to.tabIndex = -1;
        to.focus();
      }}
    >
      Skip to content
    </button>
  );
}

/** Phones: the sidebar's filters as one select above the item list. It only filters; the tools are on the More page. */
export function FilterSelect({ filter }: { filter: string }) {
  const nav = useNavigate();
  const { vaults } = useVault();
  const { counts, folders } = useCounts();
  return (
    <label className="field list-filter">
      <span className="sr-only">Show</span>
      <select className="select" value={filter} onChange={(e) => nav(filterPath(e.target.value))}>
        <optgroup label="Items">
          <option value="all">All items ({counts.all})</option>
          <option value="favorites">Favorites ({counts.favorites})</option>
          {KINDS.map(([k, label]) => (
            <option key={k} value={k}>
              {label} ({counts[k]})
            </option>
          ))}
        </optgroup>
        {vaults.length > 1 && (
          <optgroup label="Vaults">
            {vaults.map((v) => (
              <option key={v.id} value={`vault:${v.id}`}>
                {v.name}
              </option>
            ))}
          </optgroup>
        )}
        {folders.length > 0 && (
          <optgroup label="Folders">
            {folders.map((f) => (
              <option key={f} value={`folder:${f}`}>
                {f}
              </option>
            ))}
          </optgroup>
        )}
        <option value="trash">Trash</option>
      </select>
    </label>
  );
}

const VERIFY_DISMISSED = "pa.verify-dismissed";
/** The invitations whose notice was dismissed in this tab (a new invitation shows it again). */
const INVITATIONS_DISMISSED = "pa.invitations-dismissed";
/** The policy violations whose notice was dismissed in this tab (another set shows it again). */
const POLICY_DISMISSED = "pa.policy-dismissed";

function readSession(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeSession(key: string, value: string) {
  try {
    sessionStorage.setItem(key, value);
  } catch {
    /* ignore */
  }
}

/**
 * Vault manifests: one warning for each vault whose items don't match its record of changes (`Vault.manifestWarning`).
 * The vault stays readable and takes no changes. What it offers:
 * - the server's copy is consistent in itself: everyone may accept it, on this device alone;
 * - it isn't: someone who can edit may accept it (a new record is stored); a reader is told so.
 * Accepting asks first and says what it means. When the server shows no record at all, accepting stops the checking
 * of that vault: the confirmation has its own text for that (also when that only shows after the first confirmation),
 * and the vault carries a quiet note afterwards (`Vault.manifestNotChecked`).
 *
 * A vault with an item that can't be opened gets a notice of its own (`Vault.manifestUnopenable`): no instruction, no
 * hold; the item is listed in the vault. Also the notice for a device record that can't be read, with its reset.
 */
export function ManifestNotices() {
  const { vaults, deviceRecordUnreadable } = useVault();
  const [asking, setAsking] = useState<string | null>(null);
  /** The fresh answer showed no record after the user confirmed the ordinary text: asked again, with the other text. */
  const [noRecordAsked, setNoRecordAsked] = useState(false);
  const [resetting, setResetting] = useState(false);
  const flagged = vaults.filter((v) => v.manifestWarning);
  const unopenable = vaults.filter((v) => v.manifestUnopenable);
  const notChecked = vaults.filter((v) => v.manifestNotChecked && !v.manifestWarning);
  const target = flagged.find((v) => v.id === asking);
  const noRecord = !!target && (noRecordAsked || !!target.manifestNoRecord);
  const close = () => {
    setAsking(null);
    setNoRecordAsked(false);
  };
  if (!flagged.length && !unopenable.length && !notChecked.length && !deviceRecordUnreadable) return null;
  return (
    <>
      {deviceRecordUnreadable && (
        <div className="alert alert-warn small notice" role="alert" data-device-record>
          <div className="grow">
            <span>{MEMORY_UNREADABLE}</span>
            <div className="row">
              <button type="button" className="link" onClick={() => setResetting(true)}>
                {MEMORY_RESET}
              </button>
            </div>
          </div>
        </div>
      )}
      {flagged.map((v) => (
        <div key={v.id} className="alert alert-warn small notice" role="alert" data-manifest-warning={v.id}>
          <div className="grow">
            <span>
              <strong>{v.name}:</strong> {VAULT_WARNING}
            </span>
            <div className="row">
              {v.manifestAcceptable || v.role !== "read" ? (
                <button type="button" className="link" onClick={() => setAsking(v.id)}>
                  {USE_SERVER_COPY}
                </button>
              ) : (
                <span className="muted">{VAULT_WARNING_READER}</span>
              )}
            </div>
          </div>
        </div>
      ))}
      {unopenable.map((v) => (
        <div key={v.id} className="alert alert-warn small notice" role="status" data-manifest-unopenable={v.id}>
          <span className="grow">
            <strong>{v.name}:</strong> {VAULT_UNOPENABLE}
          </span>
        </div>
      ))}
      {notChecked.map((v) => (
        <div key={v.id} className="alert alert-info small notice" role="status" data-manifest-not-checked={v.id}>
          <span className="grow">
            <strong>{v.name}:</strong> {VAULT_NOT_CHECKED}
          </span>
        </div>
      ))}
      {target && (
        <ConfirmDialog
          key={noRecord ? "no-record" : "copy"}
          title={USE_SERVER_COPY_TITLE}
          subtitle={target.name}
          icon="shield"
          action={USE_SERVER_COPY}
          onClose={close}
          onConfirm={async () => {
            // "No record" is only accepted under its own text: when the fresh answer shows that first now, ask again.
            if ((await acceptServerCopy(target.id, { noRecord })) === "confirm_no_record") setNoRecordAsked(true);
            else close();
          }}
        >
          <p className="card-text" data-accept-body={noRecord ? "no-record" : "copy"}>
            {noRecord ? USE_SERVER_COPY_NO_RECORD_BODY : USE_SERVER_COPY_BODY}
          </p>
        </ConfirmDialog>
      )}
      {resetting && (
        <ConfirmDialog
          title={`${MEMORY_RESET}?`}
          icon="shield"
          action={MEMORY_RESET}
          onClose={() => setResetting(false)}
          onConfirm={async () => {
            await resetDeviceRecord();
            setResetting(false);
          }}
        >
          <p className="card-text">{MEMORY_RESET_BODY}</p>
        </ConfirmDialog>
      )}
    </>
  );
}

const count = (n: number) => n.toLocaleString();

/** The import that is running, or how it ended, for someone who left the Import page. */
export function ImportRunNotice({ onImportPage = false }: { onImportPage?: boolean }) {
  const run = useImportRun();
  const { vaults } = useVault();
  if (!run) return null;
  const vault = `"${vaults.find((v) => v.id === run.vaultId)?.name ?? "your vault"}"`;
  if (run.state === "running")
    return (
      <div className="alert alert-info small notice" role="status" data-import-run="running">
        <div className="grow">
          <span>
            Importing {count(run.done)} of {count(run.total)} items into {vault}. Keep {isDesktop() ? "PassAuth" : "this tab"} open until it finishes.
          </span>
          {!onImportPage && (
            <div className="row">
              <Link to="/import">Show the import</Link>
            </div>
          )}
        </div>
      </div>
    );
  const done = run.state === "done";
  return (
    <div className={`alert small notice ${done ? "alert-ok" : "alert-warn"}`} role={done ? "status" : "alert"} data-import-run={run.state}>
      <div className="grow">
        <span>
          {done
            ? `The import is finished: ${count(run.done)} ${run.done === 1 ? "item is" : "items are"} in ${vault}.`
            : `The import stopped after ${count(run.done)} of ${count(run.total)} items. ${run.error ?? ""} Keep the export file: to finish, import it again. Items already saved will appear twice, so delete the duplicates afterwards.`}
        </span>
      </div>
      <button type="button" className="btn btn-icon" aria-label="Dismiss" onClick={dismissImport}>
        <Icon name="close" size={16} />
      </button>
    </div>
  );
}

/** Account and vault notices shown above the item list, in the page flow (never over the toolbar). */
export function Notices() {
  const { email, emailVerified, warnings, pendingRotations, vaults, invitations, policyViolations, emergencyNotice, emergencyWaiting, serverOutdated } = useVault();
  const policies = usePolicies();
  const [hideVerify, setHideVerify] = useState(() => readSession(VERIFY_DISMISSED) === "1");
  const [invitesDismissed, setInvitesDismissed] = useState(() => readSession(INVITATIONS_DISMISSED));
  const [policyDismissed, setPolicyDismissed] = useState(() => readSession(POLICY_DISMISSED));
  const [sending, setSending] = useState(false);
  const rotating = vaults.filter((v) => pendingRotations.includes(v.id));
  const invitesKey = invitationsKey(invitations);
  const invitesText = invitesDismissed === invitesKey ? null : invitationNotice(invitations);
  const policyKey = `${email}|${violationsKey(policyViolations)}`;
  const policyLines = policyDismissed === policyKey ? [] : policyNotices(policyViolations, policies);
  // One link per destination (a Secret Key change also re-creates the keys), the first one's wording.
  const policyActions = policyLines.flatMap((n) => (n.action ? [n.action] : [])).filter((a, i, all) => all.findIndex((b) => b.to === a.to) === i);

  async function resend() {
    setSending(true);
    try {
      await api("/auth/verify-email/resend", { body: { email }, auth: false });
      toast("Verification link sent. Check your inbox.");
    } catch (e) {
      toast(friendlyError(e));
    } finally {
      setSending(false);
    }
  }

  return (
    <>
      <OfflineStatus />
      <ImportRunNotice />
      <RekeyNotice />
      {serverOutdated && (
        <div className="alert alert-warn small notice" role="alert" data-server-outdated>
          <div className="grow">
            <span>{SERVER_UPDATE_NEEDED} Changes aren't saved or synced until then.</span>
          </div>
        </div>
      )}
      {/* Not dismissible: silence gives the access. */}
      {emergencyWaiting > 0 && (
        <div className="alert alert-warn small notice" role="alert" data-emergency-waiting>
          <div className="grow">
            <span>
              {emergencyWaiting === 1 ? "An emergency contact asked" : `${emergencyWaiting} emergency contacts asked`} for access to your vaults. Unless you
              reject it, they can view your personal vaults when the waiting period ends.
            </span>
            <div className="row">
              <Link to="/settings/emergency">{emergencyWaiting === 1 ? "Review the request" : "Review the requests"}</Link>
            </div>
          </div>
        </div>
      )}
      {policyLines.length > 0 && (
        <div className="alert alert-warn small notice" role="note">
          <div className="grow">
            {policyLines.length === 1 ? (
              <span>{policyLines[0].text}</span>
            ) : (
              <ul>
                {policyLines.map((n) => (
                  <li key={n.violation}>{n.text}</li>
                ))}
              </ul>
            )}
            {policyActions.length > 0 && (
              <div className="row">
                {policyActions.map((a) => (
                  <Link key={a.to} to={a.to}>
                    {a.label}
                  </Link>
                ))}
              </div>
            )}
          </div>
          <button
            type="button"
            className="btn btn-icon"
            aria-label="Dismiss"
            onClick={() => {
              setPolicyDismissed(policyKey);
              writeSession(POLICY_DISMISSED, policyKey);
            }}
          >
            <Icon name="close" size={16} />
          </button>
        </div>
      )}
      {!emailVerified && !hideVerify && (
        <div className="alert alert-info small notice" role="note">
          <div className="grow">
            <span>Confirm your email address to receive security alerts. Check your inbox for the verification link.</span>
            <div className="row">
              <button type="button" className="link" onClick={resend} disabled={sending}>
                {sending ? "Sending…" : "Resend link"}
              </button>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-icon"
            aria-label="Dismiss"
            onClick={() => {
              setHideVerify(true);
              writeSession(VERIFY_DISMISSED, "1");
            }}
          >
            <Icon name="close" size={16} />
          </button>
        </div>
      )}
      {invitesText && (
        <div className="alert alert-info small notice" role="note">
          <div className="grow">
            <span>
              {invitesText} Nothing from {invitations.length === 1 ? "it" : "them"} reaches your apps until you accept.
            </span>
            <div className="row">
              <Link to="/settings/vaults">{invitations.length === 1 ? "See the invitation" : "See the invitations"}</Link>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-icon"
            aria-label="Dismiss"
            onClick={() => {
              setInvitesDismissed(invitesKey);
              writeSession(INVITATIONS_DISMISSED, invitesKey);
            }}
          >
            <Icon name="close" size={16} />
          </button>
        </div>
      )}
      {rotating.length > 0 && (
        <div className="alert alert-warn small notice" role="alert">
          <div className="grow">
            <span>
              Someone who had the key of {rotating.map((v) => `"${v.name}"`).join(", ")} left or was removed (a member, or an emergency contact), but the key
              wasn't replaced yet, so they could still read new items.
            </span>
            <div className="row">
              <Link to="/settings/vaults">Finish securing the vault</Link>
            </div>
          </div>
        </div>
      )}
      {emergencyNotice && (
        <div className="alert alert-warn small notice" role="alert">
          <div className="grow">
            <span>{emergencyNotice}</span>
            <div className="row">
              {emergencyNotice === ROSTER_ROLLED_BACK && <UseServerListButton />}
              {emergencyNotice === ROSTER_UNREADABLE && <StartNewListButton />}
              <Link to="/settings/emergency">Emergency access</Link>
            </div>
          </div>
        </div>
      )}
      <SigningNotices link />
      <ManifestNotices />
      {warnings.length > 0 && (
        <div className="alert alert-warn small notice" role="alert">
          <div className="grow">
            <ul>
              {[...new Set(warnings)].map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
            <div className="row">
              <Link to="/settings/vaults">Open Settings, Vaults</Link>
            </div>
          </div>
          <button type="button" className="btn btn-icon" aria-label="Dismiss" onClick={dismissWarnings}>
            <Icon name="close" size={16} />
          </button>
        </div>
      )}
    </>
  );
}
