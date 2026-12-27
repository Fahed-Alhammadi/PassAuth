/** Settings tab: a list of categories, each opening its own page. */

import { About, AboutTextView } from "@web/components/About";
import { ActionRow, ErrorText, Icon, type IconName, Modal, SheetActions } from "@web/components/ui";
import { toBase64 } from "@web/lib/base64";
import { minutesLabel, timeoutOptions } from "@web/lib/policies";
import { type FormEvent, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { browserFeatures, browserName, isFirefox, isSafari } from "../shared/browser";
import { callPopup } from "../shared/protocol";
import type { PopupState, SecurityKey, SecurityKeys, Settings, SharingIdentity, VaultTimeout } from "../shared/types";
import { avatarJpeg } from "./avatar-image";
import { type Ctx, isPopOut, msg, type Notify, seconds } from "./ctx";
import { DEVICE_UNLOCK, deviceUnlockOff, deviceWindow, MAC_PLACE, onMac, PASSKEY_NAME, setUpDeviceUnlock } from "./device-unlock";
import { Account, AccountPicture, openPopOut, Page, PopOut } from "./shell";
import { applyTheme } from "./theme";

/** The store page where people rate PassAuth, where a listing is live: none for Safari (it ships inside the desktop app). */
function rateUrl(): string | undefined {
  if (isSafari()) return undefined;
  if (isFirefox()) return "https://addons.mozilla.org/firefox/addon/passauth/";
  return "https://chromewebstore.google.com/detail/pnofinkalfnjjgofaikljeikjaoogaan/reviews";
}

/** The keyboard commands in the order Settings and the welcome page list them, with PassAuth's wording. */
const COMMANDS: [name: string, label: string, help?: string][] = [
  ["_execute_action", "Open PassAuth"],
  ["autofill", "Fill the login for this page", "Press again within 5 seconds for the next login."],
  ["generate_password", "Copy a strong password", "Uses the generator's options."],
  ["lock", "Lock PassAuth"],
];

/**
 * The browser's page for changing extension shortcuts. Chrome: chrome://extensions/shortcuts. Firefox doesn't let an
 * extension open about:addons, but has commands.openShortcutSettings() (Firefox 137). Safari has no such page.
 */
const firefoxShortcuts = () => (chrome.commands as { openShortcutSettings?: () => Promise<void> }).openShortcutSettings;
const canChangeShortcuts = () => !isSafari() && (!isFirefox() || !!firefoxShortcuts());
async function openShortcutSettings() {
  if (!isFirefox()) return void (await chrome.tabs.create({ url: "chrome://extensions/shortcuts" }));
  await firefoxShortcuts()?.call(chrome.commands);
}

/** The shortcuts as the browser has them now (the user can change them in the browser's shortcut settings). */
export function Shortcuts() {
  const [commands, setCommands] = useState<chrome.commands.Command[] | null>(null);
  useEffect(() => {
    (chrome.commands?.getAll() ?? Promise.resolve([])).then(setCommands, () => setCommands([]));
  }, []);
  return (
    <section className="stack-s" aria-labelledby="keys-title">
      <h3 className="section-title" id="keys-title">
        Keyboard shortcuts
      </h3>
      {commands && (
        <ul className="plain-list shortcuts">
          {COMMANDS.map(([name, label, help]) => {
            const key = commands.find((c) => c.name === name)?.shortcut;
            return (
              <li key={name}>
                <span className="grow">
                  {label}
                  {help && <span className="row-sub">{help}</span>}
                </span>
                {key ? <kbd>{key}</kbd> : <span className="small muted">Not set</span>}
              </li>
            );
          })}
        </ul>
      )}
      {canChangeShortcuts() ? (
        <button type="button" className="link" style={{ alignSelf: "flex-start" }} onClick={() => void openShortcutSettings()}>
          Change shortcuts
        </button>
      ) : (
        <p className="small muted">
          {isSafari() ? "Safari doesn't let you change extension shortcuts." : "To change them: Firefox menu → Add-ons and themes → gear button → Manage Extension Shortcuts."}
        </p>
      )}
    </section>
  );
}

/**
 * Quick unlock ("Unlock with fingerprint, face or device PIN"): set up in PassAuth's own window (the system's prompts
 * close the toolbar popup), after the master password. Off, with the reason, where the browser can't do it or the vault
 * is signed out by itself; not shown with "Never", like the PIN.
 */
function DeviceSettings({ ctx, settings }: { ctx: Ctx; settings: Settings }) {
  const { state, notify, reload, quickSetup } = ctx;
  const never = settings.vaultTimeout === "never";
  const on = !!state.deviceUnlock;
  const [none, setNone] = useState<string | null>(null);
  useEffect(() => {
    deviceUnlockOff().then(setNone, () => {});
  }, []);
  const [asked, setAsked] = useState(!!quickSetup);
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the window opened for it shows this page
  useEffect(() => quickSetup?.taken(), []);
  if (never) return null;
  const elsewhere = isFirefox() || isSafari();
  const off =
    !elsewhere && settings.timeoutAction === "logout"
      ? 'Not used when "When time is up" is set to "Sign out", because signing out removes your keys.'
      : // One that is on can always be turned off, whatever the browser says now.
        on
        ? undefined
        : (none ?? undefined);
  async function toggle(want: boolean) {
    try {
      if (want) return isPopOut() ? setAsked(true) : await deviceWindow("setup");
      await callPopup("device:remove");
      notify(`Quick unlock is off. You can also delete the passkey "${PASSKEY_NAME}" where you saved it.`);
      reload();
    } catch (e) {
      notify(msg(e), "error");
    }
  }
  return (
    <>
      <Toggle
        label={DEVICE_UNLOCK}
        help="Uses this computer's own check instead of your master password, also after you restart the browser. Anyone who can pass that check can open your vault."
        off={off}
        checked={on}
        onChange={(v) => void toggle(v)}
      />
      {asked && !off && !on && (
        <DeviceDialog
          onClose={() => setAsked(false)}
          onDone={() => {
            setAsked(false);
            notify("Quick unlock is on.");
            reload();
          }}
        />
      )}
    </>
  );
}

function DeviceDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (!password) return setError("Enter your master password to turn on quick unlock.");
    setBusy(true);
    setError(null);
    try {
      await setUpDeviceUnlock(password);
      onDone();
    } catch (err) {
      setError(msg(err));
      setBusy(false);
    }
  }
  return (
    <Modal title="Turn on quick unlock" icon="lock" onClose={() => !busy && onClose()}>
      <form onSubmit={submit}>
        <p className="card-text">Enter your master password. Your computer then asks you twice: once to create a passkey for PassAuth, and once to test it.</p>
        {onMac() && <p className="card-text">Save the passkey in Apple's Passwords (iCloud Keychain), not in PassAuth or Chrome: PassAuth can't unlock itself with a passkey it keeps. {MAC_PLACE}</p>}
        <div className="field">
          <label htmlFor="quick-master">Master password</label>
          <input
            id="quick-master"
            className="input mono"
            type="password"
            autoComplete="current-password"
            aria-describedby="quick-master-why"
            data-autofocus=""
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={busy}
          />
          <span id="quick-master-why" className="field-hint">
            Your master password always works, also when quick unlock doesn't.
          </span>
        </div>
        <ErrorText error={error} />
        <SheetActions
          quiet={
            <button type="button" className="btn btn-text" onClick={onClose} disabled={busy}>
              Cancel
            </button>
          }
        >
          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? "Turning on…" : "Turn on"}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}

const PIN_KEPT_HELP = "Unlock with 6 or more digits instead of your master password, also after you restart the browser. After 5 wrong PINs, PassAuth asks for your master password.";
const PIN_SESSION_HELP = "Unlock with 6 or more digits instead of your master password until you close the browser. After 5 wrong PINs, PassAuth asks for your master password.";

/**
 * What the PIN's row says: about the PIN that is on (`pinKept`), else about one set now. One that ends with the browser
 * says why, as far as that is known.
 */
export function pinHelp(state: Pick<PopupState, "pinUnlock" | "pinKept" | "pinKeepable">, action: Settings["timeoutAction"]): string {
  const signsOut = action === "logout";
  if (!signsOut && (state.pinUnlock ? state.pinKept : state.pinKeepable)) return PIN_KEPT_HELP;
  const why = signsOut
    ? ' It ends with the browser because "When time is up" is set to "Sign out".'
    : state.pinKeepable === false
      ? " To keep it after a restart, your PassAuth server needs an update."
      : state.pinUnlock && state.pinKeepable
        ? " To keep it after a restart, turn it off and set it again."
        : "";
  return PIN_SESSION_HELP + why;
}

/** "Unlock with a PIN": set (PIN twice + the master password) or turn off. Not offered while "Lock after" is "Never". */
function PinSettings({ state, settings, notify, reload }: { state: PopupState; settings: Settings; notify: Notify; reload: () => void }) {
  const [setting, setSetting] = useState(false);
  if (settings.vaultTimeout === "never") return null;
  async function toggle(on: boolean) {
    if (on) return setSetting(true);
    try {
      await callPopup("pin:remove");
      notify("PIN unlock is off.");
      reload();
    } catch (e) {
      notify(msg(e), "error");
    }
  }
  return (
    <>
      <Toggle label="Unlock with a PIN" help={pinHelp(state, settings.timeoutAction)} checked={!!state.pinUnlock} onChange={(v) => void toggle(v)} />
      {setting && (
        <PinDialog
          keeps={settings.timeoutAction !== "logout" && !!state.pinKeepable}
          onClose={() => setSetting(false)}
          onDone={(kept) => {
            setSetting(false);
            notify(kept ? "PIN unlock is on, also after you restart the browser." : "PIN unlock is on until you close the browser.");
            reload();
          }}
        />
      )}
    </>
  );
}

const digits = (v: string) => v.replace(/\D+/g, "").slice(0, 64);

/** `keeps`: a PIN set now also works after a browser restart, as far as the popup knows; `onDone` says what came of it. */
function PinDialog({ keeps, onClose, onDone }: { keeps: boolean; onClose: () => void; onDone: (kept: boolean) => void }) {
  const [pin, setPin] = useState("");
  const [again, setAgain] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (pin.length < 6) return setError("Use 6 or more digits.");
    if (pin !== again) return setError("The two PINs are different. Type the same PIN twice.");
    if (!password) return setError("Enter your master password to turn on PIN unlock.");
    setBusy(true);
    setError(null);
    try {
      const { kept } = await callPopup("pin:set", { pin, password });
      onDone(kept);
    } catch (err) {
      setError(msg(err));
      setBusy(false);
    }
  }
  return (
    <Modal title="Set a PIN" subtitle={keeps ? "Also after you restart the browser" : "Until you close the browser"} icon="lock" onClose={() => !busy && onClose()}>
      <form onSubmit={submit}>
        <p className="card-text">
          {keeps
            ? "Your PIN unlocks PassAuth in this browser, also after you restart it. The PIN never leaves this device. After a restart, your server counts the wrong tries, so PassAuth must be able to reach it."
            : "Your PIN unlocks PassAuth in this browser until it closes. It never leaves this device."}
        </p>
        <div className="field">
          <label htmlFor="pin-new">PIN</label>
          <input
            id="pin-new"
            className="input mono"
            type="password"
            inputMode="numeric"
            autoComplete="off"
            value={pin}
            onChange={(e) => setPin(digits(e.target.value))}
            data-autofocus=""
            disabled={busy}
          />
        </div>
        <div className="field">
          <label htmlFor="pin-again">PIN again</label>
          <input id="pin-again" className="input mono" type="password" inputMode="numeric" autoComplete="off" value={again} onChange={(e) => setAgain(digits(e.target.value))} disabled={busy} />
        </div>
        <div className="field">
          <label htmlFor="pin-master">Master password</label>
          <input
            id="pin-master"
            className="input mono"
            type="password"
            autoComplete="current-password"
            aria-describedby="pin-master-why"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={busy}
          />
          <span id="pin-master-why" className="field-hint">
            Confirms it's you before a PIN can open your vault.
          </span>
        </div>
        <ErrorText error={error} />
        <SheetActions
          quiet={
            <button type="button" className="btn btn-text" onClick={onClose} disabled={busy}>
              Cancel
            </button>
          }
        >
          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? "Turning on…" : "Turn on PIN unlock"}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}

/** Sites where PassAuth hides its inline menu and fill entries (hidden from the inline menu), with "Show again". */
function HiddenSites({ initial, notify }: { initial: string[]; notify: Notify }) {
  const [sites, setSites] = useState(initial);
  if (!sites.length) return null;
  return (
    <section className="stack-s" aria-labelledby="hidden-title">
      <hr />
      <h3 className="section-title" id="hidden-title">
        Hidden on these sites
      </h3>
      <p className="small muted">PassAuth shows no inline menu and no fill entries here.</p>
      <ul className="plain-list">
        {sites.map((d) => (
          <li key={d}>
            <span className="grow clip">{d}</span>
            <button
              type="button"
              className="btn btn-text btn-sm"
              aria-label={`Show PassAuth again on ${d}`}
              onClick={() =>
                callPopup("hiddenSites:remove", { domain: d }).then(
                  () => {
                    setSites((all) => all.filter((x) => x !== d));
                    notify(`PassAuth shows again on ${d}.`);
                  },
                  (e) => notify(msg(e), "error"),
                )
              }
            >
              Show again
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Sites where PassAuth never asks to save a login ("Never for this site" in the save prompt), with the way back. */
function NeverSaveSites({ initial, notify }: { initial: string[]; notify: Notify }) {
  const [sites, setSites] = useState(initial);
  if (!sites.length) return null;
  return (
    <section className="stack-s" aria-labelledby="never-title">
      <h3 className="section-title" id="never-title">
        Never ask on these sites
      </h3>
      <ul className="plain-list">
        {sites.map((d) => (
          <li key={d}>
            <span className="grow clip">{d}</span>
            <button
              type="button"
              className="btn btn-icon"
              aria-label={`Ask again on ${d}`}
              title="Ask again on this site"
              onClick={() =>
                callPopup("neverSave:remove", { domain: d }).then(
                  () => {
                    setSites((all) => all.filter((x) => x !== d));
                    notify(`PassAuth asks again on ${d}.`);
                  },
                  (e) => notify(msg(e), "error"),
                )
              }
            >
              <Icon name="close" />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * "Only clear what PassAuth copied": lets PassAuth read the clipboard right before it clears it (the optional
 * `clipboardRead` permission), so something copied since stays. Not in Safari, which has no such permission.
 */
function ClipboardCheck({ notify }: { notify: Notify }) {
  const [on, setOn] = useState(false);
  const available = browserFeatures().clipboardCheck;
  useEffect(() => {
    if (available) chrome.permissions.contains({ permissions: ["clipboardRead"] }).then(setOn, () => {});
  }, [available]);
  async function toggle(want: boolean) {
    try {
      // Asked straight from the click: the browser shows its own question.
      if (want) setOn(await chrome.permissions.request({ permissions: ["clipboardRead"] }));
      else setOn(!(await chrome.permissions.remove({ permissions: ["clipboardRead"] })));
    } catch (e) {
      notify(msg(e), "error");
    }
  }
  const without = "Without this, anything else you copy in the meantime is cleared too.";
  if (!available) return <p className="small muted">Anything else you copy in the meantime is cleared too: Safari doesn't let PassAuth check the clipboard first.</p>;
  return <Toggle label="Only clear what PassAuth copied" help={`PassAuth reads the clipboard just before clearing it. ${without}`} checked={on} onChange={(v) => void toggle(v)} />;
}

type Control = chrome.types.LevelOfControl | "no-permission" | "unknown";

/**
 * "Default password manager": turn off the browser's own password saving and
 * address/card autofill (chrome.privacy, an optional permission; Firefox: passwords only) so its
 * prompts don't compete with PassAuth's. Turning it off hands control back.
 */
export function DefaultManager({ notify }: { notify: Notify }) {
  const [control, setControl] = useState<Control>("unknown");
  const read = async () => {
    if (!(await chrome.permissions.contains({ permissions: ["privacy"] }))) return setControl("no-permission");
    const d = await chrome.privacy.services.passwordSavingEnabled.get({});
    setControl(d.levelOfControl);
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: read once when the page opens (read is recreated on every render)
  useEffect(() => void read(), []);
  // Firefox has only the password setting (its address and card autofill can't be turned off by an extension).
  const services = () => [chrome.privacy.services.passwordSavingEnabled, chrome.privacy.services.autofillAddressEnabled, chrome.privacy.services.autofillCreditCardEnabled].filter(Boolean);
  const name = browserName();

  async function toggle(on: boolean) {
    try {
      if (on) {
        if (!(await chrome.permissions.request({ permissions: ["privacy"] }))) return notify(`PassAuth needs the privacy permission to turn off ${name}'s password manager.`, "error");
        for (const s of services()) await s.set({ value: false });
        notify("PassAuth is now your default password manager.");
      } else {
        for (const s of services()) await s.clear({});
        notify(isFirefox() ? "Firefox's password manager is back on." : `${name}'s password manager and autofill are back on.`);
      }
    } catch (e) {
      notify(msg(e), "error");
    }
    await read();
  }

  const on = control === "controlled_by_this_extension";
  return (
    <>
      <Toggle
        label="Make PassAuth your default password manager"
        help={
          isFirefox()
            ? "Turns off Firefox's built-in password saving, so only PassAuth offers to save logins."
            : `Turns off ${name}'s built-in password saving and address and card autofill, so only PassAuth offers to save and fill.`
        }
        checked={on}
        onChange={toggle}
      />
      {control === "controlled_by_other_extensions" && (
        <p className="small muted">Another extension (for example another password manager) controls this {name} setting. Remove or turn off that extension first.</p>
      )}
      {control === "not_controllable" && <p className="small muted">This setting is managed by your organization's {name} policy.</p>}
    </>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="kv">
      <div className="grow">
        <div className="k">{label}</div>
        <div className="v clip">{children}</div>
      </div>
    </div>
  );
}

export const TIMEOUTS: [VaultTimeout, string][] = [
  ["immediately", "Immediately"],
  [1, "1 minute"],
  [5, "5 minutes"],
  [15, "15 minutes"],
  [30, "30 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  ["system-lock", "On system lock"],
  ["restart", "On browser restart"],
  ["never", "Never"],
];

/** Said after "On system lock" was replaced, because this browser can't do it. */
export const timeoutReplacedText = (now: VaultTimeout) =>
  `"Lock after" was "On system lock", which never locked PassAuth in ${browserName()}. It is ${typeof now === "number" ? minutesLabel(now) : "a timed lock"} now.`;

const MATCHES: [Settings["defaultMatch"], string][] = [
  ["domain", "Base domain"],
  ["host", "Host"],
  ["starts_with", "Starts with"],
  ["exact", "Exact"],
  ["regex", "Regular expression"],
  ["never", "Never"],
];

const THEMES: Record<Settings["theme"], string> = { system: "System", light: "Light", dark: "Dark" };

const MATCH_HELP: Record<Settings["defaultMatch"], string> = {
  domain: "example.com also matches login.example.com and www.example.com.",
  host: "The same host name and port only: login.example.com doesn't match www.example.com.",
  starts_with: "The page address must start with the saved website address: https://example.com/shop also matches https://example.com/shop/cart.",
  regex: "The saved website is a pattern tested against the page address, such as ^https://example\\.com/. For experts.",
  exact: "The page address must be exactly the saved website address, such as https://example.com/login.",
  never: "Never suggest or fill logins automatically. Items can still set their own matching.",
};

/** `off`: why the setting can't be used here (the switch stays visible, off, with the reason). */
function Toggle({ label, help, off, checked, onChange }: { label: string; help?: string; off?: string | undefined; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="setting">
      <span className="setting-text">
        <span className="setting-title">{label}</span>
        {(off ?? help) && <span className="setting-desc">{off ?? help}</span>}
      </span>
      {/* biome-ignore lint/a11y/useAriaPropsForRole: a native checkbox reports its checked state to the switch role itself */}
      <input type="checkbox" role="switch" className="switch" checked={checked && !off} disabled={!!off} onChange={(e) => onChange(e.target.checked)} />
    </label>
  );
}

/**
 * Two-step login security keys (registered in the web vault): list them and
 * remove one after the master password. Adding a key needs the web vault.
 */
/**
 * Signed sharing: this account's identity fingerprint, computed here from the unlocked key (never the server's), for
 * the people the user shares with to compare. Nothing is shown when the account has none yet.
 */
function SharingIdentitySettings() {
  const [data, setData] = useState<SharingIdentity | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => {
    callPopup("sharingIdentity").then(
      (d) => {
        setData(d);
        setError(null);
      },
      (e) => setError(msg(e)),
    );
  }, []);
  useEffect(load, [load]);
  if (error)
    return (
      <>
        <hr />
        <div className="field">
          <span>Your sharing fingerprint</span>
          <ErrorText error={`PassAuth couldn't load it. ${error}`} />
          <button type="button" className="btn" style={{ alignSelf: "flex-start" }} onClick={load}>
            Try again
          </button>
        </div>
      </>
    );
  if (!data || (!data.fingerprint && !data.paused)) return null;
  return (
    <>
      <hr />
      <div className="field">
        <span>Your sharing fingerprint</span>
        {data.fingerprint ? (
          <p className="mono">{data.fingerprint}</p>
        ) : (
          <div className="alert alert-error small">Your server lists a signing key that isn't yours. Sharing is paused on this device.</div>
        )}
        <p className="small muted">People you share vaults with see this fingerprint for you. Compare it with them in person or on a call.</p>
      </div>
    </>
  );
}

function SecurityKeysSettings({ notify }: { notify: Notify }) {
  const [data, setData] = useState<SecurityKeys | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [removing, setRemoving] = useState<SecurityKey | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () =>
    callPopup("securityKeys").then(
      (d) => {
        setData(d);
        setLoadError(null);
      },
      (e) => setLoadError(msg(e)),
    );
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once when the page opens (load is recreated on every render)
  useEffect(() => void load(), []);

  function cancel() {
    setRemoving(null);
    setPassword("");
    setError(null);
  }

  async function remove(e: FormEvent) {
    e.preventDefault();
    if (!removing || busy) return;
    if (!password) return setError("Enter your master password to continue.");
    setBusy(true);
    setError(null);
    try {
      setData(await callPopup("securityKeys:remove", { id: removing.id, password }));
      notify(`Security key "${removing.name}" removed.`);
      cancel();
    } catch (err) {
      setError(msg(err));
    } finally {
      setBusy(false);
    }
  }

  // Removing the last key when it's the only two-step method turns two-step login off (and deletes the recovery codes).
  const lastMethod = !!data && data.keys.length === 1 && data.methods.every((m) => m === "passkey");

  return (
    <section className="stack-s" aria-labelledby="sk-title">
      <h3 className="section-title" id="sk-title">
        Security keys for two-step login
      </h3>
      {loadError ? (
        <>
          <ErrorText error={loadError} />
          <button type="button" className="btn" style={{ alignSelf: "flex-start" }} onClick={load}>
            Try again
          </button>
        </>
      ) : !data ? (
        <p className="small muted">Loading…</p>
      ) : data.keys.length === 0 ? (
        <p className="small muted">No security keys. You can add one in the web vault under Settings → Two-step login.</p>
      ) : (
        <ul className="plain-list">
          {data.keys.map((k) => (
            <li key={k.id}>
              <span className="grow" style={{ overflowWrap: "anywhere" }}>
                {k.name}
                <span className="row-sub">
                  Added {new Date(k.created_at * 1000).toLocaleDateString()}
                  {k.last_used_at ? `, last used ${new Date(k.last_used_at * 1000).toLocaleDateString()}` : ", never used"}
                </span>
              </span>
              <button
                type="button"
                className="btn btn-icon"
                aria-label={`Remove security key ${k.name}`}
                title="Remove"
                onClick={() => {
                  setRemoving(k);
                  setPassword("");
                  setError(null);
                }}
                disabled={busy}
              >
                <Icon name="trash" />
              </button>
            </li>
          ))}
        </ul>
      )}
      {removing && (
        <Modal title="Remove security key?" subtitle={removing.name} icon="key" tone="danger" onClose={() => !busy && cancel()}>
          <form onSubmit={remove}>
            <p className={lastMethod ? "alert alert-warn" : "card-text"}>
              {lastMethod
                ? "This is your only two-step method. Removing it turns two-step login off and deletes your recovery codes."
                : "You won't be able to use this key for two-step login any more."}
            </p>
            <ErrorText error={error} />
            <div className="field">
              <label htmlFor="sk-password">Master password</label>
              <input
                id="sk-password"
                className="input mono"
                type="password"
                autoComplete="current-password"
                aria-describedby="sk-reason"
                data-autofocus=""
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
              />
              <span id="sk-reason" className="field-hint">
                Confirms it's you before the key is removed.
              </span>
            </div>
            <SheetActions
              quiet={
                <button type="button" className="btn btn-text" onClick={cancel} disabled={busy}>
                  Cancel
                </button>
              }
            >
              <button type="submit" className="btn btn-danger-solid btn-block" disabled={busy}>
                {busy ? "Removing…" : "Remove security key"}
              </button>
            </SheetActions>
          </form>
        </Modal>
      )}
    </section>
  );
}

/**
 * The account's profile picture (while unlocked; its buttons are off, with the reason, when the server doesn't offer
 * pictures or can't be reached): Change picture picks an image
 * file, which is cropped, resized and re-encoded here (never uploaded as it was) and sealed by the background; Remove
 * only when there is one. Without a picture the initials show.
 */
function ProfilePicture({ state, notify, reload }: { state: PopupState; notify: Notify; reload: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const off =
    state.avatarEditable === false
      ? "Your server doesn't offer profile pictures. Ask its admin to update PassAuth."
      : state.avatarEditable === undefined
        ? "PassAuth can't reach your server right now, so the picture can't be changed."
        : null;
  async function run(work: () => Promise<void>, done: string) {
    setBusy(true);
    try {
      await work();
      notify(done);
      reload();
    } catch (e) {
      notify(msg(e), "error");
    } finally {
      setBusy(false);
    }
  }
  async function picked(file: File | undefined) {
    if (input.current) input.current.value = "";
    if (!file) return;
    await run(async () => {
      const jpeg = await avatarJpeg(file);
      await callPopup("avatar:set", { jpeg: toBase64(jpeg) });
    }, "Profile picture changed.");
  }
  return (
    <section className="stack-s" aria-labelledby="profile-title">
      <h3 className="section-title" id="profile-title">
        Profile picture
      </h3>
      <div className="profile">
        <span className="profile-pic" aria-hidden="true">
          <AccountPicture name={state.name} email={state.email} avatar={state.avatar} />
        </span>
        <span className="profile-text">
          <span className="title">{state.name || state.email}</span>
          {state.name && <span className="sub">{state.email}</span>}
        </span>
      </div>
      <div className="profile-actions">
        <button type="button" className="btn" disabled={busy || !!off} onClick={() => (isPopOut() ? input.current?.click() : void openPopOut())}>
          {state.avatar ? "Change picture" : "Choose picture"}
        </button>
        {state.avatar && (
          <button type="button" className="btn" disabled={busy || !!off} onClick={() => run(() => callPopup("avatar:remove"), "Profile picture removed.")}>
            Remove
          </button>
        )}
      </div>
      <input ref={input} type="file" accept="image/*" hidden onChange={(e) => void picked(e.target.files?.[0])} />
      <p className="small muted">
        {off ??
          `${isPopOut() ? "" : "PassAuth opens in its own window first, so the file chooser can stay open. "}Your picture is encrypted before it leaves this browser. Your other devices show it after their next sync.`}
      </p>
    </section>
  );
}

/**
 * "Forget this browser": the account's Secret Key, two-step "remember this
 * device" token and quick unlock stored here go, so the next unlock or sign-in asks for them again.
 */
function ForgetBrowser({ state, notify, reload }: { state: PopupState; notify: Notify; reload: () => void }) {
  const [busy, setBusy] = useState(false);
  const nothing = !state.secretKeyStored && !state.rememberedDevice && !state.deviceUnlock;
  async function forget() {
    setBusy(true);
    try {
      await callPopup("account:forgetBrowser");
      notify(`This browser no longer remembers your Secret Key or skips two-step login.${state.deviceUnlock ? " Quick unlock is off." : ""}`);
      reload();
    } catch (e) {
      notify(msg(e), "error");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="stack-s" aria-labelledby="forget-title">
      <h3 className="section-title" id="forget-title">
        This browser
      </h3>
      <p className="small muted">
        {nothing
          ? "This browser doesn't keep your Secret Key or a two-step login pass for this account."
          : "Forgetting it means your next sign-in here asks for your Secret Key (if you use one) and a two-step code again. It also turns quick unlock off."}
      </p>
      <button type="button" className="btn" style={{ alignSelf: "flex-start" }} onClick={forget} disabled={busy || nothing}>
        Forget this browser
      </button>
    </section>
  );
}

/** The page left with Back, for the list that opens next. */
let cameFrom: string | null = null;

function formatTime(ms: number) {
  if (!ms) return "never";
  const d = new Date(ms);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay ? `today at ${d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" })}` : d.toLocaleString();
}

export function SettingsPage({ ctx, section }: { ctx: Ctx; section?: string }) {
  const { state, notify } = ctx;
  const [settings, setSettings] = useState(state.settings);
  const [syncing, setSyncing] = useState(false);
  const [synced, setSynced] = useState(false);
  const [lastSync, setLastSync] = useState(state.lastSync);
  const [offlineText, setOfflineText] = useState(state.offlineText);

  const update = (patch: Partial<Settings>) => {
    setSettings((now) => ({ ...now, ...patch }));
    callPopup("settings", { patch }).then(
      (saved) => {
        setSettings(saved);
        // Both end quick unlock (the background removed it).
        if (state.deviceUnlock && ((patch.vaultTimeout && saved.vaultTimeout === "never") || patch.timeoutAction === "logout")) notify("Quick unlock is off.");
        // The rest of the popup follows these (the PIN option, the list's density and icons).
        if ("vaultTimeout" in patch || "timeoutAction" in patch || "density" in patch || "showIcons" in patch) ctx.reload();
      },
      (e) => {
        notify(`Your change wasn't saved. ${msg(e)}`, "error");
        // Show what is in force: asked again, because another change may have been saved meanwhile.
        callPopup("state").then(
          (s) => {
            setSettings(s.settings);
            applyTheme(s.settings.theme);
          },
          () => {},
        );
      },
    );
  };
  async function sync() {
    if (syncing) return;
    setSyncing(true);
    try {
      await callPopup("sync");
      const s = await callPopup("state");
      setLastSync(s.lastSync);
      setOfflineText(s.offlineText);
      setSynced(true);
      notify(s.offlineText ? `Sync complete. ${s.offlineText}.` : "Sync complete. Your vault is up to date.");
    } catch (e) {
      notify(`Sync failed: ${msg(e)}`, "error");
    } finally {
      setSyncing(false);
    }
  }
  const timeoutValue = String(settings.vaultTimeout);
  const { systemLock } = browserFeatures();
  // The servers' policies may set a longest timeout: only the choices within it (the limit itself included).
  const limit = state.timeoutLimit ?? 0;
  const timeouts = timeoutOptions(TIMEOUTS, limit);
  const lowered = state.timeoutLowered;
  const loweredFrom =
    limit && lowered !== undefined && settings.vaultTimeout === limit ? (TIMEOUTS.find(([v]) => v === lowered)?.[1] ?? (typeof lowered === "number" ? minutesLabel(lowered) : undefined)) : undefined;

  const sections: {
    key: string;
    title: string;
    icon: IconName;
    body: ReactNode;
    /** The body brings its own cards. */
    plain?: boolean;
    /** Not listed in Settings: opened from another page (`back`). */
    hidden?: boolean;
    back?: string;
  }[] = [
    {
      key: "security",
      title: "Account security",
      icon: "lock",
      body: (
        <>
          <label className="field">
            <span>Lock after</span>
            <select
              className="select"
              value={timeoutValue}
              onChange={(e) => {
                const v = timeouts.find(([t]) => String(t) === e.target.value)![0];
                update({ vaultTimeout: v });
              }}
            >
              {timeouts.map(([v, label]) => (
                <option key={String(v)} value={String(v)} disabled={v === "system-lock" && !systemLock}>
                  {v === "system-lock" && !systemLock ? `${label} (not in ${browserName()})` : label}
                </option>
              ))}
            </select>
          </label>
          {typeof settings.vaultTimeout === "number" && <p className="small muted">Counts from the last time you used PassAuth, not from browsing.</p>}
          {!systemLock && (
            <p className="small muted">
              {state.timeoutReplaced && settings.vaultTimeout === state.settings.vaultTimeout ? `${timeoutReplacedText(state.settings.vaultTimeout)} ` : ""}
              {browserName()} doesn't tell extensions when the computer locks, so "On system lock" can't work here.
            </p>
          )}
          {limit > 0 && (
            <p className="small muted">
              Your server's admin allows at most {minutesLabel(limit)}.{loweredFrom ? ` Your choice (${loweredFrom}) was lowered to ${minutesLabel(limit)}.` : ""}
            </p>
          )}
          {settings.vaultTimeout === "never" && (
            <div className="alert alert-error small">
              With "Never", your vault key is stored on this device without the master password protecting it. Anyone who can use this browser profile can open your vault.
              <br />
              Passkeys don't ask for your master password either: the unlocked vault counts as your confirmation.
            </div>
          )}
          <label className="field">
            <span>When time is up</span>
            <select className="select" value={settings.timeoutAction} onChange={(e) => update({ timeoutAction: e.target.value as Settings["timeoutAction"] })}>
              <option value="lock">Lock</option>
              <option value="logout">Sign out</option>
            </select>
          </label>
          <p className="small muted">
            {settings.timeoutAction === "lock"
              ? "Locking keeps your encrypted vault here; unlock with your master password or the quick unlock you set up."
              : "Signing out removes the vault from this browser; sign in again (with two-step login) to use it."}
          </p>
          <DeviceSettings ctx={ctx} settings={settings} />
          <PinSettings state={state} settings={settings} notify={notify} reload={ctx.reload} />
          <button type="button" className="btn" onClick={() => callPopup("lock").then(ctx.reload)}>
            <Icon name="lock" /> {state.accounts.length > 1 ? "Lock all accounts now" : "Lock now"}
          </button>
          <label className="field">
            <span>Clear clipboard</span>
            <select className="select" value={settings.clearClipboard} onChange={(e) => update({ clearClipboard: +e.target.value })}>
              <option value={0}>Never</option>
              {[10, 20, 30, 60, 120, 300].map((s) => (
                <option key={s} value={s}>
                  After {seconds(s)}
                </option>
              ))}
            </select>
            <span className="small muted">Applies to everything PassAuth copies: passwords, usernames and verification codes.</span>
          </label>
          {settings.clearClipboard > 0 && <ClipboardCheck notify={notify} />}
          <hr />
          <div>
            <Field label="Signed in as">{state.email}</Field>
            <Field label="Server">{state.server}</Field>
          </div>
          <p className="small muted">
            {state.emailChangeable === false ? (
              "Update your PassAuth server to change your email address."
            ) : (
              <>
                To change your email address, use the{" "}
                <a href={`${state.server}/settings/account`} target="_blank" rel="noreferrer">
                  web vault
                </a>
                .
              </>
            )}
          </p>
          <p className="small muted">To use another PassAuth server, sign out and choose "Change server" on the sign-in screen.</p>
          <ProfilePicture state={state} notify={notify} reload={ctx.reload} />
          <hr />
          <ForgetBrowser state={state} notify={notify} reload={ctx.reload} />
          <hr />
          <SecurityKeysSettings notify={notify} />
          <SharingIdentitySettings />
          <hr />
          <button type="button" className="btn btn-danger" onClick={ctx.signOut}>
            <Icon name="logout" /> Sign out…
          </button>
        </>
      ),
    },
    {
      key: "autofill",
      title: "Autofill",
      icon: "wand",
      body: (
        <>
          {browserFeatures().defaultPasswordManager && <DefaultManager notify={notify} />}
          <label className="field">
            <span>Show inline autofill menu</span>
            <select className="select" value={settings.inlineMenu} onChange={(e) => update({ inlineMenu: e.target.value as Settings["inlineMenu"] })}>
              <option value="focus">When a login field is selected</option>
              <option value="click">When I click the PassAuth icon in a field</option>
              <option value="off">Off</option>
            </select>
          </label>
          <label className="field">
            <span>Website matching</span>
            <select className="select" value={settings.defaultMatch} onChange={(e) => update({ defaultMatch: e.target.value as Settings["defaultMatch"] })}>
              {MATCHES.map(([v, label]) => (
                <option key={v} value={v}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <p className="small muted">{MATCH_HELP[settings.defaultMatch]} Applies to websites set to "Default" in an item.</p>
          <Toggle
            label="Offer a strong password on sign-up forms"
            help="The inline menu suggests a new password from the generator on sign-up and change-password fields."
            checked={settings.inlineOnSignup}
            onChange={(v) => update({ inlineOnSignup: v })}
          />
          {browserFeatures().rightClickMenu && (
            <Toggle
              label="Show PassAuth in the right-click menu"
              help="Fill, copy a user name, password or code, or a strong password, from the page's right-click menu."
              checked={settings.contextMenu}
              onChange={(v) => update({ contextMenu: v })}
            />
          )}
          <Toggle
            label="Copy verification code after filling"
            help="After filling a login that has a setup key, the current code is copied so you can paste it."
            checked={settings.autoCopyTotp}
            onChange={(v) => update({ autoCopyTotp: v })}
          />
          {browserFeatures().shortcuts && (
            <>
              <hr />
              <Shortcuts />
            </>
          )}
          <hr />
          <Toggle
            label="Ask to save and update logins"
            help="After you sign in on a site, PassAuth asks whether to save the login."
            checked={settings.askToSave}
            onChange={(v) => update({ askToSave: v })}
          />
          <NeverSaveSites initial={state.neverSave} notify={notify} />
          <HiddenSites initial={state.hiddenSites} notify={notify} />
        </>
      ),
    },
    {
      key: "vault",
      title: "Vault options",
      icon: "vault",
      plain: true,
      body: (
        <div className="choices">
          <ActionRow
            icon="sync"
            title={syncing ? "Syncing…" : "Sync vault now"}
            sub={
              <span aria-live="polite">
                Last sync: {formatTime(lastSync)}
                {offlineText ? ` · ${offlineText}` : ""}
              </span>
            }
            done={synced && !syncing && !offlineText ? "Up to date" : undefined}
            onClick={sync}
          />
          <ActionRow icon="upload" title="Import items" sub="Opens the web vault" onClick={() => chrome.tabs.create({ url: `${state.server}/import` })} />
          <ActionRow icon="external" title="Open web vault" sub={new URL(state.server).host} onClick={() => chrome.tabs.create({ url: state.server })} />
        </div>
      ),
    },
    {
      key: "appearance",
      title: "Appearance",
      icon: "eye",
      body: (
        <>
          <label className="field">
            <span>Theme</span>
            <select
              className="select"
              value={settings.theme}
              onChange={(e) => {
                const theme = e.target.value as Settings["theme"];
                applyTheme(theme);
                update({ theme });
              }}
            >
              {(Object.keys(THEMES) as Settings["theme"][]).map((t) => (
                <option key={t} value={t}>
                  {t === "system" ? "Same as system" : THEMES[t]}
                </option>
              ))}
            </select>
          </label>
          <Toggle
            label="Compact list"
            help="Smaller rows, so more of your vault fits in the popup."
            checked={settings.density === "compact"}
            onChange={(v) => update({ density: v ? "compact" : "comfortable" })}
          />
          <Toggle
            label="Show the number of logins on the PassAuth icon"
            help="The toolbar icon shows how many saved logins match the site you're on."
            checked={settings.badge}
            onChange={(v) => update({ badge: v })}
          />
          <Toggle
            label="Show website icons"
            help="Icons are fetched by your PassAuth server, which learns the website addresses but never your vault contents."
            off={state.iconsOffered === false ? "Your server doesn't offer website icons." : undefined}
            checked={settings.showIcons}
            onChange={(v) => update({ showIcons: v })}
          />
        </>
      ),
    },
    {
      key: "about",
      title: "About PassAuth",
      icon: "info",
      plain: true,
      body: (
        <About
          version={chrome.runtime.getManifest().version}
          rateUrl={rateUrl()}
          openUrl={(url) => void chrome.tabs.create({ url })}
          notify={notify}
          onOpenText={(t) => ctx.go({ tab: "settings", section: `about-${t}` })}
        />
      ),
    },
    // Opened from About (no row of their own): the bundled license texts.
    { key: "about-license", title: "Software license", icon: "info", plain: true, hidden: true, back: "about", body: <AboutTextView text="license" /> },
    { key: "about-notices", title: "Third-party licenses", icon: "info", plain: true, hidden: true, back: "about", body: <AboutTextView text="notices" /> },
  ];
  const open = sections.find((x) => x.key === section);
  const toList = () => {
    cameFrom = section ?? null;
    ctx.go({ tab: "settings" });
  };
  // Back from a page: the focus returns to its row, like in the vault's list (every visit mounts this page anew).
  const list = useRef<HTMLElement>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the list opens
  useEffect(() => {
    const row = sections.filter((x) => !x.hidden).findIndex((x) => x.key === cameFrom);
    cameFrom = null;
    list.current?.querySelectorAll("button")[row]?.focus();
  }, []);
  if (open) {
    const back = open.back;
    return (
      <Page title={open.title} onBack={back ? () => ctx.go({ tab: "settings", section: back }) : toList} actions={<PopOut />}>
        {open.plain ? open.body : <div className="card-box settings-body">{open.body}</div>}
      </Page>
    );
  }
  return (
    <Page
      title="Settings"
      brand
      actions={
        <>
          <PopOut />
          <Account state={state} onChange={ctx.reload} onSignOut={ctx.signOut} />
        </>
      }
    >
      <nav className="settings-groups" aria-label="Settings" ref={list}>
        <div className="choices">
          {sections
            .filter((x) => !x.hidden && x.key !== "about")
            .map((x) => (
              <ActionRow key={x.key} icon={x.icon} title={x.title} onClick={() => ctx.go({ tab: "settings", section: x.key })} />
            ))}
        </div>
        {/* About is the last row, in its own group. */}
        <div className="choices">
          <ActionRow icon="info" title="About PassAuth" onClick={() => ctx.go({ tab: "settings", section: "about" })} />
        </div>
      </nav>
    </Page>
  );
}
