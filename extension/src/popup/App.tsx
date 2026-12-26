import { LogoMark } from "@web/components/Logo";
import { ConfirmDialog, ErrorText, Icon, PasswordInput, SheetActions } from "@web/components/ui";
import { type FormEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { appHandoff, sameServer } from "../shared/app-handoff";
import { codeOf, EXPIRED, LOCKED, SECRET_KEY_REQUIRED, SIGNED_OUT, STORED_SECRET_KEY_REJECTED, signedOutError, TWO_STEP_REQUIRED } from "../shared/errors";
import { lostText } from "../shared/offline-text";
import { callPopup, setFailureHandler } from "../shared/protocol";
import { PIN_HINT_KEY, STATE_CHANGED_KEY } from "../shared/storage-keys";
import type { PopupState, TwoFactorChallenge } from "../shared/types";
import { openCentered, POPUP_WINDOW } from "../shared/windows";
import { AddSitePage } from "./add-site";
import { activeTab, type CopyRequest, type Ctx, hostOf, isPopOut, KEY_PAGE_WARNING, msg, type Notify, type Route, seconds } from "./ctx";
import { DeviceSignIn, deviceSignInEmail, deviceSignInUrl } from "./device-sign-in";
import { DEVICE_UNLOCK, deviceWindow, takeQuick, unlockByDevice } from "./device-unlock";
import { EditPage } from "./editor";
import { GeneratorPage } from "./generator";
import { HistoryPage, ItemPage } from "./item";
import { ChangesPage, ConflictPage } from "./offline";
import { SettingsPage } from "./settings";
import { OtherSecretKey } from "./sheet";
import { OtherAccounts, openPopOut, PopOut } from "./shell";
import { ClosedNote, CodeNote, SignInSheet, useSignIns } from "./sign-in-requests";
import { StayOpen, type StepStart, TwoStepForm } from "./two-step";
import { VaultList } from "./vault";
import { dropPendingView, flushView, LIST, type ListFilter, NO_FILTER, type Start, saveView, takeStart, vaultChanged } from "./view-state";

/** Copies through the background, which also clears the clipboard after the user's delay (even once the popup closes). */
const copiedNote = (label: string, clearAfter: number) => `${label} copied.${clearAfter ? ` Clipboard clears in ${seconds(clearAfter)}.` : ""}`;

/** A note the vault screen starts with. */
type StartNote = { text: string; kind?: "error" };

export function App() {
  const [state, setState] = useState<PopupState | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** A note for the vault screen (a fill that waited for the unlock and didn't work). */
  const [startNote, setStartNote] = useState<StartNote | undefined>();
  /** Unlocked with the master password just now: the vault may hint at the PIN. */
  const [typedPassword, setTypedPassword] = useState(false);
  /** What this window was opened for: setting up quick unlock, or unlocking with it. Used up once. */
  const [quick, setQuick] = useState(takeQuick);
  const quickTaken = useCallback(() => setQuick(null), []);
  const load = useCallback((check?: "wait" | "none") => callPopup("state", check ? { check } : {}).then(setState, (e) => setError(msg(e))), []);
  const reload = useCallback(() => load(), [load]);
  /** After the server was asked ("Check again" waits for it). */
  const recheck = useCallback(() => load("wait"), [load]);
  useEffect(() => void reload(), [reload]);
  // The state is what this browser knew; the background asks the server afterwards and says when that changed something.
  useEffect(() => {
    const onChanged = (changes: Record<string, chrome.storage.StorageChange>, area: string) => {
      if (area === "session" && changes[STATE_CHANGED_KEY]?.newValue !== undefined) void load("none");
    };
    chrome.storage.onChanged.addListener(onChanged);
    return () => chrome.storage.onChanged.removeListener(onChanged);
  }, [load]);
  // Locked by the timeout, signed out by the server, or the server requires two-step login first, while this window
  // was open: show the screen for that (unlock, sign in, set up two-step login) instead of an error on the page that asked.
  useEffect(() => {
    setFailureHandler((e) => {
      if (e.code === LOCKED || e.code === SIGNED_OUT || e.code === TWO_STEP_REQUIRED) void reload();
    });
    return () => setFailureHandler(() => {});
  }, [reload]);

  // Open already: nothing to unlock, also not at a later lock in this window.
  useEffect(() => {
    if (quick === "unlock" && state && state.status !== "locked") quickTaken();
  }, [quick, state, quickTaken]);

  if (!state) return <div className="pop-auth">{error ? <ErrorText error={error} /> : <Loading />}</div>;
  // Keyed by account so switching accounts starts each screen fresh.
  const others = <OtherAccounts state={state} onChange={reload} />;
  const screen = (body: ReactNode) => (
    <div key={state.activeId}>
      {body}
      {others}
    </div>
  );
  if (state.status === "setup") return screen(<Setup onDone={reload} />);
  if (state.status === "logged-out")
    return screen(
      <Login
        state={state}
        onDone={(note) => {
          setTypedPassword(false);
          setStartNote(note);
          void reload();
        }}
      />,
    );
  if (state.status === "locked")
    return screen(
      <Unlock
        state={state}
        askDevice={quick === "unlock"}
        onDeviceAsked={quickTaken}
        onDone={(note, withPassword) => {
          setTypedPassword(!!withPassword);
          setStartNote(note);
          void reload();
        }}
      />,
    );
  if (state.twoStepRequired) return screen(<TwoStepRequired state={state} onDone={reload} onCheck={recheck} />);
  return <Main key={state.activeId} state={state} onChange={reload} startNote={startNote} typedPassword={typedPassword} quickSetup={quick === "setup" ? quickTaken : undefined} />;
}

/** Until the state is there. Said only when it takes a moment, so a normal start doesn't flash it. */
function Loading() {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), 300);
    return () => clearTimeout(timer);
  }, []);
  return (
    <p className="card-text" role="status">
      {slow ? "Opening PassAuth…" : ""}
    </p>
  );
}

/**
 * The server requires two-step login and this account has no method yet (403 `two_step_required`): nothing but
 * setting one up (in the web vault) and signing out works. PassAuth asks the server again each time the popup opens,
 * or with "Check again".
 */
function TwoStepRequired({ state, onDone, onCheck }: { state: PopupState; onDone: () => Promise<unknown> | undefined; onCheck: () => Promise<unknown> }) {
  const [signingOut, setSigningOut] = useState(false);
  const [checking, setChecking] = useState(false);
  return (
    <div className="pop-auth">
      <AuthHead title="Your server requires two-step login" sub={state.email} />
      <p className="card-text">Set up an authenticator app, email codes or a security key in the web vault, under Settings → Two-step login. Then come back here: your vault opens as usual.</p>
      <SheetActions
        quiet={
          <>
            <button
              type="button"
              className="btn btn-text"
              disabled={checking}
              onClick={() => {
                setChecking(true);
                void onCheck().finally(() => setChecking(false));
              }}
            >
              {checking ? "Checking…" : "Check again"}
            </button>
            <button type="button" className="btn btn-text" onClick={() => setSigningOut(true)}>
              Sign out…
            </button>
          </>
        }
      >
        <button type="button" className="btn btn-primary btn-block" onClick={() => void chrome.tabs.create({ url: `${state.server}/settings/two-step` })}>
          Set it up in the web vault
        </button>
      </SheetActions>
      {signingOut && <SignOutDialog state={state} onClose={() => setSigningOut(false)} onDone={() => void onDone()} />}
    </div>
  );
}

/** What signing in again takes, said before signing out (it also forgets this browser's Secret Key and two-step pass). */
export function SignOutDialog({ state, onClose, onDone }: { state: PopupState; onClose: () => void; onDone: () => void }) {
  const needs = ["your master password"];
  if (state.secretKeyRequired) needs.push("your Secret Key (it is in your Emergency Kit)");
  needs.push(state.rememberedDevice ? "a two-step login code (this browser no longer skips it)" : "a two-step login code, if your account uses two-step login");
  const list = needs.length > 1 ? `${needs.slice(0, -1).join(", ")} and ${needs.at(-1)}` : needs[0];
  return (
    <ConfirmDialog
      title={`Sign out of ${state.email}?`}
      subtitle={hostOf(state.server)}
      icon="logout"
      action="Sign out"
      busyAction="Signing out…"
      onClose={onClose}
      onConfirm={async () => {
        await callPopup("logout");
        onDone();
      }}
    >
      {!!state.offlineChanges && (
        <p className="alert alert-warn" role="alert">
          {lostText(state.offlineChanges)}
        </p>
      )}
      <p className="card-text">PassAuth removes this account's vault from this browser. To sign in again you need {list}.</p>
    </ConfirmDialog>
  );
}

/**
 * Lock screen, sign-in and setup share one centred header: the mark, what to do, and for which account or server.
 * `onWindow`: "Open in a window", in the toolbar popup's corner (it closes when the user looks something up elsewhere).
 */
function AuthHead({ title, sub, onWindow }: { title: string; sub?: string; onWindow?: () => void }) {
  return (
    <div className="auth-head">
      {onWindow && (
        <div className="auth-window">
          <PopOut onOpen={onWindow} />
        </div>
      )}
      <LogoMark size={48} />
      <h1>{title}</h1>
      {sub && <p className="auth-sub">{sub}</p>}
    </div>
  );
}

// ------------------------------------------------------------------ setup

/**
 * `initial`, `lost`, `keyKept`, `onBack`: "Change server" on the sign-in form (the server now, its unsent offline changes,
 * whether its Secret Key is kept here, the way back). `typed`: the address typed before "Open in a window".
 */
function Setup({ onDone, initial = "", typed, lost, keyKept, onBack }: { onDone: () => void; initial?: string; typed?: string; lost?: number | undefined; keyKept?: boolean; onBack?: () => void }) {
  const [url, setUrl] = useState(() => (typed ?? windowStart().server) || initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Safari: the server the PassAuth app on this device uses (shared/app-handoff.ts).
  useEffect(() => {
    void appHandoff().then((h) => h && setUrl((u) => u || h.server));
  }, []);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await callPopup("setServer", { url });
      onDone();
    } catch (err) {
      setError(msg(err));
      setBusy(false);
    }
  }
  const other = !!url.trim() && !sameServer(url.includes("://") ? url.trim() : `https://${url.trim()}`, initial);
  return (
    <form className="pop-auth" onSubmit={submit}>
      <AuthHead title="Connect to your server" sub="PassAuth keeps your vault on a server you run." onWindow={() => void openPopOut(url.trim() ? { server: url.trim() } : {})} />
      <label className="field">
        <span>Server address</span>
        <input
          className="input"
          inputMode="url"
          autoCapitalize="off"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://vault.example.com"
          spellCheck={false}
          autoFocus
          required
        />
        <span className="field-hint">The address you open in the browser to see your vault.</span>
      </label>
      {!!lost && other && (
        <p className="alert alert-warn" role="alert">
          {lostText(lost)}
        </p>
      )}
      {keyKept && other && <p className="small muted">This browser then forgets your Secret Key for the old server. Your Emergency Kit has it if you go back.</p>}
      <ErrorText error={error} />
      <SheetActions
        quiet={
          onBack && (
            <button type="button" className="btn btn-text" disabled={busy} onClick={onBack}>
              Back to sign-in
            </button>
          )
        }
      >
        <button type="submit" className="btn btn-primary btn-block" disabled={busy || !url}>
          {busy ? "Connecting…" : "Connect"}
        </button>
      </SheetActions>
    </form>
  );
}

// ------------------------------------------------------------------ login

/**
 * What a form opened with "Open in a window" had (the email, whether the Secret Key was asked for, or the server
 * address on "Connect to your server"), and whether the window goes on with a two-step sign-in (`step`). Read once: the address keeps nothing of it, so signing out in
 * this window later starts with an empty form.
 */
function windowStart(): { email: string; key: boolean; step: boolean; server: string } {
  const q = new URLSearchParams(location.search);
  const start = { email: "", key: false, step: false, server: "" };
  if (!isPopOut() || q.get("device") === "1") return start;
  Object.assign(start, { email: q.get("email") ?? "", key: q.get("key") === "1", step: q.get("step") === "1", server: q.get("server") ?? "" });
  if (["email", "key", "step", "server"].some((k) => q.has(k))) history.replaceState(null, "", `${location.pathname}?popout=1`);
  return start;
}

const NOT_NEW_HERE = "Your server isn't taking new accounts. Ask its admin for one.";
const DEVICE_OFF = "Your server's admin has turned off signing in with another device.";

function Login({ state, onDone }: { state: PopupState; onDone: (note?: StartNote) => void }) {
  const [start] = useState(windowStart);
  const [changingServer, setChangingServer] = useState(!!start.server);
  /** The address typed on "Change server" before it moved into this window (once). */
  const [typedServer, setTypedServer] = useState(start.server);
  // PassAuth's own window opened for "Sign in with another device" starts there, for the email it was opened with.
  const [device, setDevice] = useState<string | null>(() => deviceSignInEmail() || null);
  const [email, setEmail] = useState(device ?? (start.email || state.email));
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [needKey, setNeedKey] = useState(start.key);
  /** The Secret Key kept in this browser may be an old one: a field for the current one, which can stay empty. */
  const [otherKey, setOtherKey] = useState(false);
  const [challenge, setChallenge] = useState<TwoFactorChallenge | null>(null);
  /** Where the two-step form starts when it comes back (a sign-in the popup left, a security key that didn't finish). */
  const [stepStart, setStepStart] = useState<StepStart>({});
  const [busy, setBusy] = useState(false);
  // Why the user is here again, until they do something.
  const [error, setError] = useState<string | null>(state.sessionEnded ? signedOutError().message : null);
  /** The server's key page is open in PassAuth's security-key window (background/two-step-key.ts). */
  const [waitingKey, setWaitingKey] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await callPopup("login", { email, password, secretKey: secretKey || undefined });
      if ("twoFactor" in r) showChallenge(r.twoFactor);
      else onDone();
    } catch (err) {
      if (codeOf(err) === SECRET_KEY_REQUIRED) setNeedKey(true);
      if (codeOf(err) === STORED_SECRET_KEY_REJECTED) setOtherKey(true);
      setError(msg(err));
    } finally {
      setBusy(false);
    }
  }

  function showChallenge(c: TwoFactorChallenge, from: StepStart = {}) {
    setStepStart((before) => ({ remember: before.remember, ...from }));
    setChallenge(c);
  }

  /** Back to the form: the worker forgets the sign-in (and closes an open security key window). The email stays. */
  function leaveChallenge(why: string | null = null) {
    void callPopup("signIn:cancel").catch(() => {});
    setChallenge(null);
    setWaitingKey(false);
    setPassword("");
    setError(why);
  }

  // Safari: email and Secret Key from the PassAuth app on this device, for the same server (shared/app-handoff.ts).
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the sign-in screen opens
  useEffect(() => {
    void appHandoff().then((h) => {
      if (!h || !sameServer(h.server, state.server)) return;
      setEmail((e) => e || h.email);
      if (h.secretKey) {
        const key = h.secretKey;
        setSecretKey((k) => k || key);
        setNeedKey(true);
      }
    });
  }, []);

  // A security-key sign-in started before this popup closed (the key window took the focus): waiting, or how it ended.
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the sign-in screen opens
  useEffect(() => {
    void callPopup("twoStepKey:status").then(
      (s) => {
        if (!s) return resume();
        if (s.email) setEmail(s.email);
        if (s.challenge) showChallenge(s.challenge, { provider: "passkey" });
        setWaitingKey(s.status === "waiting");
        if (s.error) setError(s.error);
      },
      () => {},
    );
    /** A two-step sign-in this popup was closed in the middle of, or one that moved into this window: the code step again. */
    async function resume() {
      if (device) return;
      const p = await callPopup("signIn:pending").catch(() => null);
      if (p) {
        setEmail(p.email);
        showChallenge(p.challenge, p.emailed ? { provider: "email", emailed: true } : {});
      } else if (start.step) setError("Sign-in expired. Start again.");
    }
  }, []);

  // While the key window is open: the background finishes the sign-in; this follows how it went.
  // biome-ignore lint/correctness/useExhaustiveDependencies: follows `waitingKey` only (showChallenge and onDone are the same each time)
  useEffect(() => {
    if (!waitingKey) return;
    const timer = setInterval(() => {
      void callPopup("twoStepKey:status").then(
        (s) => {
          if (s?.status === "waiting") return;
          setWaitingKey(false);
          // Signed in (or nothing left to wait for): the popup shows what is there now.
          if (!s) return onDone();
          if (s.challenge) showChallenge(s.challenge, { provider: "passkey" });
          else {
            // Locked meanwhile: there is no second step left to go on with.
            setChallenge(null);
            setPassword("");
          }
          setError(s.error ?? null);
        },
        () => {},
      );
    }, 1000);
    return () => clearInterval(timer);
  }, [waitingKey]);

  async function verify(provider: string, code: string, remember: boolean) {
    try {
      if (provider === "passkey") {
        await callPopup("twoStepKey:start", { email, challenge: challenge!, remember });
        setStepStart({ provider, remember });
        setError(null);
        return setWaitingKey(true);
      }
      await callPopup("verify2fa", { token: challenge!.token, provider, code, remember });
      onDone();
    } catch (err) {
      // Too old for the server, or the worker lost its keys meanwhile: there is nothing left to enter a code for.
      if (codeOf(err) === EXPIRED) return leaveChallenge(msg(err));
      throw err;
    }
  }

  /** Go on with the two-step sign-in in PassAuth's own window: this popup closes when the user opens their mail or another app. */
  async function moveToWindow() {
    if (isPopOut() || !chrome.windows) return;
    const browser = await chrome.windows.getCurrent().catch(() => null);
    await callPopup("signIn:window", browser?.id === undefined ? {} : { windowId: browser.id });
    window.close();
  }

  /**
   * "Sign in with another device": its request lives in the page that made it, and the toolbar popup closes as soon as
   * the browser loses focus (the user goes to their other device), so it runs in PassAuth's own window.
   */
  async function withDevice() {
    setError(null);
    const address = email.trim();
    if (!address) return setError("Enter your email address first.");
    if (isPopOut()) return setDevice(address);
    const browser = await chrome.windows?.getCurrent().catch(() => null);
    await openCentered(deviceSignInUrl(address), POPUP_WINDOW, { windowId: browser?.id });
    window.close();
  }

  if (device) {
    return (
      <DeviceSignIn
        email={device}
        onDone={(who) => onDone({ text: `Signed in as ${who}.` })}
        onBack={() => {
          setDevice(null);
          setError(null);
        }}
      />
    );
  }

  if (changingServer) {
    // The status stays "logged-out" after a server change, so this screen isn't remounted: leave the form here.
    const changed = () => {
      setTypedServer("");
      setChangingServer(false);
      onDone();
    };
    // Offline changes of this account that weren't sent are deleted with the change: said before Connect.
    const back = () => {
      setTypedServer("");
      setChangingServer(false);
    };
    return <Setup initial={state.server} typed={typedServer} onDone={changed} lost={state.offlineChanges} keyKept={state.secretKeyStored} onBack={back} />;
  }
  if (challenge && waitingKey) {
    return (
      <div className="pop-auth">
        <AuthHead title="Two-step login" sub={email} />
        <p className="card-text" role="status">
          Waiting for your security key…
        </p>
        <p className="card-text">{KEY_PAGE_WARNING}</p>
        <SheetActions>
          <button
            type="button"
            className="btn btn-ghost btn-block"
            onClick={() =>
              void callPopup("twoStepKey:cancel").then(
                () => setWaitingKey(false),
                (e) => setError(msg(e)),
              )
            }
          >
            Cancel
          </button>
        </SheetActions>
      </div>
    );
  }
  if (challenge) {
    return (
      <TwoStepForm
        key={challenge.token}
        email={email}
        head={<AuthHead title="Two-step login" sub={email} />}
        challenge={challenge}
        initial={stepStart}
        problem={error}
        backLabel="Back to sign-in"
        onBack={() => leaveChallenge()}
        onVerify={verify}
        onEmailed={moveToWindow}
        onMove={moveToWindow}
      />
    );
  }

  /** The form in PassAuth's own window, with what was typed except the password and the Secret Key. */
  const toWindow = () => void openPopOut({ ...(email.trim() ? { email: email.trim() } : {}), ...(needKey ? { key: "1" } : {}) });
  return (
    <form className="pop-auth" onSubmit={submit}>
      <AuthHead title="Sign in to PassAuth" sub={new URL(state.server).host} onWindow={toWindow} />
      <label className="field">
        <span>Email</span>
        <input className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required autoFocus={!email} />
      </label>
      <label className="field">
        <span>Master password</span>
        <PasswordInput value={password} onChange={setPassword} autoFocus={!!email} />
      </label>
      {needKey ? (
        <>
          <label className="field">
            <span>Secret Key</span>
            {/* Asked for just now: the next thing to type. */}
            <input className="input mono" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} placeholder="PA1-XXXXXX-…" spellCheck={false} required autoFocus={!start.key} />
          </label>
          <StayOpen onOpen={toWindow} />
        </>
      ) : (
        otherKey && <OtherSecretKey value={secretKey} onChange={setSecretKey} />
      )}
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <>
            <button
              type="button"
              className="btn btn-text"
              disabled={state.deviceSignIn === false}
              aria-describedby={state.deviceSignIn === false ? "device-off" : undefined}
              onClick={() => void withDevice()}
            >
              Sign in with another device
            </button>
            <button
              type="button"
              className="btn btn-text"
              disabled={state.signUps === false}
              aria-describedby={state.signUps === false ? "sign-ups-off" : undefined}
              onClick={() => void chrome.tabs.create({ url: `${state.server}/register` })}
            >
              Create an account
            </button>
            <button type="button" className="btn btn-text" onClick={() => setChangingServer(true)}>
              Change server
            </button>
          </>
        }
      >
        <button type="submit" className="btn btn-primary btn-block" disabled={busy || !email || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </SheetActions>
      {state.deviceSignIn === false && (
        <p className="small muted auth-off" id="device-off">
          {DEVICE_OFF}
        </p>
      )}
      {state.signUps === false && (
        <p className="small muted auth-off" id="sign-ups-off">
          {NOT_NEW_HERE}
        </p>
      )}
    </form>
  );
}

/**
 * Unlock with quick unlock (first, when it is set up), the PIN (when one is set) or the master
 * password, which always works. `askDevice`: this window was opened for quick unlock, so its prompt starts once by itself.
 */
function Unlock({ state, askDevice, onDeviceAsked, onDone }: { state: PopupState; askDevice: boolean; onDeviceAsked: () => void; onDone: (note?: StartNote, withPassword?: boolean) => void }) {
  // The PIN copy can go while this screen is open (the last wrong try), and so can quick unlock's (it no longer fits).
  const [pinAvailable, setPinAvailable] = useState(!!state.pinUnlock);
  const [deviceGone, setDeviceGone] = useState(false);
  const device = deviceGone ? undefined : state.deviceUnlock;
  const [chosen, setWay] = useState<"device" | "pin" | "password">(device ? "device" : pinAvailable ? "pin" : "password");
  const way = chosen === "device" && !device ? "password" : chosen;
  const [pin, setPin] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  const needKey = state.secretKeyRequired && !state.secretKeyStored;
  const [otherKey, setOtherKey] = useState(false);

  /** Unlocked: finish a fill that waited for it (right-click menu, shortcut); then the popup closes, its job done. */
  async function finish(withPassword: boolean) {
    try {
      const r = await callPopup("afterUnlock");
      if (r.filled) return window.close();
      onDone(undefined, withPassword);
    } catch (e) {
      onDone({ text: msg(e), kind: "error" }, withPassword);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await callPopup("unlock", { password, secretKey: secretKey || undefined });
      await finish(true);
    } catch (err) {
      if (codeOf(err) === STORED_SECRET_KEY_REJECTED) setOtherKey(true);
      setError(msg(err));
      setBusy(false);
    }
  }

  async function withDevice() {
    if (busy || !device) return;
    setBusy(true);
    setError(null);
    try {
      // The toolbar popup would close at the system's prompt: PassAuth's own window goes on.
      if (!isPopOut()) return await deviceWindow("unlock");
      const r = await unlockByDevice(device);
      if (r === true) return await finish(false);
      setError(r.text);
      if (r.gone) {
        setDeviceGone(true);
        setWay("password");
      }
    } catch (e) {
      setError(msg(e));
    }
    setBusy(false);
  }
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, when the window opens
  useEffect(() => {
    if (!askDevice) return;
    onDeviceAsked();
    void withDevice();
  }, []);

  async function submitPin(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await callPopup("pin:unlock", { pin });
      if (r.unlocked) return void (await finish(false));
      setPin("");
      if (r.triesLeft > 0) setError(`Wrong PIN. ${r.triesLeft} ${r.triesLeft === 1 ? "try" : "tries"} left.`);
      else {
        setPinAvailable(false);
        setWay("password");
        setError("Too many wrong PINs, so PIN unlock is off. Unlock with your master password.");
      }
    } catch (err) {
      if (codeOf(err) === "pin_unavailable") {
        setPinAvailable(false);
        setWay("password");
        setError("PIN unlock is off. Unlock with your master password.");
      } else setError(msg(err));
    }
    setBusy(false);
  }

  /** The other ways to unlock. Off while one is being tried. */
  const other = (to: typeof way, label: string) =>
    way !== to && (
      <button
        type="button"
        className="btn btn-text"
        disabled={busy}
        onClick={() => {
          setWay(to);
          setError(null);
        }}
      >
        {label}
      </button>
    );
  const quiet = (
    <>
      {device && other("device", "Use fingerprint, face or device PIN")}
      {pinAvailable && other("pin", "Use PIN")}
      {other("password", "Use master password")}
      <button type="button" className="btn btn-text" onClick={() => setSigningOut(true)}>
        Sign out…
      </button>
    </>
  );

  return (
    <>
      {way === "device" ? (
        <div className="pop-auth">
          <AuthHead title="Unlock PassAuth" sub={state.email} onWindow={() => void openPopOut()} />
          <ErrorText error={error} />
          <SheetActions quiet={quiet}>
            <button type="button" className="btn btn-primary btn-block" disabled={busy} autoFocus onClick={() => void withDevice()}>
              {busy ? "Unlocking…" : DEVICE_UNLOCK}
            </button>
          </SheetActions>
        </div>
      ) : way === "pin" ? (
        <form className="pop-auth" onSubmit={submitPin}>
          <AuthHead title="Unlock PassAuth" sub={state.email} onWindow={() => void openPopOut()} />
          <label className="field">
            <span>PIN</span>
            <input
              className="input mono pin-input"
              type="password"
              inputMode="numeric"
              autoComplete="off"
              maxLength={64}
              value={pin}
              onChange={(e) => setPin(e.target.value.replace(/\D+/g, ""))}
              aria-describedby="pin-help"
              autoFocus
            />
            <span id="pin-help" className="field-hint">
              {state.pinKept ? "The PIN you set for this browser." : "The PIN you set for this browser session."}
            </span>
          </label>
          <ErrorText error={error} />
          <SheetActions quiet={quiet}>
            <button type="submit" className="btn btn-primary btn-block" disabled={busy || pin.length < 6}>
              {busy ? "Unlocking…" : "Unlock with PIN"}
            </button>
          </SheetActions>
        </form>
      ) : (
        <form className="pop-auth" onSubmit={submit}>
          <AuthHead title="Unlock PassAuth" sub={state.email} onWindow={() => void openPopOut()} />
          <label className="field">
            <span>Master password</span>
            <PasswordInput value={password} onChange={setPassword} autoFocus />
          </label>
          {needKey ? (
            <>
              <label className="field">
                <span>Secret Key</span>
                <input className="input mono" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} spellCheck={false} required />
              </label>
              <StayOpen onOpen={() => void openPopOut()} />
            </>
          ) : (
            otherKey && <OtherSecretKey value={secretKey} onChange={setSecretKey} />
          )}
          <ErrorText error={error} />
          <SheetActions quiet={quiet}>
            <button type="submit" className="btn btn-primary btn-block" disabled={busy || !password}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
          </SheetActions>
        </form>
      )}
      {signingOut && <SignOutDialog state={state} onClose={() => setSigningOut(false)} onDone={() => onDone()} />}
    </>
  );
}

// ------------------------------------------------------------------- main

/** The unlocked popup: first where it should start (a page the background asked for, or where it was), then the screens. */
function Main({ quickSetup, ...rest }: ScreensProps) {
  const { state } = rest;
  const [start, setStart] = useState<Start | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: where it starts is decided once
  useEffect(() => {
    takeStart(state.activeId).then(
      (s) => setStart(quickSetup ? { ...s, route: { tab: "settings", section: "security" }, draft: undefined } : s),
      () => setStart({ route: LIST, filter: NO_FILTER, scroll: 0 }),
    );
  }, [state.activeId]);
  if (!start) return <div className="pop" />;
  return <Screens {...rest} quickSetup={quickSetup} start={start} />;
}

interface ScreensProps {
  state: PopupState;
  onChange: () => void;
  startNote?: StartNote | undefined;
  typedPassword: boolean;
  /** The window was opened to turn quick unlock on (called once its dialog is open). */
  quickSetup?: (() => void) | undefined;
}

/** The hint that a PIN unlocks faster, after a master-password unlock, until it was dismissed or followed once in this browser. */
function usePinHint(wanted: boolean, go: (r: Route) => void): Ctx["pinHint"] {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    if (!wanted) return setShown(false);
    chrome.storage.local.get(PIN_HINT_KEY).then(
      (r) => setShown(r[PIN_HINT_KEY] !== true),
      () => {},
    );
  }, [wanted]);
  return useMemo(() => {
    if (!shown) return undefined;
    const dismiss = () => {
      setShown(false);
      void chrome.storage.local.set({ [PIN_HINT_KEY]: true }).catch(() => {});
    };
    return {
      dismiss,
      open: () => {
        dismiss();
        go({ tab: "settings", section: "security" });
      },
    };
  }, [shown, go]);
}

function Screens({ state, onChange, start, startNote, typedPassword, quickSetup }: ScreensProps & { start: Start }) {
  const [route, setRoute] = useState<Route>(start.route);
  // Bumped on every navigation so pages remount and load fresh data (the list stays mounted and reloads its data).
  const [visit, setVisit] = useState(0);
  const [listVersion, setListVersion] = useState(0);
  const [filter, setFilter] = useState<ListFilter>(start.filter);
  const scroll = useRef(start.scroll);
  const [note, setNote] = useState(startNote && !startNote.kind ? startNote.text : "");
  /** Why the last action failed: stays until it is closed, or the next note, action or page. */
  const [failure, setFailure] = useState("");
  const [signingOut, setSigningOut] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  /** One live region for the notes and one for failures (both stay in the page, so each new text is announced). */
  const notify = useCallback<Notify>((text, kind) => {
    // The same text again still changes the region (a zero-width space), so it is read again.
    const again = (old: string) => (text && old === text ? `${text}\u200b` : text);
    clearTimeout(timer.current);
    if (kind === "error") {
      setNote("");
      return setFailure(again);
    }
    setFailure("");
    setNote(again);
    timer.current = setTimeout(() => setNote(""), 4000);
  }, []);
  useEffect(() => {
    if (!startNote) return;
    // Set after the first drawing: a region that is filled when it appears isn't announced.
    if (startNote.kind) return notify(startNote.text, startNote.kind);
    timer.current = setTimeout(() => setNote(""), 6000);
  }, [startNote, notify]);
  useEffect(() => () => clearTimeout(timer.current), []);

  const copy = useCallback(
    async (req: CopyRequest, label: string) => {
      try {
        if ("generated" in req) {
          const tab = await activeTab().catch(() => undefined);
          // The site of a private tab isn't kept under "Recent".
          const url = tab?.incognito ? undefined : tab?.url;
          await callPopup("copyGenerated", { text: req.generated, ...(url ? { url } : {}) });
        } else await ("text" in req ? callPopup("copy", { text: req.text }) : callPopup("copyField", req));
        notify(copiedNote(label, state.settings.clearClipboard));
        return true;
      } catch (e) {
        notify(msg(e), "error");
        return false;
      }
    },
    [notify, state.settings.clearClipboard],
  );
  const go = useCallback((r: Route) => {
    setFailure("");
    setRoute(r);
    setVisit((v) => v + 1);
    if (r.tab === "vault" && r.page === "list") setListVersion((v) => v + 1);
  }, []);
  const signOut = useCallback(() => setSigningOut(true), []);
  // Sign-ins on other devices waiting for this account's approval: the newest one's sheet opens over any page.
  const signIns = useSignIns(state.activeId, notify);
  const putOffSignIns = useMemo(() => ({ putOff: signIns.putOff, review: signIns.review }), [signIns.putOff, signIns.review]);
  const pinHint = usePinHint(typedPassword && !state.pinUnlock && state.settings.vaultTimeout !== "never", go);
  const ctx = useMemo<Ctx>(
    () => ({ state, copy, notify, go, reload: onChange, signOut, signIns: putOffSignIns, ...(pinHint ? { pinHint } : {}), ...(quickSetup ? { quickSetup: { taken: quickSetup } } : {}) }),
    [state, copy, notify, go, onChange, signOut, putOffSignIns, pinHint, quickSetup],
  );

  // The vault changed while the popup is open (live sync, another device, a save from the page): the list loads its
  // rows again, keeping those on screen until they arrive. Open items and editors stay as they are.
  useEffect(() => {
    let soon: ReturnType<typeof setTimeout> | undefined;
    const onChanged = (changes: Record<string, chrome.storage.StorageChange>, area: string) => {
      if (!vaultChanged(changes, area, state.activeId) && !(area === "session" && STATE_CHANGED_KEY in changes)) return;
      clearTimeout(soon);
      soon = setTimeout(() => setListVersion((v) => v + 1), 150);
    };
    chrome.storage.onChanged.addListener(onChanged);
    return () => {
      clearTimeout(soon);
      chrome.storage.onChanged.removeListener(onChanged);
    };
  }, [state.activeId]);

  // Where the popup is, for reopening it within a couple of minutes (dropped on lock and sign-out).
  useEffect(() => saveView({ account: state.activeId, route, filter, scroll: scroll.current }), [state.activeId, route, filter]);
  useEffect(() => {
    addEventListener("pagehide", flushView);
    return () => {
      removeEventListener("pagehide", flushView);
      // Leaving the unlocked screens (locked, signed out): nothing more is written.
      dropPendingView();
    };
  }, []);

  const onList = route.tab === "vault" && route.page === "list";
  // Item pages have their own footer; the tab bar shows everywhere else.
  const inItem = route.tab === "vault" && route.page !== "list";
  return (
    <div className={state.settings.density === "compact" ? "pop compact" : "pop"}>
      <div className="pg-frame" hidden={!onList}>
        <VaultList
          ctx={ctx}
          visible={onList}
          version={listVersion}
          filter={filter}
          setFilter={setFilter}
          scroll={start.scroll}
          onScroll={(top) => {
            scroll.current = top;
            saveView({ account: state.activeId, route, filter, scroll: top });
          }}
        />
      </div>
      {route.tab === "vault" && route.page === "item" && <ItemPage key={visit} id={route.id} ctx={ctx} />}
      {route.tab === "vault" && route.page === "history" && <HistoryPage key={visit} id={route.id} ctx={ctx} />}
      {/* The first page shown may bring back the draft its editor had when the popup closed. */}
      {route.tab === "vault" && route.page === "edit" && <EditPage key={visit} id={route.id} draft={visit === 0 ? start.draft : undefined} ctx={ctx} />}
      {route.tab === "vault" && route.page === "new" && <EditPage key={visit} kind={route.kind} prefill={route.prefill} draft={visit === 0 ? start.draft : undefined} ctx={ctx} />}
      {route.tab === "vault" && route.page === "addSite" && <AddSitePage key={visit} url={route.url} ctx={ctx} />}
      {route.tab === "vault" && route.page === "changes" && <ChangesPage key={visit} ctx={ctx} />}
      {route.tab === "vault" && route.page === "conflict" && <ConflictPage key={visit} id={route.id} ctx={ctx} />}
      {route.tab === "generator" && <GeneratorPage key={visit} ctx={ctx} />}
      {route.tab === "settings" && <SettingsPage key={visit} ctx={ctx} section={route.section} />}
      <div className="pop-note" role="status" aria-live="polite" aria-atomic="true">
        {note}
      </div>
      {/* In the page's own column, not over it: it can stay without covering a control. */}
      <div className={failure ? "pop-failure on" : "pop-failure"}>
        <div className="grow" role="alert">
          {failure}
        </div>
        {failure && (
          <button type="button" className="btn btn-icon" aria-label="Dismiss" title="Dismiss" onClick={() => setFailure("")}>
            <Icon name="close" size={16} />
          </button>
        )}
      </div>
      {!inItem && (
        <nav className="tabbar" aria-label="Sections">
          {(
            [
              ["vault", "Vault", "vault"],
              ["generator", "Generator", "dice"],
              ["settings", "Settings", "settings"],
            ] as const
          ).map(([t, label, icon]) => (
            <button type="button" key={t} aria-current={route.tab === t ? "page" : undefined} onClick={() => go(t === "vault" ? LIST : { tab: t })}>
              <span className="ic">
                <Icon name={icon} />
              </span>
              {label}
            </button>
          ))}
        </nav>
      )}
      {signingOut && <SignOutDialog state={state} onClose={() => setSigningOut(false)} onDone={onChange} />}
      {!signingOut && signIns.notice?.kind === "code" && <CodeNote code={signIns.notice.code} onDone={signIns.dismiss} />}
      {!signingOut && signIns.notice && signIns.notice.kind !== "code" && <ClosedNote notice={signIns.notice} onDone={signIns.dismiss} />}
      {!signingOut && !signIns.notice && signIns.shown && (
        // Keyed by the request as frozen: another key is another sheet (it never changes in place). Not by the challenge,
        // which the server seals again (other text, same plaintext) at every listing.
        <SignInSheet key={`${signIns.shown.id}\n${signIns.shown.publicKey}`} ctx={ctx} request={signIns.shown} signIns={signIns} />
      )}
    </div>
  );
}
