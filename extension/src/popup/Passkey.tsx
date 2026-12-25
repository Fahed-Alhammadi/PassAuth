import { Icon, PasswordInput, SheetActions, SiteIcon } from "@web/components/ui";
import { type FormEvent, type KeyboardEvent, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { codeOf, PASSWORD_REQUIRED, SECRET_KEY_REQUIRED, STORED_SECRET_KEY_REJECTED } from "../shared/errors";
import { PASSKEY_SEARCH_FROM } from "../shared/limits";
import { callPasskeyWindow, callPopup } from "../shared/protocol";
import { NEW_LOGIN, sharedWarning } from "../shared/save-text";
import type { PasskeyRequestInfo } from "../shared/types";
import { DEVICE_UNLOCK, unlockByDevice } from "./device-unlock";
import { fitWindow } from "./fit-window";
import { BrandBar, type Choice, Choices, Context, OnlyChoice, OtherSecretKey, Tile } from "./sheet";

/** Accepting (the primary button, Enter) only counts once the sheet has been on screen this long. */
const ACCEPT_DELAY_MS = 500;

/** Page width of the confirmation window (background/passkey-handler.ts opens it at this width). */
const SHEET_WIDTH = 380;

type Info = PasskeyRequestInfo;

/**
 * Keep the window exactly as tall as the sheet: it opens at an estimate, and
 * grows or shrinks when the content does (an error message, a wrapped line),
 * keeping its top-right corner under the browser's toolbar.
 */
function useFitWindow(ready: boolean) {
  useLayoutEffect(() => {
    // #root is exactly as tall as the sheet in this window (popup.css `html.sheet-window`).
    const el = document.getElementById("root");
    if (!ready || !el) return;
    const fitToSheet = () =>
      void fitWindow(() => ({ width: SHEET_WIDTH, height: Math.ceil(el.getBoundingClientRect().height) }), "top-right").then(() => document.documentElement.classList.add("fitted"));
    fitToSheet();
    const observer = new ResizeObserver(fitToSheet);
    observer.observe(el);
    return () => observer.disconnect();
  }, [ready]);
}

/** Confirmation window for passkey creation and sign-in. */
export function PasskeyConfirm({ requestId }: { requestId: string }) {
  const [info, setInfo] = useState<Info | null | undefined>(undefined);
  const [choice, setChoice] = useState<string | undefined>();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  /** Sign-in with several passkeys: what is typed in the search field. */
  const [query, setQuery] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  /** "Click again" (or "Press Enter again", "Tap again"): an accept that came too soon after the window appeared. */
  const [hint, setHint] = useState("");
  const hintTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  /** The last kind of input in this window, for the hint's words. */
  const lastInput = useRef<"key" | "mouse" | "touch">("mouse");
  useFitWindow(info !== undefined);
  /** When the sheet with its choices was first drawn. */
  const shownAt = useRef(Infinity);
  useEffect(() => {
    const onPointer = (e: PointerEvent) => (lastInput.current = e.pointerType === "touch" || e.pointerType === "pen" ? "touch" : "mouse");
    const onKey = () => (lastInput.current = "key");
    addEventListener("pointerdown", onPointer, true);
    addEventListener("keydown", onKey, true);
    return () => {
      removeEventListener("pointerdown", onPointer, true);
      removeEventListener("keydown", onKey, true);
      clearTimeout(hintTimer.current);
    };
  }, []);

  const show = useCallback((i: Info | null) => {
    setInfo(i);
    // Saving: the user's own login for this exact site is preselected (the core's choice), else a new login.
    setChoice(i?.kind === "create" ? (i.candidates.some((c) => c.credentialId === i.selected) ? i.selected : NEW_LOGIN) : i?.candidates[0]?.credentialId);
  }, []);
  useEffect(() => {
    callPasskeyWindow("passkey:pending", { requestId }).then(show, () => setInfo(null));
  }, [requestId, show]);

  const decide = async (accept: boolean, fallback = false) => {
    if (busy) return;
    // A click or key press that was already on its way when the window appeared must not confirm anything: say so,
    // so a quick but deliberate click isn't simply lost.
    if (accept && performance.now() - shownAt.current < ACCEPT_DELAY_MS) {
      setHint(lastInput.current === "key" ? "Press Enter again" : lastInput.current === "touch" ? "Tap again" : "Click again");
      clearTimeout(hintTimer.current);
      hintTimer.current = setTimeout(() => setHint(""), 2000);
      return;
    }
    setHint("");
    setBusy(true);
    setError("");
    try {
      await callPasskeyWindow("passkey:decide", { requestId, accept, credentialId: choice, fallback, password: accept && info?.needsPassword ? password : undefined });
    } catch (e) {
      // The site requires user verification and the last master-password entry is too old now: ask for it here.
      if (codeOf(e) === PASSWORD_REQUIRED && info && !info.needsPassword) setInfo({ ...info, needsPassword: true });
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };
  const decideRef = useRef(decide);
  decideRef.current = decide;

  // Escape cancels, as in any dialog. Focus starts on the password field when there is one, else on the
  // sheet itself (never on a button or a choice, where a key press already on its way could confirm).
  const loaded = !!info && !info.unlock;
  useEffect(() => {
    if (!loaded) return;
    shownAt.current = performance.now();
    (document.querySelector<HTMLElement>('input[type="password"]') ?? document.querySelector<HTMLElement>("form.sheet"))?.focus({ preventScroll: true });
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") void decideRef.current(false);
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, [loaded]);

  if (info === undefined) return null;
  if (!info) {
    return (
      <div className="sheet">
        <BrandBar />
        <div className="modal-body">
          <Context
            icon={
              <Tile>
                <Icon name="info" size={20} />
              </Tile>
            }
            title="This request has expired"
            sub="Go back to the website and try again."
          />
          <SheetActions>
            <button type="button" className="btn btn-primary btn-block" autoFocus onClick={() => window.close()}>
              Close
            </button>
          </SheetActions>
        </div>
      </div>
    );
  }

  // Locked: the unlock step first, in the same window (the confirmation follows it here).
  if (info.unlock) return <PasskeyUnlock requestId={requestId} info={info} unlock={info.unlock} onNext={show} />;

  const creating = info.kind === "create";
  const chosen = creating ? info.candidates.find((c) => c.credentialId === choice) : undefined;
  // A login in a shared vault is never preselected; when the user picks one, say who else gets the passkey.
  const shared = chosen?.vault ? sharedWarning({ id: chosen.credentialId, name: chosen.itemName, username: chosen.userName, vault: chosen.vault }, "passkey") : null;
  const options: Choice[] = creating
    ? [
        // A login in a shared vault is never preselected and says which vault: its members get the passkey too.
        ...info.candidates.map((c) => {
          const user = c.userName || "No user name";
          return { id: c.credentialId, title: c.itemName, sub: c.vault ? `In ${c.vault}: ${user}` : user, icon: <Tile name={c.itemName} /> };
        }),
        {
          id: NEW_LOGIN,
          title: "New login",
          sub: info.rpId,
          icon: (
            <Tile>
              <Icon name="plus" />
            </Tile>
          ),
        },
      ]
    : signInMatches(info.candidates, query).map((c) => ({
        id: c.credentialId,
        title: c.userName || "Passkey",
        // The passkey used last on this site comes first (the background's order): say why it is preselected.
        sub: c.lastUsed ? `Last used · ${c.itemName}` : c.itemName,
        icon: <Tile name={c.userName || c.itemName} />,
      }));
  // Several passkeys for this site: a search field over them (user name or the login's name), the list keeps its
  // height while the user types so the window doesn't jump.
  const searchable = !creating && info.candidates.length >= PASSKEY_SEARCH_FROM;
  const listHeight = searchable ? Math.min(info.candidates.length * 56 + 2, 254) : undefined;
  const search = (value: string) => {
    setQuery(value);
    const shown = signInMatches(info.candidates, value);
    // The selection is always a passkey the user can see.
    if (!shown.some((c) => c.credentialId === choice)) setChoice(shown[0]?.credentialId);
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void decide(true);
  };
  // Enter on the selected row confirms it, like Enter in a text field.
  const onKeyDown = (e: KeyboardEvent<HTMLFormElement>) => {
    if (e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "radio") {
      e.preventDefault();
      e.currentTarget.requestSubmit();
      return;
    }
    // Typing a letter anywhere but a text field starts a search (it never confirms anything).
    const typing = e.target instanceof HTMLInputElement && (e.target.type === "search" || e.target.type === "password");
    if (searchable && !typing && e.key.length === 1 && e.key !== " " && !e.ctrlKey && !e.metaKey && !e.altKey) searchRef.current?.focus();
  };

  return (
    <form className="sheet" onSubmit={submit} onKeyDown={onKeyDown} aria-busy={busy} aria-label={creating ? "Save a passkey" : "Sign in with a passkey"} tabIndex={-1}>
      <BrandBar />
      <div className="modal-body">
        <Context
          icon={<SiteIcon host={info.rpId} name={info.rpId} server={info.server} enabled={info.showIcons && !!info.server} />}
          title={creating ? "Save a passkey" : "Sign in with a passkey"}
          sub={info.rpId}
        />
        {creating && (
          <p className="sheet-note">
            {info.userName ? (
              <>
                Creates a passkey for <strong>{info.userName}</strong>.{" "}
              </>
            ) : null}
            It is stored encrypted in your vault and works on every device where you use PassAuth.
          </p>
        )}
        {creating ? (
          // Without a login for this site there is nothing to choose: the passkey goes into a new one.
          info.candidates.length > 0 && <Choices label="Save in" options={options} value={choice} onChange={setChoice} disabled={busy} />
        ) : searchable ? (
          <>
            <label className="search">
              <Icon name="search" size={16} />
              <input
                ref={searchRef}
                type="search"
                placeholder="Search passkeys"
                aria-label="Search passkeys for this site"
                value={query}
                onChange={(e) => search(e.target.value)}
                onKeyDown={(e) => {
                  // Escape in a search with text clears it; only an empty search lets Escape cancel the sign-in.
                  if (e.key === "Escape" && query) {
                    e.preventDefault();
                    e.stopPropagation();
                    search("");
                  }
                }}
                disabled={busy}
              />
              {query && (
                <button type="button" className="btn btn-icon" aria-label="Clear search" onClick={() => search("")}>
                  <Icon name="close" size={16} />
                </button>
              )}
            </label>
            {options.length ? (
              <Choices label="Choose an account" options={options} value={choice} onChange={setChoice} disabled={busy} height={listHeight} />
            ) : (
              // The same label and card height as the list, so the window keeps its size.
              <div className="choice-group">
                <p className="field-label">Choose an account</p>
                <div className="choices choices-empty" style={{ height: listHeight }} role="status">
                  No passkey for {info.rpId} matches “{query.trim()}”.
                </div>
              </div>
            )}
          </>
        ) : options.length > 1 ? (
          <Choices label="Choose an account" options={options} value={choice} onChange={setChoice} disabled={busy} />
        ) : (
          options[0] && <OnlyChoice label="Account" choice={options[0]} />
        )}
        {shared && (
          <p className="alert alert-warn" role="status">
            {shared.map((part, i) =>
              typeof part === "string" ? (
                part
              ) : (
                // biome-ignore lint/suspicious/noArrayIndexKey: the parts of one fixed sentence, never reordered
                <strong key={i}>{part.strong}</strong>
              ),
            )}
          </p>
        )}
        {error && (
          <p className="alert alert-error" role="alert">
            {error}
          </p>
        )}
        {info.needsPassword && (
          <div className="field">
            <label htmlFor="pk-password">Master password</label>
            <input
              id="pk-password"
              className="input mono"
              type="password"
              autoComplete="current-password"
              aria-describedby="pk-reason"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={busy}
              autoFocus
              required
            />
            <span id="pk-reason" className="field-hint">
              {info.rpId} asks PassAuth to confirm it's you.
            </span>
          </div>
        )}
        <SheetActions
          quiet={
            <>
              {!info.fromMenu && (
                <button type="button" className="btn btn-text" disabled={busy} onClick={() => decide(false, true)}>
                  Use a security key or another device
                </button>
              )}
              <button type="button" className="btn btn-text" disabled={busy} onClick={() => decide(false)}>
                Cancel
              </button>
            </>
          }
        >
          <button type="submit" className="btn btn-primary btn-block" disabled={busy || (!creating && !choice)}>
            {creating ? (busy ? "Saving passkey…" : "Save passkey") : busy ? "Signing in…" : "Sign in"}
          </button>
        </SheetActions>
      </div>
      {/* Over the bottom of the sheet: it never changes the window's size. */}
      <p className={hint ? "again-hint show" : "again-hint"} role="status">
        {hint}
      </p>
    </form>
  );
}

/**
 * The window's unlock step (PassAuth was locked when the site asked): quick unlock (only after a click), PIN or master
 * password, "Use the browser instead" or Cancel. It repeats what the site asked for and says nothing about the vault, not whether it has a passkey here.
 */
function PasskeyUnlock({ requestId, info, unlock, onNext }: { requestId: string; info: Info; unlock: NonNullable<Info["unlock"]>; onNext: (next: Info | null) => void }) {
  const [device, setDevice] = useState(unlock.deviceUnlock);
  const [way, setWay] = useState<"device" | "pin" | "password">(device ? "device" : unlock.pin ? "pin" : "password");
  const withPin = way === "pin";
  const [pinOff, setPinOff] = useState(!unlock.pin);
  const [pin, setPin] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  /** Not kept in this browser, or the record didn't say so and the unlock asked for it. */
  const [needKey, setNeedKey] = useState(unlock.secretKey);
  /** The one kept in this browser may be an old one: a field for the current one, which can stay empty. */
  const [otherKey, setOtherKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const answer = (fallback: boolean) => {
    if (busy) return;
    setBusy(true);
    callPasskeyWindow("passkey:decide", { requestId, accept: false, fallback }).catch(() => window.close());
  };
  const answerRef = useRef(answer);
  answerRef.current = answer;
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") answerRef.current(false);
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);

  /** Unlock with the PIN: true, or the words for why not. */
  async function byPin(): Promise<true | string> {
    const r = await callPopup("pin:unlock", { pin }).catch((e) => {
      if (codeOf(e) !== "pin_unavailable") throw e;
      return { unlocked: false as const, triesLeft: 0 };
    });
    if (r.unlocked) return true;
    setPin("");
    if (r.triesLeft > 0) return `Wrong PIN. ${r.triesLeft} ${r.triesLeft === 1 ? "try" : "tries"} left.`;
    setPinOff(true);
    setWay("password");
    return "PIN unlock is off. Unlock with your master password.";
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      if (way === "device" && device) {
        const r = await unlockByDevice(device);
        if (r !== true) {
          setError(r.text);
          setBusy(false);
          if (r.gone) {
            setDevice(undefined);
            setWay("password");
          }
          return;
        }
      } else if (withPin) {
        const r = await byPin();
        if (r !== true) {
          setError(r);
          setBusy(false);
          return;
        }
      } else await callPopup("unlock", { password, secretKey: secretKey || undefined });
      // Null: nothing for this site here. The browser took over and this window is closing.
      const next = await callPasskeyWindow("passkey:unlocked", { requestId });
      if (next) onNext(next);
    } catch (err) {
      if (codeOf(err) === SECRET_KEY_REQUIRED) setNeedKey(true);
      if (codeOf(err) === STORED_SECRET_KEY_REJECTED) setOtherKey(true);
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  /** The other ways to unlock. */
  const other = (to: typeof way, label: string) =>
    way !== to && (
      <button
        type="button"
        className="btn btn-text"
        disabled={busy}
        onClick={() => {
          setWay(to);
          setError("");
        }}
      >
        {label}
      </button>
    );

  return (
    <form className="sheet" onSubmit={submit} aria-busy={busy} aria-label="Unlock PassAuth">
      <BrandBar />
      <div className="modal-body">
        <Context
          icon={
            <Tile>
              <Icon name="lock" size={20} />
            </Tile>
          }
          title="Unlock PassAuth"
          sub={unlock.email}
        />
        <p className="sheet-note">
          <strong>{info.rpId}</strong> {info.kind === "create" ? "wants to save a passkey." : "asks for a passkey."} Unlock PassAuth to use it for this.
        </p>
        {error && (
          <p className="alert alert-error" role="alert">
            {error}
          </p>
        )}
        {way === "device" ? null : withPin ? (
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
              disabled={busy}
              autoFocus
            />
          </label>
        ) : (
          <label className="field">
            <span>Master password</span>
            <PasswordInput value={password} onChange={setPassword} autoFocus />
          </label>
        )}
        {way === "password" && needKey && (
          <label className="field">
            <span>Secret Key</span>
            <input className="input mono" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} spellCheck={false} required />
          </label>
        )}
        {way === "password" && !needKey && otherKey && <OtherSecretKey value={secretKey} onChange={setSecretKey} />}
        <SheetActions
          quiet={
            <>
              {device && other("device", "Use fingerprint, face or device PIN")}
              {!pinOff && other("pin", "Use PIN")}
              {other("password", "Use master password")}
              <button type="button" className="btn btn-text" disabled={busy} onClick={() => answer(true)}>
                Use the browser instead
              </button>
              <button type="button" className="btn btn-text" disabled={busy} onClick={() => answer(false)}>
                Cancel
              </button>
            </>
          }
        >
          <button type="submit" className="btn btn-primary btn-block" disabled={busy || (way === "device" ? false : withPin ? pin.length < 6 : !password)}>
            {busy ? "Unlocking…" : way === "device" ? DEVICE_UNLOCK : "Unlock"}
          </button>
        </SheetActions>
      </div>
    </form>
  );
}

/** Sign-in passkeys whose user name or login name contains `query` (all of them for an empty query), in the given order. */
export function signInMatches<T extends { userName: string; itemName: string }>(candidates: T[], query: string): T[] {
  const q = query.trim().toLowerCase();
  return q ? candidates.filter((c) => c.userName.toLowerCase().includes(q) || c.itemName.toLowerCase().includes(q)) : candidates;
}
