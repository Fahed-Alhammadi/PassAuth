/**
 * The second step of a sign-in, for both ways to sign in (master password, another device): the choice of methods, the
 * code, "Remember this browser". A code is emailed only when the user asks for it, so that is the first button of the
 * email method; "I already have a code" is for one asked for before (it stays valid for 10 minutes).
 */
import { ErrorText, Icon, SheetActions } from "@web/components/ui";
import { type FormEvent, type ReactNode, useState } from "react";
import { callPopup } from "../shared/protocol";
import type { TwoFactorChallenge } from "../shared/types";
import { isPopOut, KEY_NOT_OFFERED, KEY_PAGE_TEXT, msg, PROVIDER_ICONS, PROVIDER_TITLES } from "./ctx";
import { Choices, Tile } from "./sheet";

/** The methods that work here: a security key only through the server's key page, where the server offers it. */
export const usableMethods = (c: TwoFactorChallenge) => c.providers.filter((p) => p === "totp" || p === "email" || p === "recovery" || (p === "passkey" && c.keyPage === true));

/** In the toolbar popup: it closes as soon as the user looks something up elsewhere, so offer the window that stays. */
export function StayOpen({ onOpen }: { onOpen: () => void }) {
  if (isPopOut()) return null;
  return (
    <p className="small muted">
      This popup closes when you click elsewhere.{" "}
      <button type="button" className="link" onClick={onOpen}>
        Open in a window
      </button>{" "}
      to keep it open.
    </p>
  );
}

/** Where the form starts: a method, whether its code was emailed already, and "Remember this browser" as it was. */
export interface StepStart {
  provider?: string | undefined;
  emailed?: boolean | undefined;
  remember?: boolean | undefined;
}

export function TwoStepForm({
  email,
  head,
  intro,
  challenge,
  initial,
  problem,
  backLabel,
  onBack,
  onVerify,
  onEmailed,
  onMove,
}: {
  email: string;
  head: ReactNode;
  intro?: string;
  challenge: TwoFactorChallenge;
  initial?: StepStart;
  /** Why the last try didn't work (a security key: it ends outside this form). */
  problem?: string | null;
  backLabel: string;
  onBack: () => void;
  /** Finish with this method; throws why it didn't work. */
  onVerify: (provider: string, code: string, remember: boolean) => Promise<void>;
  /** The code was emailed: the toolbar popup goes on in PassAuth's own window. */
  onEmailed?: () => Promise<void>;
  /** "Open in a window". */
  onMove?: () => Promise<void>;
}) {
  const methods = usableMethods(challenge);
  const [provider, setProvider] = useState(initial?.provider && methods.includes(initial.provider) ? initial.provider : (methods[0] ?? "recovery"));
  const [emailed, setEmailed] = useState(!!initial?.emailed);
  const [haveCode, setHaveCode] = useState(false);
  const [code, setCode] = useState("");
  const [remember, setRemember] = useState(initial?.remember ?? true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(problem ?? null);
  const usingKey = provider === "passkey";
  const askFirst = provider === "email" && !emailed && !haveCode;

  async function sendCode() {
    setBusy(true);
    setError(null);
    try {
      await callPopup("email2fa", { token: challenge.token });
      setEmailed(true);
      await onEmailed?.();
    } catch (e) {
      setError(msg(e));
    } finally {
      setBusy(false);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (askFirst) return void sendCode();
    setBusy(true);
    setError(null);
    try {
      await onVerify(provider, code, remember);
    } catch (err) {
      setError(msg(err));
      setBusy(false);
    }
  }

  return (
    <form className="pop-auth" onSubmit={submit}>
      {head}
      {intro && <p className="card-text">{intro}</p>}
      {methods.length > 1 && (
        <Choices
          compact
          label="Verify with"
          value={provider}
          onChange={(p) => {
            setProvider(p);
            setError(null);
          }}
          options={methods.map((p) => ({
            id: p,
            title: PROVIDER_TITLES[p] ?? p,
            icon: (
              <Tile>
                <Icon name={PROVIDER_ICONS[p] ?? "key"} />
              </Tile>
            ),
          }))}
        />
      )}
      {challenge.providers.includes("passkey") && challenge.keyPage !== true && <div className="alert alert-info small">{KEY_NOT_OFFERED}</div>}
      {usingKey ? (
        <p className="card-text">{KEY_PAGE_TEXT}</p>
      ) : askFirst ? (
        <p className="card-text">PassAuth sends a 6-digit code to {email}.</p>
      ) : (
        <label className="field">
          <span>{provider === "recovery" ? "Recovery code" : "6-digit code"}</span>
          <input className="input mono" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" autoFocus required />
        </label>
      )}
      {provider === "email" && emailed && (
        <div className="alert alert-info" role="status">
          Code sent to {email}.
        </div>
      )}
      {onMove && !usingKey && !askFirst && <StayOpen onOpen={() => void onMove().catch((e) => setError(msg(e)))} />}
      <label className="check small">
        <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
        <span>Remember this browser for 30 days</span>
      </label>
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <>
            {askFirst && (
              <button type="button" className="btn btn-text" onClick={() => setHaveCode(true)}>
                I already have a code
              </button>
            )}
            {provider === "email" && !askFirst && (
              <button type="button" className="btn btn-text" disabled={busy} onClick={() => void sendCode()}>
                {emailed ? "Send again" : "Email me a code"}
              </button>
            )}
            <button type="button" className="btn btn-text" onClick={onBack}>
              {backLabel}
            </button>
          </>
        }
      >
        <button type="submit" className="btn btn-primary btn-block" disabled={busy || (!usingKey && !askFirst && !code)}>
          {usingKey ? (busy ? "Opening…" : "Use security key") : askFirst ? (busy ? "Sending…" : "Email me a code") : busy ? "Verifying…" : "Verify and sign in"}
        </button>
      </SheetActions>
    </form>
  );
}
