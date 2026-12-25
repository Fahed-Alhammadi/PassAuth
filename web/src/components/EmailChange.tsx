import { useCallback, useState, type FormEvent } from "react";
import { friendlyError } from "../lib/api";
import { clientName } from "../lib/platform";
import { confirmEmailChange, getBundle, normalizeSecretKey, rememberedSecretKey, startEmailChange, useVault, type EmailChange } from "../lib/vault";
import { KitActions } from "./KitActions";
import { CodeField, MasterPasswordField } from "./TwoStep";
import { ErrorText, Modal, SheetActions, toast } from "./ui";

/**
 * Change the account's email address: the new address with the master password, then the code sent there (or, on a
 * server without email, one more look at the address), then what still names the old one. `confirmed`: `current` is.
 */
export function EmailChangeDialog({ current, confirmed, mail, onChanged, onClose }: { current: string; confirmed: boolean; mail: boolean; onChanged: () => Promise<void>; onClose: () => void }) {
  const { email: here } = useVault();
  const [old] = useState(current);
  // An address that was never confirmed isn't kept for the account: it stops signing in.
  const [kept] = useState(confirmed);
  const [askKey] = useState(() => !!getBundle()?.secret_key_enabled && !rememberedSecretKey(here));
  const [address, setAddress] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [change, setChange] = useState<EmailChange | null>(null);
  const [code, setCode] = useState("");
  const [done, setDone] = useState(false);
  const [kit, setKit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = useCallback(() => {
    if (!busy) onClose();
  }, [busy, onClose]);

  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  }

  const start = (again = false) =>
    run(async () => {
      const next = await startEmailChange(address, password, askKey && secretKey.trim() ? normalizeSecretKey(secretKey) : null);
      // No code arrived: the form stays, with the reason. An earlier code stopped working with this start.
      if (next.codeRequired && !next.emailSent) {
        setChange(null);
        const why = next.emailError ? ` The mail server said: ${next.emailError}` : "";
        return setError(`PassAuth couldn't send a code to ${next.email}. Check the address, then try again.${why}`);
      }
      setChange(next);
      setCode("");
      if (again) toast(`New code sent to ${next.email}`);
    });

  function submitAddress(e: FormEvent) {
    e.preventDefault();
    if (!address.trim()) return setError("Enter your new email address.");
    if (!password) return setError("Enter your master password to continue.");
    if (askKey && !secretKey.trim()) return setError("Enter your Secret Key to continue.");
    void start();
  }

  function submitCode(e: FormEvent) {
    e.preventDefault();
    if (!change) return;
    if (change.codeRequired && !code.trim()) return setError("Enter the code from the email we sent you.");
    void run(async () => {
      await confirmEmailChange(change, code);
      setPassword("");
      setSecretKey("");
      setDone(true);
      await onChanged().catch(() => {});
    });
  }

  if (done && change) {
    const saved = rememberedSecretKey(here);
    return (
      <Modal title="Email address changed" subtitle={change.email} icon="mail" onClose={onClose}>
        <p className="card-text wrap-anywhere">
          Your email address is now {change.email}. {kept ? `You can still sign in with ${old}.` : `${old} was never confirmed, so it no longer signs you in. If another device refuses your master password, sign in there again with the new address.`} Your saved Emergency Kit shows the old address.
        </p>
        {kit && saved && <KitActions email={change.email} secretKey={saved} />}
        <SheetActions
          quiet={
            saved &&
            !kit && (
              <button type="button" className="btn btn-text" onClick={() => setKit(true)}>
                Make a new Emergency Kit
              </button>
            )
          }
        >
          <button type="button" className="btn btn-primary btn-block" onClick={onClose}>
            Done
          </button>
        </SheetActions>
      </Modal>
    );
  }

  const cancel = (
    <button type="button" className="btn btn-text" onClick={close} disabled={busy}>
      Cancel
    </button>
  );

  if (change)
    return (
      <Modal title={change.codeRequired ? "Enter the code" : "Is this address right?"} subtitle={change.email} icon="mail" onClose={close}>
        <form key="code" onSubmit={submitCode}>
          {change.codeRequired ? (
            <>
              <p className="card-text wrap-anywhere">Enter the code we sent to {change.email}.</p>
              <CodeField id="email-change-code" value={code} onChange={setCode} autoFocus />
            </>
          ) : (
            <p className="card-text wrap-anywhere">
              Your account will use <strong>{change.email}</strong>. This server can't send email, so PassAuth can't check the address. Make sure it's spelled correctly.
            </p>
          )}
          <ErrorText error={error} />
          <SheetActions
            quiet={
              <>
                {cancel}
                {change.codeRequired ? (
                  <button type="button" className="btn btn-text" onClick={() => void start(true)} disabled={busy}>
                    Send again
                  </button>
                ) : (
                  <button type="button" className="btn btn-text" onClick={() => setChange(null)} disabled={busy}>
                    Back
                  </button>
                )}
              </>
            }
          >
            <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
              {busy ? "Changing address…" : "Change email address"}
            </button>
          </SheetActions>
        </form>
      </Modal>
    );

  return (
    <Modal title="Change your email address" subtitle={old} icon="mail" onClose={close}>
      <form key="address" onSubmit={submitAddress}>
        <p className="card-text">You'll sign in with the new address. Security alerts and email codes go there too.</p>
        {!mail && (
          <div className="alert alert-warn small" role="note">
            This server can't send email, so PassAuth can't check the address. Make sure it's spelled correctly.
          </div>
        )}
        <div className="field">
          <label htmlFor="new-email">New email address</label>
          <input id="new-email" className="input" type="email" value={address} onChange={(e) => setAddress(e.target.value)} autoComplete="email" autoCapitalize="none" spellCheck={false} maxLength={254} autoFocus />
        </div>
        <MasterPasswordField id="email-change-password" value={password} onChange={setPassword} />
        {askKey && (
          <div className="field">
            <label htmlFor="email-change-key">Secret Key</label>
            <input id="email-change-key" className="input mono" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" autoCapitalize="characters" spellCheck={false} />
            <span className="field-hint">It's in your Emergency Kit. {clientName(true)} doesn't have it saved.</span>
          </div>
        )}
        <ErrorText error={error} />
        <SheetActions quiet={cancel}>
          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? "Checking…" : "Continue"}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}
