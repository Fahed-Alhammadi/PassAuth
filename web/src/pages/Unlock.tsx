import { useState, type FormEvent } from "react";
import { clientName } from "../lib/platform";
import { LogoMark } from "../components/Logo";
import { ErrorText, PasswordField, SheetActions } from "../components/ui";
import { errorMessage, friendlyError } from "../lib/api";
import { WRONG_UNLOCK, getBundle, rememberedSecretKey, unlock, useVault } from "../lib/vault";
import { signOut } from "../components/OfflineChanges";

/**
 * What to show after a failed unlock, and whether to ask for the Secret Key. `savedKeyOnly`: the attempt used the key
 * saved here without the field being shown; only when that key or the password was wrong may the key be out of date
 * (the server being out of reach says nothing about it). `keyShown`: the field was on screen, so a wrong entry can be
 * either of the two.
 */
export function unlockProblem(err: unknown, savedKeyOnly: boolean, keyShown = false): { askKey: boolean; text: string } {
  if (savedKeyOnly && errorMessage(err) === WRONG_UNLOCK)
    return { askKey: true, text: `${WRONG_UNLOCK} If your Secret Key changed on another device, enter the new one from your Emergency Kit.` };
  if (keyShown && errorMessage(err) === WRONG_UNLOCK)
    return { askKey: false, text: "The master password or Secret Key doesn't match. Compare the Secret Key with the one in your Emergency Kit." };
  return { askKey: false, text: friendlyError(err) };
}

export function UnlockPage() {
  const { email, lockedReason } = useVault();
  const needsKey = !!getBundle()?.secret_key_enabled;
  const stored = rememberedSecretKey(email);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  // Shown when no key is saved, or when the saved one may be out of date (it changes with the master password).
  const [askKey, setAskKey] = useState(needsKey && !stored);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(lockedReason);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const typed = secretKey.trim();
    try {
      await unlock(password, needsKey ? typed || stored : null);
      // Still here: locked again before the vault was there.
      setPassword("");
      setBusy(false);
    } catch (err) {
      const problem = unlockProblem(err, needsKey && !!stored && !typed && !askKey, askKey);
      if (problem.askKey) setAskKey(true);
      setError(problem.text);
      setBusy(false);
    }
  }

  return (
    <main className="auth" data-passauth-no-save>
      <div className="auth-card">
        <div className="auth-head">
          <LogoMark size={56} />
          <h1>Your vault is locked</h1>
          <p className="muted">{email}</p>
        </div>
        <form className="auth-panel stack" onSubmit={submit}>
          <PasswordField label="Master password" value={password} onChange={setPassword} autoFocus />
          {askKey && (
            <label className="field">
              <span>Secret Key</span>
              <input
                className="input mono"
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
                placeholder="PA1-XXXXXX-…"
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="characters"
                required={!stored}
              />
              {stored && <span className="field-hint">Leave empty to use the one saved in {clientName()}.</span>}
            </label>
          )}
          <ErrorText error={error} />
          <SheetActions
            quiet={
              <button type="button" className="btn btn-text" onClick={() => void signOut()}>
                Sign out
              </button>
            }
          >
            <button className="btn btn-accent btn-block" disabled={busy || !password}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
          </SheetActions>
        </form>
      </div>
    </main>
  );
}
