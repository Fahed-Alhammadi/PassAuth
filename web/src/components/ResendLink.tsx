/** Ask the server for a new link to confirm an email address: on the sign-in page and where an old link was opened. */
import { useState, type FormEvent } from "react";
import { api, friendlyError } from "../lib/api";
import { ErrorText } from "./ui";

/**
 * `email`: the address to confirm; without one the page asks for it (an expired link doesn't say whose it was). The
 * server gives the same answer for every address, so the text promises nothing.
 */
export function ResendLink({ email }: { email?: string }) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [asked, setAsked] = useState<string | null>(null);
  const address = (email ?? typed).trim();

  async function send() {
    if (!address.includes("@")) return setError("Enter the email address of your account.");
    setBusy(true);
    setError(null);
    setAsked(null);
    try {
      await api("/auth/verify-email/resend", { body: { email: address }, auth: false });
      setAsked(address);
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  }

  const result = (
    <>
      <ErrorText error={error} />
      {asked && (
        <div className="alert alert-ok small wrap-anywhere" role="status">
          If {asked} needs confirming, a new link is on its way. It works for 48 hours. Look in the spam folder too.
        </div>
      )}
    </>
  );
  if (email !== undefined)
    return (
      <div className="stack-s">
        <button type="button" className="btn btn-block" onClick={() => void send()} disabled={busy}>
          {busy ? "Sending…" : "Send a new link"}
        </button>
        {result}
      </div>
    );
  return (
    <form
      className="stack-s"
      noValidate
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        void send();
      }}
    >
      <label className="field">
        <span>Your email address</span>
        <input className="input" type="email" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="username" />
      </label>
      <button type="submit" className="btn btn-block" disabled={busy}>
        {busy ? "Sending…" : "Send a new link"}
      </button>
      {result}
    </form>
  );
}
