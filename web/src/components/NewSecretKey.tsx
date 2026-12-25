/**
 * A new Secret Key, shown until the user says it is saved: right after it was turned on (Settings), after unlocking when
 * the vault locked before that, and when the server's answer to the change got lost (ARCHITECTURE "New Secret Keys").
 */
import { useState } from "react";
import { secretKeySaved, useVault } from "../lib/vault";
import { KitActions } from "./KitActions";
import { CopyButton, Modal, SheetActions } from "./ui";

/** Mounted once at the app's root. */
export function UnsavedSecretKey() {
  const { status, unsavedSecretKey: unsaved } = useVault();
  if (status !== "unlocked" || !unsaved) return null;
  return <NewSecretKeyDialog key={unsaved.key} email={unsaved.email} secretKey={unsaved.key} onSaved={() => secretKeySaved(unsaved.email, unsaved.key)} />;
}

function NewSecretKeyDialog({ secretKey, email, onSaved }: { secretKey: string; email: string; onSaved: () => void }) {
  const [saved, setSaved] = useState(false);
  return (
    // Without it nobody gets into the account from another device: Escape or a click outside must not throw it away.
    <Modal title="Save your new Secret Key" subtitle="Any older Secret Key no longer works." icon="key" closable={false} onClose={() => saved && onSaved()}>
      <p className="card-text">Without it, you can't sign in on a new device.</p>
      <div className="secret-box">
        <div className="secret-key grow" aria-label="Secret Key">
          {secretKey}
        </div>
        <CopyButton value={secretKey} label="Copy Secret Key" />
      </div>
      <KitActions email={email} secretKey={secretKey} />
      <label className="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>I saved my Secret Key somewhere safe</span>
      </label>
      <SheetActions>
        <button type="button" className="btn btn-primary btn-block" disabled={!saved} onClick={onSaved}>
          Done
        </button>
      </SheetActions>
    </Modal>
  );
}
