/**
 * A large vault getting a new key in parts (`State.rekeying`): how far it is, and Stop until the last step. Shown in the
 * vault's card and the dialog that started it (`RekeyProgress`), and above the item list for the ways that have no
 * dialog of their own, sharing and emergency access (`RekeyNotice`).
 */
import { cancelRekey, dismissRekeyNotice, useVault, type Rekeying } from "../lib/vault";
import { Icon } from "./ui";

const fmt = (n: number) => n.toLocaleString();

export function rekeyText(r: Rekeying, vault = "this vault"): string {
  if (r.phase === "finishing") return "Finishing. This can take a minute.";
  const items = `${fmt(r.done)} of ${fmt(r.total)} ${r.total === 1 ? "item" : "items"}`;
  return `Encrypting ${vault} again with a new key: ${items}. Keep PassAuth open and unlocked until it is done.${r.removing ? " They keep access until this is finished." : ""}`;
}

function Body({ run, vault }: { run: Rekeying; vault?: string }) {
  // Screen readers hear the start and the last step, not every part (the progress bar has the numbers).
  const spoken = run.phase === "finishing" ? rekeyText(run) : rekeyText({ ...run, done: 0 }, vault);
  return (
    <>
      <span aria-hidden="true">{rekeyText(run, vault)}</span>
      <span className="sr-only" role="status">
        {spoken}
      </span>
      <div className="progress" role="progressbar" aria-label="New vault key" aria-valuemin={0} aria-valuemax={run.total} aria-valuenow={run.done}>
        <i style={{ width: `${run.total ? (run.done / run.total) * 100 : 100}%` }} />
      </div>
      {run.phase !== "finishing" && (
        <div className="row">
          <button type="button" className="link" onClick={cancelRekey} disabled={run.stopping}>
            {run.stopping ? "Stopping…" : "Stop"}
          </button>
        </div>
      )}
    </>
  );
}

/** For one vault, where the user started it. Nothing while another vault, or none, gets a new key. */
export function RekeyProgress({ vaultId }: { vaultId: string }) {
  const { rekeying } = useVault();
  if (rekeying?.vaultId !== vaultId) return null;
  return (
    <div className="alert alert-info small stack-s" data-rekey={vaultId}>
      <Body run={rekeying} />
    </div>
  );
}

/** How the last one ended when a lock took its page away. */
export function RekeyEnded() {
  const { rekeyNotice } = useVault();
  if (!rekeyNotice) return null;
  return (
    <div className="alert alert-warn small notice" role="alert" data-rekey-ended>
      <div className="grow">
        <span>{rekeyNotice}</span>
      </div>
      <button type="button" className="btn btn-icon" aria-label="Dismiss" onClick={dismissRekeyNotice}>
        <Icon name="close" size={16} />
      </button>
    </div>
  );
}

export function RekeyNotice() {
  const { rekeying } = useVault();
  return (
    <>
      <RekeyEnded />
      {rekeying && (
        <div className="alert alert-info small notice" data-rekey-notice>
          <div className="grow stack-s">
            <Body run={rekeying} vault={`"${rekeying.vaultName}"`} />
          </div>
        </div>
      )}
    </>
  );
}
