import { useNavigate } from "react-router";
import { signOut } from "../components/OfflineChanges";
import { ActionRow, Icon } from "../components/ui";
import { hasFeature, usePolicies, usePublicConfig } from "../lib/api";
import { askEnd } from "../lib/leave-guard";
import { exportAllowed } from "../lib/policies";
import { filterPath, VAULT_SETTINGS } from "../lib/routes";
import { lock } from "../lib/vault";

/** Phones: what the sidebar holds beyond the item filters, as plain rows. Lock comes first. */
export function MorePage() {
  const nav = useNavigate();
  const config = usePublicConfig();
  const canExport = exportAllowed(usePolicies());
  const sends = hasFeature(config, "sends");
  return (
    <div className="page">
      <div className="page-inner">
        <header className="page-head">
          <h1>More</h1>
        </header>
        <button type="button" className="btn btn-primary" onClick={() => askEnd("lock", lock)}>
          <Icon name="lock" /> Lock PassAuth
        </button>
        <nav className="choices" aria-label="Tools">
          <ActionRow icon="shield" title="Password health" sub="Weak, reused and exposed passwords" onClick={() => nav("/health")} />
          <ActionRow
            icon="send"
            title="Send"
            sub={config && !sends ? "Turned off on this server. Ask the server's admin if you need it." : "Share a text through an encrypted link"}
            disabled={!sends}
            onClick={() => nav("/sends")}
          />
          <ActionRow icon="share" title="Vaults and sharing" sub="Create a vault and invite people" onClick={() => nav(VAULT_SETTINGS)} />
          <ActionRow icon="upload" title="Import" sub="Bring your passwords from another app" onClick={() => nav("/import")} />
          <ActionRow
            icon="download"
            title="Export"
            sub={canExport ? "Save your vault as a file" : "Turned off by the server's admin"}
            disabled={!canExport}
            onClick={() => nav("/export")}
          />
          <ActionRow icon="trash" title="Trash" sub="Restore items or delete them forever" onClick={() => nav(filterPath("trash"))} />
        </nav>
        <nav className="choices" aria-label="Account">
          <ActionRow icon="logout" title="Sign out" onClick={() => askEnd("sign out", () => void signOut())} />
        </nav>
      </div>
    </div>
  );
}
