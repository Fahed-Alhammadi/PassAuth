import { useState } from "react";
import { useNavigate } from "react-router";
import { hasFeature, usePublicConfig } from "../lib/api";
import { sharedText } from "../lib/new-item";
import { sendDraftOf, setSendDraft } from "../lib/send-draft";
import type { VaultEntry } from "../lib/types";
import { defaultVaultId, useVault } from "../lib/vault";
import { manageVault, NEW_VAULT, VAULT_SETTINGS } from "../lib/routes";
import { MoveToVaultDialog } from "./BulkItems";
import { ActionRow, Modal, SheetActions } from "./ui";

/** The vaults items can be moved to, with who else sees them. */
export function useMoveTargets(from?: string) {
  const { vaults } = useVault();
  return vaults
    .filter((v) => v.role !== "read" && v.id !== from)
    .map((v) => ({ id: v.id, name: v.name, note: sharedText(v)?.replace(/^s/, "S") ?? null }));
}

/** "Share…" on an item: PassAuth shares vaults, so this explains it and leads to the ways there are. */
export function ShareItemDialog({ entry, onClose }: { entry: VaultEntry; onClose: () => void }) {
  const nav = useNavigate();
  const config = usePublicConfig();
  const { vaults } = useVault();
  const [moving, setMoving] = useState(false);
  const targets = useMoveTargets(entry.vaultId);
  const vault = vaults.find((v) => v.id === entry.vaultId);
  const manages = vault && vault.id !== defaultVaultId() && (vault.role === "owner" || vault.role === "admin");
  const sends = hasFeature(config, "sends");
  if (moving) return <MoveToVaultDialog ids={[entry.id]} vaults={targets} chosen={targets.length === 1 ? targets[0].id : undefined} onClose={onClose} />;
  return (
    <Modal title="Share" subtitle={entry.item.name || "Untitled"} icon="share" onClose={onClose}>
      <p className="card-text">You share a whole vault, not a single item. Everyone in the vault sees all its items.</p>
      <div className="choices">
        {manages && <ActionRow icon="share" title={`Share "${vault.name}"`} sub="Invite people to the vault this item is in" onClick={() => nav(VAULT_SETTINGS, { state: manageVault(vault.id) })} />}
        <ActionRow
          icon="vault"
          title="Move to another vault…"
          sub={targets.length ? "For example one you share" : "You have no other vault you can add items to"}
          disabled={!targets.length}
          onClick={() => setMoving(true)}
        />
        <ActionRow icon="plus" title="New shared vault" sub="Create a vault, invite people, then move the item there" onClick={() => nav(VAULT_SETTINGS, { state: NEW_VAULT })} />
        <ActionRow
          icon="send"
          title="Send a copy by link"
          sub={config && !sends ? "Send is turned off on this server. Ask the server's admin if you need it." : "For one person, also without PassAuth. You check the text first."}
          disabled={!sends}
          onClick={() => {
            setSendDraft(sendDraftOf(entry.item));
            nav("/sends");
          }}
        />
      </div>
      <SheetActions
        quiet={
          <button type="button" className="btn btn-text" onClick={onClose}>
            Cancel
          </button>
        }
      />
    </Modal>
  );
}
