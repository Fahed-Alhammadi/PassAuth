/**
 * Quiet notices at the top of the vault list:
 * - after a master-password unlock, once: the hint that a PIN unlocks faster (App.tsx `usePinHint`);
 * - why the last fill on this tab's page didn't work ("Why PassAuth couldn't fill this page: …"), from the inline menu,
 *   the right-click menu or the fill shortcut (background/fill-problems.ts; gone when the tab navigates);
 * - what the server's policies still ask of the account (`policy_violations`), each linking to the place in the web
 *   vault that fixes it;
 * - vault invitations waiting in the web vault (servers with `vault_invitations`), linking to Settings → Vaults &
 *   sharing there;
 * - sign-ins on other devices put off with "Not now" (sign-in-requests.tsx), with "Review";
 * - items the server sent in an older version than this browser had seen (background/item-revs.ts);
 * - vaults whose items don't match the vault's manifest (background/manifests.ts; not dismissible: nothing is saved
 *   into them until it is resolved): with "Use the server's copy" (after a confirmation) when the server's copy checks
 *   out on its own (with its own confirmation when the server shows no record at all), else pointing to the web vault
 *   or the desktop app; in the same box, a vault with an item that can't be opened says so and where it can be deleted
 *   (nothing is held for it);
 * - "This vault isn't being checked for missing or restored items." for a vault whose "no record" was accepted;
 * - "PassAuth can't read this device's record of your vaults." with "Reset on this device" (after a confirmation);
 * - a server this version refuses;
 * - offline changes waiting to sync or needing a decision (background "offline changes"), with Review/Decide;
 * - offline changes that couldn't be opened: dropped (dismissible) or kept unread (writes refused);
 * - signed sharing (background/signed-sharing.ts): shared vaults that failed a check and aren't used, a person whose
 *   keys changed (with their new fingerprint and "Trust the new key" once the user compared it), account-wide warnings,
 *   and invitations that can't be accepted as they are.
 * - "On system lock" was replaced by a timed vault timeout, because this browser can't do it (background/policies.ts;
 *   gone for good when dismissed).
 * The policy, invitation, older-version and sharing notices can be dismissed for this browser session; they come back when their set
 * changes.
 */
import { ConfirmDialog, Icon } from "@web/components/ui";
import { type ReactNode, useEffect, useState } from "react";
import { callPopup } from "../shared/protocol";
import { DISMISSED_KEY, FILL_PROBLEM_PREFIX, TIMEOUT_REPLACED_KEY } from "../shared/storage-keys";
import type { ItemList, PolicyNotices, SharingNotice } from "../shared/types";
import { type Ctx, msg, type Notify } from "./ctx";
import { timeoutReplacedText } from "./settings";

type Dismissed = { policy?: string; invitations?: string; sharing?: string; rollback?: string; offline?: string };

/** "1 vault invitation is waiting", "3 vault invitations are waiting". */
export const invitationsText = (n: number) => (n === 1 ? "1 vault invitation is waiting" : `${n} vault invitations are waiting`);

function Notice({ tone, children, onDismiss }: { tone: "warn" | "info"; children: ReactNode; onDismiss: () => void }) {
  return (
    <div className={`alert alert-${tone} small notice`} role="note">
      <div className="grow">{children}</div>
      <button type="button" className="btn btn-icon" aria-label="Dismiss" title="Dismiss" onClick={onDismiss}>
        <Icon name="close" size={16} />
      </button>
    </div>
  );
}

const openTab = (url: string) => void chrome.tabs.create({ url });

/**
 * A shared vault the server added without the account ever accepting it (or whose key was replaced on a vault never
 * seen signed): who signed it with their fingerprint, or the key id of an unsigned one, and Accept (after a
 * confirmation). Only a signed vault the core marks declinable can be declined (in the web vault); an unsigned one that can't be accepted stays
 * locked with "Ask the vault's owner to sign this vault." (no Decline: a server could make a real vault look like it).
 */
function WaitingVault({ w, vaultsUrl, refresh, notify }: { w: SharingNotice["waiting"][number]; vaultsUrl?: string; refresh: () => void; notify: Notify }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const s = w.signer;
  async function accept() {
    setBusy(true);
    try {
      await callPopup("sharing:accept", { vaultId: w.vaultId, token: w.token });
      notify(`${w.name || "The vault"} is accepted.`);
      refresh();
    } catch (e) {
      notify(msg(e), "error");
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  }
  return (
    <span>
      {w.text}{" "}
      {s && (
        <>
          Signed by {s.pinned ? s.email : `${s.email || "someone"} (as your server lists them)`}
          {s.pinned && s.nowUses ? `, now uses ${s.nowUses}` : ""}
          {s.pinned && s.listedAs ? `, listed by your server as ${s.listedAs}` : ""}, fingerprint <span className="mono">{s.fingerprint}</span>
          {s.verified ? " (verified)" : ""}.{" "}
        </>
      )}
      {w.note ? `${w.note} ` : ""}
      {!s && w.keyId && (
        <>
          Key id <span className="mono">{w.keyId}</span>.{" "}
        </>
      )}
      {w.acceptable && !confirming && (
        <button type="button" className="link" disabled={busy} onClick={() => setConfirming(true)}>
          Accept…
        </button>
      )}
      {w.acceptable && confirming && (
        <>
          {w.replaced
            ? s
              ? "Accept only if you compared this fingerprint with them and someone in this vault just replaced its key."
              : "Accept only if someone in this vault just replaced its key."
            : w.firstSigned && s
              ? "Accept only if you compared this fingerprint with them."
              : s
                ? "Accept only if you expected this vault from them."
                : "Accept only if you expected this vault, with this key id."}{" "}
          <button type="button" className="link" disabled={busy} onClick={() => void accept()}>
            I expected it: accept
          </button>{" "}
          <button type="button" className="link" disabled={busy} onClick={() => setConfirming(false)}>
            Not now
          </button>
        </>
      )}{" "}
      {vaultsUrl && s && w.declinable && (
        <button type="button" className="link" onClick={() => openTab(vaultsUrl)}>
          Decline in the web vault
        </button>
      )}
    </span>
  );
}

/** "PassAuth couldn't verify this shared vault…", or for several the count, then each changed key, waiting vault and warning. */
function SharingLines({ sharing, refresh, notify }: { sharing: SharingNotice; refresh: () => void; notify: Notify }) {
  const [busy, setBusy] = useState("");
  const changed = sharing.refused.filter((r) => r.changed);
  const others = sharing.refused.filter((r) => !r.changed);
  // One sentence per distinct reason: several vaults usually fail for the same one.
  const reasons = [...new Set(others.map((r) => r.reason))];
  const seen = new Set<string>();
  async function trust(userId: string, fingerprint: string) {
    setBusy(userId);
    try {
      await callPopup("sharing:trust", { userId, fingerprint });
      notify("The new key is trusted. PassAuth checked the vaults it signed again.");
      refresh();
    } catch (e) {
      notify(msg(e), "error");
    } finally {
      setBusy("");
    }
  }
  return (
    <>
      {reasons.map((reason) => {
        const n = others.filter((r) => r.reason === reason).length;
        return (
          <span key={reason}>
            {n > 1 ? `${n} shared vaults: ` : ""}
            {reason}
          </span>
        );
      })}
      {changed.map((r) => {
        const c = r.changed!;
        if (seen.has(`${c.kind}:${c.userId}`)) return null;
        seen.add(`${c.kind}:${c.userId}`);
        return (
          <span key={`${c.kind}:${c.userId}`}>
            {r.reason} {c.kind === "changed" ? "New fingerprint" : "Fingerprint of the new account"}: <span className="mono">{c.fingerprint}</span>.{" "}
            {c.kind === "changed" && (
              <button type="button" className="link" disabled={busy === c.userId} onClick={() => void trust(c.userId, c.fingerprint)}>
                I compared it: trust the new key
              </button>
            )}
          </span>
        );
      })}
      {sharing.waiting.map((w) => (
        <WaitingVault key={w.vaultId} w={w} vaultsUrl={sharing.vaultsUrl} refresh={refresh} notify={notify} />
      ))}
      {sharing.warnings.map((w) => (
        <span key={w}>{w}</span>
      ))}
      {sharing.invitations.map((i) => (
        <span key={i.vaultId}>{i.text}</span>
      ))}
    </>
  );
}

type ManifestVault = NonNullable<ItemList["manifest"]>["vaults"][number];

/**
 * The manifest warning, one line per vault: what is wrong, then what can be done. "Use the server's copy" asks first
 * (the contract's confirmation) and then has the background accept the vault as the server has it now; a failure is
 * shown in the dialog, and the warning stays.
 */
function ManifestLines({ manifest, server, refresh, notify }: { manifest: NonNullable<ItemList["manifest"]>; server: string; refresh: () => void; notify: Notify }) {
  const [asking, setAsking] = useState<ManifestVault | null>(null);
  return (
    <>
      {manifest.vaults.map((v) => (
        <span key={v.id}>
          <strong>{v.name}</strong>: {v.text}
          {v.hint ? ` ${v.hint}` : ""}{" "}
          {v.accept && (
            <button type="button" className="link" onClick={() => setAsking(v)}>
              {manifest.confirm.action}…
            </button>
          )}
          {v.open && (
            <button type="button" className="link" onClick={() => openTab(server)}>
              Open the web vault
            </button>
          )}
        </span>
      ))}
      {asking && (
        <ConfirmDialog
          title={manifest.confirm.title}
          subtitle={asking.name}
          icon="shield"
          action={manifest.confirm.action}
          onClose={() => setAsking(null)}
          onConfirm={async () => {
            try {
              await callPopup("manifest:accept", { vaultId: asking.id, forget: asking.forget === true });
            } catch (e) {
              // Not accepted (the server's copy changed, or can't be accepted): the list shows the vault as it is now.
              refresh();
              throw e;
            }
            notify(`${asking.name}: PassAuth uses the server's copy now.`);
            setAsking(null);
            refresh();
          }}
        >
          <p className="card-text">{asking.forget ? manifest.confirm.forgetBody : manifest.confirm.body}</p>
        </ConfirmDialog>
      )}
    </>
  );
}

/** "PassAuth can't read this device's record of your vaults." with its way out, "Reset on this device" (after a confirmation). */
function MemoryLine({ memory, refresh, notify }: { memory: NonNullable<ItemList["memory"]>; refresh: () => void; notify: Notify }) {
  const [asking, setAsking] = useState(false);
  return (
    <>
      <span>
        {memory.text}{" "}
        <button type="button" className="link" onClick={() => setAsking(true)}>
          {memory.action}…
        </button>
      </span>
      {asking && (
        <ConfirmDialog
          title={`${memory.action}?`}
          icon="shield"
          action={memory.action}
          onClose={() => setAsking(false)}
          onConfirm={async () => {
            await callPopup("memory:reset");
            notify("PassAuth started a new record on this device.");
            setAsking(false);
            refresh();
          }}
        >
          <p className="card-text">{memory.body}</p>
        </ConfirmDialog>
      )}
    </>
  );
}

export function Notices({ ctx, data, tabId }: { ctx: Ctx; data: ItemList | null; tabId: number | undefined }) {
  const [dismissed, setDismissed] = useState<Dismissed>({});
  const [policy, setPolicy] = useState<PolicyNotices | null>(null);
  const [problemGone, setProblemGone] = useState(false);

  useEffect(() => {
    chrome.storage.session.get(DISMISSED_KEY).then(
      (r) => setDismissed((r[DISMISSED_KEY] as Dismissed | undefined) ?? {}),
      () => {},
    );
    // Asked once per popup (the background keeps the answer for a few minutes); none on failure.
    callPopup("policyNotices").then(setPolicy, () => {});
  }, []);

  const dismiss = (kind: keyof Dismissed, key: string) => {
    const next = { ...dismissed, [kind]: key };
    setDismissed(next);
    void chrome.storage.session.set({ [DISMISSED_KEY]: next }).catch(() => {});
  };

  const problem = problemGone ? undefined : data?.fillProblem;
  const invitations = data?.invitations;
  const policyShown = policy && policy.notices.length > 0 && dismissed.policy !== policy.key ? policy : null;
  const invitesShown = invitations && invitations.count > 0 && dismissed.invitations !== invitations.key ? invitations : null;
  const signIns = ctx.signIns && ctx.signIns.putOff > 0 ? ctx.signIns : null;
  const sharing = data?.sharing;
  const sharingShown = sharing && dismissed.sharing !== sharing.key ? sharing : null;
  const rollback = data?.rollback;
  const rollbackShown = rollback && dismissed.rollback !== rollback.key ? rollback : null;
  const manifest = data?.manifest;
  const memory = data?.memory;
  const notChecked = data?.notChecked;
  const serverProblem = data?.serverProblem;
  const offline = data?.offline;
  const offlineNotice = data?.offlineNotice && data.offlineNotice.key !== dismissed.offline ? data.offlineNotice : null;
  const refresh = () => ctx.go({ tab: "vault", page: "list" });
  const replaced = ctx.state.timeoutReplaced === true;
  if (
    !replaced &&
    !problem &&
    !ctx.pinHint &&
    !policyShown &&
    !invitesShown &&
    !signIns &&
    !sharingShown &&
    !rollbackShown &&
    !manifest &&
    !memory &&
    !notChecked &&
    !serverProblem &&
    !offline &&
    !offlineNotice
  )
    return null;
  return (
    <div className="notices">
      {replaced && (
        <Notice tone="info" onDismiss={() => void chrome.storage.local.remove(TIMEOUT_REPLACED_KEY).then(ctx.reload, () => {})}>
          <span>
            {timeoutReplacedText(ctx.state.settings.vaultTimeout)}{" "}
            <button type="button" className="link" onClick={() => ctx.go({ tab: "settings", section: "security" })}>
              Change
            </button>
          </span>
        </Notice>
      )}
      {ctx.pinHint && (
        <Notice tone="info" onDismiss={ctx.pinHint.dismiss}>
          <span>
            Unlock faster next time with a PIN.{" "}
            <button type="button" className="link" onClick={ctx.pinHint.open}>
              Set a PIN
            </button>
          </span>
        </Notice>
      )}
      {offlineNotice &&
        (offlineNotice.key === null ? (
          // Not dismissible: the list is kept as it is and no change can wait on this device until it can be read.
          <div className="alert alert-warn small notice" role="status">
            <div className="grow">
              <span>{offlineNotice.text}</span>
            </div>
          </div>
        ) : (
          <Notice tone="warn" onDismiss={() => dismiss("offline", offlineNotice.key as string)}>
            <span>{offlineNotice.text}</span>
          </Notice>
        ))}
      {offline && (
        // Not dismissible: the sync status of changes made offline ("N changes waiting to sync" / "… need your decision").
        <div className={`alert ${offline.decide ? "alert-warn" : "alert-info"} small notice`} role="status">
          <div className="grow">
            <span>
              {offline.text}.{" "}
              <button type="button" className="link" onClick={() => ctx.go({ tab: "vault", page: "changes" })}>
                {offline.decide ? "Decide" : "Review"}
              </button>
            </span>
          </div>
        </div>
      )}
      {signIns && (
        // Not dismissible: a sign-in waits for an answer until it is given or the request expires.
        <div className="alert alert-warn small notice" role="note">
          <div className="grow">
            <span>
              {signIns.putOff === 1 ? "A sign-in on another device is waiting for your approval." : `${signIns.putOff} sign-ins on other devices are waiting for your approval.`}{" "}
              <button type="button" className="link" onClick={signIns.review}>
                Review
              </button>
            </span>
          </div>
        </div>
      )}
      {serverProblem && (
        // Not dismissible: nothing syncs until the server is updated; what is shown is this browser's offline copy.
        <div className="alert alert-warn small notice" role="note">
          <div className="grow">
            <span>{serverProblem}</span>
          </div>
        </div>
      )}
      {manifest && (
        // Not dismissible: nothing can be saved into the warned vaults until the warning is resolved.
        <div className="alert alert-warn small notice" role="note">
          <div className="grow">
            <ManifestLines manifest={manifest} server={ctx.state.server} refresh={refresh} notify={ctx.notify} />
          </div>
        </div>
      )}
      {memory && (
        // Not dismissible: vaults with a record can't be checked or changed from here until it is reset.
        <div className="alert alert-warn small notice" role="note">
          <div className="grow">
            <MemoryLine memory={memory} refresh={refresh} notify={ctx.notify} />
          </div>
        </div>
      )}
      {problem && (
        <Notice
          tone="warn"
          onDismiss={() => {
            setProblemGone(true);
            if (tabId !== undefined) void chrome.storage.session.remove(`${FILL_PROBLEM_PREFIX}${tabId}`).catch(() => {});
          }}
        >
          <span>Why PassAuth couldn't fill this page: {problem}</span>
        </Notice>
      )}
      {policyShown && (
        <Notice tone="warn" onDismiss={() => dismiss("policy", policyShown.key)}>
          {policyShown.notices.map((n) => (
            <span key={n.text}>
              {n.text}{" "}
              {n.url && (
                <button type="button" className="link" onClick={() => openTab(n.url!)}>
                  {n.label ?? "Open the web vault"}
                </button>
              )}
            </span>
          ))}
        </Notice>
      )}
      {notChecked && (
        // Quiet, and not dismissible: it stays until the vault has a record of changes again.
        <div className="alert alert-info small notice" role="note">
          <div className="grow">
            {notChecked.vaults.map((v) => (
              <span key={v.id}>
                <strong>{v.name}</strong>: {notChecked.text}
              </span>
            ))}
          </div>
        </div>
      )}
      {rollbackShown && (
        <Notice tone="warn" onDismiss={() => dismiss("rollback", rollbackShown.key)}>
          <span>{rollbackShown.text}</span>
        </Notice>
      )}
      {sharingShown && (
        <Notice tone="warn" onDismiss={() => dismiss("sharing", sharingShown.key)}>
          <SharingLines sharing={sharingShown} refresh={refresh} notify={ctx.notify} />
        </Notice>
      )}
      {invitesShown && (
        <Notice tone="info" onDismiss={() => dismiss("invitations", invitesShown.key)}>
          <span>
            {invitationsText(invitesShown.count)}.{" "}
            <button type="button" className="link" onClick={() => openTab(`${ctx.state.server}/settings/vaults`)}>
              Open in the web vault
            </button>
          </span>
        </Notice>
      )}
    </div>
  );
}
