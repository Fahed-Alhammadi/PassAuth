import { useEffect, useState } from "react";
import { emit } from "@tauri-apps/api/event";
import { App } from "@web/App";
import { LogoMark } from "@web/components/Logo";
import { LostChangesWarning } from "@web/components/OfflineChanges";
import { Modal, SheetActions } from "@web/components/ui";
import { SESSION_KEY } from "@web/lib/api";
import { pendingKeyKey } from "@web/lib/pending-key";
import { loadSecrets, secretStore } from "@web/lib/platform";
import { EMAIL_KEY, boot, holdsKeys, rememberKey, secretKeyKey, useVault } from "@web/lib/vault";
import { AddCodeHost } from "./AddCode";
import { ClosingDialog } from "./closing";
import { Connect } from "./Connect";
import { pinServerPolicy } from "./csp";
import { panelStarted } from "./panel-host";
import { setSecretsHost } from "./secrets";
import { connectServer, rememberServer, savedServer } from "./server";
import { KEYS_KEY, applyTimeoutAtStart } from "./timeout";
import { UpdateDialog } from "./updater";

const SLOW_BOOT_MS = 10_000;

type Stage = { kind: "connect"; previous?: string } | { kind: "booting"; base: string } | { kind: "app"; base: string };

/** Change-server requests come from the web vault (Login footer, Settings) and the menus, through the desktop hooks. */
const listeners = new Set<() => void>();
export function onChangeServer(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
export const requestChangeServer = () => listeners.forEach((fn) => fn());

let askChangeServer: ((answer: boolean) => void) | null = null;
const confirmListeners = new Set<() => void>();
/** In-app confirmation; resolves true when the user wants to change server. */
export function confirmChangeServer(): Promise<boolean> {
  return new Promise((resolve) => {
    askChangeServer = (answer) => {
      askChangeServer = null;
      confirmListeners.forEach((fn) => fn());
      resolve(answer);
    };
    confirmListeners.forEach((fn) => fn());
  });
}

/** The keychain entries for this server, read before the web vault starts. */
async function preloadSecrets(host: string) {
  setSecretsHost(host);
  await loadSecrets([SESSION_KEY, EMAIL_KEY, KEYS_KEY]);
  const email = secretStore.get(EMAIL_KEY);
  if (email) await loadSecrets([secretKeyKey(email), pendingKeyKey(email), rememberKey(email)]);
}

export function Root() {
  const [stage, setStage] = useState<Stage>(() => {
    const base = savedServer();
    return base ? { kind: "booting", base } : { kind: "connect" };
  });

  useEffect(() => {
    if (stage.kind !== "booting") return;
    const { base } = stage;
    // From here the WebView reaches only this server (./csp.ts). A page pinned to another one (the user changed server)
    // can't be loosened: boot on a fresh page, which reads the new server from storage. Dev builds have no policy.
    if (import.meta.env.PROD && !pinServerPolicy(base)) {
      location.replace("/");
      return;
    }
    let cancelled = false;
    (async () => {
      await preloadSecrets(new URL(base).host).catch(() => {});
      await connectServer(base);
      await boot();
      // Vault timeout: "never" opens the vault with the saved keys; the "sign out" action signs out.
      if (!cancelled) await applyTimeoutAtStart().catch(() => {});
      if (!cancelled) setStage({ kind: "app", base });
    })();
    return () => {
      cancelled = true;
    };
  }, [stage]);

  useEffect(() => panelStarted(stage.kind === "app"), [stage]);

  useEffect(
    () =>
      onChangeServer(() => {
        const previous = savedServer() ?? undefined;
        rememberServer(null);
        setStage({ kind: "connect", previous });
      }),
    [],
  );

  return (
    <>
      {stage.kind === "connect" && (
        <Connect
          initial={stage.previous}
          onConnect={(base) => {
            rememberServer(base);
            setStage({ kind: "booting", base });
          }}
        />
      )}
      {stage.kind === "booting" && <Splash host={new URL(stage.base).host} />}
      {stage.kind === "app" && (
        <>
          <App key={stage.base} />
          <VaultStateForMenus />
          <AddCodeHost />
        </>
      )}
      <ChangeServerDialog />
      <UpdateDialog />
      <ClosingDialog />
    </>
  );
}

/** Loading screen; after 10 s it names the server and offers a way out. */
function Splash({ host }: { host: string }) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => setSlow(true), SLOW_BOOT_MS);
    return () => clearTimeout(t);
  }, []);
  return (
    <div className="splash" role="status">
      <LogoMark size={56} />
      <span>{slow ? `Still connecting to ${host}…` : "Loading PassAuth…"}</span>
      {slow && (
        <button type="button" className="btn" onClick={requestChangeServer}>
          Change server
        </button>
      )}
    </div>
  );
}

/**
 * What the menus and the tray can offer: "Lock Vault" while the keys are open (the vault, or the two-step screen in
 * front of it) or about to be (a sign-in or unlock on its way), Find, New Item and Settings while the vault itself is.
 */
function VaultStateForMenus() {
  const { status, opening } = useVault();
  const open = status === "unlocked";
  const lockable = open || opening || (status === "two-step" && holdsKeys());
  useEffect(() => {
    void emit("vault-state", { lockable, open });
    return () => void emit("vault-state", { lockable: false, open: false });
  }, [lockable, open]);
  return null;
}

function ChangeServerDialog() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const refresh = () => setOpen(askChangeServer !== null);
    confirmListeners.add(refresh);
    return () => {
      confirmListeners.delete(refresh);
    };
  }, []);
  if (!open) return null;
  return (
    <Modal title="Change server?" subtitle={savedServer() ? new URL(savedServer()!).host : undefined} icon="globe" onClose={() => askChangeServer?.(false)}>
      <p className="card-text">You'll be signed out. Your vault stays on the server; sign in again to open it.</p>
      <LostChangesWarning />
      <SheetActions
        quiet={
          <button type="button" className="btn btn-text" onClick={() => askChangeServer?.(false)} data-autofocus="">
            Cancel
          </button>
        }
      >
        <button type="button" className="btn btn-primary btn-block" onClick={() => askChangeServer?.(true)}>
          Change server
        </button>
      </SheetActions>
    </Modal>
  );
}
