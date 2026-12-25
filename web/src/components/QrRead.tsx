import { useEffect, useRef, useState, type ReactNode } from "react";
import { OTHER_QR, readSetupKey, type QrFound } from "../lib/qr-picture";
import { Icon, type IconName } from "./ui";

/**
 * A button that reads a setup key from a QR code, and under it how that went. `read` throws with a text for people.
 * Shared by the web vault (a picture) and the extension (the page).
 */
export function useQrRead(none: string, onKey: (key: string) => void) {
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<{ text: string; problem: boolean } | null>(null);
  async function run(read: () => Promise<QrFound>) {
    if (busy) return;
    setBusy(true);
    setSaid(null);
    try {
      const found = await read();
      if (typeof found === "object") onKey(found.key);
      setSaid(typeof found === "object" ? { text: "Setup key read from the QR code.", problem: false } : { text: found === "other" ? OTHER_QR : none, problem: true });
    } catch (e) {
      setSaid({ text: e instanceof Error ? e.message : String(e), problem: true });
    } finally {
      setBusy(false);
    }
  }
  return { busy, said, run };
}

export function QrReadButton({ icon, label, busy, said, onClick, children }: Pick<ReturnType<typeof useQrRead>, "busy" | "said"> & { icon: IconName; label: string; onClick: () => void; children?: ReactNode }) {
  const status = useRef<HTMLDivElement>(null);
  // The editor's bottom bar can cover the place where the answer appears: the middle of the page is always free.
  useEffect(() => {
    if (said) status.current?.scrollIntoView?.({ block: "center" });
  }, [said]);
  return (
    <>
      <button type="button" className="btn btn-text editor-add" disabled={busy} onClick={onClick}>
        <Icon name={icon} /> {busy ? "Reading…" : label}
      </button>
      {children}
      <div role="status" ref={status}>{said && (said.problem ? <div className="alert alert-warn small">{said.text}</div> : <span className="field-hint">{said.text}</span>)}</div>
    </>
  );
}

/** "Read from a picture" next to the authenticator key: a screenshot or photo of the website's QR code. */
export function QrFromPicture({ onKey }: { onKey: (key: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const { run, ...state } = useQrRead("No QR code found in this picture. Choose one that shows the whole code.", onKey);
  return (
    <QrReadButton {...state} icon="qr" label="Read from a picture" onClick={() => input.current?.click()}>
      <input
        ref={input}
        type="file"
        accept="image/*"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          // The same file can be chosen again.
          e.target.value = "";
          if (file)
            void run(() =>
              readSetupKey(file).catch(() => {
                throw new Error("This file can't be read as a picture. Choose a PNG or JPEG file.");
              }),
            );
        }}
      />
    </QrReadButton>
  );
}
