/**
 * "Scan QR code" next to the authenticator key: a picture of the page the user is on (chrome.tabs.captureVisibleTab),
 * read in this popup and dropped (@web/lib/qr-picture.ts). Only after the user's click. The browser allows it through
 * `activeTab`: for the tab the user opened PassAuth on from the toolbar or with the shortcut, until that tab goes to
 * another site. PassAuth's own window follows the user's tabs, so there the browser may say no: the text says what to do.
 * Not in Safari (its build has no `activeTab`: safari-manifest.mjs).
 */
import { QrReadButton, useQrRead } from "@web/components/QrRead";
import { type QrFound, readSetupKey } from "@web/lib/qr-picture";
import { activeTab } from "./ctx";
import { webPage } from "./page";

const NO_PAGE = "PassAuth can only scan websites. Open the page with the QR code, then scan again.";
const NOT_ALLOWED = "The browser didn't let PassAuth look at this page. Open PassAuth from the toolbar on the page with the QR code, then scan again.";
const NONE = "No QR code found on this page. Scroll until you can see the whole code, then scan again.";

/** Look for a setup key on the visible part of the page the user is on. */
export async function scanPage(): Promise<QrFound> {
  const tab = await activeTab();
  if (!tab || !webPage(tab)) throw new Error(NO_PAGE);
  let picture: string;
  try {
    picture = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "png" });
  } catch {
    throw new Error(NOT_ALLOWED);
  }
  if (!picture) throw new Error(NOT_ALLOWED);
  return readSetupKey(await (await fetch(picture)).blob());
}

export function ScanQr({ onKey }: { onKey: (key: string) => void }) {
  const { run, ...state } = useQrRead(NONE, onKey);
  return <QrReadButton {...state} icon="qr" label="Scan QR code" onClick={() => void run(scanPage)} />;
}
