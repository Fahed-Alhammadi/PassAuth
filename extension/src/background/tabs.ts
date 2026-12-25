/** Commands to content scripts (chrome.tabs.sendMessage), typed by shared/protocol.ts `ContentCommandApi`. */
import type { BridgeCommandApi, ContentCommandApi, Message, ResOf } from "../shared/protocol";

/** One frame: by its document id when known (a navigated frame then gets nothing), else by its frame id. */
export type FrameTarget = { frameId: number; documentId?: string | undefined };

const optionsFor = (target: FrameTarget | undefined) => (target === undefined ? undefined : target.documentId ? { documentId: target.documentId } : { frameId: target.frameId });

/**
 * Send a command to the tab (default: every frame) or to one frame of it. Rejects when nothing receives it (no
 * content script there: a browser page, a tab still loading, an extension that was just updated). The content script
 * answers every command (null when there is nothing to say), so no answer means that only the passkey bridge, which is
 * there earlier, heard it.
 */
export async function toTab<K extends keyof ContentCommandApi>(tabId: number, command: Message<ContentCommandApi, K>, target?: FrameTarget): Promise<ResOf<ContentCommandApi, K> | undefined> {
  const answer: unknown = await chrome.tabs.sendMessage(tabId, command, optionsFor(target));
  if (answer === undefined) throw new Error("No content script answered.");
  return answer as ResOf<ContentCommandApi, K>;
}

/** Ask the passkey bridge of one document. Undefined when the document has none waiting, or no bridge. */
export function toBridge<K extends keyof BridgeCommandApi>(tabId: number, command: Message<BridgeCommandApi, K>, target: FrameTarget): Promise<ResOf<BridgeCommandApi, K> | undefined> {
  return (chrome.tabs.sendMessage(tabId, command, optionsFor(target)) as Promise<ResOf<BridgeCommandApi, K> | undefined>).catch(() => undefined);
}

/** The same, when it doesn't matter whether anything received it (the page may have no content script, or was closed). */
export function toTabQuietly<K extends keyof ContentCommandApi>(tabId: number, command: Message<ContentCommandApi, K>, target?: FrameTarget): Promise<void> {
  return toTab(tabId, command, target).then(
    () => {},
    () => {},
  );
}

export const TOP_FRAME: FrameTarget = { frameId: 0 };

/** Whether the tab is in a private window (no tab, or one that is gone: not). */
export const isPrivate = async (tabId: number | undefined): Promise<boolean> => tabId !== undefined && (await chrome.tabs.get(tabId).catch(() => undefined))?.incognito === true;
