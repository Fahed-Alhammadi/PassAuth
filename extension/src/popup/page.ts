/**
 * The page the user is on, for filling. The toolbar popup belongs to one tab and closes when the user goes elsewhere;
 * PassAuth's own window stays open, so there the tab is followed and looked up again right before each fill.
 */
import { useEffect, useState } from "react";
import { callPopup } from "../shared/protocol";
import type { ItemSummary } from "../shared/types";
import { activeTab, type Ctx, isPopOut, msg, sameOrigin } from "./ctx";

/** A website in a tab. */
export interface WebPage {
  tabId: number;
  url: string;
}

/** The tab's website, or null (no tab, a browser page). */
export const webPage = (tab: chrome.tabs.Tab | undefined): WebPage | null => (tab?.id !== undefined && tab.url && /^https?:\/\//i.test(tab.url) ? { tabId: tab.id, url: tab.url } : null);

/** In PassAuth's own window: goes up (a moment later) when the user switches tabs, a page loads, or the window gets the focus again. */
export function useTabChanges(): number {
  const [changes, setChanges] = useState(0);
  useEffect(() => {
    if (!isPopOut()) return;
    let soon: ReturnType<typeof setTimeout> | undefined;
    const changed = () => {
      clearTimeout(soon);
      soon = setTimeout(() => setChanges((n) => n + 1), 150);
    };
    const updated = (_id: number, change: { url?: string; status?: string }, tab: chrome.tabs.Tab) => {
      if (tab.active && (change.url || change.status === "complete")) changed();
    };
    chrome.tabs.onActivated.addListener(changed);
    chrome.tabs.onUpdated.addListener(updated);
    addEventListener("focus", changed);
    return () => {
      clearTimeout(soon);
      chrome.tabs.onActivated.removeListener(changed);
      chrome.tabs.onUpdated.removeListener(updated);
      removeEventListener("focus", changed);
    };
  }, []);
  return changes;
}

/**
 * Whether an item can be filled into `page`: a login saved for it (`suggested`) with something to fill, a card on a
 * secure page, an identity on any website. The worker checks all of it again.
 */
export function fillsOn(item: Pick<ItemSummary, "kind" | "hasPassword" | "username">, page: WebPage | null, suggested: boolean): boolean {
  if (!page) return false;
  if (item.kind === "card") return /^https:/i.test(page.url);
  if (item.kind === "identity") return true;
  return item.kind === "login" && suggested && (item.hasPassword || !!item.username);
}

const MOVED = "You're on another page now. Check it, then fill again.";

/**
 * Fill item `id` into `page`, if it is still the page the user is on. The toolbar popup closes, its job done;
 * PassAuth's own window stays open and says so (`done`). Throws why it didn't work.
 */
export async function fillInto(ctx: Ctx, id: string, page: WebPage, done = "Filled."): Promise<void> {
  ctx.notify("");
  const now = webPage(await activeTab());
  if (now?.tabId !== page.tabId || !sameOrigin(now.url, page.url)) throw new Error(MOVED);
  await callPopup("fill", { id, tabId: page.tabId });
  if (isPopOut()) ctx.notify(done);
  else window.close();
}

/** `fillInto`, with a failure shown as a note. */
export const fillPage = (ctx: Ctx, id: string, page: WebPage) => fillInto(ctx, id, page).catch((e: unknown) => ctx.notify(msg(e), "error"));
