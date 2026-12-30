/**
 * How a content script talks to the PassAuth page it framed (inline menu, save prompt): by postMessage, addressed
 * to the extension's origin only, so a frame the website navigated elsewhere never receives anything. The nonce
 * that ties the frame to its menu or pending save travels this way after the frame has loaded, never in the
 * frame's URL. The website can post to the frame as well (it is the same parent window), so the frame uses only
 * the first nonce the worker knows as this frame's, and "focus" counts only with that one (which the page never sees):
 * the page can't move the keyboard focus into PassAuth's list, nor take the nonce's place with one it made up.
 *
 * The other way, the frame never posts to the parent window: the page would receive the message too, and with it
 * `e.source`, a handle on the frame's window (enough to focus it without a user gesture, or to navigate it to a
 * page of its own). What the frame has to tell the content script — "return" (give the focus back to the field)
 * and "touch" (the user touched the frame with a finger or pen) — goes to the worker as a request carrying the
 * frame's nonce, and the worker sends it on to the field's document only (background/inline-menu.ts,
 * background/save-prompt.ts).
 */

export type FrameMessage = { passauth: "nonce"; nonce: string } | { passauth: "focus"; nonce: string };

const NONCE = /^[\w-]{8,64}$/;

/** The origins the framed page can have: the one in its URL (per session with a dynamic URL) and the extension's own. */
export function frameOrigins(src: string): string[] {
  const origin = (url: string) => {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  };
  return [...new Set([origin(src), origin(chrome.runtime.getURL(""))])];
}

/** Content script side. */
export function postToFrame(frame: HTMLIFrameElement, src: string, msg: FrameMessage) {
  const w = frame.contentWindow;
  if (!w) return;
  for (const origin of frameOrigins(src)) w.postMessage(msg, origin);
}

/** Messages of one kind a frame keeps while it can't tell yet which one counts. */
const MAX_KEPT = 32;
/** Nonces a frame asks the worker about at once, one after the other; from then on one every `ASK_PAUSE_MS`. */
const QUICK_ASKS = 8;
const ASK_PAUSE_MS = 100;

/** Add `nonce` to the ones kept. Too many: the middle goes, so neither what came first nor what came last is pushed out. */
function keep(list: string[], nonce: string) {
  if (list.includes(nonce)) return;
  list.push(nonce);
  if (list.length > MAX_KEPT) list.splice(MAX_KEPT / 2, 1);
}

/**
 * Framed page side: hands the well-formed nonces from the parent window to `take`, one at a time, until that says the
 * worker knew one; no other is taken after that. The newest and the oldest one kept take turns, so a pile the website
 * posted before the real one, or right after it, doesn't keep it out. The worker is asked a few times a second at most.
 * A website that never stops posting can still delay the real one, or push it out: then its own fields go without
 * PassAuth's menu, as when it removes the frame.
 */
export function receiveNonce(take: (nonce: string) => Promise<boolean>): void {
  const kept: string[] = [];
  /** Not asked about again. */
  const refused: string[] = [];
  let asking: string | null = null;
  let asked = 0;
  const ask = async () => {
    for (let n = 0; ; n++) {
      const next = n % 2 ? kept.pop() : kept.shift();
      if (next === undefined) break;
      asking = next;
      if (await take(next).catch(() => false)) return window.removeEventListener("message", onMessage);
      keep(refused, next);
      if (++asked >= QUICK_ASKS) await new Promise((r) => setTimeout(r, ASK_PAUSE_MS));
    }
    asking = null;
  };
  const onMessage = (e: MessageEvent) => {
    const d = e.data as Partial<{ passauth: string; nonce: unknown }> | null;
    if (e.source !== window.parent || !d || d.passauth !== "nonce" || typeof d.nonce !== "string" || !NONCE.test(d.nonce)) return;
    if (d.nonce === asking || refused.includes(d.nonce)) return;
    keep(kept, d.nonce);
    if (asking === null) void ask();
  };
  window.addEventListener("message", onMessage);
}

/**
 * Framed page side: `fn` runs when the content script asks for the focus with this frame's nonce (`current()`, "" until
 * the worker knew it). It may ask right after it sent the nonce: call the result once the nonce is known, and such a
 * request counts then.
 */
export function onFocusRequest(current: () => string, fn: () => void): () => void {
  const early: string[] = [];
  window.addEventListener("message", (e: MessageEvent) => {
    const d = e.data as Partial<{ passauth: string; nonce: unknown }> | null;
    if (e.source !== window.parent || d?.passauth !== "focus" || typeof d.nonce !== "string") return;
    const nonce = current();
    if (nonce) {
      if (d.nonce === nonce) fn();
    } else if (NONCE.test(d.nonce)) keep(early, d.nonce);
  });
  return () => {
    const asked = early.includes(current());
    early.length = 0;
    if (asked) fn();
  };
}

/**
 * Framed page side: the first trusted press of a finger or pen in this frame calls `report` once (it sends "touch"
 * through the worker), so the content script checks the frame in every animation frame from then on (content/guard.ts). Mouse users never send it: a page producing frames for that check delays the browser's own
 * visibility reports (IntersectionObserver v2) that the gate relies on against a page covering the frame — found in
 * a real browser.
 */
export function reportTouch(report: () => void) {
  const onDown = (e: PointerEvent) => {
    if (!e.isTrusted || (e.pointerType !== "touch" && e.pointerType !== "pen")) return;
    window.removeEventListener("pointerdown", onDown, true);
    report();
  };
  window.addEventListener("pointerdown", onDown, true);
}
