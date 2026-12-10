/**
 * Clickjacking defences for PassAuth UI shown inside web pages (inline menu,
 * save prompt). A page can't read our closed shadow roots, but it can style
 * or cover the host element, or move it under the pointer, so the user clicks
 * PassAuth without meaning to.
 */

type VisibleEntry = IntersectionObserverEntry & { isVisible?: boolean };

/** What kind of input activated a control: a key, a mouse, or a touch screen or pen. */
export function inputKind(e: Event): "key" | "mouse" | "touch" {
  if (e instanceof KeyboardEvent) return "key";
  const type = e instanceof MouseEvent ? ((e as PointerEvent).pointerType ?? "") : "";
  if (type === "touch" || type === "pen") return "touch";
  return e instanceof MouseEvent && (e.detail > 0 || type !== "") ? "mouse" : "key";
}

/** The hint for an action that didn't count (the frame wasn't seen yet): "Press Enter again", "Tap again" or "Click again". */
export const againHint = (e: Event): string => ({ key: "Press Enter again", touch: "Tap again", mouse: "Click again" })[inputKind(e)];

/**
 * In PassAuth's framed pages: one click (or tap) counts at once — there is no waiting time — when
 * - the frame is fully visible — not covered, transparent, filtered or transformed, in any parent frame
 *   (IntersectionObserver v2); where the browser can't tell (no IntersectionObserver v2: Safari, Firefox), shown
 *   fully on the screen — the content script's tamper check (every 250 ms, every animation frame while scrolling or
 *   after a touch) then also closes the frame when something of the page takes hit-testing over it (`covered` in
 *   `tampered`); a layer with `pointer-events: none`, opaque or not, can't be seen there;
 * - and, for a mouse click, the pointer came into the frame by moving, not by the page moving the frame under a
 *   resting pointer (a pointer event at the same screen point as the last one but elsewhere in the frame): after
 *   such a move the pointer has to move again before a click counts.
 * Cards and identities are offered on any site, so the inline menu's fill of one also asks in a dialog drawn by the
 * browser (content/fill.ts `askFirst`), which the page can't cover or hide.
 * Keyboard activation of a focused control has no pointer: besides the visibility rule it counts only while the
 * keyboard is armed — after the content script asked for the focus with the frame's nonce (`armKeys`), or after a
 * click or tap in the frame that passed the checks above — and the frame losing the focus disarms it. So a page that
 * got the frame focused some other way can't have a key press it asked for (Enter) choose something.
 */
export function clickGate(target: Element) {
  const now = () => performance.now();
  let visible = false;
  /** The pointer is inside the frame, having got there by moving. */
  let pointerIn = false;
  /** Keyboard activation is accepted (see above). */
  let keys = false;
  /** When PassAuth asked for the focus before it had arrived (the two travel separately): the focus that follows arms. */
  let armAsked = 0;
  /** The last trusted pointer event in this frame: where it was on the screen and in the frame. */
  let last: { sx: number; sy: number; cx: number; cy: number } | null = null;
  let io: IntersectionObserver | null = null;
  try {
    io = new IntersectionObserver(
      (entries) => {
        for (const e of entries as VisibleEntry[]) {
          // No visibility check in this browser: shown, fully on the screen, is what counts here (see above).
          visible = e.isVisible === undefined ? e.isIntersecting && e.intersectionRatio >= 0.99 : e.isVisible;
        }
      },
      { trackVisibility: true, delay: 100, threshold: [0, 0.99, 1] } as IntersectionObserverInit,
    );
    io.observe(target);
  } catch {
    // No IntersectionObserver at all in a browser without the visibility check: shown from now on. Where the browser
    // has the check (Chrome), a failure to start it means "can't tell": never.
    if (!hasVisibilityCheck()) visible = true;
  }
  /**
   * Whether this pointer event shows the frame moved under a resting pointer: the same place on the screen, another
   * place in the frame. The page did that (PassAuth's own moves don't need a pointer), e.g. with a transform on an
   * ancestor, which the content script's tamper check sees only at its next run.
   */
  const track = (e: PointerEvent): boolean => {
    const at = { sx: e.screenX, sy: e.screenY, cx: e.clientX, cy: e.clientY };
    const shifted = !!last && at.sx === last.sx && at.sy === last.sy && (at.cx !== last.cx || at.cy !== last.cy);
    last = at;
    if (shifted) pointerIn = false;
    return shifted;
  };
  const enter = (e: PointerEvent) => {
    if (!e.isTrusted) return;
    if (!track(e)) pointerIn = true;
  };
  const press = (e: PointerEvent) => {
    if (e.isTrusted) track(e);
  };
  const leave = () => {
    pointerIn = false;
    last = null;
  };
  /** A mouse click anywhere in the frame that would pass the checks (also on controls that aren't guarded, "⋯") arms the keyboard. */
  const noteClick = (e: MouseEvent) => {
    if (e.isTrusted && inputKind(e) === "mouse" && visible && pointerIn) keys = true;
  };
  const disarm = () => {
    keys = false;
    armAsked = 0;
  };
  const focused = () => {
    if (armAsked && now() - armAsked < 1000) keys = true;
    armAsked = 0;
  };
  window.addEventListener("pointerover", enter, true);
  window.addEventListener("pointermove", enter, true);
  window.addEventListener("pointerdown", press, true);
  window.addEventListener("pointerup", press, true);
  window.addEventListener("click", noteClick, true);
  document.documentElement.addEventListener("pointerleave", leave);
  window.addEventListener("blur", disarm);
  window.addEventListener("focus", focused);
  return {
    ok(e?: Event): boolean {
      const kind = e ? inputKind(e) : "key";
      if (!visible) return false;
      if (kind === "key") return keys;
      // A touch or pen tap has no resting pointer (Chrome sends pointerleave before the tap's click).
      if (kind === "mouse" && !pointerIn) return false;
      keys = true;
      return true;
    },
    /** Whether a key press may activate a control now (`ok` also needs the frame visible). */
    keysArmed: () => keys,
    /**
     * The content script gave this frame the focus, asking with its nonce (frame-channel.ts `onFocusRequest`): keys
     * count while the frame keeps it. When the request comes just before the focus itself, the focus that follows
     * within a second arms them.
     */
    armKeys() {
      if (document.hasFocus()) keys = true;
      else armAsked = now();
    },
    /** PassAuth moved or resized the frame: nothing to wait for (kept for the frame channel). */
    moved() {},
    stop() {
      io?.disconnect();
      window.removeEventListener("pointerover", enter, true);
      window.removeEventListener("pointermove", enter, true);
      window.removeEventListener("pointerdown", press, true);
      window.removeEventListener("pointerup", press, true);
      window.removeEventListener("click", noteClick, true);
      document.documentElement.removeEventListener("pointerleave", leave);
      window.removeEventListener("blur", disarm);
      window.removeEventListener("focus", focused);
    },
  };
}

/** Where PassAuth put a frame, in viewport pixels. */
export interface Placement {
  left: number;
  top: number;
  width: number;
  height: number;
}

/** Placements more than a pixel and a half apart (rounding aside, something moved). */
export const placementDiffers = (a: Placement, b: Placement) =>
  Math.abs(a.left - b.left) > 1.5 || Math.abs(a.top - b.top) > 1.5 || Math.abs(a.width - b.width) > 1.5 || Math.abs(a.height - b.height) > 1.5;

/**
 * Styles on the host, `<html>` or `<body>` that hide or disguise what is under them without the browser's visibility
 * check (IntersectionObserver v2, in the frame) noticing: an outline drawn over the frame (a wide one with a negative
 * offset) and masks. On `<html>` and `<body>` an outline only counts when it is wider than a focus ring.
 */
function hidesFrame(s: CSSStyleDeclaration, host: boolean): boolean {
  const outline = s.outlineStyle;
  if (outline && outline !== "none" && (host || parseFloat(s.outlineWidth) > 3)) return true;
  for (const p of ["mask-image", "-webkit-mask-image", "-webkit-mask-box-image-source"]) {
    const v = s.getPropertyValue(p);
    if (v && v !== "none") return true;
  }
  return false;
}

/**
 * In the content script: whether the page has tampered with PassAuth UI to hide
 * it while it's clicked or to move it under the pointer. `frame` and `expected`:
 * the frame and where PassAuth placed it (or the places it may be); any
 * difference — the host's inset, margin or size changed, or a transform, zoom
 * or containing block on an ancestor moved it — counts. The host's own styles
 * are pinned (`HOST_CSS`), so these checks are a second line.
 */
/** Whether this browser reports whether an element is really visible (IntersectionObserver v2: Chrome and Edge). */
export const hasVisibilityCheck = (): boolean => typeof IntersectionObserverEntry !== "undefined" && "isVisible" in IntersectionObserverEntry.prototype;

/**
 * Whether something of the page lies over PassAuth's host: the top element at the centre of its box and a few pixels
 * inside each corner must be the host itself (a closed shadow root answers with its host). Used where the browser has
 * no visibility check (`hasVisibilityCheck`). A see-through layer with `pointer-events: none` isn't found this way;
 * that remains where only Chrome's check can tell. Pure apart from `hit`.
 */
export function covered(host: Element, r: DOMRect, hit: (x: number, y: number) => Element | null): boolean {
  if (r.width < 6 || r.height < 6) return false;
  const inset = 3;
  const points: [number, number][] = [
    [r.left + r.width / 2, r.top + r.height / 2],
    [r.left + inset, r.top + inset],
    [r.right - inset, r.top + inset],
    [r.left + inset, r.bottom - inset],
    [r.right - inset, r.bottom - inset],
  ];
  return points.some(([x, y]) => x >= 0 && y >= 0 && x < innerWidth && y < innerHeight && hit(x, y) !== host);
}

export function tampered(host: HTMLElement, frame?: Element | null, expected?: Placement | readonly Placement[] | null, opts: { cover?: boolean } = {}): boolean {
  if (!host.isConnected) return true;
  // PassAuth adds its hosts to <body> (or <html>); a page that moved one into its own (transparent) container is hiding it.
  const parent = host.parentElement;
  if (parent && parent !== document.body && parent !== document.documentElement) return true;
  const s = getComputedStyle(host);
  if (parseFloat(s.opacity) < 1 || s.filter !== "none" || s.clipPath !== "none" || s.visibility !== "visible" || s.mixBlendMode !== "normal") return true;
  if (s.position !== "fixed" || s.pointerEvents === "none" || s.display === "none" || (s.contentVisibility && s.contentVisibility !== "visible")) return true;
  if (s.transform !== "none" || s.translate !== "none" || s.scale !== "none" || s.rotate !== "none" || (s.zoom !== "" && parseFloat(s.zoom) !== 1)) return true;
  if ([s.marginTop, s.marginRight, s.marginBottom, s.marginLeft].some((m) => parseFloat(m) !== 0)) return true;
  if (hidesFrame(s, true)) return true;
  for (const el of [document.documentElement, document.body]) {
    if (!el) continue;
    const p = getComputedStyle(el);
    if (parseFloat(p.opacity) < 1 || p.visibility === "hidden" || hidesFrame(p, false)) return true;
  }
  // No visibility check in this browser: the page must not lay anything over the host (not for the in-field icon,
  // which takes no click through the gate: a dialog in the top layer would hide it for nothing).
  if (opts.cover !== false && !hasVisibilityCheck() && typeof document.elementFromPoint === "function" && covered(host, host.getBoundingClientRect(), (x, y) => document.elementFromPoint(x, y))) {
    return true;
  }
  if (frame && expected) {
    const r = frame.getBoundingClientRect();
    const at = { left: r.left, top: r.top, width: r.width, height: r.height };
    if ((Array.isArray(expected) ? expected : [expected]).every((x: Placement) => placementDiffers(at, x))) return true;
  }
  return false;
}

/**
 * Host styles that keep a page's own CSS off PassAuth's host elements. Inside the closed shadow root an `!important`
 * declaration beats every declaration of the page, even its `!important` ones and the host's own style attribute, so
 * `all: initial !important` resets every property the page could use (outline, mask, content, filters, transitions,
 * animations, inherited ones…) and the few PassAuth needs are set again below it. The placement comes from custom
 * properties PassAuth sets on the host (`placeHost`): `all` doesn't reach those, and a page that changes them only
 * moves the frame, which `tampered` sees.
 */
export const HOST_CSS = `:host { all: initial !important; display: block !important; position: fixed !important; z-index: 2147483647 !important;
  left: var(--pa-left, auto) !important; top: var(--pa-top, auto) !important; width: var(--pa-width, auto) !important; height: var(--pa-height, auto) !important;
  opacity: 1 !important; filter: none !important; clip-path: none !important; visibility: visible !important; mix-blend-mode: normal !important;
  pointer-events: auto !important; transform: none !important; translate: none !important; scale: none !important; rotate: none !important;
  zoom: 1 !important; margin: 0 !important; padding: 0 !important; border: 0 !important; outline: none !important; mask: none !important;
  -webkit-mask: none !important; -webkit-mask-box-image: none !important; content-visibility: visible !important; }`;

/**
 * Put a host where `at` says (viewport pixels), through the custom properties `HOST_CSS` reads. `!important` in the
 * style attribute: the page's style sheets can't override it (a script can, which moves the frame: `tampered`).
 */
export function placeHost(el: HTMLElement, at: Placement) {
  el.style.setProperty("--pa-left", `${at.left}px`, "important");
  el.style.setProperty("--pa-top", `${at.top}px`, "important");
  el.style.setProperty("--pa-width", `${at.width}px`, "important");
  el.style.setProperty("--pa-height", `${at.height}px`, "important");
}

/** A host element for PassAuth UI: a plain <div> (a page can't predefine it as a custom element) with a closed shadow root. */
export function shadowHost(css: string): { el: HTMLDivElement; shadow: ShadowRoot } {
  const el = document.createElement("div");
  const shadow = el.attachShadow({ mode: "closed" });
  shadow.innerHTML = `<style>${HOST_CSS} ${css}</style>`;
  return { el, shadow };
}
