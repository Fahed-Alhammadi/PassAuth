/**
 * Whether a page keeps a field where nobody sees it although it has a box of its own: beyond the right edge of what the
 * document can scroll to, cut away by an ancestor's `overflow: hidden` (a box of no height), or removed by `clip-path`
 * or `clip`. Card and identity fills skip such fields (fields.ts `Scan.fillable`): a page could otherwise collect an
 * address from inputs the user never saw. A field merely covered by something (a floating label, a sticky header, a
 * cookie banner) isn't found here on purpose: those cover fields people do fill. Reads only; unit-tested in
 * test/clipped.test.ts.
 */

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

/** Less than this left of a field (px, either way) is nothing the user can see (as fields.ts `visible`). */
const MIN = 4;

const cut = (a: Box, b: Box): Box => ({ left: Math.max(a.left, b.left), top: Math.max(a.top, b.top), right: Math.min(a.right, b.right), bottom: Math.min(a.bottom, b.bottom) });
const gone = (b: Box) => b.right - b.left < MIN || b.bottom - b.top < MIN;

/** "10px" or "50%" of `size`, in pixels; null for anything else (calc(), keywords). */
function length(v: string | undefined, size: number): number | null {
  const m = /^(-?[\d.]+)(px|%)?$/.exec(v ?? "");
  if (!m) return null;
  return m[2] === "%" ? (Number(m[1]) / 100) * size : Number(m[1]);
}

/** The part of `r` a computed `clip-path` leaves (its bounding box), or null when it can't be told (then it counts as not clipped). */
export function clipPathBox(value: string, r: Box): Box | null {
  const m = /^(inset|circle|ellipse|polygon)\((.*)\)/.exec(value.trim());
  if (!m) return null;
  const w = r.right - r.left;
  const h = r.bottom - r.top;
  const args = m[2] ?? "";
  if (m[1] === "inset") {
    const v = args
      .replace(/\bround\b.*$/, "")
      .trim()
      .split(/\s+/);
    const top = length(v[0], h);
    const right = length(v[1] ?? v[0], w);
    const bottom = length(v[2] ?? v[0], h);
    const left = length(v[3] ?? v[1] ?? v[0], w);
    if (top === null || right === null || bottom === null || left === null) return null;
    return { left: r.left + left, top: r.top + top, right: r.right - right, bottom: r.bottom - bottom };
  }
  if (m[1] === "polygon") {
    const xs: number[] = [];
    const ys: number[] = [];
    for (const point of args.replace(/^\s*(nonzero|evenodd)\s*,/, "").split(",")) {
      const [px, py] = point.trim().split(/\s+/);
      const x = length(px, w);
      const y = length(py, h);
      if (x === null || y === null) return null;
      xs.push(r.left + x);
      ys.push(r.top + y);
    }
    return { left: Math.min(...xs), top: Math.min(...ys), right: Math.max(...xs), bottom: Math.max(...ys) };
  }
  // circle(r at x y), ellipse(rx ry at x y); the centre by default.
  const [radii = "", at] = args.split(/\bat\b/);
  const size = radii.trim().split(/\s+/);
  const rx = length(size[0], m[1] === "circle" ? Math.hypot(w, h) / Math.SQRT2 : w);
  const ry = m[1] === "circle" ? rx : length(size[1], h);
  const centre = at?.trim().split(/\s+/) ?? ["50%", "50%"];
  const cx = length(centre[0], w);
  const cy = length(centre[1], h);
  if (rx === null || ry === null || cx === null || cy === null) return null;
  return { left: r.left + cx - rx, top: r.top + cy - ry, right: r.left + cx + rx, bottom: r.top + cy + ry };
}

/** The part of `r` the old `clip: rect(top, right, bottom, left)` leaves (it works on absolutely placed elements only), or null. */
function clipBox(s: CSSStyleDeclaration, r: Box): Box | null {
  if (s.position !== "absolute" && s.position !== "fixed") return null;
  const m = /^rect\((.*)\)$/.exec((s.getPropertyValue("clip") || "").trim());
  const v = m?.[1]?.trim().split(/[\s,]+/);
  if (v?.length !== 4) return null;
  const at = (i: number, edge: number) => length(v[i], 0) ?? edge;
  return { left: r.left + at(3, 0), top: r.top + at(0, 0), right: r.left + at(1, r.right - r.left), bottom: r.top + at(2, r.bottom - r.top) };
}

/** Boxes that `position: fixed` children are placed (and clipped) by, like `position: absolute` ones. */
const holdsFixed = (s: CSSStyleDeclaration) =>
  ["transform", "translate", "scale", "rotate", "perspective", "filter", "backdrop-filter"].some((p) => {
    const v = s.getPropertyValue(p);
    return !!v && v !== "none";
  }) ||
  /paint|layout|strict|content/.test(s.getPropertyValue("contain")) ||
  /transform|perspective|filter/.test(s.getPropertyValue("will-change"));

/** Where an element sits in the flat tree: its slot, its parent, or its shadow root's host. */
function flatParent(el: Element): Element | null {
  const up = el.assignedSlot ?? el.parentNode;
  if (up instanceof Element) return up;
  return (up as Partial<ShadowRoot> | null)?.host ?? null;
}

const overflowOf = (s: CSSStyleDeclaration, axis: "x" | "y") => s.getPropertyValue(`overflow-${axis}`) || s.getPropertyValue("overflow") || "visible";
const cuts = (overflow: string) => overflow === "hidden" || overflow === "clip";
const scrolls = (overflow: string) => overflow === "auto" || overflow === "scroll" || overflow === "overlay";

/** How far right the document reaches: what it can scroll to, or the viewport when the page turned scrolling sideways off. */
function rightEdge(): number {
  const html = document.documentElement;
  const root = overflowOf(getComputedStyle(html), "x");
  // `overflow` on <body> goes to the viewport while <html> has none.
  const viewport = root === "visible" && document.body ? overflowOf(getComputedStyle(document.body), "x") : root;
  const width = html.clientWidth || innerWidth;
  return cuts(viewport) ? width : Math.max(width, html.scrollWidth);
}

/** Whether `el` lies where the user can't see it (see the file comment). */
export function outOfSight(el: Element): boolean {
  let box: Box = el.getBoundingClientRect();
  if (box.left + scrollX >= rightEdge()) return true;
  let s = getComputedStyle(el);
  /** How the box followed so far is placed: an absolute or fixed one isn't cut by every ancestor's overflow. */
  let position = s.position;
  for (let at: Element | null = el; at; ) {
    const r = at.getBoundingClientRect();
    const clipped = clipPathBox(s.getPropertyValue("clip-path"), r) ?? clipBox(s, r);
    if (clipped) box = cut(box, clipped);
    if (gone(box)) return true;
    at = flatParent(at);
    // The overflow of <html> and <body> is the viewport's.
    if (!at || at === document.documentElement || at === document.body) return false;
    s = getComputedStyle(at);
    // No box of its own, or one overflow doesn't work on.
    if (s.display === "contents" || s.display === "inline") continue;
    if (position === "fixed" && !holdsFixed(s)) continue;
    if (position === "absolute" && (s.position || "static") === "static" && !holdsFixed(s)) continue;
    position = s.position;
    const p = at.getBoundingClientRect();
    // A scroller can bring the field into view: from there on its own box is what has to be seen.
    const x = overflowOf(s, "x");
    if (cuts(x)) box = cut(box, { ...box, left: p.left, right: p.right });
    else if (scrolls(x)) box = { ...box, left: p.left, right: p.right };
    const y = overflowOf(s, "y");
    if (cuts(y)) box = cut(box, { ...box, top: p.top, bottom: p.bottom });
    else if (scrolls(y)) box = { ...box, top: p.top, bottom: p.bottom };
    if (gone(box)) return true;
  }
  return false;
}
