// @vitest-environment happy-dom
// The click gate in PassAuth's framed pages (content/guard.ts clickGate): one click counts at once while the frame
// is visible and the pointer came in by moving; a frame moved under a resting pointer (found in a real browser: a
// page that moved the open inline menu with a translate on <body>) counts only after the pointer moves.

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { againHint, clickGate, covered, HOST_CSS, placeHost, tampered } from "../src/content/guard";

/** IntersectionObserver v2 that reports the target fully visible at once; `seen(false)` hides it (covered by the page). */
let seen: (visible: boolean) => void = () => {};
class VisibleObserver {
  constructor(private callback: (entries: unknown[]) => void) {}
  observe(target: Element) {
    seen = (isVisible) => this.callback([{ target, isVisible }]);
    seen(true);
  }
  disconnect() {}
}

let gate: ReturnType<typeof clickGate>;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["performance", "Date", "setTimeout"] });
  vi.stubGlobal("IntersectionObserver", VisibleObserver);
  // Fake time starts at 0, which the gate reads as "not yet".
  vi.advanceTimersByTime(1000);
  gate = clickGate(document.documentElement);
});
afterEach(() => {
  gate.stop();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** A trusted pointer event at a screen point and a point in this frame. */
function pointer(type: string, screen: [number, number], client: [number, number]) {
  const e = new PointerEvent(type, { bubbles: true, pointerType: "mouse", screenX: screen[0], screenY: screen[1], clientX: client[0], clientY: client[1] });
  Object.defineProperty(e, "isTrusted", { value: true });
  window.dispatchEvent(e);
}
const click = () => {
  const e = new MouseEvent("click", { detail: 1 });
  Object.defineProperty(e, "isTrusted", { value: true });
  return e;
};

test("one click counts at once when the frame is visible and the pointer came in by moving", () => {
  pointer("pointerover", [400, 300], [120, 80]);
  pointer("pointerdown", [400, 300], [120, 80]);
  expect(gate.ok(click())).toBe(true);
});

test("a click doesn't count while the frame isn't visible (covered or transparent)", () => {
  pointer("pointermove", [400, 300], [120, 80]);
  seen(false);
  expect(gate.ok(click())).toBe(false);
  seen(true);
  expect(gate.ok(click())).toBe(true);
});

test("the frame moved under a resting pointer: no click counts until the pointer moves", () => {
  pointer("pointermove", [400, 300], [120, 80]);
  expect(gate.ok(click())).toBe(true);
  // The page moved the frame 40 px right and 20 px up: the same screen point is elsewhere in the frame.
  pointer("pointerdown", [400, 300], [80, 100]);
  pointer("pointerup", [400, 300], [80, 100]);
  expect(gate.ok(click())).toBe(false);
  // A pointermove at that same screen point is still the frame moving, not the user.
  pointer("pointermove", [400, 300], [70, 100]);
  expect(gate.ok(click())).toBe(false);
  pointer("pointermove", [410, 305], [80, 105]);
  expect(gate.ok(click())).toBe(true);
});

test("a pointer that left, and untrusted pointer events, don't count", () => {
  pointer("pointermove", [400, 300], [120, 80]);
  document.documentElement.dispatchEvent(new PointerEvent("pointerleave"));
  expect(gate.ok(click())).toBe(false);
  window.dispatchEvent(new PointerEvent("pointermove", { screenX: 1, screenY: 1, clientX: 1, clientY: 1 }));
  expect(gate.ok(click())).toBe(false);
});

/**
 * A trusted tap as Chrome sends it on a touch screen: pointerover, pointerdown, pointerup, pointerout and
 * pointerleave, then the click (a PointerEvent with pointerType "touch").
 */
function tap(screen: [number, number], client: [number, number], pointerType = "touch") {
  for (const type of ["pointerover", "pointerdown", "pointerup", "pointerout"]) {
    const e = new PointerEvent(type, { bubbles: true, pointerType, screenX: screen[0], screenY: screen[1], clientX: client[0], clientY: client[1] });
    Object.defineProperty(e, "isTrusted", { value: true });
    window.dispatchEvent(e);
  }
  document.documentElement.dispatchEvent(new PointerEvent("pointerleave", { pointerType }));
  const click = new PointerEvent("click", { pointerType, detail: 1, screenX: screen[0], screenY: screen[1], clientX: client[0], clientY: client[1] });
  Object.defineProperty(click, "isTrusted", { value: true });
  return gate.ok(click);
}

test("a touch or pen tap counts at once on a visible frame; a mouse needs the pointer inside", () => {
  expect(tap([400, 300], [120, 80])).toBe(true);
  expect(tap([400, 300], [120, 80], "pen")).toBe(true);
  // A mouse "tap" sequence (in, out, click): the pointer left before the click.
  expect(tap([400, 300], [120, 80], "mouse")).toBe(false);
  seen(false);
  expect(tap([400, 300], [120, 80])).toBe(false);
});

test("the hint names the input: Tap again, Click again, Press Enter again", () => {
  expect(againHint(new PointerEvent("click", { pointerType: "touch", detail: 1 }))).toBe("Tap again");
  expect(againHint(new PointerEvent("click", { pointerType: "pen", detail: 1 }))).toBe("Tap again");
  expect(againHint(new MouseEvent("click", { detail: 1 }))).toBe("Click again");
  expect(againHint(new KeyboardEvent("keydown", { key: "Enter" }))).toBe("Press Enter again");
  // Enter or Space on a focused button: a click without a pointer.
  expect(againHint(new MouseEvent("click", { detail: 0 }))).toBe("Press Enter again");
});

// ------------------------------------------------------------------ M-1: keys count only once armed

const key = () => {
  const e = new KeyboardEvent("keydown", { key: "Enter" });
  Object.defineProperty(e, "isTrusted", { value: true });
  return e;
};

test("M-1: a key press counts only after PassAuth gave the frame the focus (or a click passed), until the frame loses it", () => {
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  // Visible, but the focus came some other way (a page with a handle on this window): nothing.
  expect(gate.keysArmed()).toBe(false);
  expect(gate.ok(key())).toBe(false);
  // The content script's focus request (with the nonce): keys count.
  gate.armKeys();
  expect(gate.ok(key())).toBe(true);
  // The frame lost the focus: disarmed.
  window.dispatchEvent(new Event("blur"));
  expect(gate.ok(key())).toBe(false);
  // A mouse click that passed the checks arms it again.
  pointer("pointermove", [400, 300], [120, 80]);
  expect(gate.ok(click())).toBe(true);
  expect(gate.ok(key())).toBe(true);
  window.dispatchEvent(new Event("blur"));
  // A focus request while the frame doesn't have the focus arms nothing by itself…
  vi.spyOn(document, "hasFocus").mockReturnValue(false);
  gate.armKeys();
  expect(gate.ok(key())).toBe(false);
  // …but the focus it asked for, arriving just after it, does (the two travel separately).
  window.dispatchEvent(new Event("focus"));
  expect(gate.ok(key())).toBe(true);
  window.dispatchEvent(new Event("blur"));
  // A focus long after the request (not the one PassAuth asked for) arms nothing.
  gate.armKeys();
  vi.advanceTimersByTime(1500);
  window.dispatchEvent(new Event("focus"));
  expect(gate.ok(key())).toBe(false);
  // Nor does a focus that comes with no request at all.
  window.dispatchEvent(new Event("blur"));
  window.dispatchEvent(new Event("focus"));
  expect(gate.ok(key())).toBe(false);
});

// ------------------------------------------------------------------ H-1: outlines and masks

/** Computed styles as Chrome reports them for an untouched PassAuth host (and plain html/body), with `over` on top. */
function styles(over: Record<string, string> = {}) {
  const base: Record<string, string> = {
    opacity: "1",
    filter: "none",
    clipPath: "none",
    visibility: "visible",
    mixBlendMode: "normal",
    position: "fixed",
    pointerEvents: "auto",
    display: "block",
    contentVisibility: "visible",
    transform: "none",
    translate: "none",
    scale: "none",
    rotate: "none",
    zoom: "1",
    marginTop: "0px",
    marginRight: "0px",
    marginBottom: "0px",
    marginLeft: "0px",
    outlineStyle: "none",
    outlineWidth: "3px",
    "mask-image": "none",
    "-webkit-mask-image": "none",
    "-webkit-mask-box-image-source": "none",
    ...over,
  };
  return { ...base, getPropertyValue: (p: string) => base[p] ?? "" };
}

describe("H-1: tampered() sees outlines and masks a page puts on the host, <html> or <body>", () => {
  let host: HTMLElement;
  let byElement: Map<Element, ReturnType<typeof styles>>;
  beforeEach(() => {
    host = document.createElement("div");
    document.body.append(host);
    byElement = new Map();
    vi.stubGlobal("getComputedStyle", (el: Element) => byElement.get(el) ?? styles());
  });
  afterEach(() => host.remove());

  test("an untouched host is fine", () => {
    expect(tampered(host)).toBe(false);
  });
  test("an outline on the host (the page drew a wide one over the frame)", () => {
    byElement.set(host, styles({ outlineStyle: "solid", outlineWidth: "1000px" }));
    expect(tampered(host)).toBe(true);
  });
  test("a mask on the host, prefixed or not, or a mask border", () => {
    for (const p of ["mask-image", "-webkit-mask-image", "-webkit-mask-box-image-source"]) {
      byElement.set(host, styles({ [p]: "linear-gradient(transparent, transparent)" }));
      expect(tampered(host), p).toBe(true);
    }
  });
  test("a wide outline or a mask on <body> or <html>; a focus ring there is fine", () => {
    for (const el of [document.body, document.documentElement]) {
      byElement.clear();
      byElement.set(el, styles({ outlineStyle: "solid", outlineWidth: "1000px" }));
      expect(tampered(host)).toBe(true);
      byElement.set(el, styles({ "-webkit-mask-image": "url(x.png)" }));
      expect(tampered(host)).toBe(true);
      byElement.set(el, styles({ outlineStyle: "auto", outlineWidth: "1px" }));
      expect(tampered(host)).toBe(false);
    }
  });
  test("content-visibility on the host hides what is inside it", () => {
    byElement.set(host, styles({ contentVisibility: "hidden" }));
    expect(tampered(host)).toBe(true);
  });
});

test("H-1: the host's styles are all pinned (all: initial !important), outline and masks too; placement comes through custom properties", () => {
  expect(HOST_CSS).toMatch(/:host \{ all: initial !important;/);
  for (const d of ["outline: none !important", "mask: none !important", "-webkit-mask: none !important", "-webkit-mask-box-image: none !important", "left: var(--pa-left, auto) !important"]) {
    expect(HOST_CSS).toContain(d);
  }
  const el = document.createElement("div");
  placeHost(el, { left: 10, top: 20, width: 300, height: 220 });
  expect(["--pa-left", "--pa-top", "--pa-width", "--pa-height"].map((p) => [el.style.getPropertyValue(p), el.style.getPropertyPriority(p)])).toStrictEqual([
    ["10px", "important"],
    ["20px", "important"],
    ["300px", "important"],
    ["220px", "important"],
  ]);
});

// Safari and Firefox have no IntersectionObserver v2 (no `isVisible`): the frame counts as visible from when it was
// shown, and the content script checks every animation frame that nothing of the page lies over it (`covered`).
describe("browsers without the visibility check (Safari, Firefox)", () => {
  class PlainObserver {
    constructor(private callback: (entries: unknown[]) => void) {}
    observe(target: Element) {
      this.callback([{ target, isIntersecting: true, intersectionRatio: 1 }]);
    }
    disconnect() {}
  }
  let plain: ReturnType<typeof clickGate>;
  beforeEach(() => {
    vi.stubGlobal("IntersectionObserver", PlainObserver);
    plain = clickGate(document.documentElement);
  });
  afterEach(() => plain.stop());

  test("a click counts at once once the frame is shown and the pointer is inside", () => {
    expect(plain.ok(click())).toBe(false);
    pointer("pointerover", [500, 300], [20, 10]);
    expect(plain.ok(click())).toBe(true);
  });

  test("the keyboard counts after PassAuth gave the frame the focus", () => {
    vi.spyOn(document, "hasFocus").mockReturnValue(true);
    const enter = new KeyboardEvent("keydown", { key: "Enter" });
    expect(plain.ok(enter)).toBe(false);
    plain.armKeys();
    expect(plain.ok(enter)).toBe(true);
  });

  test("a frame only partly on the screen doesn't count as shown", () => {
    class PartObserver {
      constructor(private callback: (entries: unknown[]) => void) {}
      observe(target: Element) {
        this.callback([{ target, isIntersecting: true, intersectionRatio: 0.6 }]);
      }
      disconnect() {}
    }
    vi.stubGlobal("IntersectionObserver", PartObserver);
    const part = clickGate(document.documentElement);
    pointer("pointerover", [500, 300], [20, 10]);
    vi.advanceTimersByTime(1000);
    expect(part.ok(click())).toBe(false);
    part.stop();
  });

  test("tampered: the page laying something over the menu closes it; the in-field icon isn't checked this way", () => {
    vi.stubGlobal("getComputedStyle", () => styles());
    const host = document.createElement("div");
    document.body.append(host);
    vi.spyOn(host, "getBoundingClientRect").mockReturnValue({ left: 10, top: 10, width: 200, height: 100, right: 210, bottom: 110 } as DOMRect);
    const other = document.createElement("div");
    Object.defineProperty(document, "elementFromPoint", { value: () => other, configurable: true });
    expect(tampered(host)).toBe(true);
    expect(tampered(host, null, null, { cover: false })).toBe(false);
    Object.defineProperty(document, "elementFromPoint", { value: () => host, configurable: true });
    expect(tampered(host)).toBe(false);
    host.remove();
  });

  test("covered: the frame must be the top element at its centre and near its corners", () => {
    const host = document.createElement("div");
    const other = document.createElement("div");
    const rect = { left: 100, top: 50, width: 300, height: 200, right: 400, bottom: 250 } as DOMRect;
    expect(covered(host, rect, () => host)).toBe(false);
    expect(covered(host, rect, (x, y) => (x > 350 && y > 200 ? other : host))).toBe(true);
    expect(covered(host, rect, () => null)).toBe(true);
  });
});

test("Chrome (visibility check present): if its observer can't start, a click never counts (as before)", () => {
  class Broken {
    constructor() {
      throw new Error("no");
    }
  }
  vi.stubGlobal("IntersectionObserver", Broken);
  vi.stubGlobal(
    "IntersectionObserverEntry",
    class {
      isVisible = false;
    },
  );
  Object.defineProperty((globalThis as { IntersectionObserverEntry: { prototype: object } }).IntersectionObserverEntry.prototype, "isVisible", { value: false });
  const g = clickGate(document.documentElement);
  pointer("pointerover", [500, 300], [20, 10]);
  vi.advanceTimersByTime(1000);
  expect(g.ok(click())).toBe(false);
  g.stop();
});
