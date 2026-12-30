import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { activityStep, watchIdle } from "./idle";

const MINUTE = 60_000;
let win: EventTarget;
let doc: EventTarget;
let lock: ReturnType<typeof vi.fn<() => void>>;
let stop: () => void;

beforeEach(() => {
  vi.useFakeTimers();
  win = new EventTarget();
  doc = new EventTarget();
  lock = vi.fn<() => void>();
  stop = watchIdle(15 * MINUTE, lock, win, doc);
});
afterEach(() => {
  stop();
  vi.useRealTimers();
});
/** The computer sleeps: the clock goes on, the timers stand still. */
const sleep = (ms: number) => vi.setSystemTime(Date.now() + ms);

describe("the web vault's idle lock", () => {
  it("locks after the time without activity, counted from the last one", () => {
    vi.advanceTimersByTime(14 * MINUTE);
    win.dispatchEvent(new Event("keydown"));
    vi.advanceTimersByTime(14 * MINUTE);
    expect(lock).not.toHaveBeenCalled();
    vi.advanceTimersByTime(MINUTE);
    expect(lock).toHaveBeenCalledTimes(1);
  });

  it("the first click after a long sleep locks instead of starting over", () => {
    sleep(3 * 60 * MINUTE);
    win.dispatchEvent(new Event("pointerdown"));
    expect(lock).toHaveBeenCalledTimes(1);
  });

  it.each(["visibilitychange", "focus", "pageshow"])("%s after a long sleep locks; within the time it changes nothing", (name) => {
    const target = name === "visibilitychange" ? doc : win;
    sleep(14 * MINUTE);
    target.dispatchEvent(new Event(name));
    expect(lock).not.toHaveBeenCalled();
    // Coming back is no activity: the time goes on.
    sleep(MINUTE);
    target.dispatchEvent(new Event(name));
    expect(lock).toHaveBeenCalledTimes(1);
  });

  it("a clock set back doesn't add the difference to the time", () => {
    vi.setSystemTime(Date.now() - 2 * 60 * MINUTE);
    // Seen when the page comes back: the time goes on from the new clock.
    win.dispatchEvent(new Event("focus"));
    expect(lock).not.toHaveBeenCalled();
    sleep(20 * MINUTE);
    win.dispatchEvent(new Event("pointerdown"));
    expect(lock).toHaveBeenCalledTimes(1);
  });

  it("does nothing once stopped", () => {
    stop();
    sleep(60 * MINUTE);
    win.dispatchEvent(new Event("pointerdown"));
    doc.dispatchEvent(new Event("visibilitychange"));
    vi.advanceTimersByTime(60 * MINUTE);
    expect(lock).not.toHaveBeenCalled();
  });
});

describe("activity under the desktop app's timeout", () => {
  const armed = 1_000_000;
  const deadline = armed + 15 * MINUTE;
  it("starts the time over, at most once a second", () => {
    expect(activityStep(armed + 999, deadline, armed)).toBe("nothing");
    expect(activityStep(armed + 1000, deadline, armed)).toBe("restart");
    expect(activityStep(deadline - 1, deadline, armed)).toBe("restart");
  });
  it("after a long sleep the time is up: moving the mouse never starts it over", () => {
    expect(activityStep(deadline, deadline, armed)).toBe("expired");
    expect(activityStep(armed + 3 * 60 * MINUTE, deadline, armed)).toBe("expired");
  });
  it("does nothing while no time runs", () => {
    expect(activityStep(armed + 3 * 60 * MINUTE, 0, armed)).toBe("nothing");
  });
});
