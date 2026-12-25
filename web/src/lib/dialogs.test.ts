import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { dialogOpen, whenNoDialog } from "./dialogs";

let open = 0;
let changed: () => void = () => {};
const disconnect = vi.fn();

beforeEach(() => {
  open = 0;
  vi.useFakeTimers();
  vi.stubGlobal("document", { documentElement: {}, querySelector: (s: string) => (s === "dialog[open]" && open > 0 ? {} : null) });
  vi.stubGlobal(
    "MutationObserver",
    class {
      constructor(fn: () => void) {
        changed = fn;
      }
      observe() {}
      disconnect = disconnect;
    },
  );
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
const dialogs = (n: number) => {
  open = n;
  changed();
};

describe("waiting for an open dialog", () => {
  it("runs once after the last one closed, not between two that follow each other", () => {
    const fn = vi.fn();
    dialogs(1);
    whenNoDialog(fn);
    vi.advanceTimersByTime(60_000);
    expect([dialogOpen(), fn.mock.calls.length]).toEqual([true, 0]);
    dialogs(0);
    vi.advanceTimersByTime(100);
    dialogs(1);
    vi.advanceTimersByTime(60_000);
    expect(fn).not.toHaveBeenCalled();
    dialogs(0);
    // Other changes of the page meanwhile don't start the wait again.
    vi.advanceTimersByTime(300);
    dialogs(0);
    vi.advanceTimersByTime(150);
    expect(fn).toHaveBeenCalledTimes(1);
    expect(disconnect).toHaveBeenCalled();
  });

  it("doesn't run after it was cancelled", () => {
    const fn = vi.fn();
    const stop = whenNoDialog(fn);
    stop();
    vi.advanceTimersByTime(60_000);
    expect(fn).not.toHaveBeenCalled();
  });
});
