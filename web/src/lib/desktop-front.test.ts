import { describe, expect, it } from "vitest";
import { windowInFront } from "./desktop-front";

const shell = (focused: boolean, visible = true, minimized = false) => ({
  isFocused: async () => focused,
  isVisible: async () => visible,
  isMinimized: async () => minimized,
});

describe("windowInFront", () => {
  it("counts the page's focus where the shell reports only the frame's (Windows)", async () => {
    expect(await windowInFront(shell(false), () => true)).toBe(true);
  });
  it("is true while the shell says so, whatever the page says", async () => {
    expect(await windowInFront(shell(true), () => false)).toBe(true);
  });
  it("is false for a window behind others", async () => {
    expect(await windowInFront(shell(false), () => false)).toBe(false);
  });
  it("is false for a hidden or minimised window, also when the page still thinks it has the focus", async () => {
    expect(await windowInFront(shell(false, false), () => true)).toBe(false);
    expect(await windowInFront(shell(true, true, true), () => true)).toBe(false);
  });
  it("is false when the shell doesn't answer", async () => {
    const no = () => Promise.reject(new Error("no"));
    expect(await windowInFront({ isFocused: no, isVisible: no, isMinimized: no }, () => true)).toBe(false);
  });
});
