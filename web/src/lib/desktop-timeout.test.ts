import { expect, it } from "vitest";
import { keepableTimeout } from "./desktop-timeout";

it("On system lock falls back to a time where nothing tells the app about the lock, never to staying open", () => {
  expect(keepableTimeout("system-lock", true)).toBe("system-lock");
  expect(keepableTimeout("system-lock", false)).toBe(15);
  for (const other of [1, 240, "immediately", "restart", "never"] as const) expect(keepableTimeout(other, false)).toBe(other);
});
