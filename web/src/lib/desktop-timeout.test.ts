import { expect, it } from "vitest";
import { closeNotice, keepableTimeout, sessionEnded } from "./desktop-timeout";

it("On system lock falls back to a time where nothing tells the app about the lock, never to staying open", () => {
  expect(keepableTimeout("system-lock", true)).toBe("system-lock");
  expect(keepableTimeout("system-lock", false)).toBe(15);
  for (const other of [1, 240, "immediately", "restart", "never"] as const) expect(keepableTimeout(other, false)).toBe(other);
});

it("the notice at the first close says what really happens to the vault", () => {
  expect(closeNotice("system tray", true, 15)).toContain("in the system tray, and your vault stays open until it locks.");
  expect(closeNotice("menu bar", true, "immediately")).toContain("in the menu bar, and your vault locks.");
  for (const timeout of [15, "immediately", "never"] as const) expect(closeNotice("menu bar", false, timeout)).not.toContain("vault");
});

it("what waited for an account's user goes with the session, not what arrives on the sign-in page", () => {
  for (const before of ["unlocked", "locked", "two-step"] as const) expect(sessionEnded(before, "logged-out")).toBe(true);
  for (const before of ["loading", "unreachable", "logged-out"] as const) expect(sessionEnded(before, "logged-out")).toBe(false);
  expect(sessionEnded("unlocked", "locked")).toBe(false);
});
