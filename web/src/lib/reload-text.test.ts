import { afterEach, expect, it, vi } from "vitest";

vi.hoisted(() => {
  const none = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  Object.assign(globalThis, { location: new URL("https://vault.example.com/"), localStorage: none, sessionStorage: none });
});

import { ApiError, errorMessage, friendlyError } from "./api";
import { registerDesktop, type DesktopHooks } from "./platform";

afterEach(() => registerDesktop(null as unknown as DesktopHooks));

const refused = new ApiError(409, "identity_exists", "x");
const thrown = new Error("This vault is no longer waiting for you. Reload the page.");

it("the browser is told to reload the page", () => {
  for (const e of [refused, thrown]) for (const text of [errorMessage(e), friendlyError(e)]) expect(text).toContain("Reload the page");
});

it("the desktop app, which can't reload, is told to start again", () => {
  registerDesktop({} as DesktopHooks);
  for (const e of [refused, thrown])
    for (const text of [errorMessage(e), friendlyError(e)]) {
      expect(text).toContain("Quit PassAuth and open it again");
      expect(text).not.toMatch(/reload/i);
    }
});
