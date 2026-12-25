/** What the pages say when something fails: unlocking, opening a Send, and what an export leaves out. */
import { describe, expect, it, vi } from "vitest";

vi.hoisted(() => {
  const none = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  Object.assign(globalThis, { location: new URL("https://vault.example.com/"), localStorage: none, sessionStorage: none });
});

import { ApiError, BusyError, SERVER_UPDATE_NEEDED, UnreachableError } from "../lib/api";
import { UNEXPECTED_RESPONSE, emptyItem, kindOf, type ItemKind } from "../lib/types";
import { WRONG_CREDENTIALS, WRONG_UNLOCK } from "../lib/vault";
import { exportedItems, leftOutText, unopenedText } from "./Export";
import { wrongEntry } from "./Login";
import { shownTabs } from "./Settings";
import { openProblem, problem } from "./SendView";
import { unlockProblem } from "./Unlock";

const html502 = () => new ApiError(502, "bad_response", "The server sent an unexpected response (502).");

describe("a failed unlock", () => {
  it("asks for the Secret Key only when the password or the saved key was wrong", () => {
    expect(unlockProblem(new Error(WRONG_UNLOCK), true)).toEqual({ askKey: true, text: expect.stringContaining("Emergency Kit") });
    for (const e of [new UnreachableError(), new Error(SERVER_UPDATE_NEEDED), new ApiError(429, "rate_limited", "slow down"), html502()]) {
      const p = unlockProblem(e, true);
      expect(p.askKey).toBe(false);
      expect(p.text).not.toMatch(/Secret Key|password/);
    }
    expect(unlockProblem(new UnreachableError(), true).text).toMatch(/Can't reach your PassAuth server/);
    expect(unlockProblem(new Error(WRONG_UNLOCK), false)).toEqual({ askKey: false, text: "That master password is wrong. Check it and try again." });
    // The Secret Key field was on screen: either can be the wrong one.
    expect(unlockProblem(new Error(WRONG_UNLOCK), false, true).text).toContain("master password or Secret Key doesn't match");
    expect(unlockProblem(new UnreachableError(), false, true).text).not.toContain("Secret Key");
  });
});

describe("a refused sign-in", () => {
  it("names every entry that can be wrong, not only the master password", () => {
    for (const e of [new Error(WRONG_CREDENTIALS), new ApiError(401, "invalid_credentials", "x")]) {
      expect(wrongEntry(e, false, false)).toEqual({ askKey: false, text: "The email or master password doesn't match. Check both, then try again." });
      expect(wrongEntry(e, true, false)).toEqual({ askKey: false, text: expect.stringContaining("or Secret Key doesn't match. Compare") });
      expect(wrongEntry(e, false, true)).toEqual({ askKey: true, text: expect.stringContaining("changed on another device") });
    }
    for (const e of [new UnreachableError(), new ApiError(403, "email_not_verified", "x"), new Error("secret_key_required")]) expect(wrongEntry(e, true, true)).toBeNull();
  });
});

describe("a Send that can't be opened", () => {
  it("can be tried again when the server didn't answer, and never says to reload (that loses the key)", () => {
    for (const e of [new UnreachableError(), new UnreachableError(503), html502(), new ApiError(429, "rate_limited", "x"), new ApiError(500, "internal", "x"), new Error(UNEXPECTED_RESPONSE)]) {
      expect(problem(e).retry).toBe(true);
      expect(problem(e).text).not.toMatch(/reload/i);
    }
    for (const e of [new ApiError(404, "not_found", "x"), new Error("decrypt_failed")]) expect(problem(e).retry).toBeUndefined();
  });

  it("stays on the form after a network failure while opening, and says that the try may have counted", () => {
    for (const e of [new UnreachableError(), html502(), new Error(UNEXPECTED_RESPONSE)]) expect(openProblem(e)).toMatch(/may have counted/);
    // A busy server wrote nothing, so nothing counted.
    expect(openProblem(new BusyError())).toMatch(/is busy saving a large change\. Try again in a moment\.$/);
    expect(problem(new BusyError())).toMatchObject({ title: "The server is busy", retry: true });
    expect(openProblem(new ApiError(401, "wrong_password", "x"))).toMatch(/password isn't right/);
    expect(openProblem(new ApiError(429, "rate_limited", "x"))).toMatch(/Too many attempts/);
    // Used up, or the wrong key: the whole page says so.
    expect(openProblem(new ApiError(404, "not_found", "x"))).toBeNull();
    expect(openProblem(new Error("decrypt_failed"))).toBeNull();
  });
});

describe("what an export leaves out", () => {
  it("names the items that can't be opened, without the trash", () => {
    const gone = { deletedAt: 5, kind: "unopenable" as const };
    expect(unopenedText([])).toBeNull();
    expect(unopenedText([gone])).toBeNull();
    expect(unopenedText([{ deletedAt: null, kind: "unopenable" }, gone])).toBe("Not in this export: 1 item that can't be opened.");
    expect(unopenedText([{ deletedAt: null, kind: "newer" }, { deletedAt: null, kind: "newer" }, { deletedAt: null, kind: "unopenable" }])).toBe(
      "Not in this export: 2 items from a newer version of PassAuth, 1 item that can't be opened. Update PassAuth to export the newer items.",
    );
  });

  it("counts the vaults that couldn't be opened or verified", () => {
    const blocked = { id: "v", role: "read" as const, reason: "x" };
    expect(leftOutText([], [])).toBeNull();
    expect(leftOutText([], [blocked])).toContain("1 vault PassAuth couldn't open or verify");
  });

  it("counts only logins and secure notes for a CSV", () => {
    const all = (["login", "note", "card", "identity", "ssh_key"] as ItemKind[]).map(emptyItem);
    expect(exportedItems(all, "csv").map(kindOf)).toEqual(["login", "note"]);
    expect(exportedItems(all, "json")).toHaveLength(5);
    expect(exportedItems(all, "encrypted")).toHaveLength(5);
  });
});

describe("the sections of Settings", () => {
  it("list Emergency access whatever the server offers: with it off, contacts are still removed there", () => {
    expect(shownTabs(false, null).map((t) => t.key)).toContain("emergency");
    expect(shownTabs(false, null).map((t) => t.key)).not.toContain("activity");
    expect(shownTabs(true, null).map((t) => t.key)).toContain("activity");
  });
});
