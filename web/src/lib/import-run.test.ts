import { describe, expect, it, vi } from "vitest";

vi.hoisted(() => Object.assign(globalThis, { location: new URL("https://vault.example.test/") }));
vi.mock("./vault", () => ({ getState: () => ({ status: "unlocked" }), importItems: async () => {}, onVaultChange: () => () => {} }));

import { ApiError, UnreachableError } from "./api";
import { lockNote, nothingConfirmed } from "./import-run";

describe("an import that ended before any item was confirmed", () => {
  it("says so when only the answer may be missing, and to keep the vault", () => {
    for (const e of [new UnreachableError(), new UnreachableError(502), new ApiError(500, "internal", "Something went wrong."), new ApiError(200, "bad_response", "Odd answer.")]) {
      const text = nothingConfirmed(e);
      expect(text).toMatch(/^Your server didn't confirm the import\. .*Try again with the same vault: nothing is saved twice\.$/);
      expect(text).not.toContain("Nothing was imported");
    }
  });

  it("a clear refusal: nothing was imported; no retry when the storage is full", () => {
    expect(nothingConfirmed(new ApiError(403, "forbidden", "No access."))).toMatch(/^Nothing was imported\. .*No access\. Try again\.$/);
    for (const e of [new ApiError(403, "quota_exceeded", "x"), new ApiError(507, "insufficient_storage", "x")]) {
      expect(nothingConfirmed(e)).toMatch(/^Nothing was imported\. /);
      expect(nothingConfirmed(e)).not.toMatch(/try again/i);
    }
  });
});

describe("the lock during an import", () => {
  it("names the time, and nothing when only a restart locks", () => {
    expect(lockNote(1)).toContain("PassAuth locks after 1 minute without a click or key press, and that stops the import.");
    expect(lockNote(15)).toContain("15 minutes");
    expect(lockNote("system-lock")).toBe("If PassAuth locks, the import stops.");
    expect(lockNote("never")).toBeNull();
    expect(lockNote("restart")).toBeNull();
  });
});
