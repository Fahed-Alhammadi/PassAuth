import { afterEach, describe, expect, it } from "vitest";
import { importProblem, isCrash, isKeePass } from "./import-problem";
import { registerDesktop, type DesktopHooks } from "./platform";

afterEach(() => registerDesktop(null as unknown as DesktopHooks));

const json = { keePass: false, keyFile: false };

describe("importProblem", () => {
  it("a wrong password is never called a broken file", () => {
    const wrong = new Error("decrypt_failed");
    expect(importProblem(wrong, json)).toContain("That password did not open the file.");
    expect(importProblem(wrong, { keePass: true, keyFile: false })).toContain("choose the key file if the database needs one");
    expect(importProblem(wrong, { keePass: true, keyFile: true })).toContain("That password and key file did not open the database.");
  });

  it("other errors keep the core's reason", () => {
    expect(importProblem(new Error("not a valid .1pux or .zip export"), json)).toContain("PassAuth could not read this file: Not a valid .1pux or .zip export. Check");
  });

  it("a crash in the core asks for a reload", () => {
    const trap = new WebAssembly.RuntimeError("unreachable");
    expect(isCrash(trap)).toBe(true);
    expect(isCrash(new Error("unreachable"))).toBe(false);
    expect(isCrash(new RangeError("Maximum call stack size exceeded"))).toBe(true);
    expect(isCrash(Object.assign(new Error("too much recursion"), { name: "InternalError" }))).toBe(true);
    expect(importProblem(trap, json)).toContain("Reload PassAuth");
    expect(importProblem(trap, json)).not.toContain("nreachable");
    // The desktop app can't reload its page, and closing its window doesn't end it.
    registerDesktop({} as DesktopHooks);
    expect(importProblem(trap, json)).toContain("Quit PassAuth and open it again before you go on");
    expect(importProblem(trap, json)).not.toContain("Reload");
  });
});

it("knows a KeePass database by its first bytes", () => {
  expect(isKeePass(new Uint8Array([0x03, 0xd9, 0xa2, 0x9a, 1]))).toBe(true);
  expect(isKeePass(new Uint8Array([0x03, 0xd9]))).toBe(false);
  expect(isKeePass(new TextEncoder().encode("{}"))).toBe(false);
});
