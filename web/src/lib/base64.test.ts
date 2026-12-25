import { describe, expect, it } from "vitest";
import { fromBase64, fromBase64Url, toBase64, toBase64Url } from "./base64";

const all = Uint8Array.from({ length: 256 }, (_, i) => i);

describe("base64", () => {
  it("goes both ways, also for a picture of 256 KiB", () => {
    expect(toBase64(new Uint8Array([0xfb, 0xff]))).toBe("+/8=");
    expect(fromBase64("+/8=")).toEqual(new Uint8Array([0xfb, 0xff]));
    const big = Uint8Array.from({ length: 256 * 1024 }, (_, i) => i * 7);
    expect(toBase64(big)).toBe(Buffer.from(big).toString("base64"));
    expect(fromBase64(toBase64(big))).toEqual(big);
    expect(toBase64(new Uint8Array())).toBe("");
    expect(() => fromBase64("not base64!")).toThrow();
  });

  it("base64url has no padding and no other characters", () => {
    expect(toBase64Url(new Uint8Array([0xfb, 0xff]))).toBe("-_8");
    expect(toBase64Url(all)).toBe(Buffer.from(all).toString("base64url"));
    expect(fromBase64Url(toBase64Url(all))).toEqual(all);
  });

  it("reads base64url strictly", () => {
    for (const bad of ["AA==", "A+/B", "AAAAA", "AA AA"]) expect(fromBase64Url(bad)).toBeNull();
  });
});
