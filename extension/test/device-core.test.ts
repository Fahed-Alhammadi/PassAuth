// Quick unlock's sealed copy through the real core the extension bundles (`sealForDevice`, `accountFromDevice`) and the
// `deviceUnlock` section of testdata/vectors.json, which was sealed without the core.

import { expect, test } from "vitest";
import * as core from "../src/wasm/passauth_core";
import { expectThrow, fromB64u } from "./helpers";

const files = import.meta.glob("../../testdata/vectors.json", { eager: true, import: "default" });
const V = (Object.values(files)[0] as { deviceUnlock: { accountId: string; sessionBytes: string; prf: string; sealed: string } }).deviceUnlock;

test("the vector opens, a new copy round-trips, and nothing else opens it", () => {
  const prf = fromB64u(V.prf);
  const same = core.accountFromSessionBytes(V.accountId, fromB64u(V.sessionBytes)).toSessionBytes();
  const opened = core.accountFromDevice(V.accountId, prf, V.sealed);
  expect(opened.toSessionBytes()).toStrictEqual(same);
  const again = opened.sealForDevice(prf);
  expect(again).not.toBe(V.sealed);
  expect(core.accountFromDevice(V.accountId, prf, again).toSessionBytes()).toStrictEqual(same);
  expectThrow(
    () => core.accountFromDevice(V.accountId, new Uint8Array(32).fill(9), V.sealed),
    (e) => e.message === "decrypt_failed",
  );
  expectThrow(
    () => core.accountFromDevice("another-account", prf, V.sealed),
    (e) => e.message === "decrypt_failed",
  );
  for (const bad of [new Uint8Array(0), prf.slice(1), new Uint8Array(33).fill(1), new Uint8Array(32)])
    expectThrow(
      () => opened.sealForDevice(bad),
      () => true,
    );
});
