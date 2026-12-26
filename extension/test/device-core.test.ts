// Quick unlock's sealed copy through the real core the extension bundles (`sealForDevice`, `accountFromDevice`) and the
// `deviceUnlock` section of testdata/vectors.json, which was sealed without the core. The same for PIN unlock after a
// restart (`pinSetup`, `PinAttempt`) and the section `pinUnlock`.

import { expect, test } from "vitest";
import { isBytes } from "../src/background/storage";
import * as core from "../src/wasm/passauth_core";
import { expectThrow, fromB64u } from "./helpers";

const files = import.meta.glob("../../testdata/vectors.json", { eager: true, import: "default" });
interface Vectors {
  deviceUnlock: { accountId: string; sessionBytes: string; prf: string; sealed: string };
  pinUnlock: { accountId: string; sessionBytes: string; pin: string; salt: string; secret: string; share: string; auth: string; sealed: string };
}
const { deviceUnlock: V, pinUnlock: P } = Object.values(files)[0] as Vectors;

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

test("PIN unlock: the vector opens with the server's share only, and a new setup has the shape the record is checked for", () => {
  const account = core.accountFromSessionBytes(P.accountId, fromB64u(P.sessionBytes));
  const attempt = new core.PinAttempt(P.pin, P.salt, P.secret, P.accountId);
  expect(attempt.auth).toBe(P.auth);
  expect(attempt.open(P.share, P.sealed).toSessionBytes()).toStrictEqual(account.toSessionBytes());
  expectThrow(
    () => attempt.open(P.secret, P.sealed),
    (e) => e.message === "decrypt_failed",
  );
  const made = account.pinSetup(P.pin);
  for (const [value, n] of [
    [made.salt, 16],
    [made.secret, 32],
    [made.auth, 32],
    [made.share, 32],
  ] as const)
    expect(isBytes(value, n)).toBe(true);
  const again = new core.PinAttempt(P.pin, made.salt, made.secret, P.accountId);
  expect(again.auth).toBe(made.auth);
  expect(again.open(made.share, made.sealed).toSessionBytes()).toStrictEqual(account.toSessionBytes());
}, 60_000);
