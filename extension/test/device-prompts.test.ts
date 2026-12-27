// @vitest-environment happy-dom
// Quick unlock's page side (popup/device-unlock.ts) with a scripted navigator.credentials: a passkey is always tested
// before anything is stored, everything that isn't exactly right turns nothing on, and what the user is told.

import { beforeEach, expect, test, vi } from "vitest";
import { deviceUnlockOff, setUpDeviceUnlock, takeQuick, unlockByDevice } from "../src/popup/device-unlock";
import { type FakeChrome, installChrome } from "./chrome";
import { expectReject, toB64u } from "./helpers";

let fake: FakeChrome;
let sent: any[];
let asked: { create: any[]; get: any[] };
let reply: Record<string, () => unknown>;
let get: () => unknown;
let create: () => unknown;
const RAW = new Uint8Array([1, 2, 3, 4]);
const ID = toB64u(RAW);
const SECRET = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const PLACE = /can't unlock PassAuth, so nothing was turned on/;

const answer = (over: { id?: Uint8Array; flags?: number; prf?: unknown } = {}) => {
  const data = new Uint8Array(37);
  data[32] = over.flags ?? 0x05;
  return {
    rawId: (over.id ?? RAW).slice().buffer,
    response: { authenticatorData: data.buffer },
    getClientExtensionResults: () => ({ prf: "prf" in over ? over.prf : { results: { first: new Uint8Array(32).fill(7).buffer } } }),
  };
};
const refused = () => {
  throw new DOMException("no", "NotAllowedError");
};

beforeEach(() => {
  vi.unstubAllGlobals();
  fake = installChrome();
  sent = [];
  asked = { create: [], get: [] };
  reply = { "device:check": () => ({ userHandle: btoa("h".repeat(32)) }), "device:set": () => undefined, "device:unlock": () => ({ unlocked: true }) };
  fake.chrome.runtime.sendMessage = (async (m: any) => {
    sent.push(m);
    try {
      return { ok: true, data: reply[m.type]!() };
    } catch (e) {
      return { ok: false, code: (e as { code?: string }).code ?? "error", message: (e as Error).message };
    }
  }) as never;
  create = () => ({ rawId: RAW.slice().buffer, getClientExtensionResults: () => ({ prf: { enabled: true } }) });
  get = () => answer();
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  vi.stubGlobal("PublicKeyCredential", { isUserVerifyingPlatformAuthenticatorAvailable: async () => true });
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      create: async (o: any) => {
        asked.create.push(o.publicKey);
        return create();
      },
      get: async (o: any) => {
        asked.get.push(o.publicKey);
        return get();
      },
    },
  });
});

const types = () => sent.map((m) => m.type);
const setup = () => setUpDeviceUnlock("pw");

test("setup: password first, then create, then the test, then the copy; always the extension's own id and user verification", async () => {
  await setup();
  expect(types()).toStrictEqual(["device:check", "device:set"]);
  expect(sent[1]).toStrictEqual({ type: "device:set", password: "pw", credentialId: ID, prf: SECRET });
  const id = fake.chrome.runtime.id;
  expect(asked.create[0]).toMatchObject({
    rp: { id, name: "PassAuth" },
    user: { name: "PassAuth quick unlock", displayName: "PassAuth quick unlock" },
    attestation: "none",
    authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required", userVerification: "required" },
    extensions: { prf: {} },
  });
  expect(asked.get[0]).toMatchObject({ rpId: id, userVerification: "required", allowCredentials: [{ type: "public-key", transports: ["internal"] }] });
  expect(new TextDecoder().decode(asked.get[0].extensions.prf.eval.first)).toBe("passauth/device-unlock/v1");
  expect(asked.create[0].challenge).toHaveLength(32);
});

test("a wrong master password: no prompt at all", async () => {
  reply["device:check"] = () => {
    throw new Error("Wrong master password or Secret Key.");
  };
  await expectReject(setup(), (e) => /Wrong master password/.test(e.message));
  expect(asked.create).toHaveLength(0);
});

test("what the browser says about the PRF at creation decides nothing: only the test does", async () => {
  create = () => ({ rawId: RAW.slice().buffer, getClientExtensionResults: () => ({ prf: { enabled: false } }) });
  await setup();
  expect(types()).toContain("device:set");
});

test.each<[string, () => unknown]>([
  ["no PRF (saved in PassAuth's own AutoFill, for example)", () => answer({ prf: undefined })],
  ["PRF without a result", () => answer({ prf: { enabled: false } })],
  ["a short secret", () => answer({ prf: { results: { first: new Uint8Array(16).buffer } } })],
  ["another passkey", () => answer({ id: new Uint8Array([9]) })],
  ["the user wasn't verified", () => answer({ flags: 0x01 })],
])("%s: fails closed, nothing is stored, and says where to save it", async (_what, result) => {
  get = result;
  await expectReject(setup(), (e) => PLACE.test(e.message) && e.message.includes('delete the passkey "PassAuth quick unlock"'));
  expect(types()).toStrictEqual(["device:check"]);
  // The same answers at an unlock never reach the worker.
  sent.length = 0;
  expect(await unlockByDevice({ accountId: "a1", credentialId: ID })).toStrictEqual({ text: "Not unlocked. Try again or use your master password.", gone: false });
  expect(sent).toStrictEqual([]);
});

test("on a Mac the text names Passwords, not PassAuth, and where to turn it on", async () => {
  get = () => answer({ prf: undefined });
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
  await expectReject(setup(), (e) => e.message.includes("save it in Passwords (iCloud Keychain), not in PassAuth") && e.message.includes("System Settings → General → AutoFill & Passwords"));
});

test("cancelled: at the first prompt nothing exists; at the second the passkey can be deleted", async () => {
  create = refused;
  await expectReject(setup(), (e) => e.message === "Nothing was turned on.");
  create = () => ({ rawId: RAW.slice().buffer });
  get = refused;
  await expectReject(setup(), (e) => e.message === 'Nothing was turned on. You can delete the passkey "PassAuth quick unlock".');
  create = () => {
    throw new DOMException("relying party", "SecurityError");
  };
  await expectReject(setup(), (e) => e.message === "This browser couldn't create a passkey for PassAuth. Nothing was turned on.");
  expect(types()).not.toContain("device:set");
});

test("the answer to the last step got lost: what is stored decides whether it is on", async () => {
  reply["device:set"] = () => {
    throw Object.assign(new Error("PassAuth is not responding."), { code: "no_answer" });
  };
  reply.state = () => ({ deviceUnlock: { accountId: "a1", credentialId: ID } });
  await setup();
  // Not stored (or an older passkey's copy is): said so, with the passkey that is left over.
  for (const state of [{}, { deviceUnlock: { accountId: "a1", credentialId: "b3RoZXI" } }]) {
    reply.state = () => state;
    await expectReject(setup(), (e) => e.message === 'PassAuth is not responding. Nothing was turned on. You can delete the passkey "PassAuth quick unlock".');
  }
  // Nobody knows: no claim either way.
  reply.state = reply["device:set"]!;
  await expectReject(setup(), (e) => e.message === "PassAuth is not responding.");
});

test("no prompt before the window has the focus", async () => {
  const focus = vi.spyOn(document, "hasFocus").mockReturnValue(false);
  const done = unlockByDevice({ accountId: "a1", credentialId: ID });
  await new Promise((r) => setTimeout(r, 20));
  expect(asked.get).toHaveLength(0);
  focus.mockReturnValue(true);
  dispatchEvent(new Event("focus"));
  expect(await done).toBe(true);
  expect(sent).toStrictEqual([{ type: "device:unlock", accountId: "a1", credentialId: ID, prf: SECRET }]);
});

test("unlocking: removed, cancelled and unreachable each say so; only a removed one takes the button away", async () => {
  const info = { accountId: "a1", credentialId: ID };
  reply["device:unlock"] = () => ({ unlocked: false });
  expect(await unlockByDevice(info)).toStrictEqual({ text: "Quick unlock is off because your keys changed or the passkey no longer fits. Unlock with your master password.", gone: true });
  reply["device:unlock"] = () => {
    throw Object.assign(new Error("PassAuth can't reach your server."), { code: "unreachable" });
  };
  expect(await unlockByDevice(info)).toStrictEqual({ text: "PassAuth can't reach your server.", gone: false });
  get = refused;
  expect(await unlockByDevice(info)).toMatchObject({ gone: false });
});

test("whether this browser can: by what it says it can do, never by its version", async () => {
  expect(await deviceUnlockOff()).toBe(null);
  const none = "This browser has no fingerprint, face or device PIN check PassAuth can use. You can set a PIN instead.";
  vi.stubGlobal("PublicKeyCredential", { isUserVerifyingPlatformAuthenticatorAvailable: async () => false });
  expect(await deviceUnlockOff()).toBe(none);
  await expectReject(setup(), (e) => e.message === none);
  vi.stubGlobal("PublicKeyCredential", { isUserVerifyingPlatformAuthenticatorAvailable: async () => true, getClientCapabilities: async () => ({ "extension:prf": false }) });
  expect(await deviceUnlockOff()).toBe(none);
  vi.stubGlobal("PublicKeyCredential", undefined);
  expect(await deviceUnlockOff()).toBe(none);
  for (const [scheme, name] of [
    ["moz-extension", "Firefox"],
    ["safari-web-extension", "Safari"],
  ]) {
    fake.chrome.runtime.getURL = (p: string) => `${scheme}://ABC/${p}`;
    expect(await deviceUnlockOff()).toBe(`${name} doesn't offer this to extensions. You can set a PIN instead.`);
  }
  expect(sent).toStrictEqual([]);
});

test("what the window was opened for is read once: a reload doesn't ask again", () => {
  history.replaceState(null, "", "?popout=1&quick=unlock");
  expect(takeQuick()).toBe("unlock");
  expect(location.search).toBe("?popout=1");
  expect(takeQuick()).toBe(null);
  // Never in the toolbar popup.
  history.replaceState(null, "", "?quick=unlock");
  expect(takeQuick()).toBe(null);
  history.replaceState(null, "", "?");
});
