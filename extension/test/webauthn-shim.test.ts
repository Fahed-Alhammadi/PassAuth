// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/passkeys"}
// isUserVerifyingPlatformAuthenticatorAvailable (page/webauthn.ts, content/passkey-bridge.ts): the device's own answer
// first; without a built-in authenticator PassAuth counts only when an account is signed in, asked through the bridge.

import { afterEach, beforeEach, expect, test, vi } from "vitest";

let native: () => Promise<boolean>;
let answer: () => Promise<unknown>;
const asked: unknown[] = [];
/** Message listeners of this test's shim and bridge, taken away after it. */
const listening: Parameters<typeof window.addEventListener>[] = [];

beforeEach(async () => {
  asked.length = 0;
  answer = async () => ({ available: true });
  Object.defineProperty(globalThis, "origin", { value: location.origin, configurable: true, writable: true });
  vi.spyOn(chrome.runtime, "sendMessage").mockImplementation(((m: unknown) => {
    asked.push(m);
    return answer();
  }) as unknown as typeof chrome.runtime.sendMessage);
  // The browser's WebAuthn classes, as far as the shim looks at them.
  class CredentialsContainer {
    create() {}
    get() {}
  }
  const PublicKeyCredential = Object.assign(() => {}, { isUserVerifyingPlatformAuthenticatorAvailable: () => native() });
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("CredentialsContainer", CredentialsContainer);
  vi.stubGlobal("PublicKeyCredential", PublicKeyCredential);
  vi.stubGlobal("AuthenticatorAttestationResponse", class {});
  vi.stubGlobal("AuthenticatorAssertionResponse", class {});
  // happy-dom delivers a window's own messages without `source`.
  vi.spyOn(window, "postMessage").mockImplementation(((data: unknown) => {
    setTimeout(() => window.dispatchEvent(new MessageEvent("message", { source: window, data })), 0);
  }) as typeof window.postMessage);
  const listen = window.addEventListener.bind(window);
  vi.spyOn(window, "addEventListener").mockImplementation(((...args: Parameters<typeof window.addEventListener>) => {
    listening.push(args);
    listen(...args);
  }) as typeof window.addEventListener);
  vi.resetModules();
  await import("../src/page/webauthn");
  (await import("../src/content/passkey-bridge")).installPasskeyBridge();
});
afterEach(() => {
  for (const args of listening.splice(0)) window.removeEventListener(...args);
  vi.unstubAllGlobals();
});

const available = () => PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();

test("a built-in authenticator: yes, without asking PassAuth", async () => {
  native = async () => true;
  expect(await available()).toBe(true);
  expect(asked).toStrictEqual([]);
});

test("none built in: PassAuth's answer; signed out, or no answer from the extension, is no", async () => {
  native = async () => false;
  expect(await available()).toBe(true);
  expect(asked).toStrictEqual([{ type: "passkey:available" }]);
  answer = async () => ({ available: false });
  expect(await available()).toBe(false);
  answer = async () => {
    throw new Error("Extension context invalidated.");
  };
  expect(await available()).toBe(false);
});

test("a native check that fails counts as none; a bridge that never answers gives up after a moment", async () => {
  native = async () => {
    throw new Error("x");
  };
  answer = () => new Promise(() => {});
  const started = Date.now();
  expect(await available()).toBe(false);
  expect(Date.now() - started).toBeLessThan(3000);
});
