// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://login.example.com/sign-in"}
// Conditional passkey sign-ins, page side (page/webauthn.ts with content/passkey-bridge.ts): the browser's own request
// runs as always, the first answer counts, the site's abort is honoured, and the page hears nothing from PassAuth
// before the user has chosen a passkey.

import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type FakeChrome, installChrome } from "./chrome";

type Options = { mediation?: string; signal?: AbortSignal; publicKey?: unknown; password?: boolean };

const ORIGIN = "https://login.example.com";
/** The browser's own requests: their options, and how the test answers them. */
let native: { options: Options; resolve: (v: unknown) => void; reject: (e: unknown) => void }[];
/** Everything posted to the page's window. */
let posted: { source: string; id: string; kind?: string; result?: unknown }[];
let fake: FakeChrome;
let container: { get(o?: unknown): Promise<unknown> };
const listening: Parameters<typeof window.addEventListener>[] = [];

const RESULT = {
  id: "AQID",
  rawId: "AQID",
  type: "public-key",
  authenticatorAttachment: "platform",
  response: { clientDataJSON: "AA", authenticatorData: "AA", signature: "AA", userHandle: "AA" },
  clientExtensionResults: {},
};

beforeEach(async () => {
  native = [];
  posted = [];
  fake = installChrome();
  Object.defineProperty(globalThis, "origin", { value: location.origin, configurable: true, writable: true });
  class CredentialsContainer {
    create() {}
    get(options: Options) {
      return new Promise((resolve, reject) => {
        native.push({ options, resolve, reject });
        options?.signal?.addEventListener?.("abort", () => reject(options.signal?.reason));
      });
    }
  }
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("CredentialsContainer", CredentialsContainer);
  vi.stubGlobal("PublicKeyCredential", class {});
  vi.stubGlobal("AuthenticatorAttestationResponse", class {});
  vi.stubGlobal("AuthenticatorAssertionResponse", class {});
  // happy-dom delivers a window's own messages without `source`.
  vi.spyOn(window, "postMessage").mockImplementation(((data: (typeof posted)[number]) => {
    posted.push(data);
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
  container = new CredentialsContainer() as typeof container;
});
afterEach(() => {
  for (const args of listening.splice(0)) window.removeEventListener(...args);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const settle = () => new Promise((r) => setTimeout(r, 10));
const request = (extra: Options = {}, challenge = [1, 2, 3]): Options => ({ mediation: "conditional", publicKey: { challenge: new Uint8Array(challenge), rpId: "example.com" }, ...extra });
/** What the background asks the bridge. */
const ask = (message: Record<string, unknown>) => fake.deliver(message, {});
const waiting = (origin = ORIGIN) => ask({ type: "passkey:waiting", origin });
const answer = (bridgeId: string, origin = ORIGIN) => ask({ type: "passkey:answer", origin, bridgeId, result: RESULT });

test("the browser's request runs as the site made it; PassAuth keeps a copy and tells the page nothing", async () => {
  void container.get(request({ password: true }));
  await settle();
  expect(native).toHaveLength(1);
  expect(native[0]?.options.mediation).toBe("conditional");
  expect(native[0]?.options.password).toBe(true);
  expect(native[0]?.options.signal?.aborted).toBe(false);
  // Also after the menu asked for it.
  expect(await waiting()).toStrictEqual({ bridgeId: posted[0]?.id, options: { challenge: "AQID", rpId: "example.com" } });
  await settle();
  expect(posted.filter((p) => p.source === "passauth-bridge")).toStrictEqual([]);
  expect(fake.runtimeMessages, "nothing goes to the background by itself").toStrictEqual([]);
  // Only for the origin the background checked.
  expect(await waiting("https://evil.example")).toBeNull();
});

test("a chosen passkey answers the site once and ends the browser's request", async () => {
  const got = container.get(request());
  await settle();
  const { bridgeId } = await waiting();
  expect(await answer(bridgeId, "https://evil.example")).toBe(false);
  expect(await answer(bridgeId)).toBe(true);
  expect(await got).toMatchObject({ id: "AQID", type: "public-key" });
  expect(native[0]?.options.signal?.aborted).toBe(true);
  expect(await answer(bridgeId), "never twice").toBe(false);
  expect(await waiting()).toBeNull();
});

test("the browser answers first (or refuses): that is the site's answer, and PassAuth forgets the request", async () => {
  const own = { id: "from the browser" };
  const got = container.get(request());
  await settle();
  const { bridgeId } = await waiting();
  native[0]?.resolve(own);
  expect(await got).toBe(own);
  await settle();
  expect(await waiting()).toBeNull();
  expect(await answer(bridgeId)).toBe(false);
  // The background had asked about it (a window may be open): told.
  expect(fake.runtimeMessages).toStrictEqual([{ type: "passkey:cancel", bridgeId }]);

  const refused = container.get(request());
  native[1]?.reject(new TypeError("not supported here"));
  await expect(refused).rejects.toThrow("not supported here");
  await settle();
  expect(await waiting()).toBeNull();
});

test("the site aborts: both requests end with its reason", async () => {
  const site = new AbortController();
  const got = container.get(request({ signal: site.signal }));
  await settle();
  expect(await waiting()).not.toBeNull();
  const reason = new Error("another way was chosen");
  site.abort(reason);
  await expect(got).rejects.toBe(reason);
  expect(native[0]?.options.signal?.reason).toBe(reason);
  await settle();
  expect(await waiting()).toBeNull();
  // Aborted from the start: the browser's business alone.
  void container.get(request({ signal: site.signal })).catch(() => {});
  await settle();
  expect(native[1]?.options.signal).toBe(site.signal);
  expect(await waiting()).toBeNull();
});

test("the newest request counts; one the browser refuses beside it leaves it alone", async () => {
  void container.get(request());
  const second = container.get(request({}, [4, 5, 6]));
  await settle();
  expect((await waiting()).options.challenge).toBe("BAUG");
  native[1]?.reject(new Error("already pending"));
  await expect(second).rejects.toThrow("already pending");
  await settle();
  expect((await waiting()).options.challenge).toBe("AQID");
});

test("a browser without the native call answers as it would without PassAuth", async () => {
  vi.resetModules();
  Reflect.deleteProperty(CredentialsContainer.prototype, "get");
  await import("../src/page/webauthn");
  await expect((async () => container.get(request()))()).rejects.toBeInstanceOf(TypeError);
  await settle();
  expect(await waiting()).toBeFalsy();
});

test("in a frame of the page PassAuth keeps nothing", async () => {
  vi.spyOn(window, "top", "get").mockReturnValue({} as Window);
  void container.get(request());
  await settle();
  expect(native).toHaveLength(1);
  expect(await waiting()).toBeFalsy();
});

test("options PassAuth can't read go to the browser exactly as they are", async () => {
  const odd = [request({ signal: "x" as never }), { mediation: "conditional", publicKey: {} }];
  for (const options of odd) void container.get(options);
  await settle();
  expect(native.map((n) => n.options)).toStrictEqual(odd);
  expect(native[0]?.options).toBe(odd[0]);
  expect(posted).toStrictEqual([]);
});
