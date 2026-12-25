// Two-step sign-in with a security key while "Lock after" is Immediately: the key window takes the focus, which closes
// the popup. That alone doesn't end the sign-in (timeout.ts, two-step-key.ts, vault.ts `lockAll`), but it still locks
// every vault that was open; closing the key window, its time limit, the system's lock, Lock and a sign-out end it.
// When it finishes with no PassAuth window open, "Immediately" applies as usual: signed in, and locked.

import { jsonToB64url } from "@web/lib/key-page";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { installedChrome, resetChrome, storageQuiet } from "./chrome";
import { accountRecord, type FakeServer, fakeServer, sessionKeys } from "./fake-server";
import { deferred, expectReject, toB64u } from "./helpers";

vi.mock("../src/wasm/passauth_core", async () => (await import("./fake-core")).module());

const vault = await import("../src/background/vault");
await import("../src/background/main");
const keys = await import("../src/background/two-step-key");
const { forgetServerFeatures } = await import("../src/background/api");
const { onAlarm, onConnect } = await import("../src/background/timeout");

const fake = installedChrome();
const EMAIL = "alex@example.com";
const DONE = "https://vault.test/two-step/key/done";
const settle = async (ms = 15) => {
  await new Promise((r) => setTimeout(r, ms));
  await storageQuiet();
};
const keysHeld = () => [...fake.session.data.keys()].filter((k) => k.startsWith("unlocked:"));
const tokens = (id = "a1") => (fake.local.data.get("accounts") as Record<string, { tokens: { refresh: string } | null }>)[id]?.tokens;
const finishes = () => server.requests.filter((r) => r.path === "/auth/2fa/passkey/finish").length;

let server: FakeServer;
let challenge: Uint8Array;
let opened: { id: number; url: string }[];
let closed: number[];
/** Holds the browser's answer to opening the key window. */
let opening: Promise<unknown> | null;

/** The popup's port; the returned function closes the popup. */
function popup(): () => Promise<void> {
  let gone = () => {};
  onConnect({
    name: "popup",
    sender: { id: fake.chrome.runtime.id, url: fake.chrome.runtime.getURL("popup.html") },
    onMessage: { addListener: () => {} },
    onDisconnect: { addListener: (fn: () => void) => (gone = fn) },
  } as never);
  return async () => {
    gone();
    // A sign-out of every account takes a good many storage steps.
    await settle(40);
  };
}

/** a1 signs in (its password step is done); a2 is open. */
async function begin(settings: Record<string, unknown> = { vaultTimeout: "immediately" }) {
  await fake.local.set({
    accounts: { a1: { ...accountRecord(), tokens: null }, a2: accountRecord("https://vault.test", "sam@example.com") },
    active: "a1",
    settings,
  });
  await fake.session.set({ "unlocked:a2": sessionKeys() });
  const close = popup();
  const r = await vault.login(EMAIL, "pw");
  if (!("twoFactor" in r)) throw new Error("no two-step login");
  expect(r.twoFactor.keyPage).toBe(true);
  return { close, start: () => keys.startKeySignIn(EMAIL, r.twoFactor, false) };
}
const keyTab = () => opened.at(-1)!.id + 1000;
/** The key page reached its done page with an assertion for the challenge. */
async function touchKey() {
  const state = new URLSearchParams(new URL(opened.at(-1)!.url).hash.slice(1)).get("state");
  const clientDataJSON = jsonToB64url({ type: "webauthn.get", challenge: toB64u(challenge), origin: "https://vault.test" });
  const credential = { id: "a2V5", rawId: "a2V5", type: "public-key", response: { clientDataJSON, authenticatorData: "AA", signature: "AA", userHandle: null }, clientExtensionResults: {} };
  await keys.onKeyTabUpdated(keyTab(), { url: `${DONE}#v=1&state=${state}&credential=${jsonToB64url(credential)}` });
  await settle(40);
}
const nothingOpen = async () => {
  expect(vault.owner().id).toBe("");
  expect(keysHeld()).toStrictEqual([]);
  expect(await vault.anyUnlocked()).toBe(false);
};

beforeEach(async () => {
  await vault.lockAll();
  await keys.resetKeySignIn();
  await settle();
  resetChrome(fake);
  forgetServerFeatures();
  server = fakeServer();
  server.features.push("two_step_key_page");
  challenge = crypto.getRandomValues(new Uint8Array(32));
  server.handlers["POST /auth/prelogin"] = () => ({ body: { account_id: "acc-1", kdf: {}, secret_key_required: false } });
  server.handlers["POST /auth/login/start"] = () => ({ body: { login_id: "l1", message: "m" } });
  server.handlers["POST /auth/login/finish"] = () => ({ body: { two_factor_required: true, two_factor_token: "tok", providers: ["passkey", "recovery"] } });
  server.handlers["POST /auth/2fa/passkey/start"] = () => ({
    body: { options: { publicKey: { challenge: toB64u(challenge), rpId: "vault.test", allowCredentials: [{ type: "public-key", id: "a2V5" }] } }, key_page: "https://vault.test/two-step/key" },
  });
  server.handlers["POST /auth/2fa/passkey/finish"] = () => ({ body: { access_token: "a", refresh_token: "r-new", email: EMAIL, bundle: server.bundle } });
  vi.stubGlobal("fetch", server.fetch);
  opened = [];
  closed = [];
  opening = null;
  vi.spyOn(fake.chrome.windows, "create").mockImplementation((async (p: { url: string }) => {
    const id = 500 + opened.length;
    opened.push({ id, url: p.url });
    await opening;
    return { id, tabs: [{ id: id + 1000 }] };
  }) as never);
  vi.spyOn(fake.chrome.windows, "remove").mockImplementation((async (id: number) => void closed.push(id)) as never);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

test("the popup closes for the key window: every vault locks, the sign-in goes on, and ends signed in and locked", async () => {
  const { close, start } = await begin();
  await start();
  await close();
  await nothingOpen();
  expect(closed).toStrictEqual([]);
  expect(await keys.keySignInStatus()).toMatchObject({ status: "waiting" });
  await touchKey();
  expect(finishes()).toBe(1);
  expect(tokens()?.refresh).toBe("r-new");
  await nothingOpen();
  expect((await vault.state()).status).toBe("locked");
  expect(await keys.keySignInStatus()).toBe(null);
  expect(closed).toStrictEqual([500]);
  // The vault was never opened for a moment either: nothing was fetched for it.
  expect(server.requests.filter((r) => r.path === "/sync")).toHaveLength(0);
  await vault.unlock("pw");
  expect(await vault.lockStatus()).toBe("unlocked");
});

test("a popup opened again before the key answers: the vault opens, and closing that popup locks it", async () => {
  const { close, start } = await begin();
  await start();
  await close();
  const closeAgain = popup();
  await touchKey();
  expect((await vault.state()).status).toBe("unlocked");
  await closeAgain();
  await nothingOpen();
});

test("closing the popup a second time while the key window waits changes nothing", async () => {
  const { close, start } = await begin();
  await start();
  await close();
  await popup()();
  expect(await keys.keySignInStatus()).toMatchObject({ status: "waiting" });
  await touchKey();
  expect(tokens()?.refresh).toBe("r-new");
  await nothingOpen();
});

test("the popup closes before the browser says that the key window is there: the same", async () => {
  const { close, start } = await begin();
  const held = deferred();
  opening = held.promise;
  const started = start();
  await vi.waitFor(() => expect(opened).toHaveLength(1));
  await close();
  await nothingOpen();
  held.resolve();
  await started;
  await touchKey();
  expect(tokens()?.refresh).toBe("r-new");
  await nothingOpen();
});

test("the popup closed before the key window was opened: that is a lock, and no window comes up", async () => {
  const { close, start } = await begin();
  const held = deferred();
  const { fetch } = server;
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    const answer = await fetch(input, init);
    if (String(input).includes("passkey/start")) await held.promise;
    return answer;
  });
  const started = expectReject(start(), (e) => e.code === "expired");
  await settle();
  await close();
  held.resolve();
  await started;
  expect(opened).toHaveLength(0);
  await nothingOpen();
});

const ENDS: Record<string, () => Promise<unknown>> = {
  "closing the key window": () => keys.onKeyWindowGone({ windowId: 500 }),
  Lock: () => vault.lock(),
  "the system's lock": async () => fake.chrome.idle.onStateChanged.dispatch("locked"),
  "a sign-out": () => vault.logoutAll(),
  "a switch": () => vault.switchAccount("a2"),
  "the timer of a timeout": async () => onAlarm({ name: "autolock" } as never),
};
test.each(Object.keys(ENDS))("%s ends the waiting sign-in: nothing is kept, and a late answer of the key counts for nothing", async (what) => {
  const { close, start } = await begin();
  await start();
  await close();
  await ENDS[what]!();
  await settle(30);
  expect(vault.pendingSignIn()).toBe(null);
  expect(keys.keySignInWaits()).toBe(false);
  expect(fake.session.data.has(keys.KEY_WAIT_KEY)).toBe(false);
  if (what !== "closing the key window") expect(closed).toStrictEqual([500]);
  await touchKey();
  expect(finishes()).toBe(0);
  expect(tokens()).toBeNull();
  await nothingOpen();
  // The popup goes back to the sign-in form: there is no second step left to go on with.
  expect((await keys.keySignInStatus())?.challenge).toBeUndefined();
});

test("nobody touches the key: after a few minutes the window closes, the sign-in is over, and the popup says why", async () => {
  const { close, start } = await begin();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  await start();
  await close();
  await vi.advanceTimersByTimeAsync(keys.KEY_WAIT_MS + 50);
  vi.useRealTimers();
  await settle(30);
  expect(closed).toStrictEqual([500]);
  expect(vault.pendingSignIn()).toBe(null);
  expect(await keys.keySignInStatus()).toStrictEqual({ status: "failed", email: EMAIL, error: "Your security key wasn't used in time. Try again." });
  await nothingOpen();
});

test("the server refuses the key with no PassAuth window open: nothing stays, and the popup says so", async () => {
  server.handlers["POST /auth/2fa/passkey/finish"] = () => ({ status: 401, body: { error: "unauthorized", message: "no" } });
  const { close, start } = await begin();
  await start();
  await close();
  await touchKey();
  expect(tokens()).toBeNull();
  expect(vault.pendingSignIn()).toBe(null);
  const s = await keys.keySignInStatus();
  expect(s).toMatchObject({ status: "failed" });
  expect(s?.challenge).toBeUndefined();
  await nothingOpen();
});

test('"Immediately" with "Sign out": the popup closing signs the others out, and the sign-in that finishes alone too', async () => {
  const { close, start } = await begin({ vaultTimeout: "immediately", timeoutAction: "logout" });
  await start();
  await close();
  await vi.waitFor(() => expect(tokens("a2")).toBeNull());
  await nothingOpen();
  expect(await keys.keySignInStatus()).toMatchObject({ status: "waiting" });
  await touchKey();
  expect(finishes()).toBe(1);
  await vi.waitFor(() => expect(tokens()).toBeNull());
  await nothingOpen();
});

test("another timeout: the popup closing locks nothing, and the vault opens in the background as before", async () => {
  const { close, start } = await begin({ vaultTimeout: 15 });
  await start();
  await close();
  expect(keysHeld()).toStrictEqual(["unlocked:a2"]);
  fake.chrome.idle.onStateChanged.dispatch("locked");
  await settle();
  await touchKey();
  expect((await vault.state()).status).toBe("unlocked");
});

/** Run `event` right when the `k`-th storage access after the key's touch answers; false when there were fewer. */
async function duringFinish(k: number, event: () => Promise<unknown>): Promise<boolean> {
  let calls = 0;
  let ending: Promise<unknown> | undefined;
  const areas = [fake.local, fake.session].map((area) => ({ area, was: { get: area.get, set: area.set, remove: area.remove } }));
  const restore = () => {
    for (const { area, was } of areas) Object.assign(area, was);
  };
  for (const { area, was } of areas) {
    for (const name of ["get", "set", "remove"] as const) {
      area[name] = (async (arg: never) => {
        const answer = await (was[name] as (this: unknown, arg: never) => Promise<unknown>).call(area, arg);
        if (++calls === k && !ending) {
          restore();
          ending = event().catch(() => {});
          await Promise.race([ending, settle(20)]);
        }
        return answer;
      }) as never;
    }
  }
  await touchKey();
  restore();
  await ending;
  await settle(20);
  return !!ending;
}

const DURING: Record<string, (close: () => Promise<void>) => Promise<unknown>> = {
  "the popup closing": (close) => close(),
  Lock: () => vault.lock(),
  "a sign-out": () => vault.logoutAll(),
  "a switch": () => vault.switchAccount("a2"),
};
test.each(Object.keys(DURING))(
  "%s at every moment while the key's answer is being finished: no vault stays open",
  async (what) => {
    let k = 1;
    for (; ; k++) {
      const { close, start } = await begin();
      await start();
      await close();
      const closeAgain = popup();
      const reached = await duringFinish(k, () => DURING[what]!(closeAgain));
      if (!reached) {
        // The last round ran through: the vault is open, and closing the popup locks it.
        expect(await vault.anyUnlocked()).toBe(true);
        await closeAgain();
        await nothingOpen();
        break;
      }
      // After a switch the new session is in no record that is open, and the popup closing ends the rest.
      if (what === "a switch") await closeAgain();
      expect(keysHeld(), `${what}, ${k}`).toStrictEqual([]);
      expect(await vault.anyUnlocked(), `${what}, ${k}`).toBe(false);
      if (what === "a sign-out") expect(tokens(), `${what}, ${k}`).toBeNull();
      if (what !== "a switch") await closeAgain();
      await vault.lockAll();
      await keys.resetKeySignIn();
    }
    expect(k).toBeGreaterThan(8);
  },
  120_000,
);
