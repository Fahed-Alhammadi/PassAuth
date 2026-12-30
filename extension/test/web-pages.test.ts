// @vitest-environment happy-dom
// More of the web vault's pages in a page with a DOM: signing in and what helps when that fails, emergency access,
// members of a vault, the lock time, and the admin page. Left out of the type check like web-vault-page.test.ts.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ToastHost } from "@web/components/ui";
import { EVENT_TYPES } from "@web/lib/activity";
import { readPolicies } from "@web/lib/policies";
import { act, createElement, Fragment } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

type Call = { path: string; method: string; body?: Record<string, unknown> };
const h = vi.hoisted(() => {
  globalThis.fetch = async () => {
    throw new TypeError("no network in tests");
  };
  return {
    state: {} as Record<string, unknown>,
    subs: new Set<() => void>(),
    calls: [] as string[],
    config: {} as Record<string, unknown>,
    /** The server's answers by "METHOD path"; an Error is thrown. */
    answers: {} as Record<string, unknown>,
    api: [] as Call[],
    login: (): unknown => ({ done: true }),
    members: [] as Record<string, unknown>[],
    removal: null as unknown,
    inParts: false,
    /** What an email for two-step login waits for. */
    mail: null as Promise<void> | null,
    /** The pin of every other person. */
    pin: "match",
    /** Why the email address can't be changed (undefined: as the app decides). */
    emailProblem: undefined as string | null | undefined,
    change: null as unknown,
    confirm: null as unknown,
    /** The sign-in page's listeners for a dropped sign-in. */
    dropped: new Set<() => void>(),
    register: null as unknown,
    grantors: {} as Record<string, Promise<unknown>>,
  };
});

vi.mock("@web/lib/vault", async (importOriginal) => {
  const orig = await importOriginal<object>();
  const { useSyncExternalStore } = await import("react");
  const subscribe = (fn: () => void) => {
    h.subs.add(fn);
    return () => h.subs.delete(fn);
  };
  const failing = async (call: string, error: unknown = null) => {
    h.calls.push(call);
    if (error) throw error;
  };
  return {
    ...orig,
    getState: () => h.state,
    useVault: () =>
      useSyncExternalStore(
        subscribe,
        () => h.state,
        () => h.state,
      ),
    onVaultChange: subscribe,
    sync: async () => {},
    lock: () => {
      h.calls.push("lock");
      if (h.state.status === "logged-out") for (const fn of h.dropped) fn();
    },
    onSignInDropped: (fn: () => void) => {
      h.dropped.add(fn);
      return () => h.dropped.delete(fn);
    },
    register: (...args: unknown[]) => {
      const [email, , , , invite] = args;
      return failing(`register ${email} ${invite}`, h.register);
    },
    getAccount: () => ({ fingerprint: () => "own-key-fingerprint" }),
    fingerprint: (key: string) => `fp-${key}`,
    identityFingerprint: () => "identity-fingerprint",
    unlock: async () => void h.calls.push("unlock"),
    getBundle: () => ({ secret_key_enabled: false }),
    login: async () => {
      const r = h.login();
      if (r instanceof Error) throw r;
      return r;
    },
    lastEmail: () => "sam@example.test",
    usesKeptKey: () => false,
    rememberedSecretKey: () => null,
    emailChangeProblem: (config: unknown) => (h.emailProblem === undefined ? (orig as { emailChangeProblem: (c: unknown) => string | null }).emailChangeProblem(config) : h.emailProblem),
    startEmailChange: async (email: string, password: string) => {
      h.calls.push(`start ${email} ${password}`);
      return h.change;
    },
    confirmEmailChange: (change: { email: string }, code: string) => failing(`confirm ${change.email} ${code}`, h.confirm),
    sendTwoFactorEmail: async (token: string) => {
      h.calls.push(`mail ${token}`);
      await h.mail;
    },
    verifyTwoFactor: async (_token: string, provider: string, code: string) => {
      h.calls.push(`verify ${provider} ${code}`);
      return "done";
    },
    personState: () => ({ status: h.pin, verified: false, signing: true, fingerprint: "bob-fingerprint", hash: "h", pinnedEmail: "bob@example.test" }),
    loadMembers: async () => ({ members: h.members, keyEpoch: 0, roster: null, rosterSeq: 1 }),
    shareVault: (vaultId: string, who: { user_id: string }, role: string, opts: { existing?: boolean }) => failing(`share ${vaultId} ${who.user_id} ${role}${opts.existing ? " existing" : ""}`),
    removeMember: (vaultId: string, user: string) => failing(`remove ${vaultId} ${user}`, h.removal),
    replacesInParts: () => h.inParts,
    cancelRekey: () => h.calls.push("stop"),
    removeMemberKeepKey: (vaultId: string, user: string) => failing(`drop ${vaultId} ${user}`),
  };
});
vi.mock("@web/lib/api", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  usePublicConfig: () => h.config,
  usePolicies: () => readPolicies(h.config as never),
  api: async (path: string, opts: { method?: string; body?: Record<string, unknown> } = {}) => {
    const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
    h.api.push({ path, method, body: opts.body });
    const a = h.answers[`${method} ${path}`];
    if (a instanceof Error) throw a;
    return a ?? (path === "/account" ? ACCOUNT : {});
  },
}));
vi.mock("@web/lib/emergency-client", async (importOriginal) => ({ ...(await importOriginal<object>()), openGrantorVault: (id: string) => h.grantors[id] }));
const ACCOUNT = { user_id: "u", email: "sam@example.test", name: "Sam", email_verified: true, two_factor: [], passkeys: [] };

const { App, IdleLock, routes } = await import("@web/App");
const { createMemoryRouter, RouterProvider } = await import("@web-router");
const { initSync } = await import("@web/wasm/passauth_core");
const { ApiError } = await import("@web/lib/api");
const { SIGN_IN_DROPPED, WRONG_CREDENTIALS } = await import("@web/lib/vault");
const { REKEY_BUSY, REKEY_CANCELLED, REKEY_LOCKED, RekeyStopped } = await import("@web/lib/rekey");

let root: Root;
beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  initSync({ module: readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../web/src/wasm/passauth_core_bg.wasm")) });
  localStorage.clear();
  sessionStorage.clear();
  Object.assign(h, {
    calls: [],
    api: [],
    answers: {},
    members: [],
    removal: null,
    inParts: false,
    mail: null,
    pin: "match",
    emailProblem: undefined,
    change: null,
    confirm: null,
    login: () => ({ done: true }),
    register: null,
    grantors: {},
  });
  h.dropped.clear();
  h.config = { features: ["signed_sharing", "emergency_access"], email_enabled: true, signups_allowed: true };
  h.state = {
    status: "unlocked",
    email: "sam@example.test",
    userId: "u",
    name: "Sam",
    emailVerified: true,
    vaults: [{ id: "fam", name: "Family", role: "owner", kind: "account", rosterSeq: 1, key: {} }],
    items: [],
    revision: 1,
    warnings: [],
    pendingRotations: [],
    invitations: [],
    policyViolations: [],
    emergencyNotice: null,
    emergencyWaiting: 0,
    blockedVaults: [],
    consents: [],
    keyChanges: [],
    signingNotice: null,
    unopenable: [],
    deviceRecordUnreadable: false,
    serverOutdated: false,
    offlineChanges: [],
    offlineNotice: null,
    lockedReason: null,
    signingOut: false,
    unsavedSecretKey: null,
  };
  document.body.innerHTML = "<div id=app></div>";
  root = createRoot(document.getElementById("app") as HTMLElement);
});
afterEach(async () => {
  await act(async () => root.unmount());
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** The app at `path`, from the start (nothing left of a page opened before). */
async function open(path: string) {
  await act(async () => root.render(null));
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  await act(async () => root.render(createElement(Fragment, null, createElement(RouterProvider, { router }), createElement(IdleLock), createElement(ToastHost))));
  await act(async () => {});
}
const all = <T extends HTMLElement = HTMLElement>(selector: string) => [...document.querySelectorAll<T>(selector)];
const text = (selector = "body") => document.querySelector(selector)?.textContent ?? "";
function control(label: string): HTMLButtonElement {
  const found = all<HTMLButtonElement>("button, a").filter((el) => (el.getAttribute("aria-label") ?? el.textContent ?? "").trim() === label);
  const el = found.find((x) => x.closest("dialog")) ?? found[0];
  if (!el) throw new Error(`no control "${label}" in: ${text()}`);
  return el;
}
const click = (label: string) => act(async () => control(label).click());
async function put(el: HTMLElement | null, value: string) {
  if (!el) throw new Error("no field");
  const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  await act(async () => {
    Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(el, value);
    el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
  });
}
const field = (selector: string) => document.querySelector<HTMLElement>(selector);

// ---------------------------------------------------------------- sign-in

async function signIn() {
  h.state = { ...h.state, status: "logged-out" };
  await open("/");
  await put(field("input[type=password]"), "wrong horse");
  await click("Sign in");
}

test("the extension never offers to save a master password: every page that asks for one says so", async () => {
  const { masterPasswordField, Scan } = await import("../src/content/fields");
  const marked = (where: string, count: number) => {
    const fields = all<HTMLInputElement>("input[type=password]");
    expect(fields, where).toHaveLength(count);
    for (const f of fields) {
      expect(f.closest("[data-passauth-no-save]"), where).not.toBeNull();
      expect(masterPasswordField(f, new Scan()), where).toBe(true);
    }
  };
  const status = (s: string) => {
    h.state = { ...h.state, status: s };
  };
  await open("/settings/security");
  marked("changing the master password", 3);
  status("logged-out");
  await open("/");
  marked("signing in", 1);
  await open("/register");
  marked("signing up", 2);
  status("locked");
  await open("/vault");
  marked("unlocking", 1);
});

test("a refused sign-in doesn't blame the master password alone", async () => {
  h.login = () => new Error(WRONG_CREDENTIALS);
  await signIn();
  expect(text(".alert-error")).toBe("The email or master password doesn't match. Check both, then try again.");
  await click("Can't sign in?");
  expect(text("dialog")).toContain("Nobody can reset it");
  expect(text("dialog")).toContain("A recovery code replaces only the second step");
});

test("an address that isn't confirmed: a new link can be asked for, and nothing is promised", async () => {
  h.login = () => new ApiError(403, "email_not_verified", "x");
  await signIn();
  await click("Send a new link");
  expect(h.api.at(-1)).toEqual({ path: "/auth/verify-email/resend", method: "POST", body: { email: "sam@example.test" } });
  expect(text()).toContain("If sam@example.test needs confirming, a new link is on its way.");
});

test("an expired confirmation link asks for the address", async () => {
  h.answers["POST /auth/verify-email"] = new ApiError(400, "bad_request", "invalid or expired link");
  await open("/verify-email?token=old");
  await act(async () => {});
  await click("Send a new link");
  expect(text()).toContain("Enter the email address of your account.");
  await put(field("input[type=email]"), "kim@example.test");
  await click("Send a new link");
  expect(h.api.at(-1)?.body).toEqual({ email: "kim@example.test" });
});

test("the email code: asking for it is the first step, once, and then the field appears", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  h.login = () => ({ done: false, twoFactorToken: "tok", providers: ["email", "recovery"] });
  await signIn();
  expect(field("#two-step-code")).toBeNull();
  expect(h.calls).toEqual([]);
  // The admin sets how long a device is remembered; an older server doesn't say.
  expect(text(".check")).toBe("Don't ask again on this device");
  h.config = { ...h.config, remember_device_days: 7 };
  await click("Email me a code");
  expect(h.calls).toEqual(["mail tok"]);
  expect(text()).toContain("We sent a code to sam@example.test");
  expect(text(".check")).toBe("Don't ask again on this device for 7 days");
  expect(document.activeElement).toBe(field("#two-step-code"));
  expect(control("Send again in 30 s").disabled).toBe(true);
  await act(async () => vi.advanceTimersByTime(30_000));
  await click("Send again");
  expect(h.calls).toEqual(["mail tok", "mail tok"]);
  await put(field("#two-step-code"), "123456");
  await click("Verify and sign in");
  expect(h.calls.at(-1)).toBe("verify email 123456");
});

test("an email asked for by a sign-in that was left doesn't count for the next one", async () => {
  h.login = () => ({ done: false, twoFactorToken: "one", providers: ["email", "recovery"] });
  let arrive = () => {};
  h.mail = new Promise<void>((r) => {
    arrive = r;
  });
  await signIn();
  await click("Email me a code");
  await click("Use a different account");
  h.login = () => ({ done: false, twoFactorToken: "two", providers: ["email", "recovery"] });
  await put(field("input[type=password]"), "wrong horse");
  await click("Sign in");
  await act(async () => arrive());
  expect(text()).not.toContain("We sent a code");
  h.mail = null;
  await click("Email me a code");
  expect(h.calls).toEqual(["mail one", "mail two"]);
  expect(text()).toContain("We sent a code");
});

const WAIT = { done: false, twoFactorToken: "tok", providers: ["totp", "recovery"] };
/** The clock goes on by `minutes`, as while the computer slept, and the page comes back. */
const later = (minutes: number) =>
  act(async () => {
    vi.setSystemTime(Date.now() + minutes * 60_000);
    window.dispatchEvent(new Event("focus"));
  });

test("a sign-in left at its second step is dropped after the lock time, never within five minutes, and the page starts again", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  h.login = () => WAIT;
  localStorage.setItem("passauth.lockMinutes", "1");
  await signIn();
  await put(field("#two-step-code"), "12");
  // The code has to be fetched from somewhere: the shortest lock time doesn't cut that off.
  await later(4);
  expect(h.calls).not.toContain("lock");
  expect(field("#two-step-code")).not.toBeNull();
  await later(1);
  expect(h.calls).toContain("lock");
  expect(field("#two-step-code")).toBeNull();
  expect(text(".alert-error")).toBe("PassAuth locked before you finished signing in. Sign in again.");
  expect((field("input[type=password]") as HTMLInputElement).value).toBe("");
  expect((field("input[type=email]") as HTMLInputElement).value).toBe("sam@example.test");
  h.login = () => WAIT;
  localStorage.setItem("passauth.lockMinutes", "15");
  await put(field("input[type=password]"), "again");
  await click("Sign in");
  h.calls = [];
  await later(14);
  expect(h.calls).toEqual([]);
  expect(field("#two-step-code")).not.toBeNull();
});

test("the vault locks after the lock time on pages outside it too", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  // The whole app, as the browser starts it: the lock is no part of the routes.
  history.replaceState(null, "", "/admin/users");
  await admin("/admin/users", {}, () => act(async () => root.render(createElement(App))));
  expect(text()).toContain("ann@example.test");
  await later(14);
  expect(h.calls).not.toContain("lock");
  await later(1);
  expect(h.calls).toContain("lock");
});

// ---------------------------------------------------------------- sign-up

test("an invitation's secret leaves the address bar at once and goes with the sign-up, also after a look at the sign-in page", async () => {
  h.state = { ...h.state, status: "logged-out" };
  h.config = { ...h.config, signups_allowed: false };
  const address = "/register?email=kim%2Bx%40example.test#invite=tok-1";
  history.replaceState({ kept: 1 }, "", address);
  await open(address);
  expect(location.pathname + location.search + location.hash).toBe("/register?email=kim%2Bx%40example.test");
  expect(history.state).toEqual({ kept: 1 });
  await click("Sign in to an existing account");
  await open("/register");
  expect(text()).not.toContain("Sign-ups are closed");
  const fill = async () => {
    await put(field("input[type=email]"), "kim+x@example.test");
    for (const f of all("input[type=password]")) await put(f, "correct horse battery staple 42");
    await click("Create account");
  };
  h.register = new ApiError(403, "invite_link_needed", "x");
  await fill();
  expect(h.calls).toEqual(["register kim+x@example.test tok-1"]);
  expect(text(".alert-error")).toBe("Open the link from your invitation to create this account. If you don't have it, ask the server's admin for it.");
  expect(JSON.stringify([{ ...localStorage }, { ...sessionStorage }])).not.toContain("tok-1");
});

test("the whole invitation link pasted over an address without its secret: only the fragment changes, and it counts", async () => {
  h.state = { ...h.state, status: "logged-out" };
  history.replaceState(null, "", "/register?email=kim%40example.test");
  await open("/register?email=kim%40example.test");
  await act(async () => {
    location.hash = "#invite=tok-9";
    await new Promise((r) => setTimeout(r, 5));
  });
  expect(location.hash).toBe("");
  for (const f of all("input[type=password]")) await put(f, "correct horse battery staple 42");
  await click("Create account");
  expect(h.calls).toEqual(["register kim@example.test tok-9"]);
});

test("the old hash addresses (#/admin) leave an invitation's fragment alone", async () => {
  vi.resetModules();
  history.replaceState(null, "", "/register?email=kim%40example.test#invite=tok-1");
  await import("@web/App");
  expect(location.hash).toBe("#invite=tok-1");
  vi.resetModules();
  history.replaceState(null, "", "/#/admin");
  await import("@web/App");
  expect(location.pathname + location.hash).toBe("/admin");
});

test("a lock during the password step: the page asks for the password again", async () => {
  h.login = () => new Error(SIGN_IN_DROPPED);
  await signIn();
  expect(text(".alert-error")).toBe("PassAuth locked before you finished signing in. Sign in again.");
  expect((field("input[type=password]") as HTMLInputElement).value).toBe("");
});

test("printing the Emergency Kit leaves nothing in the page once the vault locks", async () => {
  const { printEmergencyKit } = await import("@web/lib/kit");
  // The printed page isn't loaded here.
  vi.spyOn(HTMLIFrameElement.prototype, "srcdoc", "set").mockImplementation(() => {});
  await printEmergencyKit({ email: "sam@example.test", secretKey: "PA1-TEST" });
  expect(all("iframe")).toHaveLength(1);
  h.state = { ...h.state, revision: 2 };
  for (const fn of h.subs) fn();
  expect(all("iframe")).toHaveLength(1);
  h.state = { ...h.state, status: "locked" };
  for (const fn of h.subs) fn();
  expect(all("iframe")).toHaveLength(0);
  // Signing up: the vault opens for the first time while the print dialog may still be up.
  h.state = { ...h.state, status: "logged-out" };
  await printEmergencyKit({ email: "sam@example.test", secretKey: "PA1-TEST" });
  h.state = { ...h.state, status: "unlocked" };
  for (const fn of h.subs) fn();
  expect(all("iframe")).toHaveLength(1);
});

// ------------------------------------------------------- emergency access

const person = (id: string) => ({ id, email: `${id}@example.test`, name: "", public_key: `key-${id}` });
const grant = (status: string, extra: Record<string, unknown> = {}) => ({
  id: "g",
  status,
  wait_days: 7,
  created_at: 1,
  updated_at: 1,
  requested_at: null,
  approved_at: null,
  auto_approve_at: null,
  grantor: person("u"),
  grantee: person("bob"),
  ...extra,
});

test("locked again before the unlock was through: the page is ready for another try, without the password", async () => {
  h.state = { ...h.state, status: "locked" };
  await open("/vault/all");
  const password = () => document.querySelector("form input") as HTMLInputElement;
  await put(password(), "pw");
  await click("Unlock");
  expect(h.calls).toEqual(["unlock"]);
  expect(password().value).toBe("");
  expect(control("Unlock")).toBeDefined();
});

test("a waiting request shows above the items and in the menu, until it is answered", async () => {
  h.state = { ...h.state, emergencyWaiting: 1 };
  await open("/vault/all");
  expect(text("[data-emergency-waiting]")).toContain("Unless you reject it");
  expect(text(".sidebar-foot")).toContain("1 request for emergency access");
  expect(all("[data-emergency-waiting] button")).toEqual([]);
  h.answers["GET /emergency-access"] = { as_grantor: [grant("requested")], as_grantee: [] };
  await click("Review the request");
  expect(control("Reject request")).toBeDefined();
  expect(text(".rail-status.is-count")).toBe("1");
});

test("with emergency access turned off: the page is still in Settings, a request can be rejected and a contact removed, nothing is confirmed or approved", async () => {
  h.config = { ...h.config, features: ["signed_sharing"] };
  h.answers["GET /emergency-access"] = { as_grantor: [grant("requested")], as_grantee: [] };
  h.answers["POST /emergency-access/g/reject"] = grant("rejected");
  await open("/settings/account");
  await click("Emergency access");
  expect(text()).toContain("Emergency access is turned off on this server");
  expect(text()).toContain("You can still reject a request, end access and remove contacts.");
  expect(all("button").map((b) => b.textContent)).not.toContain("Approve now…");
  expect(control("Remove…")).toBeDefined();
  await click("Reject request");
  expect(h.api.some((r) => r.path === "/emergency-access/g/reject" && r.method === "POST")).toBe(true);
  expect(text(".toast")).toContain("Request rejected");
});

test("the master password for a shorter waiting period is marked too: the extension never offers to save it", async () => {
  h.answers["GET /emergency-access"] = { as_grantor: [grant("accepted")], as_grantee: [] };
  await open("/settings/emergency");
  await click("Change waiting period");
  await put(field("#ea-wait"), "3");
  expect(field("#ea-wait-password")?.closest("[data-passauth-no-save]")).toBeTruthy();
});

test("the fingerprint to read out is on the page the dialog names, and matches what the other side sees", async () => {
  h.answers["GET /emergency-access"] = { as_grantor: [grant("accepted")], as_grantee: [] };
  await open("/settings/emergency");
  expect(text()).toContain("Your key fingerprint");
  expect(text()).toContain("own-key-fingerprint");
  expect(text()).not.toContain("identity-fingerprint");
  await click("Check and confirm…");
  expect(text("dialog")).toContain("fp-key-bob");
  expect(text("dialog")).toContain("open Emergency access");
  expect(text("dialog")).not.toContain("doesn't send email");
});

test("going from one person's vaults straight to another's never shows the first one's items there", async () => {
  const { emptyItem } = await import("@web/lib/types");
  const vaultsOf = (id: string) => ({
    grant: { ...grant("approved"), grantor: { ...person(id), publicKey: "" } },
    vaults: [{ id: "v", name: "Personal" }],
    items: [{ id: `i-${id}`, vaultId: "v", item: { ...emptyItem("login"), name: `Login of ${id}` }, deletedAt: null }],
    failed: 0,
  });
  h.grantors = { one: Promise.resolve(vaultsOf("ann")), two: new Promise(() => {}) };
  await act(async () => root.render(null));
  const router = createMemoryRouter(routes, { initialEntries: ["/emergency/one"] });
  await act(async () => root.render(createElement(RouterProvider, { router })));
  expect(text()).toContain("Login of ann");
  await act(async () => void router.navigate("/emergency/two"));
  expect(text()).not.toContain("Login of ann");
  expect(text()).toContain("Opening…");
});

test("without email the owner is warned, and the contact isn't told that they were emailed", async () => {
  h.config = { ...h.config, email_enabled: false };
  h.answers["GET /emergency-access"] = { as_grantor: [grant("accepted")], as_grantee: [grant("confirmed", { id: "g2", grantor: person("ann"), grantee: person("u") })] };
  h.answers["POST /emergency-access/g2/request"] = { ...grant("requested"), owner_emailed: false };
  await open("/settings/emergency");
  expect(text()).toContain("This server doesn't send email. When a contact asks for access");
  await click("Check and confirm…");
  expect(text("dialog")).toContain("they get access without you knowing");
  await click("Cancel");
  await click("Ask for access…");
  expect(text("dialog")).toContain("sees your request only when they open PassAuth");
  await click("Ask for access");
  expect(text(".toast")).toContain("This server doesn't send email, so tell ann@example.test");
});

// --------------------------------------------------------------- settings

test("the lock time follows the choice, and the server's limit wins", async () => {
  await open("/settings/preferences");
  const select = () => all<HTMLSelectElement>('[aria-labelledby="lock-title"] select')[0];
  expect([...select().options].map((o) => o.value)).toEqual(["1", "5", "15"]);
  expect(select().value).toBe("15");
  expect(text('[aria-labelledby="lock-title"]')).toMatch(/^LockingLock after/);
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
  await put(select(), "5");
  expect(localStorage.getItem("passauth.lockMinutes")).toBe("5");
  await act(async () => vi.advanceTimersByTime(4 * 60_000));
  expect(h.calls).not.toContain("lock");
  await act(async () => vi.advanceTimersByTime(60_000));
  expect(h.calls).toContain("lock");
  vi.useRealTimers();
  h.config = { ...h.config, policies: { max_vault_timeout_minutes: 3 } };
  await open("/settings/preferences");
  expect(select().value).toBe("3");
  expect([...select().options].map((o) => o.value)).toEqual(["1", "3"]);
  // Ten minutes were chosen as the server's limit, which is gone now: the list shows the lock that is in force.
  localStorage.setItem("passauth.lockMinutes", "10");
  h.config = { ...h.config, policies: {} };
  await open("/settings/preferences");
  expect(select().value).toBe("10");
});

test("changing the email address: off with a reason on an older server and while sharing is paused", async () => {
  await open("/settings/account");
  expect(control<HTMLButtonElement>("Change email address").disabled).toBe(true);
  expect(text()).toContain("Update your PassAuth server to change your email address.");
  h.emailProblem = "Sharing is paused on this device, so the address can't be changed here.";
  await open("/settings/account");
  expect(text()).toContain(h.emailProblem);
});

test("changing the email address: the form, a code, a wrong one, and what still names the old address", async () => {
  h.emailProblem = null;
  h.change = { email: "sam@new.test", seq: 1, codeRequired: true, emailSent: true, emailError: null };
  await open("/settings/account");
  await click("Change email address");
  expect(text("dialog")).toContain("You'll sign in with the new address.");
  await click("Continue");
  expect(text("dialog")).toContain("Enter your new email address.");
  await put(field("#new-email"), "Sam@New.test");
  await put(field("#email-change-password"), "pw");
  await click("Continue");
  expect(h.calls).toContain("start Sam@New.test pw");
  expect(text("dialog")).toContain("Enter the code we sent to sam@new.test.");
  await click("Send again");
  expect(h.calls.filter((c) => c === "start Sam@New.test pw")).toHaveLength(2);
  h.confirm = new ApiError(400, "invalid_code", "invalid code");
  await put(field("#email-change-code"), "111111");
  await click("Change email address");
  expect(text("dialog")).toContain("That code didn't work.");
  h.confirm = null;
  await put(field("#email-change-code"), "123456");
  await click("Change email address");
  expect(h.calls).toContain("confirm sam@new.test 123456");
  expect(text("dialog")).toContain("Your email address is now sam@new.test. You can still sign in with sam@example.test.");
  await click("Done");
  expect(all("dialog")).toEqual([]);
});

test("changing the email address: one that was never confirmed isn't said to keep signing in", async () => {
  const { EmailChangeDialog } = await import("../../web/src/components/EmailChange");
  h.change = { email: "sam@new.test", seq: 1, codeRequired: false, emailSent: false, emailError: null };
  const props = { current: "typo@example.test", confirmed: false, mail: false, onChanged: async () => {}, onClose: () => {} };
  await act(async () => root.render(createElement(EmailChangeDialog, props)));
  await put(field("#new-email"), "sam@new.test");
  await put(field("#email-change-password"), "pw");
  await click("Continue");
  await click("Change email address");
  expect(text("dialog")).toContain("typo@example.test was never confirmed, so it no longer signs you in.");
  expect(text("dialog")).not.toContain("You can still sign in");
});

test("changing the email address: a mail that wasn't sent keeps the form, and a server without mail shows the address once more", async () => {
  h.emailProblem = null;
  h.change = { email: "sam@new.test", seq: 1, codeRequired: true, emailSent: false, emailError: "no such mailbox" };
  await open("/settings/account");
  await click("Change email address");
  await put(field("#new-email"), "sam@new.test");
  await put(field("#email-change-password"), "pw");
  await click("Continue");
  expect(text("dialog")).toContain("couldn't send a code to sam@new.test");
  expect(text("dialog")).toContain("no such mailbox");
  expect(field("#new-email").value).toBe("sam@new.test");
  h.change = { ...h.change, codeRequired: false, emailError: null };
  await click("Continue");
  expect(text("dialog")).toContain("This server can't send email, so PassAuth can't check the address.");
  await click("Change email address");
  expect(h.calls).toContain("confirm sam@new.test ");
});

const member = (id: string, role: string, status = "active") => ({ user_id: id, email: `${id}@example.test`, name: "", role, status, public_key: `key-${id}`, key_kind: "sealed", share: {} });
async function manage() {
  await open("/settings/vaults");
  await click("Manage and share");
}

test("a member's access is changed in the list, after a question; never the owner's, and not while their keys changed", async () => {
  h.members = [member("u", "owner"), member("bob", "read")];
  await manage();
  const roles = () => all<HTMLSelectElement>(".member-role");
  expect(roles()).toHaveLength(1);
  await put(roles()[0], "write");
  expect(text("dialog")).toContain('From "Can view" to "Can edit"');
  expect(text("dialog")).toContain("bob-fingerprint");
  expect(h.calls).toEqual([]);
  await click("Change access");
  expect(h.calls).toEqual(["share fam bob write existing"]);
  h.pin = "changed";
  await manage();
  expect(roles()[0].disabled).toBe(true);
});

test("an admin of a vault can't change another admin", async () => {
  h.state = { ...h.state, vaults: [{ id: "fam", name: "Family", role: "admin", kind: "sealed", rosterSeq: 1, key: {} }] };
  h.members = [member("ann", "owner"), member("u", "admin"), member("bob", "admin"), member("kim", "read")];
  await manage();
  expect(all(".member-role").map((s) => s.getAttribute("aria-label"))).toEqual(["Access of bob@example.test"]);
});

test("a vault too large to send: the second step is asked for, never taken by itself", async () => {
  h.members = [member("u", "owner"), member("bob", "read")];
  h.removal = new ApiError(413, "too_large", "x");
  await manage();
  await click("Remove bob@example.test");
  await click("Remove from vault");
  expect(text("dialog")).toContain("nobody was removed");
  expect(text("dialog")).toContain("it works until it is replaced");
  expect(h.calls).toEqual(["remove fam bob"]);
  await click("Remove access, keep the key");
  expect(h.calls).toEqual(["remove fam bob", "drop fam bob"]);
  expect(document.querySelector("dialog")).toBeNull();
});

test("a server that replaces keys in parts: the reason is shown, and what to do afterwards", async () => {
  h.members = [member("u", "owner"), member("bob", "read")];
  h.removal = new RekeyStopped(REKEY_BUSY, true);
  h.inParts = true;
  await manage();
  await click("Remove bob@example.test");
  expect(text("dialog")).toContain("takes their access away in the same step");
  await click("Remove from vault");
  expect(text("dialog")).toContain(`${REKEY_BUSY} Nobody was removed.`);
  expect(text("dialog")).toContain("Then choose Replace vault key here.");
  expect(text("dialog")).not.toContain("make the vault smaller");
  expect(h.calls).toEqual(["remove fam bob"]);
  // Stopped by the user: only said, nothing offered.
  h.removal = new RekeyStopped(REKEY_CANCELLED);
  await click("Cancel");
  await click("Remove bob@example.test");
  await click("Remove from vault");
  expect(text("dialog .alert-error")).toBe(REKEY_CANCELLED);
});

test("a large vault getting a new key: its progress, with Stop until the last step", async () => {
  h.members = [member("u", "owner"), member("bob", "read")];
  const run = { vaultId: "fam", vaultName: "Family", done: 1200, total: 8400, phase: "items", removing: false };
  const now = async (rekeying: object | null, more: object = {}) =>
    act(async () => {
      h.state = { ...h.state, rekeying, ...more };
      for (const fn of h.subs) fn();
    });
  // Above the item list, whoever started it.
  await open("/");
  await now(run);
  expect(text("[data-rekey-notice]")).toContain('Encrypting "Family" again with a new key: 1,200 of 8,400 items. Keep PassAuth open and unlocked until it is done.');
  expect(document.querySelector("[data-rekey-notice] [role=progressbar]")?.getAttribute("aria-valuenow")).toBe("1200");
  await click("Stop");
  expect(h.calls).toEqual(["stop"]);
  await now({ ...run, stopping: true });
  expect(control("Stopping…").disabled).toBe(true);
  // In the vault's card, and what a removal adds.
  await manage();
  await now({ ...run, removing: true });
  expect(text("[data-rekey=fam]")).toContain("Encrypting this vault again");
  expect(text("[data-rekey=fam]")).toContain("They keep access until this is finished.");
  await now({ ...run, done: 8400, phase: "finishing" });
  expect(text("[data-rekey=fam]")).toContain("Finishing. This can take a minute.");
  expect(all("[data-rekey=fam] button")).toEqual([]);
  await now({ ...run, vaultId: "other" });
  expect(document.querySelector("[data-rekey]")).toBeNull();
  // A lock took the page away: said after unlocking, until it is dismissed.
  await now(null, { rekeyNotice: REKEY_LOCKED });
  expect(text("[data-rekey-ended]")).toContain(REKEY_LOCKED);
});

// ------------------------------------------------------------- admin page

const user = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  email: `${id}@example.test`,
  name: "",
  email_verified: 1,
  disabled: 0,
  created_at: 1,
  last_seen: null,
  item_count: 2,
  storage_bytes: 10,
  two_factor: 1,
  ...extra,
});
interface AdminWorld {
  config?: Record<string, unknown>;
  users?: unknown[];
  invites?: unknown[];
  twoStep?: boolean;
  unconfirmed?: number;
  smtp?: unknown;
  answers?: Record<string, [number, unknown]>;
}
/** The admin page at `path`, signed in, with a server of its own; returns the requests it got. */
async function admin(path: string, w: AdminWorld = {}, start = open) {
  sessionStorage.setItem("pa.admin", "session");
  const overview = {
    version: "1",
    users: 1,
    vaults: 1,
    items: 1,
    disk_free_bytes: null,
    users_unconfirmed: w.unconfirmed ?? 0,
    config: {
      domain: location.origin,
      domain_set: true,
      database: "sqlite",
      signups_allowed: false,
      signups_domains: [],
      signups_verify: true,
      smtp_enabled: true,
      admin_login: "password",
      admin_2fa: false,
      admin_networks: false,
      admin_token_hashed: false,
      attachments_storage: true,
      ...w.config,
    },
  };
  const num = (value: number) => ({ min: 0, max: 1000, default: value });
  const settings = {
    log_level: "info",
    log_levels: ["info", "debug"],
    icons: true,
    signups_verify: true,
    smtp: w.smtp ?? null,
    breach_check: true,
    push_enabled: true,
    push_relay_url: "https://push.example.com",
    push_relay_default: "https://push.example.com",
    sends: true,
    send_max_days: 31,
    emergency_access: true,
    ranges: { send_max_days: num(31) },
    switches: {},
  };
  const answers: Record<string, unknown> = {
    "GET /overview": overview,
    "GET /users": { users: w.users ?? [user("ann")] },
    "GET /invites": { invites: w.invites ?? [] },
    "GET /settings": settings,
    "GET /2fa": { enabled: !!w.twoStep, recovery_codes_left: 8 },
  };
  const sent: Call[] = [];
  vi.stubGlobal("fetch", async (url: string, init: { method: string; body?: string }) => {
    const p = String(url).replace("/api/admin", "");
    if (init.method !== "GET") sent.push({ path: p, method: init.method, body: init.body ? JSON.parse(init.body) : undefined });
    const [status, body] = w.answers?.[`${init.method} ${p}`] ?? [200, answers[`${init.method} ${p}`] ?? { ok: true }];
    return new Response(JSON.stringify(body), { status });
  });
  await start(path);
  await act(async () => new Promise((r) => setTimeout(r, 0)));
  return sent;
}

test("Features: one save button sends every change of the page at once", async () => {
  const sent = await admin("/admin/features");
  const saves = () => all<HTMLButtonElement>("button[type=submit]");
  expect(saves().map((b) => b.textContent)).toEqual(["Save changes"]);
  const toggle = (label: string) =>
    act(async () =>
      all("label.setting")
        .find((l) => l.textContent?.startsWith(label))
        ?.querySelector("input")
        ?.click(),
    );
  await toggle("Show website icons");
  await toggle("Allow Send");
  await put(field("input[type=url]"), "http://insecure.example.com");
  await click("Save changes");
  expect(sent).toEqual([]);
  expect(text(".save-bar .alert-error")).not.toBe("");
  await put(field("input[type=url]"), "https://relay.example.org/");
  expect(text(".save-bar")).toContain("3 changes not saved yet");
  await click("Save changes");
  expect(sent).toEqual([{ path: "/settings", method: "PUT", body: { icons: false, sends: false, push_relay_url: "https://relay.example.org" } }]);
});

test("Invitations: the link is always there, and a failed email is said with its reason", async () => {
  const link = `${location.origin}/register?email=kim%40example.test#invite=tok-1`;
  const sent = await admin("/admin/invitations", {
    invites: [{ email: "lee@example.test", created_at: 1, expires_at: 9e9, link: `${location.origin}/register?email=lee%40example.test` }],
    answers: { "POST /invites": [200, { invited: "kim@example.test", email_sent: false, email_error: "the mail server refused the address", link }] },
  });
  await put(field("input[type=email]"), "kim@example.test");
  await click("Send invitation");
  expect(text("[role=status].alert-warn")).toContain("the email wasn't sent. The mail server refused the address. Send them this link yourself:");
  expect(text("[role=status].alert-warn code")).toBe(link);
  const copied: string[] = [];
  vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText: async (t: string) => void copied.push(t) } });
  await click("Copy link for lee@example.test");
  expect(copied).toEqual([`${location.origin}/register?email=lee%40example.test`]);
  await click("Send again: invitation for lee@example.test");
  expect(sent.map((c) => c.body)).toEqual([{ email: "kim@example.test" }, { email: "lee@example.test" }]);
});

test("Invitations without email: a link with a secret is shown once, and the list offers a new one instead of half of it", async () => {
  const invites = [
    { email: "lee@example.test", created_at: 1, expires_at: 9e9, link: `${location.origin}/register?email=lee%40example.test`, link_complete: false },
    { email: "old@example.test", created_at: 1, expires_at: 9e9, link: `${location.origin}/register?email=old%40example.test`, link_complete: true },
  ];
  const link = `${location.origin}/register?email=lee%40example.test#invite=tok-2`;
  const sent = await admin("/admin/invitations", {
    config: { smtp_enabled: false },
    invites,
    answers: { "POST /invites": [200, { invited: "lee@example.test", email_sent: false, email_error: null, link }] },
  });
  expect(all("[aria-label^='Copy link']").map((b) => b.getAttribute("aria-label"))).toEqual(["Copy link for old@example.test"]);
  expect(text("[aria-label='Open invitations']")).toContain("Its link was shown when it was made.");
  await click("New link: invitation for lee@example.test");
  expect(sent.map((c) => c.body)).toEqual([{ email: "lee@example.test" }]);
  expect(text("[role=status].alert-ok")).toContain("It isn't shown again, so send it to them now:");
  expect(text("[role=status].alert-ok code")).toBe(link);
});

test("DOMAIN left at its default is said on Overview, Email delivery and Invitations, and links use this page's address", async () => {
  vi.stubGlobal("location", new URL("https://vault.example.test/admin"));
  const invites = [{ email: "lee@example.test", created_at: 1, expires_at: 9e9, link: "http://localhost:8080/register?email=lee%40example.test" }];
  for (const page of ["overview", "email", "invitations"]) {
    await admin(`/admin/${page}`, { config: { domain: "http://localhost:8080", domain_set: false }, invites });
    expect(field("[data-domain-problem]")?.dataset.domainProblem, page).toBe("broken");
    expect(text("[data-domain-problem] code.grow"), page).toBe("DOMAIN=https://vault.example.test");
  }
  const copied: string[] = [];
  vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText: async (t: string) => void copied.push(t) } });
  await click("Copy link for lee@example.test");
  expect(copied).toEqual(["https://vault.example.test/register?email=lee%40example.test"]);
});

test("People who signed up while the admin page was open show when the list is opened", async () => {
  const users = [user("ann")];
  await admin("/admin/features", { users });
  users.push(user("new"));
  await act(async () =>
    all("nav a")
      .find((a) => a.textContent?.startsWith("Users"))
      ?.click(),
  );
  await act(async () => new Promise((r) => setTimeout(r, 0)));
  expect(text("main")).toContain("new@example.test");
});

test("The admin's activity log has words for everything the server writes", async () => {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "../../crates/server/src");
  const written = readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".rs") && !f.startsWith("tests"))
    .flatMap((f) => [...readFileSync(join(dir, f), "utf8").matchAll(/Event::new\(\s*"([^"]+)"/g)].map((m) => m[1]));
  const known = new Set(EVENT_TYPES.flatMap((c) => c.types.map(([type]) => type)));
  expect(written.length).toBeGreaterThan(40);
  expect(written.filter((type) => !known.has(type))).toEqual([]);
});

test("a generated password is one block of text, so it wraps like one", async () => {
  await open("/generator");
  const output = field("output.gen-output");
  expect(output?.childNodes.length).toBe(1);
  expect(output?.textContent?.length).toBeGreaterThan(8);
});

test("Users: search and filters, and what helps an account that never confirmed its address", async () => {
  const users = [user("ann"), user("bob", { two_factor: 0 }), user("kim", { email_verified: 0, name: "Kim Lee" })];
  const sent = await admin("/admin/users", {
    users,
    answers: { "POST /users/kim/email/resend": [200, { ok: true, email_sent: false, email_error: "connection refused" }] },
  });
  const rows = () => all(".users-table .row-title").map((r) => r.textContent);
  await put(field(".inline-form select"), "no-two-step");
  expect(rows()).toEqual(["bob@example.test"]);
  await put(field(".inline-form select"), "all");
  await put(field("input[type=search]"), "lee");
  expect(rows()).toEqual(["Kim Lee"]);
  expect(text(".card-head")).toContain("1 of 3 accounts");
  await click("Manage kim@example.test");
  await click("Resend confirmation");
  expect(text(".alert-error")).toBe("The email to kim@example.test wasn't sent. Connection refused.");
  await click("Mark email as confirmed…");
  expect(text("dialog")).toContain("Others on this server can then find the account by this address");
  expect(sent.map((c) => c.path)).toEqual(["/users/kim/email/resend"]);
  await click("Mark as confirmed");
  expect(sent.map((c) => c.path)).toEqual(["/users/kim/email/resend", "/users/kim/email/confirm"]);
});

test("accounts made through an invitation without its link: said to need the confirmation, whatever the settings are", async () => {
  const kim = user("kim", { email_verified: 0, invite_unproven: 1 });
  // An older server leaves the field out.
  const lee = user("lee", { email_verified: 0 });
  const note = async (id: string, smtp: boolean) => {
    await admin("/admin/users", { users: [kim, lee], config: { smtp_enabled: smtp } });
    await click(`Manage ${id}@example.test`);
    return all(".users-table p.small").map((p) => p.textContent);
  };
  expect(await note("kim", false)).toEqual(["Made through an invitation without its link: this account can't sign in until you mark its email as confirmed."]);
  expect(await note("kim", true)).toEqual(["Made through an invitation without its link: this account can't sign in until its address is confirmed, by the emailed link or by you."]);
  expect(await note("lee", false)).toEqual(["Email is off, so no confirmation link can be sent. The account can sign in without it."]);
  expect(await note("lee", true)).toEqual([]);

  const unproven = "1 account made through an invitation without its link can't sign in until its address is confirmed, whatever the settings are.";
  await admin("/admin/signups", { users: [kim, lee], unconfirmed: 2, config: { smtp_enabled: false } });
  expect(text("[role=note].alert-info.small")).toBe(`1 account hasn't confirmed its address. While email is off, that doesn't stop anyone from signing in. ${unproven}`);
  await admin("/admin/signups", { users: [kim], unconfirmed: 1, config: { smtp_enabled: false } });
  expect(text("[role=note].alert-info.small")).toBe(unproven);
  await admin("/admin/email", { users: [kim, lee], unconfirmed: 2, smtp: { host: "mail.example.test", port: 587, security: "starttls", username: "", from: "a@example.test", password_set: false } });
  await click("Turn off email");
  expect(text("dialog")).toContain("1 account hasn't confirmed its address. It can sign in without it while email is off");
  expect(text("dialog")).toContain(unproven);
});

test("Users: an account's former addresses are listed, and released after a warning", async () => {
  const sent = await admin("/admin/users", { users: [user("ann", { former_emails: ["old+1@example.test"] }), user("bob")] });
  await click("Manage ann@example.test");
  expect(text(".row-detail")).toContain("Former addressesold+1@example.test");
  await click("Release old+1@example.test");
  expect(text("dialog")).toContain("Someone else can then use this address. Signing in to this account with it stops working.");
  expect(sent).toEqual([]);
  await click("Release address");
  expect(sent.map((c) => [c.method, c.path])).toEqual([["DELETE", "/users/ann/former-emails/old%2B1%40example.test"]]);
  await click("Manage bob@example.test");
  expect(text(".row-detail")).not.toContain("Former addresses");
});

test("Users: with email off the resend button stays, off, with the reason; an empty list leads to Invitations", async () => {
  await admin("/admin/users", { users: [user("kim", { email_verified: 0 })], config: { smtp_enabled: false } });
  await click("Manage kim@example.test");
  expect(control("Resend confirmation").disabled).toBe(true);
  expect(text(".row-detail")).toContain("Email is off");
  await admin("/admin/users", { users: [] });
  await click("Invite someone");
  expect(text("#section-title")).toBe("Invitations");
});

test("Overview: the setup list, hidden for good on request; open sign-ups are still named then", async () => {
  vi.stubGlobal("location", new URL("https://vault.example.test/admin"));
  const config = { domain: "https://vault.example.test", signups_allowed: true, smtp_enabled: false };
  await admin("/admin/overview", { config });
  expect(text("[data-setup]")).toContain("1 of 5 done.");
  expect(field("[data-open-signups]")).toBeNull();
  await act(async () => field("[data-setup] input[type=checkbox]")?.click());
  expect(text("[data-setup]")).toContain("2 of 5 done.");
  await click("Hide this list");
  expect(field("[data-setup]")).toBeNull();
  expect(text("[data-open-signups]")).toContain("Anyone who finds this server can create an account.");
  await admin("/admin/overview", { config });
  expect(field("[data-setup]")).toBeNull();
});

test("Overview: a plain-text admin token and a missing folder for files are said, only when they apply", async () => {
  await admin("/admin/overview", { config: { admin_login: "token", attachments_storage: false } });
  expect(text()).toContain("stored as plain text");
  expect(text()).toContain("no folder it can write attachment files to");
  await admin("/admin/overview", { config: { admin_login: "token", admin_token_hashed: true } });
  expect(text()).toContain("You sign in with ADMIN_TOKEN");
  expect(text()).not.toContain("plain text");
  await admin("/admin/overview");
  expect(text()).not.toContain("ADMIN_TOKEN");
  expect(text()).not.toContain("attachment files");
});
