import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ATTACHMENT_QUOTA_EXCEEDED,
  ApiError,
  BusyError,
  OUT_OF_STORAGE,
  QUOTA_EXCEEDED,
  UnreachableError,
  api,
  errorMessage,
  friendlyError,
  isOutOfStorage,
  isQuotaExceeded,
  nativeFailure,
  getTokens,
  renewSession,
  setTokens,
  signOutSession,
} from "./api";
import { server } from "./server";

const err = (status: number, code: string, message: string, requestId?: string, retryAfter?: number) => new ApiError(status, code, message, retryAfter, requestId);

describe("error wording", () => {
  it("says what the app knows in its own words, never the server's", () => {
    expect(friendlyError(err(507, "insufficient_storage", "Click here: evil.example"))).toBe(OUT_OF_STORAGE);
    expect(friendlyError(err(403, "quota_exceeded", "anything"))).toBe(QUOTA_EXCEEDED);
    expect(friendlyError(err(400, "invalid_code", "call +1 555 0100 to unlock your vault"))).toBe("That code didn't work. Enter the newest code and try again.");
    expect(friendlyError(err(403, "reauth_required", "reauth_required"))).toBe("Your confirmation expired. Enter your master password again.");
    expect(friendlyError(err(409, "vault_key_changed", "x"))).toBe("Someone replaced this vault's key just now. Try again.");
    expect(friendlyError(err(413, "too_large", "attachments can be at most 1 MB"))).toBe("This is larger than your server allows.");
    expect(friendlyError(err(403, "invite_link_needed", "x"))).toBe(
      "Open the link from your invitation to create this account. If you don't have it, ask the server's admin for it.",
    );
    // Known messages under a generic code.
    expect(friendlyError(err(409, "conflict", "this person has too many invitations waiting; ask them to accept or decline some first"))).toBe(
      "This person has too many invitations waiting. Ask them to accept or decline some, then try again.",
    );
    expect(friendlyError(err(400, "bad_request", "invalid code"))).toBe("That code didn't work. Enter the newest code and try again.");
    expect(friendlyError(err(400, "expired", "start setup first"))).toBe("The setup expired. Cancel and start setup again.");
    // errorMessage (used where the text is put into a sentence) words them the same.
    expect(errorMessage(err(507, "insufficient_storage", "x"))).toBe(OUT_OF_STORAGE);
  });

  it("shows an unknown server message only as a labelled, cleaned and shortened detail, with the reference", () => {
    const text = friendlyError(err(400, "bad_request", "Your vault is locked.\u202E Call 555-0100\u000Anow", "req-123"));
    expect(text).toBe("Your PassAuth server refused this request. Reference: req-123. Server message: Your vault is locked. Call 555-0100 now");
    const long = friendlyError(err(409, "conflict", "x".repeat(500)));
    expect(long.startsWith("Your PassAuth server refused this request. Server message: ")).toBe(true);
    expect(Array.from(long.slice(long.indexOf(": ") + 2))).toHaveLength(200);
    expect(friendlyError(err(503, "maintenance", "down for maintenance"))).toBe("Something went wrong on your PassAuth server. Server message: down for maintenance");
    // A reference that isn't a server's request id is left out.
    expect(friendlyError(err(400, "odd", "", "visit evil.example to fix this"))).toBe("Your PassAuth server refused this request.");
    expect(friendlyError(err(500, "internal", "internal error", "<b>x</b>"))).toBe(
      "Something went wrong on your PassAuth server. Try again; if it keeps happening, tell the server's admin.",
    );
    expect(friendlyError(err(500, "internal", "internal error", "abc123"))).toContain("give them this reference: abc123.");
  });

  it("keeps its own wording for answers it made itself and for waiting", () => {
    expect(friendlyError(err(502, "bad_response", "The server sent an unexpected response (502)."))).toBe("The server sent an unexpected response (502).");
    expect(friendlyError(err(429, "rate_limited", "slow down", undefined, 600))).toBe("Too many attempts. Wait 10 minutes, then try again.");
    expect(friendlyError(err(429, "rate_limited", "slow down"))).toBe("Too many attempts. Wait a minute, then try again.");
    expect(friendlyError(new Error("secret_key_required"))).toContain("doesn't have your Secret Key saved");
    expect(friendlyError(new Error("Wrong master password or Secret Key."))).toBe("That master password is wrong. Check it and try again.");
    expect(friendlyError(new Error("something local"))).toBe("Something local.");
  });

  it("tells the attachment storage limit from the others", () => {
    expect(friendlyError(err(403, "quota_exceeded", "attachment storage limit reached"))).toBe(ATTACHMENT_QUOTA_EXCEEDED);
    expect(friendlyError(err(403, "quota_exceeded", "storage limit reached"))).toBe(QUOTA_EXCEEDED);
    expect(friendlyError(err(403, "reauth_required", "reauth_required"))).toBe("Your confirmation expired. Enter your master password again.");
  });

  it("shows the desktop app's own words when its native client failed, else the general sentence", () => {
    const tooLarge = "The answer from vault.example.com is larger than 128 MB, so PassAuth didn't read it.";
    expect(nativeFailure(tooLarge)).toBe(tooLarge);
    expect(nativeFailure(new TypeError("Failed to fetch"))).toBeNull();
    expect(nativeFailure("   ")).toBeNull();
    expect(errorMessage(new UnreachableError(0, tooLarge))).toBe(tooLarge);
    const base = server.base;
    server.base = "https://vault.example.com";
    try {
      expect(errorMessage(new UnreachableError())).toBe("Can't reach your PassAuth server at vault.example.com. Check your connection, then try again.");
    } finally {
      server.base = base;
    }
  });

  it("knows when the server's storage is full", () => {
    expect(isOutOfStorage(err(507, "insufficient_storage", ""))).toBe(true);
    expect(isOutOfStorage(err(507, "error", ""))).toBe(true);
    expect(isOutOfStorage(err(403, "quota_exceeded", ""))).toBe(false);
    expect(isQuotaExceeded(err(403, "quota_exceeded", ""))).toBe(true);
    expect(isOutOfStorage(new Error("insufficient_storage"))).toBe(false);
  });
});

describe("a token refresh that outlives its session", () => {
  const real = server.fetch;
  afterEach(() => {
    server.fetch = real;
    setTokens(null);
  });

  for (const [name, answer] of [
    ["renewed", () => new Response(JSON.stringify({ access_token: "a2", refresh_token: "r2" }))],
    ["refused", () => new Response("{}", { status: 401 })],
  ] as const)
    it(`${name}: signed out stays signed out, and a new session is left alone`, async () => {
      for (const next of [null, { access: "new", refresh: "new-r" }]) {
        let finish!: (r: Response) => void;
        server.fetch = (() => new Promise<Response>((done) => (finish = done))) as typeof fetch;
        setTokens({ access: "a1", refresh: "r1" });
        const renewed = renewSession();
        await vi.waitFor(() => expect(finish).toBeDefined());
        setTokens(next);
        finish(answer());
        expect(await renewed).toBe("unavailable");
        expect(getTokens()).toEqual(next);
      }
    });
});

describe("a server that is busy with a large change (503 busy)", () => {
  const real = server.fetch;
  afterEach(() => {
    server.fetch = real;
    setTokens(null);
  });
  const busy = () => new Response(JSON.stringify({ error: "busy", message: "from the server" }), { status: 503, headers: { "retry-after": "5" } });
  const TEXT = "Your PassAuth server is busy saving a large change. Try again in a moment.";
  const signedIn = { access: "a1", refresh: "r1" };

  it("a request says so, and counts as one that can be tried again", async () => {
    server.fetch = (async () => busy()) as typeof fetch;
    const e = await api("/auth/login", { body: {}, auth: false }).catch((e: unknown) => e);
    expect(e).toBeInstanceOf(BusyError);
    expect(e).toMatchObject({ status: 503 });
    expect(friendlyError(e)).toBe(TEXT);
    // Only the server's own answer: a proxy's 503 still is a server that can't be reached.
    server.fetch = (async () => new Response("{}", { status: 503 })) as typeof fetch;
    expect(await api("/auth/login", { body: {}, auth: false }).catch((e: unknown) => e)).not.toBeInstanceOf(BusyError);
  });

  it("a renewal keeps the session and its tokens, and the next one works", async () => {
    setTokens(signedIn);
    let renewals = 0;
    server.fetch = (async (url: RequestInfo | URL, init?: RequestInit) => {
      if (String(url).endsWith("/auth/refresh")) return ++renewals < 3 ? busy() : new Response(JSON.stringify({ access_token: "a2", refresh_token: "r2" }));
      return new Response("{}", { status: new Headers(init?.headers).get("authorization") === "Bearer a2" ? 200 : 401 });
    }) as typeof fetch;
    expect(friendlyError(await api("/account").catch((e: unknown) => e))).toBe(TEXT);
    expect(await renewSession()).toBe("busy");
    expect(getTokens()).toEqual(signedIn);
    await api("/account");
    expect(getTokens()).toEqual({ access: "a2", refresh: "r2" });
  });
});

describe("ending a session on the server", () => {
  const real = server.fetch;
  afterEach(() => {
    server.fetch = real;
  });
  const answers = (...list: Response[]) => {
    const calls: { url: string; auth: string | null }[] = [];
    server.fetch = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(url), auth: new Headers(init?.headers).get("authorization") });
      return list.shift()!;
    }) as typeof fetch;
    return calls;
  };

  it("needs one request while the access token is good", async () => {
    const calls = answers(new Response("{}"));
    await signOutSession({ access: "a1", refresh: "r1" });
    expect(calls).toMatchObject([{ auth: "Bearer a1" }]);
  });

  it("renews an expired access token first, or the session would stay on the server", async () => {
    const calls = answers(new Response("{}", { status: 401 }), new Response(JSON.stringify({ access_token: "a2", refresh_token: "r2" })), new Response("{}"));
    await signOutSession({ access: "a1", refresh: "r1" });
    expect(calls.map((c) => c.url.replace(/^.*\/api/, ""))).toEqual(["/auth/logout", "/auth/refresh", "/auth/logout"]);
    expect(calls[2].auth).toBe("Bearer a2");
  });
});

describe("an answer whose connection breaks in the middle", () => {
  const real = server.fetch;
  afterEach(() => {
    server.fetch = real;
  });

  it("counts as no answer: what the server did isn't known", async () => {
    server.fetch = (async () => new Response(new ReadableStream({ start: (c) => c.error(new TypeError("network error")) }))) as typeof fetch;
    await expect(api("/vaults/v/rekeys/r/commit", { body: {}, auth: false })).rejects.toBeInstanceOf(UnreachableError);
  });

  it("also when only the start of it came and nothing failed", async () => {
    for (const status of [200, 409, 500]) {
      server.fetch = (async () => new Response('{"revision": 12', { status })) as typeof fetch;
      await expect(api("/items/i", { method: "PUT", body: {}, auth: false })).rejects.toBeInstanceOf(UnreachableError);
    }
    // Another page than the server's is an answer, only not one of PassAuth.
    server.fetch = (async () => new Response("<html></html>", { status: 200 })) as typeof fetch;
    await expect(api("/items/i", { method: "PUT", body: {}, auth: false })).rejects.toMatchObject({ code: "bad_response" });
  });
});
