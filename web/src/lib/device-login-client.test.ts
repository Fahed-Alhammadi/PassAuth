/** Answering a sign-in request when the server's answer gets lost (the rules themselves are in device-login.test.ts). */
import { afterEach, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({ notice: (_n: unknown) => {}, answer: null as Error | null, listed: [] as unknown[] }));
vi.mock("../wasm/passauth_core", () => ({}));
vi.mock("./api", async (importOriginal) => {
  const config = { features: ["login_with_device"] };
  return {
    ...(await importOriginal<object>()),
    knownPublicConfig: () => config,
    loadPublicConfig: async () => config,
    api: async (path: string) => {
      if (path === "/account/auth-requests") return { requests: h.listed };
      if (h.answer) throw h.answer;
      return {};
    },
  };
});
vi.mock("./vault", () => ({
  getState: () => ({ status: "unlocked", userId: "u" }),
  onVaultChange: () => () => {},
  onLiveNotice: (fn: (n: unknown) => void) => void (h.notice = fn),
}));

const { UnreachableError } = await import("./api");
const { answerSignInRequest, onShownRequestEnded, refreshSignInRequests } = await import("./device-login-client");
const { readSignInRequests } = await import("./device-login");
afterEach(() => vi.useRealTimers());

it("a denial that didn't arrive doesn't hide that another app answered the request then", async () => {
  vi.useFakeTimers();
  const now = Math.floor(Date.now() / 1000);
  h.listed = [{ id: "r1", public_key: "k", challenge: "c", device_name: "Phone", device_kind: "ios", created_at: now, expires_at: now + 600 }];
  await refreshSignInRequests();
  const ended = vi.fn();
  onShownRequestEnded(ended);
  h.answer = new UnreachableError();
  const [req] = readSignInRequests({ requests: h.listed });
  await expect(answerSignInRequest(req, null)).rejects.toThrow(UnreachableError);
  h.notice({ type: "auth_request_answered", id: "r1" });
  expect(ended).toHaveBeenCalledWith("answered");
});
