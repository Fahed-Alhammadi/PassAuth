// @vitest-environment happy-dom
// The inline menu's page (inline/main.ts) with passkeys for a sign-in the page keeps open: they come first, marked as
// passkeys, and only a click the gate accepts signs in.

import { beforeEach, expect, test, vi } from "vitest";
import type { InlineItems } from "../src/shared/types";

const h = vi.hoisted(() => ({ calls: [] as unknown[], items: {} as unknown, ok: true }));
vi.mock("../src/shared/dom/frame-channel", () => ({ onFocusRequest: () => () => {}, reportTouch: () => {}, receiveNonce: (take: (nonce: string) => Promise<boolean>) => void take("nonce-1234") }));
vi.mock("../src/content/guard", () => ({ againHint: () => "Click again", inputKind: () => "mouse", clickGate: () => ({ ok: () => h.ok, keysArmed: () => true, armKeys: () => {} }) }));
vi.mock("../src/shared/protocol", () => ({
  callInline: async (type: string, req: unknown) => {
    h.calls.push([type, req]);
    return type === "inline:items" ? h.items : undefined;
  },
}));

const item = (id: string, name: string, subtitle: string) => ({ id, name, subtitle, host: "" }) as InlineItems["items"][number];

beforeEach(() => {
  h.calls.length = 0;
  document.body.innerHTML = '<main id="menu"></main>';
  vi.spyOn(window, "top", "get").mockReturnValue({} as Window);
});

test("passkeys first, then the logins; a click signs in with that passkey, once the frame could be seen", async () => {
  h.items = {
    server: "https://vault.test",
    theme: "system",
    showIcons: false,
    locked: false,
    kind: "login",
    site: "shop.example",
    items: [item("a", "Shop", "alex@example.com")],
    passkeys: [{ id: "AQID", item: item("a", "Shop", "alex") }],
  } satisfies InlineItems;
  await import("../src/inline/main");
  await vi.waitFor(() => expect(document.querySelectorAll("[role=option]")).toHaveLength(2));
  const rows = [...document.querySelectorAll<HTMLElement>("[role=option]")];
  expect(rows.map((r) => r.textContent)).toStrictEqual(["ShopalexPasskey", "Shopalex@example.com"]);
  expect(document.querySelector("[role=listbox]")?.getAttribute("aria-label")).toBe("1 passkey and 1 login for shop.example");
  const press = () => {
    const e = new MouseEvent("click", { bubbles: true });
    Object.defineProperty(e, "isTrusted", { value: true });
    rows[0]?.dispatchEvent(e);
  };
  h.ok = false;
  press();
  expect(h.calls).toHaveLength(1);
  h.ok = true;
  press();
  expect(h.calls.at(-1)).toStrictEqual(["inline:passkey", { nonce: "nonce-1234", id: "AQID" }]);
});
