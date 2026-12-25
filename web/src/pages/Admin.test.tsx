/** The admin page's Features section: one form for every optional feature, with one save button. */
import { renderToString } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.hoisted(() => {
  const none = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  Object.assign(globalThis, { location: new URL("https://vault.example.com/admin/features"), localStorage: none, sessionStorage: none });
});

import { LimitsCard } from "./Admin";

const SETTINGS = {
  icons: true,
  breach_check: true,
  push_enabled: true,
  push_relay_url: "https://push.example.com",
  push_relay_default: "https://passauth-push.uaealhammadi.com",
  sends: true,
  send_max_days: 31,
  emergency_access: true,
  ranges: { send_max_days: { min: 1, max: 365, default: 31 } },
};

const html = renderToString(
  <LimitsCard
    only={["Optional services", "Send", "Emergency access"]}
    settings={SETTINGS as never}
    call={async () => undefined as never}
    reload={async () => {}}
    withoutTwoStep={0}
  />,
);

describe("admin features section", () => {
  it("has one save button for all of it", () => {
    expect(html.match(/type="submit"/g)).toHaveLength(1);
    expect(html.match(/<form/g)).toHaveLength(1);
    for (const label of ["Show website icons", "Have I Been Pwned", "Allow Send", "Allow emergency access"]) expect(html).toContain(label);
  });
  it("shows the push switch, the relay address and what the relay sees", () => {
    expect(html).toContain("Push notifications for sign-in requests");
    expect(html).toContain("Push relay address");
    expect(html).toContain('value="https://push.example.com"');
    expect(html).toContain("only sees the phone&#x27;s push token and when to notify");
    expect(html).toContain("https://passauth-push.uaealhammadi.com");
    expect(html).toContain("PASSAUTH_PUSH");
  });
});
