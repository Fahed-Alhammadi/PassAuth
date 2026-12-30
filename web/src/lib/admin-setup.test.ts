import { describe, expect, it } from "vitest";
import { domainProblem, inviteLink, publicDomain, setupSteps, signupsOpenToAll } from "./admin-setup";

const PAGE = "https://vault.example.com";
const DEFAULT = "http://localhost:8080";

describe("DOMAIN against the address of the page", () => {
  it("is broken when it only opens on the server itself, or is no address", () => {
    for (const d of [DEFAULT, "http://127.0.0.1:8080", "http://[::1]:8080", "vault.example.com", ""]) expect(domainProblem(d, PAGE), d).toBe("broken");
    expect(domainProblem(DEFAULT, "http://192.168.1.5:8080")).toBe("broken");
  });
  it("only differs when it is another real address", () => {
    expect(domainProblem(PAGE, "http://192.168.1.5:8080")).toBe("differs");
    expect(domainProblem("http://vault.example.com", PAGE)).toBe("differs");
  });
  it("is fine when it is the same, and a page opened on the server itself says nothing", () => {
    expect(domainProblem(PAGE, PAGE)).toBeNull();
    expect(domainProblem(DEFAULT, DEFAULT)).toBeNull();
    expect(domainProblem(DEFAULT, "http://localhost:9000")).toBeNull();
    expect(domainProblem(PAGE, "http://127.0.0.1:8080")).toBeNull();
  });
  it("knows a public address", () => {
    expect([PAGE, DEFAULT, "nonsense"].map(publicDomain)).toEqual([true, false, false]);
  });
});

describe("the link of an invitation", () => {
  const link = (domain: string, domain_set = true, origin = PAGE) => inviteLink(`${domain}/register?email=a%2Bb%40example.com`, "a+b@example.com", { domain, domain_set }, origin);
  it("is the server's, unless that can't work for the person invited", () => {
    expect(link(PAGE)).toBe(`${PAGE}/register?email=a%2Bb%40example.com`);
    expect(link(PAGE, true, "http://192.168.1.5:8080")).toBe(`${PAGE}/register?email=a%2Bb%40example.com`);
    expect(link(DEFAULT)).toBe(`${PAGE}/register?email=a%2Bb%40example.com`);
    expect(link(DEFAULT, false, "http://localhost:9000")).toBe("http://localhost:9000/register?email=a%2Bb%40example.com");
  });
  it("keeps the invitation's secret, whichever address it gets", () => {
    const secret = (domain: string, origin = PAGE) =>
      inviteLink(`${domain}/register?email=a%2Bb%40example.com#invite=tok-1`, "a+b@example.com", { domain, domain_set: true }, origin);
    expect(secret(PAGE)).toBe(`${PAGE}/register?email=a%2Bb%40example.com#invite=tok-1`);
    expect(secret(DEFAULT)).toBe(`${PAGE}/register?email=a%2Bb%40example.com#invite=tok-1`);
    // A DOMAIN without https:// makes a link that is no address.
    expect(secret("vault.example.com")).toBe(`${PAGE}/register?email=a%2Bb%40example.com#invite=tok-1`);
  });
});

describe("the setup list", () => {
  const fresh = { domain: DEFAULT, domain_set: false, signups_allowed: true, signups_domains: [], smtp_enabled: false };
  const open = (...args: Parameters<typeof setupSteps>) => setupSteps(...args).flatMap((x) => (x.done ? [] : [x.step]));
  it("starts with everything open and ends empty; only the admin ticks backups", () => {
    expect(open(fresh, false, false)).toEqual(["address", "signups", "email", "two-step", "backups"]);
    const done = { ...fresh, domain: PAGE, domain_set: true, signups_allowed: false, smtp_enabled: true };
    expect(open(done, true, false)).toEqual(["backups"]);
    expect(open(done, true, true)).toEqual([]);
  });
  it("sign-ups limited to email domains aren't open to anyone", () => {
    expect(signupsOpenToAll({ signups_allowed: true, signups_domains: ["example.com"] })).toBe(false);
    expect(signupsOpenToAll({ signups_allowed: true, signups_domains: [] })).toBe(true);
  });
});
