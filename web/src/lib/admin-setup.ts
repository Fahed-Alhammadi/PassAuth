/**
 * The admin page's checks of how the server is set up: whether links in emails lead to the address people open
 * (`DOMAIN`), the link of an invitation, and the "Finish setting up" list on the Overview.
 *
 * Pure but for the list's two marks kept in this browser; unit-tested in `admin-setup.test.ts`.
 */
import { localGet, localSet } from "./local-store";

/** `GET /admin/overview` `config`, as far as the checks need it. */
export interface SetupConfig {
  domain: string;
  /** False: `DOMAIN` isn't set, and `domain` is the default (http://localhost:8080). */
  domain_set: boolean;
  signups_allowed: boolean;
  signups_domains: string[];
  smtp_enabled: boolean;
}

const parse = (address: string): URL | null => {
  try {
    const u = new URL(address);
    return u.protocol === "http:" || u.protocol === "https:" ? u : null;
  } catch {
    return null;
  }
};
/** An address that only opens on the computer the server runs on. */
const isLocal = (u: URL): boolean => u.hostname === "localhost" || u.hostname.endsWith(".localhost") || u.hostname === "[::1]" || /^127\./.test(u.hostname);

/**
 * What is wrong with `DOMAIN`, seen from the address this page was opened at (`origin`), or null:
 * - `broken`: links can't work for anyone else: it is this computer's own address (or no address at all) while the
 *   page came from another one;
 * - `differs`: a real address, but another one than this page's, which may be on purpose (opened in the local network).
 * A page opened on the server itself says nothing about the address others use.
 */
export function domainProblem(domain: string, origin: string): "broken" | "differs" | null {
  const page = parse(origin);
  if (!page) return null;
  const set = parse(domain);
  if (!set) return "broken";
  if (set.origin === page.origin) return null;
  if (isLocal(page)) return null;
  return isLocal(set) ? "broken" : "differs";
}

/** Whether `DOMAIN` is an address other people can open. */
export function publicDomain(domain: string): boolean {
  const set = parse(domain);
  return set !== null && !isLocal(set);
}

/**
 * The link to pass on for an invitation: the server's as it is, or the same one at this page's address when the server's
 * can't work. Everything from the page's path on comes along: newer servers put the invitation's secret after the "#".
 */
export function inviteLink(link: string, email: string, config: Pick<SetupConfig, "domain" | "domain_set">, origin: string): string {
  if (config.domain_set && domainProblem(config.domain, origin) !== "broken") return link;
  const at = link.lastIndexOf("/register?");
  return origin + (at < 0 ? `/register?email=${encodeURIComponent(email)}` : link.slice(at));
}

/** Anyone who finds the address can make an account. */
export const signupsOpenToAll = (c: Pick<SetupConfig, "signups_allowed" | "signups_domains">): boolean => c.signups_allowed && c.signups_domains.length === 0;

export type SetupStep = "address" | "signups" | "email" | "two-step" | "backups";

/** The steps of a new server, in order, and whether each is done. Only the admin knows about backups (`backups`). */
export function setupSteps(config: SetupConfig, adminTwoStep: boolean, backups: boolean): { step: SetupStep; done: boolean }[] {
  return [
    { step: "address", done: publicDomain(config.domain) },
    { step: "signups", done: !signupsOpenToAll(config) },
    { step: "email", done: config.smtp_enabled },
    { step: "two-step", done: adminTwoStep },
    { step: "backups", done: backups },
  ];
}

const HIDDEN = "pa.admin-setup-hidden";
const BACKUPS = "pa.admin-setup-backups";
export const setupMarks = () => ({ hidden: localGet(HIDDEN) === "1", backups: localGet(BACKUPS) === "1" });
export const hideSetup = () => localSet(HIDDEN, "1");
export const markBackups = (done: boolean) => localSet(BACKUPS, done ? "1" : null);
