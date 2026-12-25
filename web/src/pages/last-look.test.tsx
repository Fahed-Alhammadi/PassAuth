/** Small things a page must say right: hints of empty columns, who signed an invitation, and where a security key works. */
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.hoisted(() => {
  const none = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  Object.assign(globalThis, { location: new URL("https://vault.example.com/"), localStorage: none, sessionStorage: none });
});

import { showsAttachments } from "../components/Attachments";
import type { Invitation } from "../lib/invitations";
import { emptyItem, type VaultEntry } from "../lib/types";
import { InvitationRow, KEYS_ONLY_IN_WEB_VAULT } from "./Settings";
import { detailHint } from "./Vault";

const entry = (deletedAt: number | null) => ({ id: "i", item: emptyItem("login"), vaultId: "me", revision: 1, deletedAt, enc: {} }) as unknown as VaultEntry;

describe("the empty details column", () => {
  it("asks to select an item when the list has one, also when everything is in the trash", () => {
    expect(detailHint(1, [entry(5)])).toBe("Select an item to see its details.");
    expect(detailHint(0, [entry(null)])).toBe("Select an item to see its details.");
    expect(detailHint(0, [entry(5)])).toBe("Items you add show their details here.");
    expect(detailHint(0, [])).toBe("Items you add show their details here.");
  });
});

describe("the Attachments section", () => {
  it("is left out for someone who can't add files to an item without any", () => {
    expect(showsAttachments({ feature: true, editable: false, files: 0 })).toBe(false);
    expect(showsAttachments({ feature: true, editable: true, files: 0 })).toBe(true);
    expect(showsAttachments({ feature: true, editable: false, files: 1 })).toBe(true);
    expect(showsAttachments({ feature: false, editable: false, files: 1 })).toBe(true);
    expect(showsAttachments({ feature: false, editable: true, files: 0 })).toBe(false);
  });
});

describe("a vault invitation", () => {
  const signer = { label: "sam@example.com", email: "sam@example.com", deleted: false, fingerprint: "AAAA-BBBB", pin: "new", verified: false, listedAs: null, identity: {}, hash: "h" };
  const invitation = (name: string | null) =>
    ({ vaultId: "v", role: "read", name, invitedBy: null, invitedAt: 1_700_000_000, trust: { kind: "signed", signer, declinable: true } }) as unknown as Invitation;
  const count = (html: string) => html.split("Signed by sam@example.com").length - 1;

  it("names its signer once, with the fingerprint", () => {
    const html = renderToStaticMarkup(<InvitationRow invitation={invitation("Family")} />);
    expect(count(html)).toBe(1);
    expect(html).toContain("AAAA-BBBB");
    expect(html).toMatch(/Invited \w+ \d+, 2023/);
  });
  it("still names the signer when its name can't be opened", () => {
    expect(count(renderToStaticMarkup(<InvitationRow invitation={invitation(null)} />))).toBe(1);
  });
});

it("says what is missing when only the web vault can use a security key", () => {
  expect(KEYS_ONLY_IN_WEB_VAULT).toContain("https address");
  expect(KEYS_ONLY_IN_WEB_VAULT).not.toContain("yet");
});
