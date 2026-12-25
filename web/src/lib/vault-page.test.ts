/** The vault page's small rules: where a new item goes, the trash's texts, the authenticator key's check, a copy for Send. */
import { beforeAll, describe, expect, it } from "vitest";
import { totpCode } from "../wasm/passauth_core";
import { DEFAULT_GENERATOR_SETTINGS, tidyGeneratorSettings } from "./generator";
import { newItemPlace, vaultNote } from "./new-item";
import { sendDraftOf } from "./send-draft";
import { loadCore } from "./test-core";
import { totpKeyProblem } from "./totp-key";
import { trashedText, trashRule } from "./trash";
import { emptyItem } from "./types";

beforeAll(loadCore);

describe("a new item goes where the user is", () => {
  const vaults = [
    { id: "me", role: "owner" },
    { id: "family", role: "write" },
    { id: "team", role: "read" },
  ] as const;
  it("the open vault, folder or type; never a vault the user can't add to", () => {
    expect(newItemPlace("vault:family", vaults)).toEqual({ vaultId: "family", folder: null, kind: null });
    expect(newItemPlace("vault:team", vaults).vaultId).toBeNull();
    expect(newItemPlace("vault:gone", vaults).vaultId).toBeNull();
    expect(newItemPlace("folder:Work", vaults)).toEqual({ vaultId: null, folder: "Work", kind: null });
    expect(newItemPlace("card", vaults)).toEqual({ vaultId: null, folder: null, kind: "card" });
    for (const f of ["all", "favorites", "toString"]) expect(newItemPlace(f, vaults)).toEqual({ vaultId: null, folder: null, kind: null });
  });
  it("the form names the vault and says when others see it", () => {
    const family = { id: "f", name: "Family", kind: "sealed", rosterSeq: 0 };
    expect(vaultNote(family)).toBe("Saves to Family, shared with others.");
    expect(vaultNote(family, "f")).toBe("Saved in Family, shared with others.");
    expect(vaultNote({ id: "o", name: "Ours", kind: "account", rosterSeq: 2 }, "f")).toBe("Moves to Ours, shared by you.");
    expect(vaultNote({ id: "me", name: "Personal", kind: "account", rosterSeq: 0 })).toBe("Saves to Personal.");
  });
});

describe("the trash says when items are deleted", () => {
  it("only on a server that deletes them", () => {
    for (const days of [0, undefined]) {
      expect(trashRule(days)).toContain("until you delete them forever");
      expect(trashedText(1_700_000_000, days)).not.toContain("deleted for good");
    }
    expect(trashRule(30)).toBe("Items are deleted for good after 30 days in the trash at the earliest.");
    const day = (s: number) => new Date(s * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
    const text = trashedText(1_700_000_000, 30);
    expect(text).toContain(`since ${day(1_700_000_000)}`);
    expect(text).toContain(`after ${day(1_700_000_000 + 30 * 86_400)} at the earliest`);
  });
});

describe("the authenticator key's check", () => {
  it("takes what the core takes, and names the usual mistake", () => {
    for (const ok of ["", "  ", "JBSWY3DPEHPK3PXP", "otpauth://totp/Example:sam?secret=JBSWY3DPEHPK3PXP&issuer=Example"]) expect(totpKeyProblem(totpCode, ok), ok).toBeNull();
    for (const code of ["492817", "492 817", "234567"]) expect(totpKeyProblem(totpCode, code)).toContain("6-digit code");
    expect(totpKeyProblem(totpCode, "not a key!")).toContain("can't make codes");
  });
});

describe("the generator's remembered options", () => {
  it("come back as saved, and tidied when they are damaged", () => {
    const mine = { ...DEFAULT_GENERATOR_SETTINGS, mode: "passphrase" as const, password: { ...DEFAULT_GENERATOR_SETTINGS.password, length: 16, symbols: false } };
    expect(tidyGeneratorSettings(JSON.parse(JSON.stringify(mine)))).toEqual(mine);
    for (const bad of [null, undefined, "x", 5, [], {}, { password: "x", passphrase: null }]) expect(tidyGeneratorSettings(bad)).toEqual(DEFAULT_GENERATOR_SETTINGS);
    expect(tidyGeneratorSettings({ password: { length: 9999 } }).password.length).toBe(128);
  });
});

describe("a copy for Send", () => {
  it("holds what a person needs and leaves the lasting secrets out", () => {
    const i = { ...emptyItem("login"), name: "Wi-Fi", notes: "Guest network", password_history: [{ password: "old-one", changed_at: 1 }] };
    Object.assign(i.login!, { username: "guest", password: "pw-1", totp: "JBSWY3DPEHPK3PXP", urls: [{ url: "https://a.example", match: "default" }] });
    expect(sendDraftOf(i)).toEqual({ name: "Wi-Fi", text: "Username: guest\nPassword: pw-1\nWebsite: https://a.example\n\nGuest network" });
    const ssh = emptyItem("ssh_key");
    Object.assign(ssh.ssh_key!, { private_key: "PRIVATE", public_key: "PUBLIC" });
    expect(sendDraftOf(ssh).text).toBe("Public key: PUBLIC");
  });
});
