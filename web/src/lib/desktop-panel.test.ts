import { describe, expect, it } from "vitest";
import { PANEL_ITEMS, panelModel, panelPassword } from "./desktop-panel";
import { emptyItem, type Item, type VaultEntry } from "./types";
import type { State } from "./vault";

function entry(id: string, item: Partial<Item>, deletedAt: number | null = null): VaultEntry {
  return { id, vaultId: "v1", revision: 1, deletedAt, enc: { id, vault_id: "v1", key: "", data: "" }, item: { ...emptyItem("login"), favorite: true, ...item } } as VaultEntry;
}
const login = (username: string, password: string) => ({ username, password, urls: [], totp: "JBSWY3DPEHPK3PXP", passkeys: [] }) as unknown as Item["login"];

const items = [
  entry("a", { name: "Atlas Projects", login: login("alex", "hunter2-secret"), notes: "private note" }),
  entry("b", { name: "Brightline", favorite: false, login: login("b", "other-secret") }),
  entry("c", { name: "Old one", login: login("c", "old-secret") }, 5),
  entry("d", { name: "", login: null, notes: "private note" }),
];
const vault = (status: State["status"], over = {}) => ({ status, opening: false, items, name: "Alex Morgan", email: "alex@example.com", ...over });
const more = { host: "vault.example.com", holdsKeys: false, update: false };

describe("panelModel", () => {
  it("lists favorites that aren't in the trash, by name and username only", () => {
    const m = panelModel(vault("unlocked"), more);
    expect(m.open).toEqual({
      host: "vault.example.com",
      initials: "AM",
      items: [
        { id: "a", name: "Atlas Projects", sub: "alex", password: true },
        { id: "d", name: "Untitled", sub: "Secure note", password: false },
      ],
      more: false,
    });
    const text = JSON.stringify(m);
    for (const secret of ["hunter2-secret", "JBSWY3DPEHPK3PXP", "private note", "alex@example.com"]) expect(text).not.toContain(secret);
  });

  it("says nothing about the account, the server or the items unless the vault is open", () => {
    for (const status of ["loading", "unreachable", "logged-out", "locked", "two-step"] as const)
      for (const opening of [false, true]) {
        const m = panelModel(vault(status, { opening }), { ...more, holdsKeys: true });
        expect(Object.keys(m).sort()).toEqual(["lockable", "state", "update"]);
      }
    expect(panelModel(null, more)).toEqual({ state: "starting", lockable: false, update: false });
  });

  it("offers Lock whenever the keys are open or about to be", () => {
    expect(panelModel(vault("unlocked"), more).lockable).toBe(true);
    expect(panelModel(vault("locked", { opening: true }), more).lockable).toBe(true);
    expect(panelModel(vault("two-step"), { ...more, holdsKeys: true }).lockable).toBe(true);
    expect(panelModel(vault("two-step"), more).lockable).toBe(false);
    expect(panelModel(vault("locked"), { ...more, holdsKeys: true }).lockable).toBe(false);
  });

  it("shows only the first few and says that there are more", () => {
    const many = Array.from({ length: PANEL_ITEMS + 1 }, (_, i) => entry(`i${i}`, { name: `Item ${i}` }));
    const m = panelModel(vault("unlocked", { items: many }), more);
    expect(m.open?.items.map((i) => i.id)).toEqual(["i0", "i1", "i2", "i3"]);
    expect(m.open?.more).toBe(true);
  });
});

describe("panelPassword", () => {
  it("gives the password of a listed login while the vault is open", () => {
    expect(panelPassword(vault("unlocked"), "a")).toBe("hunter2-secret");
  });
  it("gives nothing once the vault is locked, or for an item the panel doesn't list", () => {
    expect(panelPassword(vault("locked"), "a")).toBeNull();
    for (const id of ["b", "c", "d", "nope", null]) expect(panelPassword(vault("unlocked"), id)).toBeNull();
  });
});
