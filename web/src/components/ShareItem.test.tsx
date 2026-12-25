import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { emptyItem, type VaultEntry } from "../lib/types";

const h = vi.hoisted(() => {
  Object.assign(globalThis, { location: new URL("https://vault.example.test/") });
  return { rosterSeq: 0 };
});
vi.mock("react", async (importOriginal) => {
  const orig = await importOriginal<typeof import("react")>();
  const useSyncExternalStore: typeof orig.useSyncExternalStore = (subscribe, get, server) => orig.useSyncExternalStore(subscribe, get, server ?? get);
  return { ...orig, useSyncExternalStore };
});
vi.mock("../lib/vault", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/vault")>()),
  useVault: () => ({ vaults: [{ id: "me", name: "Personal", role: "owner", kind: "account", rosterSeq: h.rosterSeq }] }),
  defaultVaultId: () => "me",
  isPersonalVault: (v: { id: string; rosterSeq: number }) => v.id === "me" && v.rosterSeq === 0,
}));

import { ShareItemDialog } from "./ShareItem";

const entry: VaultEntry = { id: "i", item: { ...emptyItem("login"), name: "Shop" }, vaultId: "me", revision: 1, deletedAt: null, enc: { id: "i", vault_id: "me", key: "", data: "" } };
const dialog = () =>
  renderToStaticMarkup(
    <MemoryRouter>
      <ShareItemDialog entry={entry} onClose={() => {}} />
    </MemoryRouter>,
  );

beforeEach(() => {
  h.rosterSeq = 0;
});

describe("sharing an item from the user's own vault", () => {
  it("offers the vault itself only once it is shared already, like the vault's page", () => {
    expect(dialog()).not.toContain("Invite people to the vault this item is in");
    h.rosterSeq = 2;
    expect(dialog()).toContain("Invite people to the vault this item is in");
  });
});
