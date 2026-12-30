// @vitest-environment happy-dom
// The web vault's dialogs in a real DOM (its own tests render without one): verifying a person closes the dialog, the
// action is only offered for a pinned identity, a failed reviewed change is shown, a cancelled save isn't marked as
// saved, a new Secret Key stays until it is confirmed, and the decision sheet for an item in the trash.

import { emptyItem } from "@web/lib/types";
import { act, createElement, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const vault = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  person: {} as Record<string, unknown>,
  view: null as unknown,
  trustPerson: vi.fn(async () => {}),
  secretKeySaved: vi.fn(),
}));
const kit = vi.hoisted(() => ({ save: vi.fn(async () => true) }));
vi.mock("@web/lib/vault", () => ({
  useVault: () => vault.state,
  getState: () => vault.state,
  personState: () => vault.person,
  trustPerson: vault.trustPerson,
  secretKeySaved: vault.secretKeySaved,
  conflictView: () => vault.view,
}));
vi.mock("@web/lib/kit", () => ({ downloadEmergencyKit: kit.save, printEmergencyKit: kit.save, downloadFile: kit.save }));

const { PersonTrust, SignerTrust, runReviewed } = await import("@web/components/SignedSharing");
const { KitActions } = await import("@web/components/KitActions");
const { UnsavedSecretKey } = await import("@web/components/NewSecretKey");
const { ConflictSheet } = await import("@web/components/OfflineChanges");
const { ConfirmDialog, copySecret } = await import("@web/components/ui");

let root: Root;
let page: HTMLElement;
beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  page = document.body.appendChild(document.createElement("div"));
  root = createRoot(page);
  vault.state = { offlineChanges: [] };
});
afterEach(async () => {
  await act(async () => root.unmount());
  document.body.innerHTML = "";
  vi.clearAllMocks();
});

const show = (el: ReactElement) => act(async () => root.render(el));
const buttons = () => [...page.querySelectorAll("button")];
const button = (text: string) => buttons().find((b) => b.textContent?.includes(text));
const press = (text: string) =>
  act(async () => {
    const b = button(text);
    if (!b) throw new Error(`no button "${text}"`);
    b.click();
  });

const identity = { user_id: "u1", public_key: "k" } as never;
const known = { status: "match", fingerprint: "aa bb", hash: "h", verified: false, signing: true, pinnedEmail: "bob@example.com" };

test("Mark as verified: the dialog closes once the person is pinned as verified", async () => {
  vault.person = known;
  await show(createElement(PersonTrust, { identity, email: "bob@example.com" }));
  await press("Verify…");
  expect(page.querySelector("dialog")).not.toBeNull();
  await press("Mark as verified");
  expect(vault.trustPerson).toHaveBeenCalledWith(identity, "bob@example.com", { mode: "verify", shownHash: "h" });
  expect(page.querySelector("dialog")).toBeNull();
});

test("a confirm dialog that stays open can be closed after its action", async () => {
  const onClose = vi.fn();
  await show(createElement(ConfirmDialog, { title: "Sure?", action: "Do it", onConfirm: async () => {}, onClose }));
  await press("Do it");
  await press("Cancel");
  expect(onClose).toHaveBeenCalledTimes(1);
});

test("Verify… is offered only for an identity that is already pinned; changed keys still have Compare and trust…", async () => {
  for (const status of ["new", "upgraded"]) {
    vault.person = { ...known, status, pinnedEmail: null };
    await show(createElement(PersonTrust, { identity, email: "bob@example.com" }));
    expect(buttons()).toEqual([]);
  }
  vault.person = { ...known, status: "changed" };
  await show(createElement(PersonTrust, { identity, email: "bob@example.com" }));
  expect(button("Compare and trust…")).toBeDefined();

  const signer = { identity, label: "bob@example.com", email: "bob@example.com", listedAs: null, movedEmail: null, fingerprint: "aa bb", hash: "h", verified: false, deleted: false };
  await show(createElement(SignerTrust, { signer: { ...signer, pin: "new" } }));
  expect(buttons()).toEqual([]);
  expect(page.textContent).toContain("After you accept, you can mark them as verified");
  await show(createElement(SignerTrust, { signer: { ...signer, pin: "match" } }));
  expect(button("Verify…")).toBeDefined();
});

test("a reviewed change: the review closes first, a new one stays, and a failure is shown", async () => {
  const steps: string[] = [];
  const close = () => steps.push("close");
  await runReviewed(
    async () => {
      steps.push("run");
      throw new Error("offline");
    },
    close,
    (e) => steps.push((e as Error).message),
  );
  expect(steps).toEqual(["close", "run", "offline"]);
});

test("the Emergency Kit counts as saved only when the file was saved", async () => {
  const onSaved = vi.fn();
  await show(createElement(KitActions, { email: "ada@example.com", secretKey: "PA1-X", onSaved }));
  kit.save.mockResolvedValueOnce(false);
  await press("Download Emergency Kit");
  expect(onSaved).not.toHaveBeenCalled();
  expect(page.textContent).not.toContain("Downloaded.");
  await press("Download Emergency Kit");
  expect(onSaved).toHaveBeenCalledTimes(1);
  expect(page.textContent).toContain("Downloaded.");
});

test("a new Secret Key is shown while the vault is open, until the user says it is saved", async () => {
  vault.state = { status: "locked", unsavedSecretKey: { email: "ada@example.com", key: "PA1-NEW" } };
  await show(createElement(UnsavedSecretKey));
  expect(page.textContent).toBe("");
  vault.state = { ...vault.state, status: "unlocked" };
  await show(createElement(UnsavedSecretKey, { key: "open" }));
  expect(page.textContent).toContain("PA1-NEW");
  expect(button("Done")?.disabled).toBe(true);
  await act(async () => page.querySelector<HTMLInputElement>("input[type=checkbox]")?.click());
  await press("Done");
  expect(vault.secretKeySaved).toHaveBeenCalledWith("ada@example.com", "PA1-NEW");
});

test("an edit of an item in the trash: says so, offers a new item or discarding, and says where its files stay", async () => {
  const item = { ...emptyItem("login"), name: "Scan", attachments: [{ id: "00000000-0000-4000-8000-000000000001", name: "a.pdf", size: 1, key: "A".repeat(43) }] };
  const change = { id: "c", kind: "edit", vault_id: "v", item_id: "i", base_revision: 1, item, sent: null, created_at: 1, state: "conflict", reason: null };
  vault.state = { offlineChanges: [change] };
  vault.view = { change, kind: "trashed", moved: false, other: { id: "i", item, vaultId: "v", revision: 2, deletedAt: 5 } };
  await show(createElement(ConflictSheet, { itemId: "i", onClose: () => {} }));
  expect(page.textContent).toContain("Moved to the trash on another device");
  expect(page.textContent).not.toContain("Keep mine");
  expect(page.textContent).toContain("The attached files stay with the original item.");
  expect(button("Save mine as a new item")).toBeDefined();
});

test("a secret copied again keeps its own 30 seconds in the clipboard", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  let held = "";
  const clipboard = {
    writeText: async (t: string) => {
      held = t;
    },
    readText: async () => held,
  };
  vi.stubGlobal("navigator", { clipboard });
  // The hash is made outside the timers.
  const settle = () => vi.waitFor(async () => new Promise((r) => setImmediate(r)));
  const copy = async (value: string) => {
    const timers = vi.getTimerCount();
    await copySecret(value);
    await vi.waitFor(() => expect(vi.getTimerCount()).toBeGreaterThan(timers));
  };
  await copy("pw-1");
  await vi.advanceTimersByTimeAsync(20_000);
  await copy("pw-1");
  await vi.advanceTimersByTimeAsync(11_000);
  for (let i = 0; i < 20; i++) await settle();
  expect(held).toBe("pw-1");
  await vi.advanceTimersByTimeAsync(20_000);
  await vi.waitFor(() => expect(held).toBe(""));
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
