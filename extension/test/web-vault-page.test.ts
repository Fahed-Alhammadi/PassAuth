// @vitest-environment happy-dom
// The web vault's pages in a page with a DOM (the web vault has no DOM test environment of its own): leaving a form
// with unsaved changes, answers that arrive late, several items at once, folders, search, trash and import. Left out of
// the type check (tsconfig/test.json): that covers only the web code the extension itself uses.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SignOutPrompt } from "@web/components/OfflineChanges";
import { ToastHost } from "@web/components/ui";
import type { VaultEntry } from "@web/lib/types";
import { act, createElement, Fragment } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const h = vi.hoisted(() => {
  globalThis.fetch = async () => {
    throw new TypeError("no network in tests");
  };
  return {
    state: {} as Record<string, unknown>,
    subs: new Set<() => void>(),
    calls: [] as string[],
    config: { features: ["sends"], trash_days: 30 } as Record<string, unknown>,
    /** Writes wait for this before they answer. */
    gate: Promise.resolve() as Promise<unknown>,
    fail: new Set<string>(),
    lock: () => {},
    /** A save that the server stored although its answer is late or lost: the item as live sync brings it. */
    stored: null as ((e: VaultEntry, item: VaultEntry["item"]) => VaultEntry) | null,
    /** Offline changes waiting (desktop). */
    pending: 0,
    /** Import: sees what the core is asked to read, and may throw its error. */
    readFile: null as ((data: Uint8Array, password?: string, keyFile?: Uint8Array | null) => void) | null,
  };
});

vi.mock("@web/lib/vault", async (importOriginal) => {
  const orig = await importOriginal<object>();
  const { useSyncExternalStore } = await import("react");
  const items = () => h.state.items as VaultEntry[];
  const set = (patch: Record<string, unknown>) => {
    h.state = { ...h.state, ...patch };
    for (const fn of h.subs) fn();
  };
  const subscribe = (fn: () => void) => {
    h.subs.add(fn);
    return () => h.subs.delete(fn);
  };
  const write = async (call: string, id: string, change: (e: VaultEntry) => VaultEntry | null) => {
    h.calls.push(call);
    await h.gate;
    if (h.fail.has(id)) throw new Error("Refused.");
    set({ items: items().flatMap((e) => (e.id === id ? (change(e) ?? []) : [e])) });
  };
  h.lock = () => set({ status: "locked", items: [] });
  const vaults = () => h.state.vaults as { id: string; role: string }[];
  return {
    ...orig,
    getState: () => h.state,
    useVault: () =>
      useSyncExternalStore(
        subscribe,
        () => h.state,
        () => h.state,
      ),
    onVaultChange: subscribe,
    defaultVaultId: () => "me",
    writableVaults: () => vaults().filter((v) => v.role !== "read"),
    listItemVersions: async () => [],
    pendingChangeCount: async () => h.pending,
    reauth: async () => {
      await h.gate;
      return "token";
    },
    deleteOfflineChanges: async () => {},
    logout: async () => set({ status: "logged-out", items: [] }),
    trashItem: ({ id }: VaultEntry) => write(`trash ${id}`, id, (e) => ({ ...e, deletedAt: 1_700_000_000 })),
    restoreItem: ({ id }: VaultEntry) => write(`restore ${id}`, id, (e) => ({ ...e, deletedAt: null })),
    purgeItem: ({ id }: VaultEntry) => write(`purge ${id}`, id, () => null),
    conflictView: (id: string) => {
      const change = (h.state.offlineChanges as { item_id: string; kind: string; state: string }[]).find((c) => c.item_id === id);
      return change?.state === "conflict" ? { change, kind: change.kind, moved: false, other: items().find((e) => e.id === id) ?? null } : null;
    },
    resolveChange: async (id: string, answer: string) => {
      h.calls.push(`resolve ${id} ${answer}`);
      set({ offlineChanges: [] });
    },
    discardChange: async (id: string) => {
      h.calls.push(`discard ${id}`);
      set({ offlineChanges: [] });
    },
    updateItem: (e: VaultEntry, item: VaultEntry["item"], vaultId = e.vaultId, tries?: Set<string>) => {
      const { stored } = h;
      if (stored) {
        tries?.add("own");
        set({ items: items().map((x) => (x.id === e.id ? stored(x, item) : x)) });
      }
      return write(`update ${e.id} ${vaultId} ${item.name} ${item.folder}`, e.id, (x) => ({ ...x, item, vaultId, revision: x.revision + 1 }));
    },
    createItem: async (vaultId: string, item: VaultEntry["item"], id: string) => {
      h.calls.push(`create ${vaultId} ${item.name} ${item.folder}`);
      await h.gate;
      set({ items: [...items(), { id, item, vaultId, revision: 1, deletedAt: null, enc: { id, vault_id: vaultId, key: "", data: "" } }] });
      return id;
    },
    importFile: (data: Uint8Array, password?: string, keyFile?: Uint8Array | null) => {
      h.readFile?.(data, password, keyFile);
      return { format: "generic_csv", items: ["One", "Two", "Three"].map((name) => ({ ...items()[0]?.item, name })), warnings: [] };
    },
    oversizedForImport: () => [],
    /** One item a request; an item in `fail` ends the import there. */
    importItems: async (vaultId: string, list: VaultEntry["item"][], progress: (n: number) => void, _limits: unknown, ids: string[]) => {
      for (const [n, item] of list.entries()) {
        await h.gate;
        h.calls.push(`import ${vaultId} ${item.name} ${ids[n]}`);
        if (h.fail.has(item.name)) throw new Error("The connection broke.");
        progress(n + 1);
      }
    },
    lock: () => {
      h.calls.push("lock");
      h.lock();
    },
  };
});
vi.mock("@web/lib/api", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  usePublicConfig: () => h.config,
  api: async (path: string) => (path === "/account" ? { name: "Sam", email: "sam@example.test", two_factor: [], passkeys: [], email_verified: true } : {}),
}));

interface Router {
  state: { location: { pathname: string } };
  navigate(to: string | number, options?: { state?: unknown }): Promise<void>;
}
const { routes } = await import("@web/App");
const { createMemoryRouter, RouterProvider } = await import("@web-router");
const { initSync } = await import("@web/wasm/passauth_core");
const { emptyItem } = await import("@web/lib/types");
const { forgetUnsaved } = await import("@web/lib/leave-guard");
const { registerDesktop } = await import("@web/lib/platform");

const entry = (id: string, name: string, over: Partial<VaultEntry> = {}, item: Partial<VaultEntry["item"]> = {}): VaultEntry => ({
  id,
  item: { ...emptyItem("login"), name, ...item },
  vaultId: "me",
  revision: 1,
  deletedAt: null,
  enc: { id, vault_id: "me", key: "k", data: "d" },
  ...over,
});

let root: Root;
let router: Router;
beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  initSync({ module: readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../web/src/wasm/passauth_core_bg.wasm")) });
  HTMLElement.prototype.scrollIntoView ??= () => {};
  forgetUnsaved();
  localStorage.clear();
  sessionStorage.clear();
  h.calls = [];
  h.readFile = null;
  h.gate = Promise.resolve();
  h.fail.clear();
  h.pending = 0;
  h.stored = null;
  const vault = (id: string, name: string, role = "owner", kind = "account") => ({ id, name, role, kind, rosterSeq: 0, key: {} });
  h.state = {
    status: "unlocked",
    email: "sam@example.test",
    userId: "u",
    name: "Sam",
    emailVerified: true,
    vaults: [vault("me", "Personal"), vault("fam", "Family", "write", "sealed"), vault("ro", "Team", "read", "sealed")],
    items: [
      entry("a", "Alpha", {}, { folder: "Job" }),
      entry("b", "Beta"),
      entry("t", "Old", { deletedAt: 1_700_000_000 }, { folder: "Job" }),
      entry("r", "Shared", { vaultId: "ro" }, { folder: "Job" }),
    ],
    revision: 1,
    warnings: [],
    pendingRotations: [],
    invitations: [],
    policyViolations: [],
    emergencyNotice: null,
    blockedVaults: [],
    consents: [],
    keyChanges: [],
    signingNotice: null,
    unopenable: [],
    deviceRecordUnreadable: false,
    serverOutdated: false,
    offlineChanges: [],
    offlineNotice: null,
  };
  document.body.innerHTML = "<div id=app></div>";
  root = createRoot(document.getElementById("app") as HTMLElement);
});
afterEach(() => act(() => root.unmount()));

async function open(path: string) {
  router = createMemoryRouter(routes, { initialEntries: ["/vault/all", path], initialIndex: 1 });
  await act(async () => root.render(createElement(Fragment, null, createElement(RouterProvider, { router }), createElement(ToastHost), createElement(SignOutPrompt))));
}
const at = () => decodeURIComponent(router.state.location.pathname);
const all = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)];
const text = (selector = "body") => document.querySelector(selector)?.textContent ?? "";
/** The control with this visible text or label, the topmost dialog's first. */
function control(label: string, within = ""): HTMLElement {
  const found = all(`${within} button, ${within} a, ${within} label.choice`).filter((el) => (el.getAttribute("aria-label") ?? el.textContent ?? "").trim() === label);
  const el = found.find((x) => x.closest("dialog")) ?? found[0];
  if (!el) throw new Error(`no control "${label}"`);
  return el;
}
const click = (label: string, within?: string) => act(async () => control(label, within).click());
async function type(input: HTMLElement | undefined, value: string) {
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  await act(async () => {
    set?.call(input, value);
    input?.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const nameField = () => all(".detail-pane form input")[0];
const row = (id: string) => document.querySelector<HTMLElement>(`[data-item="${id}"]`);
/** Writes wait until the returned function is called. */
function hold() {
  let go = () => {};
  h.gate = new Promise<void>((resolve) => {
    go = resolve;
  });
  return () => act(async () => go());
}

test("a form with changes asks before another item, Back, Cancel and Lock take it away", async () => {
  await open("/vault/all/a");
  await click("Edit");
  expect(document.activeElement).toBe(nameField());
  await type(nameField(), "Alpha 2");
  await act(async () => row("b")?.click());
  expect(at()).toBe("/vault/all/a");
  expect(text("dialog")).toContain("Discard your changes?");
  await click("Keep editing");
  expect((nameField() as HTMLInputElement).value).toBe("Alpha 2");
  await act(async () => void router.navigate(-1));
  expect(text("dialog")).toContain("Discard your changes?");
  await click("Keep editing");
  await click("Lock", ".sidebar");
  expect(h.calls).toEqual([]);
  await click("Keep editing");
  await click("Cancel", ".detail-pane");
  await click("Discard changes");
  expect(document.querySelector(".detail-pane form")).toBeNull();
  expect(document.querySelector("dialog")).toBeNull();
  expect(at()).toBe("/vault/all/a");
  // Nothing is unsaved now: no question.
  await act(async () => row("b")?.click());
  expect(at()).toBe("/vault/all/b");
});

test("another vault and files for a new item are changes too", async () => {
  await open("/vault/all/new-login");
  await act(async () => row("b")?.click());
  expect(at()).toBe("/vault/all/b");
  await act(async () => void router.navigate("/vault/all/new-login"));
  const vault = all(".detail-pane select").find((s) => s.textContent?.includes("Family")) as HTMLSelectElement;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set?.call(vault, "fam");
    vault.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await act(async () => row("b")?.click());
  expect(text("dialog")).toContain("Discard your changes?");
  await click("Discard changes");
  h.config = { features: ["attachments"], trash_days: 30 };
  await act(async () => void router.navigate("/vault/all/new-login"));
  const picker = document.querySelector(".detail-pane input[type=file][multiple]") as HTMLInputElement;
  Object.defineProperty(picker, "files", { value: [new File(["x"], "scan.pdf")] });
  await act(async () => void picker.dispatchEvent(new Event("change", { bubbles: true })));
  expect(text(".detail-pane")).toContain("scan.pdf");
  await act(async () => row("b")?.click());
  expect(text("dialog")).toContain("Discard your changes?");
  await click("Discard changes");
  expect(at()).toBe("/vault/all/b");
  h.config = { features: ["sends"], trash_days: 30 };
});

test("saving, and a lock that nobody clicked, never ask", async () => {
  await open("/vault/vault:fam/new-login");
  await type(nameField(), "Wi-Fi");
  expect(text("[data-vault-note]")).toBe("Saves to Family, shared with others.");
  await click("Save item");
  expect(h.calls).toEqual(["create fam Wi-Fi null"]);
  expect(document.querySelector("dialog")).toBeNull();
  expect(text(".toast")).toContain("Item saved in Family");
  expect(text(".detail-pane h1")).toBe("Wi-Fi");
  expect(document.activeElement).toBe(document.querySelector(".detail-pane h1"));
  await click("Edit");
  await type(nameField(), "Wi-Fi 2");
  await act(async () => h.lock());
  expect(document.querySelector("dialog")).toBeNull();
  expect(text()).toContain("Master password");
});

test("Sign out asks once, and a sign-out called off leaves the form unsaved", async () => {
  await open("/vault/all/a");
  await click("Edit");
  await type(nameField(), "Alpha 2");
  h.pending = 2;
  await click("Sign out", ".sidebar");
  await click("Discard changes");
  expect(text("dialog")).toContain("Sign out?");
  await click("Cancel", "dialog");
  expect((nameField() as HTMLInputElement).value).toBe("Alpha 2");
  await act(async () => row("b")?.click());
  expect(text("dialog")).toContain("Discard your changes?");
  await click("Keep editing");
  h.pending = 0;
  await click("Sign out", ".sidebar");
  await click("Discard changes");
  expect(at()).toBe("/");
  expect(document.querySelector("dialog")).toBeNull();
});

test("a password from the Generator page doesn't survive a lock", async () => {
  await open("/generator");
  await click("Save as new login");
  const password = () => (document.querySelector(".detail-pane input[autocomplete=new-password]") as HTMLInputElement).value;
  expect(password()).toHaveLength(20);
  await act(async () => h.lock());
  await act(async () => {
    h.state = { ...h.state, status: "unlocked" };
    for (const fn of h.subs) fn();
  });
  expect(at()).toBe("/vault/all/new-login");
  expect(password()).toBe("");
});

test("New vault and Share work again while the vault settings are open", async () => {
  await open("/settings/vaults");
  const name = () => document.querySelector('[aria-labelledby="newvault-title"] input');
  expect(document.activeElement).not.toBe(name());
  await click("New vault", ".sidebar");
  expect(document.activeElement).toBe(name());
  (document.activeElement as HTMLElement).blur();
  await click("New vault", ".sidebar");
  expect(document.activeElement).toBe(name());
  await act(async () => void router.navigate("/settings/vaults", { state: { manageVault: "me" } }));
  expect(document.querySelector('[aria-labelledby="vault-me"] [aria-expanded="true"]')).not.toBeNull();
});

test("a slow answer never pulls the user off the item they opened meanwhile, and the trash can be undone", async () => {
  await open("/vault/all/a");
  const answer = hold();
  await click("Move to trash", ".detail-pane");
  await act(async () => row("b")?.click());
  await click("Edit");
  await type(nameField(), "Beta 2");
  await answer();
  expect(at()).toBe("/vault/all/b");
  expect((nameField() as HTMLInputElement).value).toBe("Beta 2");
  expect(document.querySelector("dialog")).toBeNull();
  await click("Undo");
  expect(h.calls).toEqual(["trash a", "restore a"]);
  expect(row("a")).not.toBeNull();
});

test("a slow save of a new item doesn't open it over the item on screen, and keeps the other form's question", async () => {
  await open("/vault/all/new-login");
  await type(nameField(), "New one");
  const answer = hold();
  await click("Save item");
  await act(async () => row("b")?.click());
  await click("Discard changes");
  await click("Edit");
  await type(nameField(), "Beta 2");
  await answer();
  expect(at()).toBe("/vault/all/b");
  await act(async () => row("a")?.click());
  expect(text("dialog")).toContain("Discard your changes?");
});

test("the 'changed on another device' notice needs a change a person made", async () => {
  await open("/vault/all/a");
  await click("Edit");
  const change = (patch: Partial<VaultEntry["item"]>) =>
    act(async () => {
      h.state = { ...h.state, items: (h.state.items as VaultEntry[]).map((e) => (e.id === "a" ? { ...e, revision: e.revision + 1, item: { ...e.item, ...patch } } : e)) };
      for (const fn of h.subs) fn();
    });
  await change({ attachments: [{ id: "f", name: "x", size: 1, key: "k" }], updated_at: 9, rev: 4 });
  expect(text(".detail-pane")).not.toContain("another device");
  await change({ notes: "from the phone" });
  expect(text(".detail-pane")).toContain("This item was changed meanwhile, on another device");
});

test("a form stays open when its item is trashed or deleted elsewhere, and what was typed can be saved as a new item", async () => {
  const show = (change: (e: VaultEntry) => VaultEntry[]) =>
    act(async () => {
      h.state = { ...h.state, items: (h.state.items as VaultEntry[]).flatMap((e) => (e.id === "a" ? change(e) : [e])) };
      for (const fn of h.subs) fn();
    });
  await open("/vault/all/a");
  await click("Edit");
  await type(nameField(), "Alpha 2");
  await show((e) => [{ ...e, revision: 2, deletedAt: 1_700_000_000 }]);
  expect(text(".detail-pane")).toContain("moved to the trash while you edited it");
  await show(() => []);
  expect(text(".detail-pane")).toContain("deleted while you edited it");
  expect((nameField() as HTMLInputElement).value).toBe("Alpha 2");
  await click("Save mine as a new item");
  expect(text(".detail-pane")).toContain("Save adds your version as a new item.");
  await act(async () => (document.querySelector(".detail-pane form") as HTMLFormElement).requestSubmit());
  expect(h.calls).toEqual(["create me Alpha 2 Job"]);
  // The new item is open now.
  expect(at()).not.toBe("/vault/all/a");
  expect(text(".detail-pane h1")).toBe("Alpha 2");
});

test("a form whose item is deleted elsewhere closes when what was typed is discarded", async () => {
  const gone = () =>
    act(async () => {
      h.state = { ...h.state, items: (h.state.items as VaultEntry[]).filter((e) => e.id !== "a") };
      for (const fn of h.subs) fn();
    });
  await open("/vault/all/a");
  await click("Edit");
  await type(nameField(), "Alpha 2");
  await gone();
  await click("Discard my changes");
  expect(at()).toBe("/vault/all");
  expect(document.querySelector(".detail-pane form")).toBeNull();
});

test("the form's own save isn't another device's change, whether its answer is late or lost", async () => {
  await open("/vault/all/a");
  await click("Edit");
  await type(nameField(), "Alpha 2");
  // Stored on the server and brought by live sync before the answer: the revision moves while the save is on its way.
  h.stored = (e, item) => ({ ...e, revision: e.revision + 1, item, enc: { ...e.enc, data: "own" } });
  const answer = hold();
  h.fail.add("a");
  await act(async () => (document.querySelector(".detail-pane form") as HTMLFormElement).requestSubmit());
  expect((h.state.items as VaultEntry[]).find((e) => e.id === "a")?.revision).toBe(2);
  expect(text(".detail-pane")).not.toContain("another device");
  await answer();
  expect(text(".detail-pane")).toContain("Refused.");
  expect(text(".detail-pane")).not.toContain("another device");
});

const conflict = (id: string, over: Record<string, unknown> = {}) => {
  const mine = { ...(h.state.items as VaultEntry[]).find((e) => e.id === id)!.item, name: "Mine", notes: "typed here" };
  return { id: `c-${id}`, kind: "edit", vault_id: "me", item_id: id, base_revision: 0, item: mine, sent: null, created_at: 1, state: "conflict", reason: "Changed on another device", ...over };
};

test("desktop: a conflict opens from the item and from the list, and every answer reaches the vault", async () => {
  h.state = { ...h.state, offlineChanges: [conflict("a")] };
  await open("/vault/all/a");
  await click("Decide…");
  expect(document.querySelector("dialog")?.open).toBe(true);
  expect(text("dialog")).toContain("Changed here and on another device.");
  expect(text("dialog")).toContain("typed here");
  for (const [choice, title] of [
    ["Keep mine", "keep-mine"],
    ["Keep the other", "keep-other"],
    ["Keep both", "keep-both"],
  ] as const) {
    if (!document.querySelector("dialog")) await click("Decide now");
    const row = all("dialog label.choice").find((l) => l.textContent?.startsWith(choice));
    await act(async () => row?.querySelector("input")?.click());
    await act(async () =>
      all("dialog button")
        .find((b) => b.textContent === choice)
        ?.click(),
    );
    expect(h.calls.at(-1)).toBe(`resolve a ${title}`);
    // Answered: the sheet goes with the change (put back here for the next answer).
    expect(document.querySelector("dialog")).toBeNull();
    await act(async () => {
      h.state = { ...h.state, offlineChanges: [conflict("a")] };
      for (const fn of h.subs) fn();
    });
  }
});

test("desktop: a trash that met a change is decided from the list, and Discard this change asks and does it", async () => {
  h.state = { ...h.state, offlineChanges: [conflict("b", { kind: "trash", item: null })] };
  await open("/vault/all");
  await click("Decide now");
  expect(text("dialog")).toContain("You moved it to the trash here. It was changed on another device.");
  await click("Move to trash anyway", "dialog .modal-body");
  expect(h.calls.at(-1)).toBe("resolve b trash-anyway");

  await act(async () => {
    h.state = { ...h.state, offlineChanges: [conflict("a", { state: "held", reason: "no" })] };
    for (const fn of h.subs) fn();
  });
  await act(async () => void router.navigate("/vault/all/a"));
  await click("Discard this change");
  expect(document.querySelector("dialog")?.open).toBe(true);
  expect(text("dialog")).toContain("Your change to this item will be lost.");
  await click("Discard this change", "dialog");
  expect(h.calls.at(-1)).toBe("discard a");
  expect(document.querySelector("dialog")).toBeNull();
});

test("the question before signing out goes when the session ends by itself", async () => {
  h.pending = 2;
  await open("/vault/all");
  const { signOut } = await import("@web/components/OfflineChanges");
  let over = false;
  await act(async () => void signOut().then(() => (over = true)));
  expect(text("dialog")).toContain("Sign out?");
  await act(async () => {
    h.state = { ...h.state, status: "logged-out", items: [] };
    for (const fn of h.subs) fn();
  });
  expect(document.querySelector("dialog")).toBeNull();
  expect(over).toBe(true);
});

test("several items: only ones that can be changed, only what is on the screen, failures named", async () => {
  await open("/vault/all");
  await click("Select");
  const boxes = () => all(".list-item-pick input") as HTMLInputElement[];
  expect(boxes().map((b) => b.disabled)).toEqual([false, false, true]);
  await act(async () => (document.querySelector(".list-head .check input") as HTMLElement).click());
  expect(text(".list-head")).toContain("2 items selected");
  await type(document.querySelector<HTMLElement>("input[type=search]") ?? undefined, "beta");
  expect(text(".list-head")).toContain("1 item selected");
  await type(document.querySelector<HTMLElement>("input[type=search]") ?? undefined, "");
  h.fail.add("a");
  await click("Move to vault…");
  const family = all("dialog label.choice").find((l) => l.textContent?.includes("Family"));
  await act(async () => family?.querySelector("input")?.click());
  await click("Move to Family");
  expect(h.calls).toEqual(["update a fam Alpha Job", "update b fam Beta null"]);
  expect(text("[data-bulk-result]")).toContain("1 of 2 items done. 1 item couldn't be changed.");
  expect(text(".bulk-failed")).toContain("AlphaRefused.");
});

test("a run that Back takes away stops, and says how far it came", async () => {
  await open("/vault/login");
  await click("Select");
  await act(async () => (document.querySelector(".list-head .check input") as HTMLElement).click());
  await click("Move to trash");
  const answer = hold();
  await click("Move to trash", "dialog");
  await act(async () => void router.navigate("/vault/all"));
  await answer();
  expect(h.calls).toEqual(["trash a"]);
  expect(text(".toast")).toContain("1 of 2 items done. 1 item was not tried.");
});

test("without a connection the desktop app says that the changes wait", async () => {
  await open("/vault/all");
  await click("Select");
  await act(async () => (document.querySelector(".list-head .check input") as HTMLElement).click());
  await click("Move to trash");
  h.state = { ...h.state, offlineChanges: ["a", "b"].map((id) => ({ id: `c${id}`, item_id: id, kind: "trash", state: "waiting", item: null })) };
  await click("Move to trash", "dialog");
  expect(text(".toast")).toContain("Saved on this device");
});

test("Empty trash deletes the editable items for good, after a question with their number", async () => {
  await open("/vault/trash/t");
  expect(text(".list-pane")).toContain("deleted for good after 30 days");
  expect(text(".detail-pane")).toContain("at the earliest");
  await click("Empty trash…");
  expect(text("dialog")).toContain("1 item");
  expect(h.calls).toEqual([]);
  await click("Delete 1 item forever");
  expect(h.calls).toEqual(["purge t"]);
  expect(text(".toast")).toContain("1 item deleted");
});

test("a folder is renamed on every item the user can change, in the trash too", async () => {
  await open("/vault/folder:Job");
  await click("Rename or remove folder Job");
  expect(text("dialog")).toContain("This changes 2 items, 1 of them in the trash. 1 item in vaults you can only view keeps the folder.");
  await type(document.querySelector<HTMLElement>("dialog input") ?? undefined, "Work");
  await click("Rename folder");
  expect(h.calls).toEqual(["update a me Alpha Work", "update t me Old Work"]);
  expect(at()).toBe("/vault/folder:Job"); // the view-only item is still in it
  h.state = { ...h.state, items: (h.state.items as VaultEntry[]).filter((e) => e.id !== "r") };
  h.calls = [];
  await act(async () => void router.navigate("/vault/folder:Work"));
  await click("Rename or remove folder Work");
  await click("Remove folder…");
  await click("Remove folder");
  expect(h.calls).toEqual(["update a me Alpha null", "update t me Old null"]);
  expect(at()).toBe("/vault/all");
});

test.each(["Job", "Work/Clients", "50% off: a&b"])("the open folder %s is left when it goes away, with the address the sidebar's links have", async (folder) => {
  h.state = { ...h.state, items: [entry("a", "Alpha", {}, { folder })] };
  await open(`/vault/${encodeURIComponent(`folder:${folder}`)}`);
  expect(text(".list-pane")).toContain("Alpha");
  await click(`Rename or remove folder ${folder}`);
  await click("Remove folder…");
  await click("Remove folder");
  expect(at()).toBe("/vault/all");
});

test("a new item in a folder or type view starts there; the search says where else to look", async () => {
  await open("/vault/login");
  await click("New login", ".list-head");
  expect(at()).toBe("/vault/login/new-login");
  await act(async () => void router.navigate("/vault/folder:Job/new-note"));
  expect((document.querySelector("input[list=folders]") as HTMLInputElement).value).toBe("Job");
  await act(async () => void router.navigate("/vault/card"));
  await type(document.querySelector<HTMLElement>("input[type=search]") ?? undefined, "alpha");
  expect(text(".list")).toContain("All items has 1 match.");
  await click("Search all items");
  expect(at()).toBe("/vault/all");
  expect(all(".list-item")).toHaveLength(1);
});

test("the dice opens the generator and remembers its options, never the password", async () => {
  await open("/vault/all/new-login");
  await click("Generate password");
  const made = text("dialog output");
  expect(made).toHaveLength(20);
  await type(document.querySelector<HTMLElement>("dialog input[type=number]") ?? undefined, "16");
  const second = text("dialog output");
  expect(second).toHaveLength(16);
  await click("Use this password");
  expect((document.querySelector("input[autocomplete=new-password]") as HTMLInputElement).value).toBe(second);
  const saved = JSON.stringify({ ...localStorage });
  expect(saved).toContain("16");
  expect(saved).not.toContain(second);
  // A password from the Generator page is unsaved work from the start.
  await click("Cancel", ".detail-pane");
  await click("Discard changes");
  await act(async () => void router.navigate("/generator"));
  expect((document.querySelector("input[type=number]") as HTMLInputElement).value).toBe("16");
  const third = text(".gen-output");
  await click("Save as new login");
  expect((document.querySelector("input[autocomplete=new-password]") as HTMLInputElement).value).toBe(third);
  await act(async () => row("b")?.click());
  expect(text("dialog")).toContain("Discard your changes?");
});

test("Share explains vaults, moves the item, and hands Send a copy to check", async () => {
  await open("/vault/all/b");
  await click("Share", ".detail-pane");
  expect(text("dialog")).toContain("You share a whole vault");
  await act(async () =>
    all("dialog button")
      .find((b) => b.textContent?.startsWith("Move to another vault"))
      ?.click(),
  );
  await click("Move to Family");
  expect(h.calls).toEqual(["update b fam Beta null"]);
  h.config = { features: [] };
  await act(async () => void router.navigate("/vault/all/a"));
  await click("Share", ".detail-pane");
  const send = all("dialog button").find((b) => b.textContent?.startsWith("Send a copy"));
  expect((send as HTMLButtonElement).disabled).toBe(true);
  expect(send?.textContent).toContain("turned off on this server");
  h.config = { features: ["sends"], trash_days: 30 };
});

test("the keyboard goes to the opened item, the mouse stays in the list", async () => {
  await open("/vault/all");
  await act(async () => {
    row("a")?.focus();
    row("a")?.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 1 }));
  });
  expect(document.activeElement).toBe(row("a"));
  await act(async () => row("b")?.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 0 })));
  expect(document.activeElement?.textContent).toBe("Beta");
  await click("Edit");
  await click("Cancel", ".detail-pane");
  expect(document.activeElement).toBe(document.querySelector("[data-edit-item]"));
  // Enter on the row that is open goes to it, and the next mouse click still leaves the focus alone.
  row("b")?.focus();
  await act(async () => row("b")?.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 0 })));
  expect(document.activeElement?.textContent).toBe("Beta");
  row("a")?.focus();
  await act(async () => row("a")?.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 1 })));
  expect(document.activeElement).toBe(row("a"));
});

/** The Import page with a file read, at its preview. */
async function chooseFile() {
  await open("/import");
  const file = { name: "export.csv", arrayBuffer: async () => new ArrayBuffer(1) };
  const input = document.querySelector("input[type=file]") as HTMLInputElement;
  Object.defineProperty(input, "files", { value: [file], configurable: true });
  await act(async () => {
    input.dispatchEvent(new Event("change", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 60));
  });
}

test("a KeePass database asks for its password and key file, and opens with the key file alone", async () => {
  await open("/import");
  const choose = async (input: HTMLInputElement, name: string, content: number[]) => {
    const file = { name, arrayBuffer: async () => new Uint8Array(content).buffer };
    Object.defineProperty(input, "files", { value: [file], configurable: true });
    await act(async () => {
      input.dispatchEvent(new Event("change", { bubbles: true }));
      await new Promise((r) => setTimeout(r, 60));
    });
  };
  const input = () => document.querySelector("input[type=file]") as HTMLInputElement;
  const unlock = () =>
    act(async () => {
      control("Unlock file").click();
      await new Promise((r) => setTimeout(r, 60));
    });
  const seen: unknown[][] = [];
  const answers = ["password_required", "decrypt_failed"];
  h.readFile = (_data, password, keyFile) => {
    seen.push([password, keyFile && [...keyFile]]);
    const problem = answers.shift();
    if (problem) throw new Error(problem);
  };
  await choose(input(), "vault.kdbx", [0x03, 0xd9, 0xa2, 0x9a]);
  await unlock();
  expect(text(".page")).toContain("Enter the database password, or choose its key file.");
  expect(seen).toHaveLength(1);
  await choose(input(), "vault.keyx", [1, 2, 3]);
  expect(text(".page")).toContain("Key file: vault.keyx");
  await unlock();
  expect(text(".page")).toContain("That password and key file did not open the database.");
  await unlock();
  expect(seen).toEqual([
    [undefined, null],
    ["", [1, 2, 3]],
    ["", [1, 2, 3]],
  ]);
  expect(text(".page")).toContain("Review and choose a vault");
});

test("leaving the Import page while a file is read wipes it and reads nothing", async () => {
  const read: unknown[] = [];
  h.readFile = (data) => void read.push(data);
  const content = new Uint8Array([123, 125]);
  await open("/import");
  let loaded = (_: ArrayBuffer) => {};
  const choose = async (arrayBuffer: () => Promise<ArrayBuffer>) => {
    const input = document.querySelector("input[type=file]") as HTMLInputElement;
    Object.defineProperty(input, "files", { value: [{ name: "export.json", arrayBuffer }], configurable: true });
    await act(async () => void input.dispatchEvent(new Event("change", { bubbles: true })));
  };
  const wait = () => act(() => new Promise<void>((r) => setTimeout(r, 60)));
  // Left before the core starts.
  await choose(async () => content.buffer);
  await act(() => router.navigate("/vault/all"));
  await wait();
  expect([...content]).toEqual([0, 0]);
  // Left before the browser has the file.
  content.set([123, 125]);
  await act(() => router.navigate("/import"));
  await choose(() => new Promise((r) => (loaded = r)));
  await act(() => router.navigate("/vault/all"));
  loaded(content.buffer);
  await wait();
  expect([...content]).toEqual([0, 0]);
  expect(read).toEqual([]);
});

test("an import that stopped goes on with the rest under the same ids, and asks before the rest is lost", async () => {
  await chooseFile();
  h.fail.add("Two");
  await click("Import 3 items");
  expect(text(".page")).toContain("The import stopped after 1 of 3 items. The connection broke.");
  await act(async () => void router.navigate("/vault/all"));
  expect(text("dialog")).toContain("Leave without the rest?");
  await click("Stay here");
  h.fail.clear();
  const first = h.calls.slice();
  await click("Continue with the remaining 2 items");
  const names = (calls: string[]) => calls.map((c) => c.split(" ")[2]);
  expect(names(first)).toEqual(["One", "Two"]);
  expect(names(h.calls)).toEqual(["One", "Two", "Two", "Three"]);
  expect(h.calls[2]).toBe(h.calls[1]);
  expect(text(".page")).toContain("3 items were encrypted and saved");
  await act(async () => void router.navigate("/vault/all"));
  expect(at()).toBe("/vault/all");
  expect(document.querySelector("[data-import-run]")).toBeNull();
});

test("an import left running shows its progress and its failure above the item list", async () => {
  await chooseFile();
  h.fail.add("Three");
  const go = hold();
  await click("Import 3 items");
  await act(async () => void router.navigate("/vault/all"));
  expect(text("dialog")).toContain("The import goes on");
  await click("Leave the page");
  expect(text("[data-import-run]")).toContain("Importing 0 of 3 items");
  await act(async () => void router.navigate("/import"));
  expect(text(".page")).toContain("Encrypting and uploading 0 of 3");
  await act(async () => void router.navigate("/vault/all"));
  await go();
  expect(text("[data-import-run]")).toContain("The import stopped after 2 of 3 items. The connection broke.");
  await click("Dismiss", "[data-import-run]");
  expect(document.querySelector("[data-import-run]")).toBeNull();
});

test("the question about a running import keeps its words when the import ends meanwhile", async () => {
  await chooseFile();
  const go = hold();
  await click("Import 3 items");
  await act(async () => void router.navigate("/vault/all"));
  await go();
  await act(async () => {
    h.state = { ...h.state, revision: 2 };
    for (const fn of h.subs) fn();
  });
  expect(text("dialog")).toContain("Leave this page?");
  expect(text("dialog")).not.toContain("Discard your changes?");
});

test("everything that closes the vault asks before it stops an import, wherever the button is", async () => {
  let changed = 0;
  registerDesktop({
    version: "1",
    lockShortcut: "Ctrl+L",
    secrets: { get: async () => null, set: async () => {}, delete: async () => {} },
    changeServer: async () => void changed++,
  } as never);
  try {
    await chooseFile();
    const go = hold();
    await click("Import 3 items");
    await act(async () => void router.navigate("/more"));
    await click("Leave the page");
    for (const [path, within, button, action] of [
      ["/more", ".sidebar", "Lock", "Stop and lock"],
      ["/more", ".page", "Lock PassAuth", "Stop and lock"],
      ["/more", ".page", "Sign out", "Stop and sign out"],
      ["/settings", ".sections-rail", "Sign out", "Stop and sign out"],
      ["/settings/account", ".page", "Change server…", "Stop and change server"],
    ]) {
      await act(async () => void router.navigate(path));
      const el = all(`${within} button`).find((b) => b.textContent?.includes(button));
      await act(async () => el?.click());
      expect([path, button, text("dialog")]).toEqual([path, button, expect.stringContaining("Stop the import?")]);
      expect(control(action, "dialog")).toBeTruthy();
      await click("Go back", "dialog");
    }
    expect([changed, h.calls.includes("lock"), h.state.status]).toEqual([0, false, "unlocked"]);
    await click("Change server…");
    await click("Stop and change server");
    expect(changed).toBe(1);
    await go();
  } finally {
    registerDesktop(null as never);
  }
});

test("the desktop app forgets a deleted account, once its vault is closed", async () => {
  const forgotten: string[] = [];
  registerDesktop({
    version: "1",
    lockShortcut: "Ctrl+L",
    secrets: { get: async () => null, set: async () => {}, delete: async () => {} },
    accountDeleted: async (email: string) => void forgotten.push(`${email} ${h.state.status}`),
  } as never);
  try {
    await open("/settings/account");
    await click("Delete account…");
    await type(all("dialog input[type=password]")[0], "correct horse");
    await click("Delete account", "dialog");
    expect(forgotten).toEqual(["sam@example.test logged-out"]);
  } finally {
    registerDesktop(null as never);
  }
});

/** Fill in Export for plain JSON and press the button; the master password's check waits for `hold`. Returns the files saved. */
async function exporting() {
  const files: Blob[] = [];
  vi.spyOn(URL, "createObjectURL").mockImplementation((b) => {
    files.push(b as Blob);
    return "blob:x";
  });
  await open("/export");
  await act(async () => all("input[type=radio]")[1]?.click());
  await type(all("input[type=password]")[0], "master");
  const go = hold();
  await act(async () => all(".card-actions button")[0]?.click());
  return {
    files,
    go: async () => {
      await go();
      await act(async () => new Promise((r) => setTimeout(r, 50)));
    },
  };
}

test("an export writes nothing once the vault locked while the master password was checked", async () => {
  const { files, go } = await exporting();
  await act(async () => h.lock());
  await go();
  expect(files).toHaveLength(0);
});

test("an export holds the items as they are after the master password was checked", async () => {
  const { files, go } = await exporting();
  await act(async () => {
    h.state = { ...h.state, items: [entry("n", "Newest")] };
    for (const fn of h.subs) fn();
  });
  await go();
  expect(files).toHaveLength(1);
  const saved = (await files[0]?.text()) ?? "";
  expect(saved).toContain("Newest");
  expect(saved).not.toContain("Beta");
});

test("the Combine preview asks for no website icon when icons are off", async () => {
  const login = { username: "sam", password: "pw", totp: "", urls: [{ url: "https://shop.example", match: "domain" }], passkeys: [], password_history: [] };
  h.state = { ...h.state, items: [entry("a", "Shop", {}, { login: login as never }), entry("b", "Shop 2", {}, { login: login as never })] };
  await open("/health");
  await act(async () => all(".dup-row-actions button")[0]?.click());
  expect(text("dialog")).toContain("Combine 2 logins");
  expect(all("img[src*='/icons/']")).toEqual([]);
  h.config = { features: ["icons"], trash_days: 30 };
  await open("/health");
  await act(async () => all(".dup-row-actions button")[0]?.click());
  expect(all("dialog img[src*='/icons/']")).toHaveLength(1);
  h.config = { features: ["sends"], trash_days: 30 };
});

test("a lock forgets the names of files that couldn't be uploaded, and a copy waiting for the Send page", async () => {
  const { attachFiles } = await import("@web/lib/files");
  const { sendDraft, setSendDraft } = await import("@web/lib/send-draft");
  h.config = { features: ["attachments"], trash_days: 30 };
  await open("/vault/all/a");
  await act(async () => {
    attachFiles("a", [new File(["x"], "payslip.pdf")]);
    await new Promise((r) => setTimeout(r, 50));
  });
  expect(text(".detail-pane")).toContain("payslip.pdf");
  setSendDraft({ name: "Shop", text: "Password: pw" });
  const open_ = h.state;
  await act(async () => h.lock());
  await act(async () => {
    h.state = open_;
    for (const fn of h.subs) fn();
  });
  expect(text(".detail-pane")).toContain("Alpha");
  expect(text(".detail-pane")).not.toContain("payslip.pdf");
  expect(sendDraft()).toBeNull();
  h.config = { features: ["sends"], trash_days: 30 };
});

test("every item and every settings page opens at its top, however far the one before was scrolled", async () => {
  const pages = [
    [".detail-pane", "/vault/all/a", "/vault/all/b"],
    [".sections-host", "/settings/preferences", "/settings/about"],
  ] as const;
  for (const [selector, first, next] of pages) {
    await open(first);
    const box = document.querySelector(selector) as HTMLElement;
    box.scrollTop = 400;
    await act(async () => router.navigate(next));
    expect(at()).toBe(next);
    // The same element stays on the page, so only the page itself can put it back.
    expect(document.querySelector(selector)).toBe(box);
    expect(box.scrollTop).toBe(0);
  }
});

test("an item that changes while it is open stays where it was scrolled", async () => {
  await open("/vault/all/a");
  const box = document.querySelector(".detail-pane") as HTMLElement;
  box.scrollTop = 400;
  await act(async () => {
    h.state = { ...h.state, items: (h.state.items as VaultEntry[]).map((e) => (e.id === "a" ? { ...e, revision: 2 } : e)) };
    for (const fn of h.subs) fn();
  });
  expect(box.scrollTop).toBe(400);
});

test("the page knows whether scrollbars take room, and leaves nothing behind from measuring", async () => {
  const { markScrollbars } = await import("@web/lib/prefs");
  const inside = vi.spyOn(HTMLElement.prototype, "clientWidth", "get");
  const outside = vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(60);
  const before = document.body.children.length;
  for (const [width, wide] of [
    [45, true],
    [60, false],
  ] as const) {
    inside.mockReturnValue(width);
    markScrollbars();
    expect(document.documentElement.classList.contains("wide-bars")).toBe(wide);
  }
  expect(document.body.children.length).toBe(before);
  inside.mockRestore();
  outside.mockRestore();
});

test("the list an item was opened from stays marked in the sidebar", async () => {
  for (const [path, label] of [
    ["/vault/all", "All items"],
    ["/vault/all/a", "All items"],
    ["/vault/login/a", "Logins"],
  ] as const) {
    await open(path);
    expect(all(".sidebar .nav a[aria-current]").map((a) => a.querySelector(".label")?.textContent)).toEqual([label]);
  }
});
