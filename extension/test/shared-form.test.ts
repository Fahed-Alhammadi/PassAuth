// @vitest-environment happy-dom
// The web vault's item form and generator options, which the popup shares: typing a length, the dice, the authenticator
// key's note, the vault's name. (The web vault has no DOM test environment of its own.)
import { GeneratorOptions } from "@web/components/GeneratorOptions";
import { ItemEditor } from "@web/components/ItemEditor";
import { copySecret, PasswordInput, ToastHost } from "@web/components/ui";
import { DEFAULT_GENERATOR_SETTINGS, type GeneratorSettings } from "@web/lib/generator";
import { emptyItem } from "@web/lib/types";
import { act, createElement, type ReactElement, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

let root: Root;
beforeEach(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  document.body.innerHTML = "<div id=app></div>";
  root = createRoot(document.getElementById("app") as HTMLElement);
});
afterEach(() => act(() => root.unmount()));

const show = (el: ReactElement) => act(() => root.render(el));
const find = <T extends HTMLElement = HTMLInputElement>(selector: string) => document.querySelector(selector) as T;
/** What the user types, one state of the field after another. */
function type(input: HTMLInputElement, ...values: string[]) {
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  for (const v of values)
    act(() => {
      set?.call(input, v);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
}
const press = (input: HTMLElement, key: string) => act(() => void input.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true })));

function Options({ seen }: { seen: number[] }) {
  const [value, setValue] = useState<GeneratorSettings>(DEFAULT_GENERATOR_SETTINGS);
  return createElement(GeneratorOptions, {
    value,
    onChange: (next) => {
      seen.push(next.password.length);
      setValue(next);
    },
  });
}

test("the generator's number box takes what is typed and brings it into range afterwards", () => {
  const seen: number[] = [];
  show(createElement(Options, { seen }));
  const box = find("input[type=number]");
  type(box, "1", "16");
  expect(box.value).toBe("16");
  expect(seen).toEqual([16]);
  type(box, "");
  expect(box.value).toBe("");
  act(() => {
    box.focus();
    box.blur();
  });
  expect(box.value).toBe("16"); // nothing typed: the length stays
  type(box, "3");
  press(box, "Enter");
  expect(box.value).toBe("8");
  type(box, "500");
  press(box, "Enter");
  expect(seen).toEqual([16, 8, 128]);
  type(find("input[type=range]"), "40");
  expect(box.value).toBe("40");
});

test("the dice keeps the password when the generator is closed without one", async () => {
  const onChange = vi.fn();
  const answers: (string | null)[] = [null, "made"];
  show(createElement(PasswordInput, { value: "mine", onChange, generate: async () => answers.shift() ?? null }));
  const dice = find<HTMLButtonElement>("button[aria-label='Generate password']");
  await act(async () => dice.click());
  expect(onChange).not.toHaveBeenCalled();
  await act(async () => dice.click());
  expect(onChange).toHaveBeenCalledWith("made");
});

const editor = (over: Partial<Parameters<typeof ItemEditor>[0]> = {}) =>
  createElement(ItemEditor, { initial: item, isNew: true, vaults: [{ id: "v", name: "Family" }], defaultVault: "v", folders: [], onSave: async () => {}, onCancel: () => {}, ...over });
const item = emptyItem("login");

test("the form explains the setup key and the folder, and shows the caller's notes", () => {
  show(editor({ totpNote: (key) => createElement("b", { id: "note" }, key), vaultNote: () => "Saves to Family, shared with others.", focusName: true }));
  const key = find("input[id$=totp]");
  expect(document.querySelector(`label[for="${key.id}"]`)?.textContent).toBe("Setup key");
  expect(document.getElementById(key.getAttribute("aria-describedby") ?? "")?.textContent).toContain("setup key");
  expect(document.body.textContent).toContain("Type a new name to create a folder.");
  expect(find("#note")).toBeNull();
  type(key, "492817");
  expect(find("#note").textContent).toBe("492817");
  expect(find("[data-vault-note]").textContent).toBe("Saves to Family, shared with others.");
  expect(document.activeElement).toBe(find("form input"));
  expect(find("h1").tabIndex).toBe(-1);
});

test("the popup's form (no notes, no vault line) keeps its focus where it was; a form that starts with something unsaved says so", () => {
  const onDirtyChange = vi.fn();
  show(editor({ onDirtyChange }));
  expect(document.activeElement).toBe(document.body);
  expect(find("[data-vault-note]")).toBeNull();
  expect(onDirtyChange).toHaveBeenLastCalledWith(false);
  show(editor({ onDirtyChange, startsDirty: true }));
  expect(onDirtyChange).toHaveBeenLastCalledWith(true);
  act(() => root.render(null));
  expect(onDirtyChange).toHaveBeenLastCalledWith(false);
});

test("a browser copy promises no clearing; what couldn't be cleared is tried again when the window gets the focus", async () => {
  let held = "";
  let focused = false;
  let state = "prompt";
  const clipboard = {
    writeText: async (t: string) => {
      held = t;
    },
    readText: vi.fn(async () => {
      if (!focused) throw new Error("not focused");
      return held;
    }),
  };
  vi.stubGlobal("navigator", { clipboard, permissions: { query: async () => ({ state }) } });
  show(createElement(ToastHost));
  // Real time, not only turns of the event loop: the copy is remembered as a hash, and WebCrypto works on another thread.
  const realTimeout = globalThis.setTimeout;
  const settle = () => new Promise<void>((r) => realTimeout(r, 100));
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  await act(async () => {
    await copySecret("s3cret", "password copied");
    await settle();
  });
  expect(document.body.textContent).toContain("Password copied. Clear your clipboard when you're done.");
  expect(document.body.textContent).not.toContain("30 seconds");
  await act(async () => vi.advanceTimersByTime(30_000));
  await settle();
  expect(held).toBe("s3cret");
  focused = true;
  // Reading would make the browser ask: not tried.
  window.dispatchEvent(new Event("focus"));
  await settle();
  expect(clipboard.readText).toHaveBeenCalledTimes(1);
  state = "granted";
  window.dispatchEvent(new Event("focus"));
  await settle();
  expect(held).toBe("");
  // Something else copied since is never touched.
  await act(async () => {
    focused = false;
    await copySecret("s3cret");
    await settle();
    vi.advanceTimersByTime(30_000);
    await settle();
  });
  held = "someone else's text";
  focused = true;
  window.dispatchEvent(new Event("focus"));
  await settle();
  expect(held).toBe("someone else's text");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
