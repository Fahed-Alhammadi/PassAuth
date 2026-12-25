// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/login"}
// Offering to save, page side (content/capture.ts, C13): a submit is found by the page's structure — a click on a
// button in the same form or container as a typed password, in any language — not only by English button words;
// show-password toggles aren't submits; keyboard submits are marked so the prompt can take the focus (D12); only
// real (trusted) events with a user gesture count; L-2: only a password the user typed, and only a submit that
// follows the user's own input in that form within about a second.

import { beforeAll, beforeEach, expect, test, vi } from "vitest";
import { installCapture, ONE_ATTEMPT_MS, watchForm } from "../src/content/capture";
import { installedChrome } from "./chrome";
import { fakeLayout } from "./dom";

fakeLayout();
const fake = installedChrome();

beforeAll(() => {
  Object.defineProperty(navigator, "userActivation", { value: { isActive: true }, configurable: true });
  installCapture();
});
beforeEach(() => {
  fake.runtimeMessages.length = 0;
});

/** A trusted event, as the browser makes them (`detail` 0: a click from the keyboard). */
function trusted<E extends Event>(e: E): E {
  Object.defineProperty(e, "isTrusted", { value: true });
  return e;
}
const click = (el: Element, detail = 1) => el.dispatchEvent(trusted(new MouseEvent("click", { bubbles: true, composed: true, detail })));
const submitted = () => fake.runtimeMessages.filter((m) => (m as { type: string }).type === "page:submitted");

/** The user types `value` into `el` (a trusted input event leaves it there). */
function type(el: HTMLInputElement, value: string) {
  el.value = value;
  el.dispatchEvent(trusted(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText", data: value })));
}

/** Fields and buttons one under the other (a button drawn over the password field is a show-password eye); the user types both values. */
function form(html: string, user: string, password: string) {
  document.body.innerHTML = html;
  for (const [i, el] of [...document.querySelectorAll<HTMLElement>("input, button, [role=button]")].entries()) el.dataset.rect = `10,${10 + i * 40},200,30`;
  type(document.getElementById("u") as HTMLInputElement, user);
  type(document.getElementById("p") as HTMLInputElement, password);
}

test("a button in the same form as a typed password, whatever it says", () => {
  form(`<form><input id="u" name="email"><input id="p" type="password"><button id="b" type="submit">Anmelden</button></form>`, "alex", "pw-1");
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([{ type: "page:submitted", username: "alex", password: "pw-1", keyboard: false }]);
});

test("PassAuth's own sign-in, sign-up and unlock pages: the master password is never sent", () => {
  form(`<main data-passauth-no-save><form><input id="u" type="email"><input id="p" type="password"><button id="b">Sign in</button></form></main>`, "alex", "master-1");
  click(document.getElementById("b")!);
  document.getElementById("p")!.dispatchEvent(trusted(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true })));
  // An older web vault, without the mark.
  form(
    `<main class="auth"><svg role="img" aria-label="PassAuth"></svg><form><input id="u" type="email"><label for="p">Master password</label><input id="p" type="password"><button id="b">Sign in</button></form></main>`,
    "alex",
    "master-2",
  );
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([]);
  // The administration page has a login of its own.
  form(
    `<main class="auth"><svg role="img" aria-label="PassAuth"></svg><form><input id="u" name="user"><label for="p">Password</label><input id="p" type="password"><button id="b">Sign in</button></form></main>`,
    "admin",
    "pw-a",
  );
  click(document.getElementById("b")!);
  expect(submitted()).toMatchObject([{ username: "admin", password: "pw-a" }]);
});

test("no form: a button in the same container as the typed password", () => {
  form(`<div class="card"><div><input id="u" name="user"></div><div><input id="p" type="password"></div><div><span role="button" id="b">→</span></div></div>`, "sam", "pw-2");
  click(document.getElementById("b")!, 0);
  expect(submitted()).toStrictEqual([{ type: "page:submitted", username: "sam", password: "pw-2", keyboard: true }]);
});

test("a show-password toggle or 'Forgot password?' isn't a submit", () => {
  form(
    `<form><input id="u" name="user"><input id="p" type="password"><button id="eye" type="button" aria-pressed="false">👁</button><button id="forgot" type="button">Forgot password?</button></form>`,
    "kim",
    "pw-3",
  );
  click(document.getElementById("eye")!);
  click(document.getElementById("forgot")!);
  expect(submitted()).toStrictEqual([]);
});

test("a button drawn over the password field (an eye without a label) isn't a submit", () => {
  form(`<form><input id="u" name="user"><input id="p" type="password"><button id="b" type="button"><svg></svg></button></form>`, "ann", "pw-6");
  document.getElementById("b")!.dataset.rect = "180,55,24,20";
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([]);
});

test("Enter in the password field is a keyboard submit; a script's event or click counts for nothing", () => {
  form(`<form><input id="u" name="user"><input id="p" type="password"></form>`, "lee", "pw-4");
  const p = document.getElementById("p")!;
  p.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true }));
  (document.querySelector("form") as HTMLFormElement).dispatchEvent(new Event("submit", { bubbles: true }));
  expect(submitted()).toStrictEqual([]);
  p.dispatchEvent(trusted(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true })));
  expect(submitted()).toStrictEqual([{ type: "page:submitted", username: "lee", password: "pw-4", keyboard: true }]);
});

test("without a recent user gesture nothing is offered", () => {
  form(`<form><input id="u" name="user"><input id="p" type="password"><button id="b">Go</button></form>`, "max", "pw-5");
  Object.defineProperty(navigator, "userActivation", { value: { isActive: false }, configurable: true });
  try {
    click(document.getElementById("b")!);
    expect(submitted()).toStrictEqual([]);
  } finally {
    Object.defineProperty(navigator, "userActivation", { value: { isActive: true }, configurable: true });
  }
});

// ------------------------------------------------------------------ L-2: only what the user typed, right after

test("L-2: a password the page set itself (or changed after the user typed) is never offered", () => {
  form(`<form><input id="u" name="user"><input id="p" type="password"><button id="b">Go</button></form>`, "ann", "typed-pw");
  const p = document.getElementById("p") as HTMLInputElement;
  // The page replaces what the user typed: not the user's password any more.
  p.value = "the-page-chose-this";
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([]);
  // A field the user never typed into at all.
  document.body.innerHTML = `<form><input id="u2" name="user"><input id="p2" type="password"><button id="b2">Go</button></form>`;
  (document.getElementById("u2") as HTMLInputElement).value = "victim";
  (document.getElementById("p2") as HTMLInputElement).value = "page-password";
  click(document.getElementById("b2")!);
  expect(submitted()).toStrictEqual([]);
  // Typed again by the user: offered.
  const first = p.form!;
  document.body.innerHTML = "";
  document.body.append(first);
  type(p, "typed-again");
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([{ type: "page:submitted", username: "ann", password: "typed-again", keyboard: false }]);
});

test("L-2: a trusted submit counts only right after the user's own input inside that form", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime(10_000_000);
    form(`<form id="f"><input id="u" name="user"><input id="p" type="password"></form><button id="elsewhere">Accept cookies</button>`, "kim", "pw-7");
    const f = document.getElementById("f") as HTMLFormElement;
    // form.requestSubmit() right after an unrelated click elsewhere: the browser marks that submit trusted.
    vi.setSystemTime(10_005_000);
    document.getElementById("elsewhere")!.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
    f.dispatchEvent(trusted(new Event("submit", { bubbles: true })));
    expect(submitted()).toStrictEqual([]);
    // Long after the user's last input in the form: nothing either.
    document.getElementById("p")!.dispatchEvent(trusted(new PointerEvent("pointerdown", { bubbles: true, composed: true })));
    vi.setSystemTime(10_006_500);
    f.dispatchEvent(trusted(new Event("submit", { bubbles: true })));
    expect(submitted()).toStrictEqual([]);
    // Right after the user pressed a key in the form: offered.
    document.getElementById("p")!.dispatchEvent(trusted(new KeyboardEvent("keyup", { key: "a", bubbles: true, composed: true })));
    vi.setSystemTime(10_006_800);
    f.dispatchEvent(trusted(new Event("submit", { bubbles: true })));
    expect(submitted()).toMatchObject([{ username: "kim", password: "pw-7" }]);
  } finally {
    vi.useRealTimers();
  }
});

// ------------------------------------------------------------------ masked codes, links, second tries

test("a card's security code or a PIN is never offered as the password", () => {
  form(`<form><input id="u" type="email" name="email"><input id="p" type="password" name="cvv"><button id="b">Pay</button></form>`, "alex@example.com", "123");
  click(document.getElementById("b")!);
  expect(submitted()).toStrictEqual([]);
  form(`<form><input id="u" name="user"><input id="p" type="password" name="password"><input id="pin" type="password" name="pin"><button id="b">Sign in</button></form>`, "alex", "pw-pin");
  type(document.getElementById("pin") as HTMLInputElement, "4711");
  click(document.getElementById("b")!);
  expect(submitted()).toMatchObject([{ username: "alex", password: "pw-pin" }]);
});

test("change password: the new one is offered, as before", () => {
  form(
    `<form><input id="u" name="user"><input id="p" type="password" autocomplete="current-password"><input id="n" type="password"><input id="c" type="password"><button id="b">Save</button></form>`,
    "alex",
    "old-pw",
  );
  for (const id of ["n", "c"]) type(document.getElementById(id) as HTMLInputElement, "new-pw");
  click(document.getElementById("b")!);
  expect(submitted()).toMatchObject([{ username: "alex", password: "new-pw" }]);
});

test("a sign-in link used as a button counts beside a typed password; other links don't", () => {
  const login = (link: string) => `<form><input id="u" name="user"><input id="p" type="password">${link}</form>`;
  const stay = (id: string) => {
    const a = document.getElementById(id)!;
    a.addEventListener("click", (e) => e.preventDefault());
    click(a);
  };
  form(login(`<a id="b" href="javascript:__doPostBack('go','')">Anmelden</a>`), "alex", "pw-link-1");
  stay("b");
  form(login(`<a id="b">Sign in</a>`), "alex", "pw-link-2");
  stay("b");
  expect(submitted().map((m) => (m as { password: string }).password)).toStrictEqual(["pw-link-1", "pw-link-2"]);
  fake.runtimeMessages.length = 0;
  // A link to another page, "Forgot password?", and a link with no typed password near it.
  form(login(`<a id="b" href="/help">Sign in help</a><a id="c" href="#">Forgot password?</a>`), "alex", "pw-link-3");
  stay("b");
  stay("c");
  document.body.innerHTML = `<form><input id="u" name="user" value="alex"><a id="b" href="#">Next</a></form>`;
  stay("b");
  expect(fake.runtimeMessages).toStrictEqual([]);
});

test("a link beside the form's own button, or outside the form, isn't a submit (ext-2)", () => {
  const press = (id: string) => {
    const a = document.getElementById(id)!;
    a.addEventListener("click", (e) => e.preventDefault());
    click(a);
  };
  const fields = `<input id="u" name="user"><input id="p" type="password">`;
  const links = `<a id="a" href="#">Email me a sign-in code instead</a><a id="b" href="javascript:void(0)">Sign in with a code instead</a><a id="c" href="">Create an account</a><a id="d">Continue</a>`;
  for (const button of [`<button>Sign in</button>`, `<input type="submit" value="Anmelden">`, `<button type="button">Sign in</button>`]) {
    form(`<form>${fields}${button}${links}</form>`, "alex", `pw-own-${button}`);
    for (const id of ["a", "b", "c", "d"]) press(id);
    // No form at all, the same.
    form(`<div>${fields}${button}${links}</div>`, "alex", `pw-own-div-${button}`);
    for (const id of ["a", "b", "c", "d"]) press(id);
  }
  // Below the form, or in the page's menu, in the same wrapper; also when the form has no button.
  form(`<div><nav><a id="a" href="#">Menu</a></nav><form>${fields}</form><p><a id="b" href="#">Continue as a guest</a></p></div>`, "alex", "pw-outside");
  press("a");
  press("b");
  expect(submitted()).toStrictEqual([]);
  // A hidden button (for the Enter key) and a show-password eye aren't the way to submit: the link is.
  form(`<form>${fields}<button id="eye" type="button" aria-label="Show password"></button><input id="h" type="submit"><a id="a" href="#">Anmelden</a></form>`, "alex", "pw-hidden-button");
  document.getElementById("h")!.style.display = "none";
  press("a");
  expect(submitted()).toMatchObject([{ password: "pw-hidden-button" }]);
});

test("nothing was kept (locked): the same login is sent again on the next try, once per try", async () => {
  vi.useFakeTimers();
  const send = vi.spyOn(fake.chrome.runtime, "sendMessage").mockImplementation(async (m) => {
    fake.runtimeMessages.push(m);
    return { ok: true, data: false } as never;
  });
  try {
    form(`<form><input id="u" name="user"><input id="p" type="password"><button id="b">Go</button></form>`, "alex", "pw-again");
    const b = document.getElementById("b")!;
    click(b);
    await vi.advanceTimersByTimeAsync(100);
    click(b);
    expect(submitted()).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(ONE_ATTEMPT_MS);
    click(b);
    expect(submitted()).toHaveLength(2);
  } finally {
    send.mockRestore();
    vi.useRealTimers();
  }
});

test("a form swapped for a spinner and back isn't done; one that stays away is", async () => {
  vi.useFakeTimers();
  const done = () => fake.runtimeMessages.filter((m) => (m as { type: string }).type === "page:formDone");
  try {
    form(`<form><input id="u" name="user"><input id="p" type="password"></form>`, "alex", "pw-spin");
    watchForm(document.getElementById("p") as HTMLInputElement);
    document.body.innerHTML = "<p>Signing in…</p>";
    await vi.advanceTimersByTimeAsync(900);
    document.body.innerHTML = `<form><input name="user"><input type="password"></form><p>Wrong password</p>`;
    await vi.advanceTimersByTimeAsync(2000);
    expect(done()).toStrictEqual([]);
    document.body.innerHTML = "<h1>Welcome</h1>";
    await vi.advanceTimersByTimeAsync(2000);
    expect(done()).toHaveLength(1);
  } finally {
    vi.useRealTimers();
  }
});

test("a sign-up form beside the sign-in one doesn't hold the prompt back; a form that came back starts the wait anew", async () => {
  vi.useFakeTimers();
  const done = () => fake.runtimeMessages.filter((m) => (m as { type: string }).type === "page:formDone");
  try {
    form(`<form id="in"><input id="u" name="user"><input id="p" type="password"></form><form><input name="email"><input type="password" name="new_password"></form>`, "alex", "pw-two-forms");
    watchForm(document.getElementById("p") as HTMLInputElement);
    document.getElementById("in")!.remove();
    await vi.advanceTimersByTimeAsync(2000);
    expect(done()).toHaveLength(1);
    fake.runtimeMessages.length = 0;
    // The same form hidden for a moment, shown again, and hidden for the next try: not gone for long enough yet.
    form(`<form id="in"><input id="u" name="user"><input id="p" type="password"></form>`, "alex", "pw-again-hidden");
    watchForm(document.getElementById("p") as HTMLInputElement);
    const show = (on: boolean) => {
      document.getElementById("in")!.style.display = on ? "" : "none";
      document.getElementById("p")!.dataset.rect = on ? "10,50,200,30" : "0,0,0,0";
    };
    show(false);
    await vi.advanceTimersByTimeAsync(500);
    show(true);
    await vi.advanceTimersByTimeAsync(1000);
    show(false);
    await vi.advanceTimersByTimeAsync(500);
    expect(done()).toStrictEqual([]);
    await vi.advanceTimersByTimeAsync(1200);
    expect(done()).toHaveLength(1);
  } finally {
    vi.useRealTimers();
  }
});
