// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/account"}
// Field detection (content/fields.ts, C13): login, new-password, one-time-code, card and identity fields; hint text
// from <label>, aria-labelledby and title; closed shadow roots through chrome.dom; one scan per event.

import { describe, expect, test, vi } from "vitest";
import { fieldKind, hasFields, loginPasswordField, masterPasswordField, otpBoxes, otpField, passwordRole, Scan, usernameFieldFor } from "../src/content/fields";
import { fillLogin } from "../src/content/fill";
import { fakeLayout, page } from "./dom";

fakeLayout();

const kinds = (ids: Record<string, HTMLInputElement>) => {
  const scan = new Scan();
  return Object.fromEntries(Object.entries(ids).map(([id, el]) => [id, fieldKind(el, scan)]));
};

describe("forms marked data-passauth-ignore", () => {
  test("PassAuth's own editing forms (vault item editor): no field is offered for filling or saving", () => {
    const f = page(`<form data-passauth-ignore><label>Username<input id="user" name="username"></label><input id="pw" type="password" autocomplete="new-password"></form>`, "user", "pw");
    expect(kinds(f)).toStrictEqual({ user: null, pw: null });
    const scan = new Scan();
    expect(scan.passwords()).toStrictEqual([]);
    expect(hasFields(scan, "login")).toBe(false);
  });

  test("a field inside a marked container is left alone, others on the page still count", () => {
    const f = page(`<div data-passauth-ignore><input id="inner" type="password"></div><form><input id="user" name="login"><input id="pw" type="password"></form>`, "inner", "user", "pw");
    expect(kinds(f)).toStrictEqual({ inner: null, user: "login", pw: "login" });
  });
});

describe("the master password of PassAuth's own pages", () => {
  const LOGO = `<svg role="img" aria-label="PassAuth"></svg>`;
  const is = (html: string) => {
    const { pw } = page(html, "pw");
    return masterPasswordField(pw, new Scan());
  };
  test("marked data-passauth-no-save: filled as anywhere, no new password made for it", () => {
    const signIn = page(
      `<main data-passauth-no-save><form><input id="user" type="email" autocomplete="username"><input id="pw" type="password" autocomplete="current-password"></form></main>`,
      "user",
      "pw",
    );
    expect(kinds(signIn)).toStrictEqual({ user: "login", pw: "login" });
    expect(masterPasswordField(signIn.pw, new Scan())).toBe(true);
    const signUp = page(`<main data-passauth-no-save><form><input id="user" type="email"><input id="pw" type="password" autocomplete="new-password"></form></main>`, "user", "pw");
    expect(kinds(signUp)).toStrictEqual({ user: "login", pw: null });
  });
  test("a web vault from before the mark: PassAuth's page and logo around a field named Master password", () => {
    const old = (page: string, label = "Master password", logo = LOGO) =>
      `<${page}><div>${logo}</div><form><label for="pw">${label}</label><input id="pw" type="password" autocomplete="current-password"></form></${page.split(" ")[0]}>`;
    expect(is(old('main class="auth"'))).toBe(true);
    expect(is(old('main class="auth"', "Confirm master password"))).toBe(true);
    expect(is(old("div data-shell", "New master password"))).toBe(true);
    // The administration page's own login, a site that only looks a little like it, or asks for some other master password.
    expect(is(old('main class="auth"', "Password"))).toBe(false);
    expect(is(old('main class="auth"', "Master password", ""))).toBe(false);
    expect(is(old('main class="page"'))).toBe(false);
  });
});

describe("login and sign-up forms", () => {
  test("a sign-in form: user name and current password are login fields", () => {
    const f = page(`<form><input id="user" name="login"><input id="pw" type="password"><button>Go</button></form>`, "user", "pw");
    expect(kinds(f)).toStrictEqual({ user: "login", pw: "login" });
    const scan = new Scan();
    expect(usernameFieldFor(f.pw, scan)).toBe(f.user);
    expect(loginPasswordField(scan)).toBe(f.pw);
  });

  test("a sign-up form: the new password and its confirmation are new-password fields, never filled from a saved login", () => {
    const f = page(
      `<form><input id="email" type="email" autocomplete="email"><input id="pw" type="password" autocomplete="new-password"><input id="again" type="password" name="password_confirm"></form>`,
      "email",
      "pw",
      "again",
    );
    expect(kinds(f)).toStrictEqual({ email: "login", pw: "new-password", again: "new-password" });
    expect(loginPasswordField(new Scan())).toBe(null);
  });

  test("a change-password form without hints: the first of three is the current one", () => {
    const f = page(`<form><input id="a" type="password"><input id="b" type="password"><input id="c" type="password"></form>`, "a", "b", "c");
    const scan = new Scan();
    expect([f.a, f.b, f.c].map((p) => passwordRole(p, scan))).toStrictEqual(["current", "new", "new"]);
    expect(loginPasswordField(scan)).toBe(f.a);
  });

  test("current-password beats a field before it; the label decides without autocomplete", () => {
    const f = page(`<form><label for="n">Choose a password</label><input id="n" type="password"><input id="c" type="password" autocomplete="current-password"></form>`, "n", "c");
    const scan = new Scan();
    expect(passwordRole(f.n, scan)).toBe("new");
    expect(loginPasswordField(scan)).toBe(f.c);
  });

  test("a password shown as text (show-password button) still counts when it says so", () => {
    const f = page(`<form><input id="u" name="user"><input id="pw" type="text" name="password" autocomplete="current-password"></form>`, "u", "pw");
    expect(kinds(f)).toStrictEqual({ u: "login", pw: "login" });
    // A user name field that only abuses autocomplete="new-password" is not a password field.
    const g = page(`<form><input id="u" name="username" autocomplete="new-password"><input id="pw" type="password"></form>`, "u", "pw");
    expect(kinds(g)).toStrictEqual({ u: "login", pw: "login" });
  });

  test("hint text comes from <label>, aria-labelledby and title, not only name and id", () => {
    const f = page(
      `<label for="a">Email address</label><input id="a">
       <span id="lb">Your account</span><input id="b" aria-labelledby="lb">
       <input id="c" title="User ID">
       <input id="d" placeholder="Comment">`,
      "a",
      "b",
      "c",
      "d",
    );
    expect(kinds(f)).toStrictEqual({ a: "login", b: "login", c: "login", d: null });
  });

  test("search boxes and hidden or disabled fields are never login fields", () => {
    const f = page(
      `<input id="s" name="q" aria-label="Search the site"><input id="h" type="password" style="display:none"><input id="d" type="password" disabled><input id="r" type="password" readonly>`,
      "s",
      "h",
      "d",
      "r",
    );
    expect(kinds(f)).toStrictEqual({ s: null, h: null, d: null, r: null });
  });
});

describe("one-time codes", () => {
  test("autocomplete one-time-code and the usual wording", () => {
    const f = page(`<input id="a" autocomplete="one-time-code"><input id="b" name="otp_code"><label>Verification code <input id="c" type="tel"></label>`, "a", "b", "c");
    expect(kinds(f)).toStrictEqual({ a: "otp", b: "otp", c: "otp" });
    expect(otpField(new Scan())).toBe(f.a);
  });

  test("six single-character boxes are one code: filling starts at the first box whichever one has the focus", () => {
    const boxes = Array.from({ length: 6 }, (_, i) => `<input id="b${i}" maxlength="1" inputmode="numeric">`).join("");
    const f = page(`<form>${boxes}</form>`, "b0", "b3");
    const scan = new Scan();
    expect(fieldKind(f.b3, scan)).toBe("otp");
    expect(otpBoxes(f.b3, scan).map((b) => b.id)).toStrictEqual(["b0", "b1", "b2", "b3", "b4", "b5"]);
    // Two boxes alone are not a code.
    const g = page(`<input id="x" maxlength="1"><input id="y" maxlength="1">`, "x");
    expect(fieldKind(g.x, new Scan())).toBe(null);
  });

  const six = (attrs: (i: number) => string) => `<form>${Array.from({ length: 6 }, (_, i) => `<input id="b${i}" ${attrs(i)}>`).join("")}<button>Verify</button></form>`;
  test.each([
    ["the first box takes the whole code", (i: number) => (i ? `maxlength="1"` : `maxlength="6" autocomplete="one-time-code"`)],
    ["the first box has no limit", (i: number) => (i ? `maxlength="1"` : `name="otp"`)],
    ["no box has a limit, all are numbered", (i: number) => `name="otp-${i}" type="tel"`],
    ["no box has a limit, all are labelled", (i: number) => `aria-label="Digit ${i + 1} of 6" autocomplete="${i ? "off" : "one-time-code"}"`],
    ["every box is marked as a one-time code and says no more", () => `type="tel" autocomplete="one-time-code"`],
    ["the pattern says one digit", (i: number) => `pattern="[0-9]{1}" autocomplete="${i ? "off" : "one-time-code"}"`],
  ])("a code goes one digit per box when %s", (_what, attrs) => {
    const f = page(six(attrs), "b0", "b4");
    const scan = new Scan();
    expect(otpField(scan)).toBe(f.b0);
    expect(otpBoxes(f.b0, scan)).toHaveLength(6);
    expect(fillLogin({ type: "fill", username: "", password: "", totp: "123456", origin: location.origin, focused: false } as never)).toBe(true);
    expect([...document.querySelectorAll("input")].map((i) => i.value)).toStrictEqual(["1", "2", "3", "4", "5", "6"]);
    // The focus in a later box: from the first one all the same.
    expect(otpBoxes(f.b4, scan)[0]).toBe(f.b0);
  });

  test("boxes that say nothing about their length: their size on the page tells", () => {
    const sized = (width: number) => {
      const f = page(
        six((i) => (i ? `type="text"` : `autocomplete="one-time-code"`)),
        "b0",
      );
      for (const box of document.querySelectorAll("input")) box.getBoundingClientRect = () => ({ x: 0, y: 0, width, height: 48, top: 0, left: 0, right: width, bottom: 48 }) as DOMRect;
      return otpBoxes(f.b0, new Scan());
    };
    expect(sized(44)).toHaveLength(6);
    // Ordinary fields after the one for the code.
    expect(sized(220)).toHaveLength(1);
    expect(sized(90)).toHaveLength(1);
  });

  test("boxes named only as digits are a code field too; four fields with other names aren't", () => {
    const f = page(
      six((i) => `aria-label="Digit ${i + 1}"`),
      "b0",
      "b2",
    );
    const scan = new Scan();
    expect(fieldKind(f.b2, scan)).toBe("otp");
    expect(otpField(scan)).toBe(f.b0);
    const g = page(
      six((i) => `aria-label="Box ${i + 1}"`),
      "b0",
    );
    expect(fieldKind(g.b0, new Scan())).toBe(null);
  });

  test("one field for the whole code stays one, whatever is beside it", () => {
    const only = (html: string) => {
      const f = page(html, "a");
      return otpBoxes(f.a, new Scan());
    };
    expect(only(`<input id="a" autocomplete="one-time-code" maxlength="6"><input name="note">`)).toHaveLength(1);
    // Boxes of something else after it: they don't make up the length.
    expect(only(`<input id="a" name="otp" maxlength="6">${`<input maxlength="1">`.repeat(3)}`)).toHaveLength(1);
    // Parts of a voucher take more than one character each.
    expect(only(`<input id="a" name="code1" maxlength="5"><input name="code2" maxlength="5"><input name="code3" maxlength="5"><input name="code4" maxlength="5">`)).toHaveLength(1);
  });
});

describe("cards", () => {
  test("autocomplete cc-* fields, and wording only in a form with a card number", () => {
    const f = page(
      `<form>
         <input id="num" autocomplete="cc-number"><input id="exp" autocomplete="cc-exp"><input id="csc" autocomplete="cc-csc">
       </form>
       <form><input id="n2" name="cardnumber"><label>Expiry (MM/YY) <input id="e2"></label><label>CVC <input id="c2" maxlength="4"></label><label>Name on card <input id="h2"></label></form>
       <form><label>Security code <input id="lone"></label></form>`,
      "num",
      "exp",
      "csc",
      "n2",
      "e2",
      "c2",
      "h2",
      "lone",
    );
    // "Security code" without a card number is not a card's code (here: a one-time code).
    expect(kinds(f)).toStrictEqual({ num: "card", exp: "card", csc: "card", n2: "card", e2: "card", c2: "card", h2: "card", lone: "otp" });
    expect(hasFields(new Scan(), "card")).toBe(true);
  });

  test("masked codes aren't the login's password: a saved card's security code, a one-time code, a PIN beside the password", () => {
    const f = page(
      `<form><input id="mail" type="email" name="email"><input id="cvv" type="password" name="card_cvv" autocomplete="new-password"></form>
       <form><label>Security code <input id="sc" type="password"></label></form>
       <form><input id="otp" type="password" autocomplete="one-time-code"></form>
       <form><input id="u" name="username"><input id="pw" type="password" name="password"><input id="pin" type="password" name="pin"></form>`,
      "mail",
      "cvv",
      "sc",
      "otp",
      "u",
      "pw",
      "pin",
    );
    const scan = new Scan();
    expect(scan.loginPasswords().map((p) => p.id)).toStrictEqual(["pw"]);
    expect(kinds(f)).toStrictEqual({ mail: "login", cvv: null, sc: null, otp: "otp", u: "login", pw: "login", pin: null });
    expect(loginPasswordField(scan)).toBe(f.pw);
    // Only a card's code on the page: nothing a login fills.
    page(`<form><input id="cvv" type="password" name="cvv"></form>`);
    expect(hasFields(new Scan(), "login")).toBe(false);
  });

  test("real passwords that are worded like codes stay passwords", () => {
    const real = (html: string, ...ids: string[]) => {
      page(html);
      expect(new Scan().loginPasswords().map((p) => p.id)).toStrictEqual(ids);
    };
    real(`<form><input name="user"><label>Passcode <input id="a" type="password"></label></form>`, "a");
    real(`<form><input name="user"><label>Security code <input id="a" type="password"></label></form>`, "a");
    real(`<form><input name="user"><input id="a" type="password" name="pin"></form>`, "a");
    // Changing a PIN: every field is one.
    real(`<form><input id="a" type="password" name="pin"><input id="b" type="password" name="new_pin"><input id="c" type="password" name="confirm_pin"></form>`, "a", "b", "c");
    real(`<form><input id="a" type="password" name="passcode"><input id="b" type="password" name="passcode_confirm"></form>`, "a", "b");
    real(`<form><input id="a" type="password" name="old"><input id="b" type="password" autocomplete="new-password"><input id="c" type="password" autocomplete="new-password"></form>`, "a", "b", "c");
    // Joining and paying in one form.
    real(`<form><input name="email"><input id="a" type="password" name="password"><input name="cardnumber"><input type="password" name="cvc"></form>`, "a");
  });

  test("a security code in a password field is a card field, not a login", () => {
    const f = page(`<form><input id="n" autocomplete="cc-number"><input id="cvv" type="password" name="cvv"></form>`, "cvv");
    expect(kinds(f)).toStrictEqual({ cvv: "card" });
  });
});

describe("user-name-first sign-in (fill offers)", () => {
  test("only the user name field shows (the password appears after Continue): the frame has a login form", () => {
    page(
      `<form><input id="account_name_text_field" type="text" aria-label="Email or Phone Number"><input id="password_text_field" type="password" style="display:none"><button>Continue</button></form>`,
    );
    expect(hasFields(new Scan(), "login")).toBe(true);
  });

  test("a search box or a name field alone is no login form", () => {
    page(`<form><input name="q" type="search" aria-label="Search"></form><form><input name="name"></form>`);
    expect(hasFields(new Scan(), "login")).toBe(false);
  });
});

describe("identities", () => {
  test("an address form: name, street, city and postal code are identity fields; its e-mail too", () => {
    const f = page(
      `<form><input id="fn" name="first_name"><input id="ln" name="last_name"><input id="st" autocomplete="address-line1"><input id="city" name="city"><input id="zip" name="zip"><input id="mail" type="email" name="email"></form>`,
      "fn",
      "ln",
      "st",
      "city",
      "zip",
      "mail",
    );
    expect(kinds(f)).toStrictEqual({ fn: "identity", ln: "identity", st: "identity", city: "identity", zip: "identity", mail: "identity" });
  });

  test("names inside user[…] and address_… wording; user names stay user names", () => {
    const f = page(
      `<form><input id="user_first_name" name="user[first_name]"><input id="user_last_name" name="user[last_name]"><input id="user_phone" name="user[phone]">
       <input id="ac" name="address_city"><input id="as" name="address_state"><input id="Input_PostalCode" name="Input.PostalCode"><input id="sn" name="shipping[street_name]"></form>`,
      "user_first_name",
      "user_last_name",
      "user_phone",
      "ac",
      "as",
      "Input_PostalCode",
      "sn",
    );
    const scan = new Scan();
    expect(Object.values(f).map((el) => scan.identityPart(el))).toStrictEqual(["given", "family", "tel", "city", "state", "postal", "address1"]);
    expect(new Set(Object.values(kinds(f)))).toStrictEqual(new Set(["identity"]));
    const g = page(
      `<form><input name="first_name"><input name="city"><input id="a" name="user[name]"><input id="b" name="user_name"><input id="c" name="username"><input id="d" name="account_name">
       <input id="e" name="user[login]"><input id="f" name="user[card_name]"><input id="g" name="coupon[name]"><input id="h" name="nick_name"><input id="i" name="phone[number]"><input id="j" name="user[email]">
       <input id="k" name="company[name]"><input id="l" name="first.name"><input id="m" name="shipping_address[name]"><input id="n" name="contact.email.address"></form>`,
      ..."abcdefghijklmn",
    );
    const s = new Scan();
    expect(Object.values(g).map((el) => s.identityPart(el))).toStrictEqual(["name", null, null, null, null, null, null, null, "tel", "email", "company", "given", "name", "email"]);
  });

  test("a lone e-mail field is the first step of a sign-in; a lone 'name' field is nothing", () => {
    const f = page(`<form><input id="mail" type="email" name="email"></form><form><input id="nm" name="name"></form>`, "mail", "nm");
    expect(kinds(f)).toStrictEqual({ mail: "login", nm: null });
  });

  test("in a sign-up form the user name field stays a login field; its name fields are identity fields", () => {
    const f = page(
      `<form><input id="fn" autocomplete="given-name"><input id="ln" autocomplete="family-name"><input id="mail" type="email" autocomplete="email"><input id="pw" type="password" autocomplete="new-password"></form>`,
      "fn",
      "ln",
      "mail",
      "pw",
    );
    expect(kinds(f)).toStrictEqual({ fn: "identity", ln: "identity", mail: "login", pw: "new-password" });
  });
});

describe("shadow roots and the cost of a scan", () => {
  test("fields inside a closed shadow root of a custom element are found through chrome.dom", () => {
    document.body.innerHTML = `<form id="f"><login-box id="box"></login-box></form>`;
    const host = document.getElementById("box")!;
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<input id="u" name="username"><input id="p" type="password">`;
    const pw = root.getElementById("p") as HTMLInputElement;
    // Without chrome.dom the closed root stays closed.
    expect(new Scan().passwords()).toStrictEqual([]);
    vi.stubGlobal("chrome", { ...chrome, dom: { openOrClosedShadowRoot: (el: HTMLElement) => (el === host ? root : null) } });
    try {
      const scan = new Scan();
      expect(scan.passwords()).toStrictEqual([pw]);
      expect(usernameFieldFor(pw, scan)?.id).toBe("u");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  test("a container holds the fields inside shadow roots inside it", () => {
    document.body.innerHTML = `<div id="box"><span id="host"></span></div><input id="out" type="password">`;
    const root = document.getElementById("host")!.attachShadow({ mode: "open" });
    root.innerHTML = `<input id="in" type="password">`;
    const scan = new Scan();
    expect(scan.passwords(document.getElementById("box")).map((p) => p.id)).toStrictEqual(["in"]);
    expect(scan.passwords().map((p) => p.id)).toStrictEqual(["in", "out"]);
  });

  test("one scan walks the page once and works out each field's box and hint text once", () => {
    page(`<form><input id="u" name="user"><input id="p" type="password"><input id="q" type="password"></form>`);
    const boxes = vi.spyOn(Element.prototype, "getBoundingClientRect");
    const walks = vi.spyOn(document, "createTreeWalker");
    const scan = new Scan();
    for (let i = 0; i < 5; i++) {
      scan.passwords();
      loginPasswordField(scan);
      usernameFieldFor(scan.passwords()[0]!, scan);
    }
    // One walk of the document (labels add their own small walks: none here).
    expect(walks.mock.calls.filter(([root]) => root === document)).toHaveLength(1);
    // Three inputs: at most one visibility check each.
    expect(boxes.mock.calls.length).toBeLessThanOrEqual(3);
  });
});
