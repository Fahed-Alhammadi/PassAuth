// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/checkout"}
// Card and identity fills skip fields the page hides although they have a box (content/clipped.ts), and name what they
// fill in the browser's question; ordinary forms, scrollers and absolutely placed fields still fill.

import { afterEach, describe, expect, test, vi } from "vitest";
import { clipPathBox, outOfSight } from "../src/content/clipped";
import { hasFields, Scan } from "../src/content/fields";
import { fillCard, fillIdentity } from "../src/content/fill";
import type { CardFill, IdentityFill } from "../src/shared/protocol";
import { fakeLayout, page } from "./dom";

fakeLayout();
afterEach(() => {
  vi.unstubAllGlobals();
  document.body.removeAttribute("style");
});

const IDENTITY: IdentityFill = {
  title: "",
  first_name: "Alex",
  middle_name: "",
  last_name: "Morgan",
  company: "Copperleaf",
  email: "alex@example.com",
  phone: "+1 555 0100",
  address1: "1 Main St",
  address2: "",
  city: "Springfield",
  state: "",
  postal_code: "94000",
  country: "",
  username: "",
};
const CARD: CardFill = { name: "Alex Morgan", number: "4242424242424242", expMonth: "9", expYear: "2028", code: "123", brand: "Visa" };
const ORIGIN = "https://shop.example";

const hidden = (html: string) => outOfSight(page(html, "f").f);

describe("where a page can hide a field", () => {
  test("cut away by overflow: hidden, clip-path or clip, on the field or around it", () => {
    expect(hidden(`<div style="overflow: hidden" data-rect="10,10,300,0"><input id="f"></div>`)).toBe(true);
    expect(hidden(`<div style="overflow: hidden" data-rect="10,10,300,40"><input id="f" data-rect="900,10,200,30"></div>`)).toBe(true);
    expect(hidden(`<div style="overflow-y: clip" data-rect="10,100,300,40"><p><input id="f"></p></div>`)).toBe(true);
    expect(hidden(`<input id="f" style="clip-path: inset(100%)">`)).toBe(true);
    expect(hidden(`<div style="clip-path: circle(0px at 50% 50%)"><input id="f"></div>`)).toBe(true);
    expect(hidden(`<div style="position: absolute; clip: rect(0px, 0px, 0px, 0px)"><input id="f"></div>`)).toBe(true);
    // A scroller of no height shows nothing either.
    expect(hidden(`<div style="overflow: auto" data-rect="10,10,300,0"><input id="f"></div>`)).toBe(true);
  });

  test("beyond the right edge of a page that doesn't scroll sideways", () => {
    document.body.style.overflowX = "hidden";
    expect(hidden(`<input id="f" data-rect="10000,10,200,30">`)).toBe(true);
    expect(hidden(`<input id="f">`)).toBe(false);
  });

  test("fields people can see or scroll to are left alone", () => {
    expect(hidden(`<form><label>Name <input id="f"></label></form>`)).toBe(false);
    expect(hidden(`<div style="overflow: hidden" data-rect="0,0,400,300"><input id="f"></div>`)).toBe(false);
    // Below the fold of a scrolling dialog.
    expect(hidden(`<div style="overflow: auto" data-rect="0,0,400,300"><input id="f" data-rect="10,900,200,30"></div>`)).toBe(false);
    // Placed absolutely: an ancestor that isn't its containing block doesn't cut it.
    expect(hidden(`<div style="overflow: hidden" data-rect="0,0,400,0"><input id="f" style="position: absolute"></div>`)).toBe(false);
    expect(hidden(`<div style="overflow: hidden; position: relative" data-rect="0,0,400,0"><input id="f" style="position: absolute"></div>`)).toBe(true);
    expect(hidden(`<div style="clip-path: inset(0px round 8px)"><input id="f"></div>`)).toBe(false);
  });

  test("what a clip-path leaves", () => {
    const r = { left: 0, top: 0, right: 200, bottom: 100 };
    expect(clipPathBox("inset(10px 20px)", r)).toStrictEqual({ left: 20, top: 10, right: 180, bottom: 90 });
    expect(clipPathBox("polygon(0px 0px, 50% 0px, 50% 100%)", r)).toStrictEqual({ left: 0, top: 0, right: 100, bottom: 100 });
    expect(clipPathBox("circle(10px at 50% 50%)", r)).toStrictEqual({ left: 90, top: 40, right: 110, bottom: 60 });
    for (const unknown of ["none", "", "url(#mask)", "circle(closest-side)", "inset(calc(10px + 1%))"]) expect(clipPathBox(unknown, r)).toBe(null);
  });
});

describe("fills", () => {
  test("an identity goes only into the fields the user can see, and the question names them", () => {
    const f = page(
      `<form><input id="name" autocomplete="name"><input id="mail" autocomplete="email">
        <div style="overflow: hidden" data-rect="10,10,300,0"><input id="tel" autocomplete="tel"><input id="street" autocomplete="address-line1"></div></form>`,
      "name",
      "mail",
      "tel",
      "street",
    );
    const questions: string[] = [];
    vi.stubGlobal("confirm", (q: string) => questions.push(q) > 0);
    expect(fillIdentity({ identity: IDENTITY, origin: ORIGIN, focused: false, ask: "PassAuth: fill?" }).filled).toBe(true);
    expect(Object.values(f).map((x) => x.value)).toStrictEqual(["Alex Morgan", "alex@example.com", "", ""]);
    expect(questions).toStrictEqual(["PassAuth: fill?\n\nFills: name, email."]);
  });

  test("the question lists every part, and a whole address form still fills", () => {
    const f = page(
      `<form><input id="fn" name="first_name"><input id="ln" name="last_name"><input id="co" name="company"><input id="mail" name="email">
        <input id="tel" name="phone"><input id="st" name="street"><input id="city" name="city"><input id="zip" name="zip"></form>`,
      "fn",
      "ln",
      "co",
      "mail",
      "tel",
      "st",
      "city",
      "zip",
    );
    let question = "";
    vi.stubGlobal("confirm", (q: string) => {
      question = q;
      return true;
    });
    expect(fillIdentity({ identity: IDENTITY, origin: ORIGIN, focused: false, ask: "Fill?" }).filled).toBe(true);
    expect(Object.values(f).every((x) => x.value)).toBe(true);
    expect(question).toBe("Fill?\n\nFills: name, company, email, phone, address.");
  });

  test("a card form that shows only the number gets only the number", () => {
    const f = page(
      `<form><input id="num" autocomplete="cc-number"><input id="exp" autocomplete="cc-exp" style="clip-path: inset(50%)"><input id="csc" autocomplete="cc-csc" style="clip-path: inset(50%)"></form>`,
      "num",
      "exp",
      "csc",
    );
    let question = "";
    vi.stubGlobal("confirm", (q: string) => {
      question = q;
      return true;
    });
    expect(fillCard({ card: CARD, origin: ORIGIN, focused: false, ask: "Fill?" }).filled).toBe(true);
    expect(Object.values(f).map((x) => x.value)).toStrictEqual(["4242424242424242", "", ""]);
    expect(question).toBe("Fill?\n\nFills: card number.");
  });

  test("a field the page renames while the fill runs gets nothing the question didn't list", () => {
    const f = page(`<form><input id="name" autocomplete="name"><input id="mail" autocomplete="email"></form>`, "name", "mail");
    let question = "";
    vi.stubGlobal("confirm", (q: string) => {
      question = q;
      return true;
    });
    f.name.addEventListener("input", () => f.mail.setAttribute("autocomplete", "address-line1"));
    expect(fillIdentity({ identity: IDENTITY, origin: ORIGIN, focused: false, ask: "Fill?" }).filled).toBe(true);
    expect(question).toBe("Fill?\n\nFills: name, email.");
    expect(f.mail.value).toBe("alex@example.com");
  });

  test("a frame whose only address fields are hidden doesn't claim an identity fill", () => {
    const form = (style: string) => page(`<form><div style="${style}" data-rect="10,10,300,0"><input id="a" autocomplete="name"><input id="b" autocomplete="tel"></div></form>`, "a");
    form("overflow: hidden");
    expect(hasFields(new Scan(), "identity")).toBe(false);
    form("");
    expect(hasFields(new Scan(), "identity")).toBe(true);
  });
});
