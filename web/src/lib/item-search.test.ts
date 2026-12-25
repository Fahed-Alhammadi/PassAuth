import { describe, expect, it } from "vitest";
import { itemMatches } from "./item-search";
import { emptyItem, type Item } from "./types";

const item = (kind: Parameters<typeof emptyItem>[0], over: Partial<Item> = {}): Item => ({ ...emptyItem(kind), name: "Thing", ...over });

describe("the vault page's search", () => {
  it("finds notes, folders, tags, custom field names, card and identity names", () => {
    const login = item("login");
    login.login!.username = "sam@gmail.example";
    login.login!.urls = [{ url: "https://bank.example", match: "default" }];
    const card = item("card");
    Object.assign(card.card!, { brand: "Visa", cardholder_name: "Sam Lee" });
    const person = item("identity");
    Object.assign(person.identity!, { first_name: "Sam", middle_name: "J", last_name: "Lee", email: "sam@home.example" });
    for (const [i, q] of [
      [login, "GMAIL"],
      [login, "bank.example"],
      [item("note", { notes: "Boiler\nserial 4471" }), "serial 44"],
      [item("login", { folder: "Work" }), "work"],
      [item("login", { tags: ["travel"] }), " trav "],
      [item("login", { fields: [{ name: "Customer number", value: "1", type: "text" }] }), "customer"],
      [card, "visa"],
      [card, "sam lee"],
      [person, "sam lee"],
      [person, "sam j lee"],
      [person, "home.example"],
    ] as const)
      expect(itemMatches(i, q), q).toBe(true);
    expect(itemMatches(login, "")).toBe(true);
    expect(itemMatches(login, "absent")).toBe(false);
  });

  it("never matches a hidden value", () => {
    const SECRET = "zq7";
    const login = item("login", { fields: [{ name: "PIN", value: SECRET, type: "hidden" }], password_history: [{ password: SECRET, changed_at: 1 }] });
    Object.assign(login.login!, { password: SECRET, totp: SECRET });
    login.login!.passkeys = [{ private_key: SECRET, credential_id: SECRET } as never];
    login.attachments = [{ id: SECRET, name: "a", size: 1, key: SECRET }];
    const card = item("card");
    Object.assign(card.card!, { number: SECRET, code: SECRET });
    const person = item("identity");
    Object.assign(person.identity!, { ssn: SECRET, passport_number: SECRET, license_number: SECRET });
    const ssh = item("ssh_key");
    ssh.ssh_key!.private_key = SECRET;
    for (const i of [login, card, person, ssh]) expect(itemMatches(i, SECRET)).toBe(false);
  });
});
