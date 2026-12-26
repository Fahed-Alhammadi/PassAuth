// Which of this browser's own unanswered saves a later one may go over without a question (background/own-tries.ts,
// ARCHITECTURE "Lost answers"): lists are compared entry by entry, so a second website, field or passkey added to the
// item as it was before never pushes out the first one.

import { emptyItem, type Item } from "@web/lib/types";
import { expect, test } from "vitest";
import { contentStamp } from "../src/background/item-stamp";
import { covered } from "../src/background/own-tries";

const base: Item = {
  ...emptyItem("login"),
  name: "Mail",
  tags: ["home"],
  fields: [{ name: "Customer", value: "1", hidden: false }],
};
const withLogin = (over: Partial<NonNullable<Item["login"]>>): Item => ({ ...base, login: { ...base.login!, ...over } });
const url = (u: string) => ({ url: u, match_type: null }) as unknown as NonNullable<Item["login"]>["urls"][number];
const field = (name: string, value: string) => ({ name, value, hidden: false }) as Item["fields"][number];

const asks = async (start: Item, tried: Item, next: Item) => !(await covered([{ hash: "h", from: start, to: tried }], await contentStamp(start), next)).has("h");

test("a second entry added without the first one asks", async () => {
  const start = withLogin({ urls: [url("https://a.test")] });
  const plus = (u: string) => withLogin({ urls: [url("https://a.test"), url(u)] });
  expect(await asks(start, plus("https://b.test"), plus("https://c.test"))).toBe(true);
  expect(await asks(base, { ...base, fields: [...base.fields, field("PIN hint", "x")] }, { ...base, fields: [...base.fields, field("Branch", "y")] })).toBe(true);
  expect(await asks(base, { ...base, tags: ["home", "work"] }, { ...base, tags: ["home", "bank"] })).toBe(true);
});

test("an entry removed by the first save and back in the second asks", async () => {
  const two = withLogin({ urls: [url("https://a.test"), url("https://b.test")] });
  const next = withLogin({ urls: [url("https://a.test"), url("https://b.test"), url("https://c.test")] });
  expect(await asks(two, withLogin({ urls: [url("https://a.test")] }), next)).toBe(true);
});

test("a save that holds what the first one added goes over it without a question", async () => {
  const start = withLogin({ urls: [url("https://a.test")] });
  const tried = withLogin({ urls: [url("https://a.test"), url("https://b.test")] });
  const next = withLogin({ urls: [url("https://c.test"), url("https://b.test"), url("https://a.test")], username: "me" });
  expect(await asks(start, tried, next)).toBe(false);
  expect(await asks(start, tried, tried)).toBe(false);
});
