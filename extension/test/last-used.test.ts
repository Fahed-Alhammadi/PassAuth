// When items were last used (background/last-used.ts): kept per account, and gone with a sign-out for good.

import { beforeEach, expect, test } from "vitest";
import { installedChrome, resetChrome } from "./chrome";

const { byLastUsed, forgetLastUsed, lastUsedMap, markUsed } = await import("../src/background/last-used");
const fake = installedChrome();

beforeEach(() => resetChrome(fake));

test("a fill still being noted when the account signs out doesn't bring its history back", async () => {
  await markUsed("a1", "i1", 1);
  await markUsed("a2", "i9", 1);
  const noting = markUsed("a1", "i2", 2);
  await Promise.all([noting, forgetLastUsed("a1")]);
  expect(fake.local.data.has("lastUsed:a1")).toBe(false);
  expect(await lastUsedMap("a2")).toStrictEqual({ i9: 1 });
  // Signed in again: noted as usual, from nothing.
  await markUsed("a1", "i3", 3);
  expect(await lastUsedMap("a1")).toStrictEqual({ i3: 3 });
});

test("the newest 500 are kept, and the last used come first", async () => {
  await fake.local.set({ "lastUsed:a1": Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`i${i}`, i + 1])) });
  await markUsed("a1", "new", 1000);
  const used = await lastUsedMap("a1");
  expect(Object.keys(used)).toHaveLength(500);
  expect(used.i0).toBeUndefined();
  expect(byLastUsed([{ id: "never" }, { id: "i5" }, { id: "new" }, { id: "also never" }], used).map((x) => x.id)).toStrictEqual(["new", "i5", "never", "also never"]);
});
