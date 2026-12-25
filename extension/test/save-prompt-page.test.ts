// @vitest-environment happy-dom
// @vitest-environment-options {"url": "https://shop.example/login"}
// The save prompt's frame, page side (content/save-prompt.ts): a later save takes the place of an open prompt, and only
// the prompt a nonce belongs to is closed with it. After a page load it waits for pages that ask for a password again,
// but a masked one-time code isn't one.

import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { asksForPassword, closeSavePrompt, savePromptBottom, showSavePrompt } from "../src/content/save-prompt";
import { fakeLayout } from "./dom";

fakeLayout();
const FIRST = "nonce-first-1";
const SECOND = "nonce-second-2";
/** The hosts of open prompts (the only plain elements PassAuth adds here). */
const hosts = () => [...document.body.children].filter((el) => el.localName === "div");

beforeEach(() => {
  vi.useFakeTimers();
  // happy-dom loads no frames (and prints an error for each): any element stands for one here.
  const create = document.createElement.bind(document);
  vi.spyOn(document, "createElement").mockImplementation(((tag: string) => create(tag === "iframe" ? "span" : tag)) as typeof document.createElement);
});
afterEach(() => {
  closeSavePrompt();
  vi.useRealTimers();
});

test("a second save while a prompt is open replaces it; the same one again changes nothing", () => {
  showSavePrompt({ nonce: FIRST, height: 200 });
  const [first] = hosts();
  expect(first).toBeDefined();
  showSavePrompt({ nonce: FIRST, height: 200 });
  expect(hosts()).toStrictEqual([first]);
  showSavePrompt({ nonce: SECOND, height: 200 });
  expect(hosts()).toHaveLength(1);
  expect(hosts()[0]).not.toBe(first);
  // The first one's farewell doesn't take the second away.
  closeSavePrompt(FIRST);
  expect(savePromptBottom()).not.toBe(null);
  closeSavePrompt(SECOND);
  expect(hosts()).toStrictEqual([]);
});

test("after a page load: held back by a password field, not by a masked one-time code", () => {
  document.body.innerHTML = `<form><input type="password" name="password"></form>`;
  showSavePrompt({ nonce: FIRST, height: 200, afterLoad: true });
  vi.advanceTimersByTime(700);
  expect(savePromptBottom()).toBe(null);
  // The same look answers for a login typed while PassAuth was locked (save:asksAgain).
  expect(asksForPassword()).toBe(true);
  document.body.innerHTML = `<form><input type="password" autocomplete="one-time-code"></form>`;
  expect(asksForPassword()).toBe(false);
  showSavePrompt({ nonce: SECOND, height: 200, afterLoad: true });
  vi.advanceTimersByTime(700);
  expect(savePromptBottom()).not.toBe(null);
});
