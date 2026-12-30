// @vitest-environment happy-dom
// The framed page's side of the channel with the content script (shared/dom/frame-channel.ts). The website posts from the
// same parent window: a nonce it made up is refused by the worker and must neither take the real one's place nor count
// for the focus.

import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { onFocusRequest, receiveNonce } from "../src/shared/dom/frame-channel";

const REAL = "real-nonce-1234";
const parent = {} as Window;
beforeEach(() => void vi.stubGlobal("parent", parent));
afterEach(() => void vi.unstubAllGlobals());
const post = (data: unknown, source = parent) => window.dispatchEvent(new MessageEvent("message", { source, data }));
const nonce = (n: string) => post({ passauth: "nonce", nonce: n });

/** Stands for the worker: knows `REAL` only, and is never asked two things at once. */
function worker(asked: string[], ms = 1) {
  let running = 0;
  return async (n: string) => {
    expect(++running).toBe(1);
    asked.push(n);
    await new Promise((r) => setTimeout(r, ms));
    running--;
    if (n === "broken-nonce") throw new Error("no answer");
    return n === REAL;
  };
}
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

test("goes on until the worker knows a nonce, one at a time, then takes no other", async () => {
  const asked: string[] = [];
  receiveNonce(worker(asked));
  nonce("broken-nonce");
  nonce("broken-nonce");
  nonce("x");
  post({ passauth: "nonce", nonce: "other-window" }, {} as Window);
  await wait(20);
  nonce(REAL);
  nonce("too-late-1");
  await wait(40);
  nonce("too-late-2");
  await wait(20);
  expect(asked.filter((n) => n !== "too-late-1")).toStrictEqual(["broken-nonce", REAL]);
  expect(asked.at(-1)).toBe(REAL);
});

test.each([
  ["before the real one", 1000, 0],
  ["after it", 0, 1000],
])("a pile of made-up ones %s doesn't keep it out", async (_, before, after) => {
  const asked: string[] = [];
  receiveNonce(worker(asked));
  for (let i = 0; i < before; i++) nonce(`made-up-${i}`);
  nonce(REAL);
  for (let i = 0; i < after; i++) nonce(`made-up-${i}`);
  await vi.waitFor(() => expect(asked).toContain(REAL));
  expect(asked.length).toBeLessThan(5);
});

test("a page that posts made-up ones for a while first: the real one is asked about soon after it comes", async () => {
  vi.useFakeTimers();
  const asked: string[] = [];
  receiveNonce(worker(asked));
  for (let i = 0; i < 500; i++) {
    nonce(`made-up-${i}`);
    await vi.advanceTimersByTimeAsync(10);
  }
  // Five seconds of it: the worker heard of a few a second only.
  expect(asked.length).toBeLessThan(70);
  nonce(REAL);
  await vi.advanceTimersByTimeAsync(250);
  expect(asked).toContain(REAL);
  vi.useRealTimers();
});

test("the focus counts only with the nonce the worker knew, also when it was asked for just before that", () => {
  let mine = "";
  const fn = vi.fn();
  const arrived = onFocusRequest(() => mine, fn);
  post({ passauth: "focus", nonce: "made-up-1" });
  post({ passauth: "focus", nonce: REAL });
  expect(fn).not.toHaveBeenCalled();
  mine = REAL;
  arrived();
  expect(fn).toHaveBeenCalledTimes(1);
  arrived();
  post({ passauth: "focus", nonce: "made-up-1" });
  expect(fn).toHaveBeenCalledTimes(1);
  post({ passauth: "focus", nonce: REAL });
  expect(fn).toHaveBeenCalledTimes(2);
});

test("a pile of made-up focus requests doesn't hide the real one", () => {
  let mine = "";
  const fn = vi.fn();
  const arrived = onFocusRequest(() => mine, fn);
  for (let i = 0; i < 1000; i++) post({ passauth: "focus", nonce: `made-up-${i}` });
  post({ passauth: "focus", nonce: REAL });
  mine = REAL;
  arrived();
  expect(fn).toHaveBeenCalledTimes(1);
});
