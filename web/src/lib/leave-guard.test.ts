import { createElement } from "react";
import { createMemoryRouter, type BlockerFunction } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { onUnsavedChange, setEditorDirty } from "./drafts";
import { askLeave, asksBeforeClosing, blocksLeaving, DISCARD_EDIT, forgetUnsaved, holdPage, leaveQuestion, onAskLeave, setLeaveQuestion } from "./leave-guard";

/** The app's router with the guard's rule, as `LeaveGuard` registers it. */
function open(path: string) {
  const router = createMemoryRouter([{ path: "*", element: createElement("i") }], { initialEntries: ["/vault/all", path], initialIndex: 1 });
  router.getBlocker("guard", blocksLeaving as BlockerFunction);
  return router;
}
const state = (router: ReturnType<typeof open>) => router.getBlocker("guard", blocksLeaving as BlockerFunction).state;

beforeEach(() => {
  forgetUnsaved();
  onAskLeave(null);
});

describe("leaving a form with unsaved changes", () => {
  it("a click on another item and the browser's Back both wait for an answer; keeping the form changes nothing", async () => {
    const router = open("/vault/all/a");
    setEditorDirty(true);
    await router.navigate("/vault/all/b");
    expect(router.state.location.pathname).toBe("/vault/all/a");
    expect(state(router)).toBe("blocked");
    router.getBlocker("guard", blocksLeaving as BlockerFunction).reset?.();
    await router.navigate(-1);
    await vi.waitFor(() => expect(state(router)).toBe("blocked"));
    expect(router.state.location.pathname).toBe("/vault/all/a");
  });

  it("after Discard, a save or Cancel nothing is asked", async () => {
    const router = open("/vault/all/new-login");
    setEditorDirty(true);
    forgetUnsaved();
    await router.navigate("/vault/all/saved-id");
    expect(router.state.location.pathname).toBe("/vault/all/saved-id");
  });

  it("nothing is asked without changes, or for a new state of the same page", async () => {
    const router = open("/vault/all/a");
    setEditorDirty(true);
    await router.navigate("/vault/all/a", { state: { x: 1 } });
    expect(state(router)).toBe("unblocked");
    setEditorDirty(false);
    await router.navigate("/settings");
    expect(router.state.location.pathname).toBe("/settings");
  });

  it("Lock and Sign out ask first, and run at once when nothing would be lost or nobody can ask", () => {
    const go = vi.fn();
    const asked = vi.fn();
    askLeave(go);
    expect(go).toHaveBeenCalledTimes(1);
    onAskLeave(asked);
    askLeave(go);
    expect(go).toHaveBeenCalledTimes(2);
    setEditorDirty(true);
    askLeave(go);
    expect(go).toHaveBeenCalledTimes(2);
    expect(asked).toHaveBeenCalledWith(go);
    onAskLeave(null);
    askLeave(go);
    expect(go).toHaveBeenCalledTimes(3);
  });

  it("the page's own question counts too, the form's comes first", () => {
    const own = { title: "Leave this page?", body: "", action: "Leave", cancel: "Stay" };
    setLeaveQuestion(own);
    expect(leaveQuestion()).toBe(own);
    setEditorDirty(true);
    expect(leaveQuestion()).toBe(DISCARD_EDIT);
  });
});

describe("closing the tab", () => {
  it("asks while a form has changes, or while an import or a change to several items runs", () => {
    expect(asksBeforeClosing()).toBe(false);
    setEditorDirty(true);
    expect(asksBeforeClosing()).toBe(true);
    setEditorDirty(false);
    const first = holdPage();
    const second = holdPage();
    first();
    first();
    expect(asksBeforeClosing()).toBe(true);
    second();
    expect(asksBeforeClosing()).toBe(false);
  });
});

describe("what the desktop app is told before it quits", () => {
  it("every change of what closing would lose", () => {
    const seen: boolean[] = [];
    const stop = onUnsavedChange(() => seen.push(asksBeforeClosing()));
    setEditorDirty(true);
    forgetUnsaved();
    const release = holdPage();
    release();
    setLeaveQuestion(DISCARD_EDIT);
    setLeaveQuestion(null);
    stop();
    setEditorDirty(true);
    expect(seen).toEqual([true, false, true, false, true, false]);
  });
});
