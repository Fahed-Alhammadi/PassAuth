/**
 * Before the app goes away: quitting and "Restart to update" ask when something would be lost (an unsaved edit, an
 * import, an upload), and the first close of the window says that PassAuth keeps running. The shell (`request_quit`,
 * `close_notice_answer` in lib.rs) asks here only while `unsaved-work` is true, and quits by itself if this page
 * doesn't react. A shutdown of the computer is never held back.
 */
import { useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import { emit, listen } from "@tauri-apps/api/event";
import { ConfirmDialog, Modal, SheetActions } from "@web/components/ui";
import { onUnsavedChange } from "@web/lib/drafts";
import { onUploads, uploading } from "@web/lib/files";
import { closeNotice } from "@web/lib/desktop-timeout";
import { asksBeforeClosing, endQuestion, type LeaveQuestion } from "@web/lib/leave-guard";
import { effectiveTimeout, unlockedHere } from "./timeout";

type Reason = "quit" | "update";
/** What is asked: kept as it was asked, because the work it is about may end while the question is open. */
type Question = Pick<LeaveQuestion, "title" | "body" | "cancel" | "stops"> & { icon: "edit" | "info" };
type Shown = { kind: "ask"; reason: Reason; question: Question; answer: (go: boolean) => void } | { kind: "notice" } | null;

const unsavedWork = () => asksBeforeClosing() || uploading();

function question(reason: Reason): Question {
  const page = endQuestion(reason);
  if (page) return { ...page, icon: "edit" };
  return {
    title: "PassAuth is still working",
    body: uploading()
      ? "A file is still being uploaded. It won't be attached if you stop now."
      : "Your changes aren't finished. What isn't done yet is left out if you stop now.",
    cancel: "Go back",
    icon: "info",
  };
}

let shown: Shown = null;
const subs = new Set<() => void>();
function show(next: Shown) {
  shown = next;
  subs.forEach((fn) => fn());
}

/** Resolves true at once when nothing would be lost, else with the user's answer. */
export function confirmClosing(reason: Reason): Promise<boolean> {
  if (!unsavedWork()) return Promise.resolve(true);
  if (shown?.kind === "ask") shown.answer(false);
  return new Promise((resolve) => {
    show({
      kind: "ask",
      reason,
      question: question(reason),
      answer(go) {
        show(null);
        resolve(go);
      },
    });
  });
}

export function installClosing() {
  let told: boolean | null = null;
  const tell = () => {
    const now = unsavedWork();
    if (now === told) return;
    told = now;
    void emit("unsaved-work", now);
  };
  onUnsavedChange(tell);
  onUploads(tell);
  // Also after a reload, when the shell still has the old page's answer.
  tell();
  void listen("quit-requested", async () => {
    // Said before asking: from here on the shell waits for the user.
    await invoke("quit_answer", { quit: false });
    if (await confirmClosing("quit")) await invoke("quit_answer", { quit: true });
  });
  void listen("close-notice", () => {
    if (!shown) show({ kind: "notice" });
  });
}

const subscribe = (fn: () => void) => {
  subs.add(fn);
  return () => {
    subs.delete(fn);
  };
};
const tray = navigator.platform.startsWith("Mac") ? "menu bar" : "system tray";

export function ClosingDialog() {
  const s = useSyncExternalStore(subscribe, () => shown);
  if (!s) return null;
  if (s.kind === "notice") {
    const answer = (quit: boolean) => {
      show(null);
      void invoke("close_notice_answer", { quit });
    };
    return (
      <Modal title="PassAuth keeps running" icon="info" closable={false} onClose={() => {}}>
        <p className="card-text">{closeNotice(tray, unlockedHere(), effectiveTimeout())}</p>
        <SheetActions
          quiet={
            <button type="button" className="btn btn-text" onClick={() => answer(true)}>
              Quit
            </button>
          }
        >
          <button type="button" className="btn btn-primary btn-block" onClick={() => answer(false)} data-autofocus="">
            Keep running
          </button>
        </SheetActions>
      </Modal>
    );
  }
  return (
    <ConfirmDialog
      title={s.question.title}
      icon={s.question.icon}
      action={`${s.question.stops ? "Stop" : "Discard"} and ${s.reason}`}
      cancel={s.question.cancel}
      onClose={() => s.answer(false)}
      onConfirm={() => s.answer(true)}
    >
      <p className="card-text">{s.question.body}</p>
    </ConfirmDialog>
  );
}
