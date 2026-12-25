import { useEffect, useRef, useState } from "react";
import { useBlocker } from "react-router";
import { asksBeforeClosing, blocksLeaving, DISCARD_EDIT, endQuestion, forgetUnsaved, leaveQuestion, onAskLeave, type Ending } from "../lib/leave-guard";
import { ConfirmDialog } from "./ui";

/** Asks before what isn't saved is lost (rules in lib/leave-guard.ts). Mounted once, in Shell: the router takes one blocker. */
export function LeaveGuard() {
  const blocker = useBlocker(blocksLeaving);
  // The question as it was asked: what it is about may be saved or finished while it is open.
  const asked = useRef(DISCARD_EDIT);
  const [waiting, setWaiting] = useState<{ go: () => void; ending?: Ending } | null>(null);
  useEffect(() => {
    onAskLeave((go, ending) => setWaiting({ go, ending }));
    const beforeClosing = (e: BeforeUnloadEvent) => {
      if (asksBeforeClosing()) e.preventDefault();
    };
    window.addEventListener("beforeunload", beforeClosing);
    return () => {
      onAskLeave(null);
      window.removeEventListener("beforeunload", beforeClosing);
    };
  }, []);

  if (!waiting && blocker.state !== "blocked") return null;
  asked.current = (waiting?.ending ? endQuestion(waiting.ending) : leaveQuestion()) ?? asked.current;
  const q = asked.current;
  return (
    <ConfirmDialog
      title={q.title}
      icon="edit"
      action={q.action}
      cancel={q.cancel}
      onClose={() => {
        setWaiting(null);
        blocker.reset?.();
      }}
      onConfirm={() => {
        setWaiting(null);
        // Lock, Sign out and Cancel take the page away themselves. Sign out may still be called off (changes that
        // wait to be sent): the form stays then, and is still unsaved.
        if (waiting) return waiting.go();
        forgetUnsaved();
        blocker.proceed?.();
      }}
    >
      <p className="card-text">{q.body}</p>
    </ConfirmDialog>
  );
}
