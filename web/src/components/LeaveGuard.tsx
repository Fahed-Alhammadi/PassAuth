import { useEffect, useState } from "react";
import { useBlocker } from "react-router";
import { asksBeforeClosing, blocksLeaving, DISCARD_EDIT, forgetUnsaved, leaveQuestion, onAskLeave } from "../lib/leave-guard";
import { ConfirmDialog } from "./ui";

/** Asks before what isn't saved is lost (rules in lib/leave-guard.ts). Mounted once, in Shell: the router takes one blocker. */
export function LeaveGuard() {
  const blocker = useBlocker(blocksLeaving);
  const [waiting, setWaiting] = useState<{ go: () => void } | null>(null);
  useEffect(() => {
    onAskLeave((go) => setWaiting({ go }));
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
  const q = leaveQuestion() ?? DISCARD_EDIT;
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
        forgetUnsaved();
        setWaiting(null);
        if (waiting) waiting.go();
        else blocker.proceed?.();
      }}
    >
      <p className="card-text">{q.body}</p>
    </ConfirmDialog>
  );
}
