/**
 * What would be lost when the user leaves the open page: the item editor's unsaved changes, or an import that can
 * only be continued from its page. `Shell` asks before a navigation, Lock and Sign out (`components/LeaveGuard.tsx`),
 * and the browser asks before the tab closes. The desktop app's menu asks the same way while its window is in front
 * (desktop/src/bridge.ts). Only the user's own clicks are asked about: the idle timer, a lock from another tab or from
 * the tray while the window is behind others, and an ended session never wait for an answer.
 */
import { hasUnsavedEdit, setEditorDirty, unsavedChanged } from "./drafts";

export interface LeaveQuestion {
  title: string;
  body: string;
  /** The button that leaves. */
  action: string;
  /** The button that stays. */
  cancel: string;
  /** Leaving ends work that is running: the button says "Stop and …". */
  stops?: true;
}

export const DISCARD_EDIT: LeaveQuestion = {
  title: "Discard your changes?",
  body: "What you typed in this item isn't saved yet.",
  action: "Discard changes",
  cancel: "Keep editing",
};

/** The open page's own question (one page is open at a time). */
let pageQuestion: LeaveQuestion | null = null;
export const setLeaveQuestion = (q: LeaveQuestion | null) => {
  pageQuestion = q;
  unsavedChanged();
};

/** What to ask before the open page goes away; null: nothing would be lost. */
export const leaveQuestion = (): LeaveQuestion | null => (hasUnsavedEdit() ? DISCARD_EDIT : pageQuestion);

/** The user chose to leave (or saved): nothing is asked about what is open now. */
export function forgetUnsaved() {
  pageQuestion = null;
  setEditorDirty(false);
}

/** Whether the router has to ask first. A new state or hash on the same page takes nothing away. */
export const blocksLeaving = (o: { currentLocation: { pathname: string }; nextLocation: { pathname: string } }): boolean =>
  o.currentLocation.pathname !== o.nextLocation.pathname && leaveQuestion() !== null;

let working = 0;
/** What to ask before the running work is ended, on whatever page the user is now: the newest work's question. */
let workQuestions: LeaveQuestion[] = [];
/**
 * Work that ends with the tab has started (an import, a change to several items, an upload); call the result once when it
 * ends. `question`: also asked before Lock, Sign out and Change server, which end it too.
 */
export function holdPage(question?: LeaveQuestion): () => void {
  let held = true;
  working++;
  // A copy: the same question can be held twice, and each hold takes its own back.
  const mine = question && { ...question };
  if (mine) workQuestions = [...workQuestions, mine];
  unsavedChanged();
  return () => {
    if (held) working--;
    held = false;
    workQuestions = workQuestions.filter((q) => q !== mine);
    unsavedChanged();
  };
}

/** Whether closing the tab now would lose something. */
export const asksBeforeClosing = (): boolean => working > 0 || leaveQuestion() !== null;

/** What closes the vault: the words after "Stop and" on the button. */
export type Ending = "lock" | "sign out" | "change server" | "quit" | "update";

/** What to ask before the vault closes, which also ends running work; null: nothing would be lost. */
export function endQuestion(ending: Ending): LeaveQuestion | null {
  const workQuestion = workQuestions.at(-1);
  if (!workQuestion) return leaveQuestion();
  const body = hasUnsavedEdit() ? `${workQuestion.body} What you typed in the open item isn't saved either.` : workQuestion.body;
  return { ...workQuestion, body, action: `Stop and ${ending}`, stops: true };
}

type Asker = (go: () => void, ending?: Ending) => void;
let asker: Asker | null = null;
export const onAskLeave = (fn: Asker | null) => {
  asker = fn;
};

/** Do `go` (the editor's Cancel) at once, or after the user agreed to lose what isn't saved. */
export function askLeave(go: () => void) {
  if (leaveQuestion() && asker) asker(go);
  else go();
}

/** The same for what closes the vault (Lock, Sign out, Change server): it also ends an import that is running, whatever page is open. */
export function askEnd(ending: Ending, go: () => void) {
  if (endQuestion(ending) && asker) asker(go, ending);
  else go();
}
