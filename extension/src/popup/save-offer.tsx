/**
 * "Save the login for example.com?" at the top of the vault list: a login no prompt in a page can offer, because it was
 * typed while PassAuth was locked or because its tab went on to another site (background/save-prompt.ts `popupOffer`).
 * It always names the site the login was typed on. "Save…" asks where, with the save prompt's own words.
 */
import { ErrorText, Icon, Modal, SheetActions } from "@web/components/ui";
import { useCallback, useEffect, useRef, useState } from "react";
import { callPopup } from "../shared/protocol";
import { addSiteWarning, describeAddSite, describeSave, NEW_LOGIN, sharedWarning, type TextPart } from "../shared/save-text";
import type { PopupSave } from "../shared/types";
import { msg, type Notify } from "./ctx";
import { type Choice, Choices, Tile } from "./sheet";

const Parts = ({ parts }: { parts: TextPart[] }) =>
  parts.map((part, i) =>
    typeof part === "string" ? (
      part
    ) : (
      // biome-ignore lint/suspicious/noArrayIndexKey: the parts of one fixed sentence, never reordered
      <strong key={i}>{part.strong}</strong>
    ),
  );

const DONE = { saved: "Login saved for", updated: "Login updated for", added: "Website added:" } as const;

export function SaveOffer({ tabId, notify, onNever }: { tabId: number | undefined; notify: Notify /** The site is on the never-save list now. */; onNever: () => void }) {
  const [offer, setOffer] = useState<PopupSave | null>(null);
  const [asking, setAsking] = useState(false);
  /** What a newer load found counts only while it is the latest one and no question is open: PassAuth's own window follows
   *  the user's tab, and an answer must be about the login the question named. */
  const loads = useRef(0);
  const load = useCallback(() => {
    const mine = ++loads.current;
    const show = (o: PopupSave | null) => {
      if (mine === loads.current) setOffer(o);
    };
    return callPopup("saves:offer", tabId === undefined ? {} : { tabId }).then(show, () => show(null));
  }, [tabId]);
  useEffect(() => {
    if (asking) loads.current++;
    else void load();
  }, [load, asking]);
  if (!offer) return null;
  const host = offer.host.replace(/^www\./, "");
  const next = () => {
    setOffer(null);
    // Closing the question loads the next one by itself.
    if (asking) setAsking(false);
    else void load();
  };
  const drop = (accept: "never" | "dismiss") =>
    void callPopup("saves:answer", { id: offer.id, accept }).then(() => {
      next();
      if (accept === "never") onNever();
    }, next);
  return (
    <div className="notices">
      <div className="alert alert-info small notice" role="status">
        <div className="grow">
          <span>
            {offer.whileLocked ? (
              <>
                You signed in on <strong>{host}</strong> while PassAuth was locked. Save the login?
              </>
            ) : (
              <>
                Save the login for <strong>{host}</strong>?
              </>
            )}{" "}
            <button type="button" className="link" onClick={() => setAsking(true)}>
              Save…
            </button>{" "}
            <button type="button" className="link" onClick={() => drop("never")}>
              Never for this site
            </button>
          </span>
        </div>
        <button type="button" className="btn btn-icon" aria-label="Dismiss" title="Dismiss" onClick={() => drop("dismiss")}>
          <Icon name="close" size={16} />
        </button>
      </div>
      {asking && (
        <SaveDialog
          offer={offer}
          host={host}
          onOffer={setOffer}
          onClose={() => setAsking(false)}
          onDone={(done) => {
            if (done !== "none") notify(`${DONE[done]} ${host}${done === "added" ? "" : "."}`);
            next();
          }}
        />
      )}
    </div>
  );
}

/** Where to save it: the choices of the save prompt in the page, with the same preselection and warnings. */
function SaveDialog({
  offer,
  host,
  onOffer,
  onClose,
  onDone,
}: {
  offer: PopupSave;
  host: string;
  onOffer: (offer: PopupSave) => void;
  onClose: () => void;
  onDone: (done: "saved" | "updated" | "added" | "none") => void;
}) {
  const [choice, setChoice] = useState(offer.selected);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const target = offer.targets.find((t) => t.id === choice);
  const addTo = offer.addTo?.find((t) => t.id === choice);
  const warning = addTo ? addSiteWarning(addTo, host) : sharedWarning(target);
  const options: Choice[] = [
    ...offer.targets.map((t) => {
      const user = t.username || "No user name";
      return { id: t.id, title: t.name, sub: t.vault ? `In ${t.vault}: ${user}` : user, icon: <Tile name={t.name} /> };
    }),
    {
      id: NEW_LOGIN,
      title: "New login",
      sub: offer.username || host,
      icon: (
        <Tile>
          <Icon name="plus" />
        </Tile>
      ),
    },
    ...(offer.addTo ?? []).map((t) => ({ id: t.id, title: `Add this site to ${t.name}`, sub: [t.username, t.site].filter(Boolean).join(" · "), icon: <Tile name={t.name} /> })),
  ];
  async function save() {
    setBusy(true);
    setError(null);
    try {
      const r = await callPopup("saves:answer", { id: offer.id, accept: "save", target: choice });
      if ("done" in r) return onDone(r.done);
      if ("again" in r) {
        onOffer(r.again);
        setChoice(r.again.selected);
        setError(r.notice);
      } else {
        setError(r.error);
        setOver(!r.retry);
      }
    } catch (e) {
      // It waited too long, or PassAuth was locked: nothing to try again here.
      setError(msg(e));
      setOver(true);
    }
    setBusy(false);
  }
  return (
    <Modal title="Save login" subtitle={host} icon="key" onClose={() => !busy && (over ? onDone("none") : onClose())}>
      {options.length > 1 && <Choices label="Save in" options={options} value={choice} onChange={setChoice} disabled={busy || over} />}
      <p className="card-text">
        <Parts parts={addTo ? describeAddSite(addTo, host) : describeSave(target, offer.username, host)} />
      </p>
      {warning && (
        <p className="alert alert-warn" role="status">
          <Parts parts={warning} />
        </p>
      )}
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <button type="button" className="btn btn-text" disabled={busy} onClick={() => (over ? onDone("none") : onClose())}>
            {over ? "Close" : "Not now"}
          </button>
        }
      >
        <button type="button" className="btn btn-primary btn-block" data-autofocus="" disabled={busy || over} onClick={() => void save()}>
          {busy ? "Saving…" : addTo ? "Add website" : target ? "Update login" : "Save login"}
        </button>
      </SheetActions>
    </Modal>
  );
}
