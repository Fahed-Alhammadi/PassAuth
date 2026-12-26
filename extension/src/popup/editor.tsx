/**
 * New item (a login starts with the current website, or what the background asked for: `popupRoute`) or edit an
 * existing one, with the web vault's shared editor. Leaving with unsaved changes (Back, Cancel) asks first; the
 * pop-out window also asks the browser to confirm closing. The dice uses the generator's saved options. What is typed
 * is kept with the popup's view (view-state.ts `saveDraft`, 2 minutes, gone on lock, sign-out and account switch), so
 * a toolbar popup that closes (it does whenever the page is clicked) comes back with the draft. Under a website that
 * runs as a regular expression (spec §2; the web vault's `patternNote`, with this page's own core) the editor says why
 * the core refuses it (it would never match a page) or that it isn't tied to one website, so it could match other
 * sites (saving isn't blocked); a plain address under a "regex" default matches by domain and gets no note.
 *
 * An item that was changed somewhere else since the editor loaded it is not saved over: the background refuses
 * (`revision_conflict`), what is typed stays, and the user chooses between the newer version and saving theirs over it.
 * The same for a new item whose first save arrived although it seemed to fail, and which another device changed since.
 * One that is in the trash or deleted by now (`item_gone`) can be saved as a new item.
 */

import { ItemEditor } from "@web/components/ItemEditor";
import { ConfirmDialog, ErrorText, Modal, SheetActions } from "@web/components/ui";
import { patternNote } from "@web/lib/patterns";
import { totpKeyProblem } from "@web/lib/totp-key";
import { emptyItem, type Item, type ItemKind, KIND_LABEL, kindOf } from "@web/lib/types";
import { useEffect, useRef, useState } from "react";
import { browserFeatures } from "../shared/browser";
import { codeOf, ITEM_GONE, NOT_FOUND, REVISION_CONFLICT } from "../shared/errors";
import { callPopup } from "../shared/protocol";
import type { ItemData } from "../shared/types";
import { popupCore } from "./core";
import { activeTab, type Ctx, msg, type Prefill, parseUrl } from "./ctx";
import { generateWithSaved } from "./generator";
import { ScanQr } from "./scan-qr";
import { Page } from "./shell";
import { type Draft, saveDraft } from "./view-state";

/** A new item of `kind`, filled in from `prefill` or the page the user is on. */
export async function newItem(kind: ItemKind, prefill?: Prefill): Promise<Item> {
  const item = emptyItem(kind);
  const tab = prefill?.url ? null : await activeTab().catch(() => undefined);
  const address = prefill?.url ?? (tab?.url?.startsWith("http") ? tab.url : undefined);
  const page = address ? parseUrl(address) : null;
  if (item.login) {
    if (page && /^https?:$/.test(page.protocol)) {
      item.name = page.hostname.replace(/^www\./, "");
      item.login.urls = [{ url: page.origin, match: "default" }];
    }
    if (prefill?.username) item.login.username = prefill.username;
    if (prefill?.password) item.login.password = prefill.password;
  }
  if (item.identity && prefill?.username) item.identity.username = prefill.username;
  return item;
}

/** Under the setup key: why it can't make codes (nothing for one that can). */
function TotpNote({ problem }: { problem: string | null }) {
  return problem ? (
    <div className="alert alert-warn small" role="status">
      {problem}
    </div>
  ) : null;
}

const FIELDS: [label: string, of: (i: Item) => unknown][] = [
  ["name", (i) => i.name],
  ["user name", (i) => i.login?.username],
  ["password", (i) => i.login?.password],
  ["websites", (i) => i.login?.urls.filter((u) => u.url.trim())],
  ["setup key", (i) => i.login?.totp],
  ["passkeys", (i) => i.login?.passkeys.map((p) => p.credential_id)],
  ["card", (i) => i.card],
  ["identity", (i) => i.identity],
  ["SSH key", (i) => i.ssh_key],
  ["notes", (i) => i.notes],
  ["custom fields", (i) => i.fields],
  ["folder", (i) => i.folder],
  ["tags", (i) => i.tags],
  ["favorite", (i) => i.favorite],
];

/** What differs between two versions of an item, by name only (never a value): "password, notes". */
export function differing(mine: Item, theirs: Item): string {
  // Nothing, however it is written: missing, empty text, an empty list.
  const text = (v: unknown) => (v === "" || (Array.isArray(v) && !v.length) ? "null" : JSON.stringify(v ?? null));
  return FIELDS.filter(([, of]) => text(of(mine)) !== text(of(theirs)))
    .map(([label]) => label)
    .join(", ");
}

/** "This item was changed meanwhile": the newer version, or the user's own over it. Closing it goes on editing. */
function ChangedDialog({ mine, theirs, onLoad, onSave, onClose }: { mine: Item; theirs: Item; onLoad: () => void; onSave: () => Promise<void>; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fields = differing(mine, theirs);
  return (
    <Modal title="This item was changed meanwhile" subtitle={theirs.name} icon="sync" onClose={() => !busy && onClose()}>
      <p className="card-text">
        It was changed on another device or in another window while you were editing, so nothing is saved yet.{fields ? " The two versions differ in: " : ""}
        {fields && <strong>{fields}</strong>}
        {fields ? "." : ""}
      </p>
      <p className="card-text">Load the newer version to drop what you typed. Or save yours over it: a password it replaces stays in the password history.</p>
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <>
            <button
              type="button"
              className="btn btn-text"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  await onSave();
                } catch (e) {
                  setError(msg(e));
                  setBusy(false);
                }
              }}
            >
              {busy ? "Saving…" : "Save mine as the newest"}
            </button>
            <button type="button" className="btn btn-text" disabled={busy} onClick={onClose}>
              Keep editing
            </button>
          </>
        }
      >
        <button type="button" className="btn btn-primary btn-block" data-autofocus="" disabled={busy} onClick={onLoad}>
          Load the newer version
        </button>
      </SheetActions>
    </Modal>
  );
}

/** The item is in the trash or deleted by now: what was typed can become a new item. Closing it goes on editing. */
function GoneDialog({ name, onSave, onClose }: { name: string; onSave: () => Promise<void>; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="This item is gone" subtitle={name} icon="trash" onClose={() => !busy && onClose()}>
      <p className="card-text">It was moved to the trash or deleted while you were editing, so nothing is saved yet.</p>
      <p className="card-text">You can save what you typed as a new item. Attached files stay with the old one.</p>
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <button type="button" className="btn btn-text" disabled={busy} onClick={onClose}>
            Keep editing
          </button>
        }
      >
        <button
          type="button"
          className="btn btn-primary btn-block"
          data-autofocus=""
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setError(null);
            try {
              await onSave();
            } catch (e) {
              setError(msg(e));
              setBusy(false);
            }
          }}
        >
          {busy ? "Saving…" : "Save mine as a new item"}
        </button>
      </SheetActions>
    </Modal>
  );
}

export function EditPage({ id, kind, prefill, draft, ctx }: { id?: string; kind?: ItemKind; prefill?: Prefill; draft?: Draft | undefined; ctx: Ctx }) {
  const [init, setInit] = useState<{ item: Item; vaults: { id: string; name: string }[]; vaultId: string; folders: string[] } | null>(null);
  // This page's core, for the notes under websites that run as regular expressions (none until it has loaded).
  const [core, setCore] = useState<Awaited<ReturnType<typeof popupCore>> | null>(null);
  useEffect(() => {
    let live = true;
    popupCore().then(
      (c) => live && setCore(c),
      () => {},
    );
    return () => {
      live = false;
    };
  }, []);
  const defaultMatch = ctx.state.settings.defaultMatch;
  // Reopened with a draft: it is unsaved work from the start.
  // (So is a new login that starts with a generated password.)
  const unsaved = !!draft || !!prefill?.password;
  const [dirty, setDirty] = useState(unsaved);
  /** The item is in a vault the user may only view: why, instead of a form that could never be saved. */
  const [viewOnly, setViewOnly] = useState<string | null>(null);
  const [leaving, setLeaving] = useState<(() => void) | null>(null);
  /** The version this editor started from (a draft without one: unknown, so any other content is asked about). */
  const base = useRef(draft?.base ?? "");
  /** Refused because the item has other content by now: what was to be saved, and the item as it is. */
  const [changed, setChanged] = useState<{ id: string; mine: Item; theirs: ItemData } | null>(null);
  /** Refused because the item is in the trash or deleted by now: what was to be saved. */
  const [gone, setGone] = useState<Item | null>(null);
  /** The item's password when it was loaded: a new item made of it keeps that one in its history too. */
  const loadedPassword = useRef("");
  /** Another version was loaded into the editor: it starts anew. */
  const [loads, setLoads] = useState(0);
  // The new item's id, kept for this editor (and its draft): saving again after a failure or a timeout can't create it twice.
  const newId = useRef(draft?.newId ?? crypto.randomUUID());
  const key = id ? `edit:${id}` : `new:${kind ?? "login"}`;
  const done = (to?: string) => {
    saveDraft(null);
    ctx.go(to ? { tab: "vault", page: "item", id: to } : { tab: "vault", page: "list" });
  };
  /** Leave the editor, after asking when there are unsaved changes. */
  const leave = () => (dirty ? setLeaving(() => () => done(id)) : done(id));
  // Leaving the editor any other way (the tab bar): the draft goes. Closing the popup keeps it (nothing unmounts).
  useEffect(() => () => saveDraft(null), []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: loads once per item or new kind (ctx and prefill change with every state reload)
  useEffect(() => {
    // Left before it was loaded: the draft is another page's by now.
    let live = true;
    (async () => {
      const info = await callPopup("editorInfo");
      if (id) {
        const r = await callPopup("item", { id }).catch((e) => {
          if (codeOf(e) === NOT_FOUND) return null;
          throw e;
        });
        if (!live) return;
        if (!r) {
          // Gone since it was opened: what was typed is still here, and can become a new item.
          if (!draft) {
            ctx.notify("This item isn't in your vault any more.", "error");
            return done();
          }
          setInit({ item: structuredClone(draft.item), vaults: info.vaults, vaultId: info.defaultVault, folders: info.folders });
          return setGone(draft.item);
        }
        if (!r.canWrite) {
          saveDraft(null);
          setDirty(false);
          return setViewOnly(r.vaultName);
        }
        if (!draft) base.current = r.stamp;
        loadedPassword.current = r.item.login?.password ?? "";
        return setInit({ item: structuredClone(draft?.item ?? r.item), vaults: [], vaultId: r.vaultId, folders: info.folders });
      }
      const item = draft ? structuredClone(draft.item) : await newItem(kind ?? "login", prefill);
      if (!live) return;
      // Kept from the start: the password would be lost with the popup, and it isn't part of the stored route.
      if (!draft && prefill?.password) saveDraft({ key, item, newId: newId.current });
      setInit({ item, vaults: info.vaults, vaultId: info.defaultVault, folders: info.folders });
    })().catch((e) => live && ctx.notify(msg(e), "error"));
    return () => {
      live = false;
    };
  }, [id, kind]);

  // Closing the pop-out window with unsaved changes: the browser asks (a toolbar popup closes without asking).
  useEffect(() => {
    if (!dirty) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener("beforeunload", ask);
    return () => removeEventListener("beforeunload", ask);
  }, [dirty]);

  /**
   * A save of `item` that was refused because the stored item `itemId` is another one by now, or gone: ask (nothing is
   * saved, the draft stays). The error is said in the editor too, whose Save works again after "Keep editing".
   */
  async function ask(e: unknown, itemId: string, item: Item): Promise<never> {
    if (codeOf(e) === REVISION_CONFLICT) {
      const theirs = await callPopup("item", { id: itemId }).catch((e2) => {
        if (codeOf(e2) === NOT_FOUND) return null;
        throw e2;
      });
      if (theirs) {
        setGone(null);
        setChanged({ id: itemId, mine: item, theirs });
        throw new Error("Not saved: this item was changed meanwhile.");
      }
    } else if (codeOf(e) !== ITEM_GONE) throw e;
    // Nothing can be saved under that id any more.
    if (itemId === newId.current) newId.current = crypto.randomUUID();
    setChanged(null);
    setGone(item);
    throw new Error("Not saved: this item was moved to the trash or deleted.");
  }

  function saved(text: string, itemId: string) {
    setChanged(null);
    setGone(null);
    setDirty(false);
    ctx.notify(text);
    done(itemId);
  }

  /** Save over the version `stamp`. */
  async function save(itemId: string, item: Item, stamp: string) {
    await callPopup("updateItem", { id: itemId, item, base: stamp }).catch((e) => ask(e, itemId, item));
    saved("Changes saved.", itemId);
  }

  /** Save as the new item `newId`; one that is there already and isn't what this editor sent is asked about. */
  async function create(item: Item, vaultId: string | undefined) {
    const made = await callPopup("createItem", { item, ...(vaultId ? { vaultId } : {}), id: newId.current }).catch((e) => ask(e, newId.current, item));
    saved("Item saved.", made);
  }

  /** What was typed in an item that is gone, as a new one. Tried again (also after the popup closed) it keeps its id. */
  async function saveAsNew(item: Item) {
    const old = loadedPassword.current;
    const lost = !!old && old !== item.login?.password && !item.password_history.some((h) => h.password === old);
    const history = lost ? [{ password: old, changed_at: Math.floor(Date.now() / 1000) }, ...item.password_history] : item.password_history;
    const { vaults, defaultVault } = await callPopup("editorInfo");
    const vaultId = vaults.some((v) => v.id === init?.vaultId) ? init?.vaultId : defaultVault || vaults[0]?.id;
    saveDraft({ key, item, ...(id ? { base: base.current } : {}), newId: newId.current });
    await create({ ...item, password_history: history }, vaultId);
  }

  const label = KIND_LABEL[init ? kindOf(init.item) : (kind ?? "login")].toLowerCase();
  return (
    <Page title={id ? `Edit ${label}` : `New ${label}`} onBack={leave}>
      {viewOnly !== null && (
        <>
          <div className="alert alert-info" role="status">
            You can only view items in {viewOnly}. Ask the vault's owner if you need to change them.
          </div>
          <button type="button" className="btn btn-primary btn-block" onClick={() => done(id)}>
            Back to the item
          </button>
        </>
      )}
      {init && (
        <div className="pop-editor">
          <ItemEditor
            key={loads}
            initial={init.item}
            isNew={!id}
            vaults={init.vaults}
            defaultVault={init.vaultId}
            folders={init.folders}
            generate={generateWithSaved}
            onDirtyChange={(d) => setDirty(d || (unsaved && loads === 0))}
            onChange={(item) => saveDraft({ key, item, ...(id ? { base: base.current } : {}), newId: newId.current })}
            {...(core ? { websiteNote: (url: string, match: Parameters<typeof patternNote>[2]) => patternNote(core, url, match, defaultMatch) } : {})}
            {...(core ? { totpNote: (key: string) => <TotpNote problem={totpKeyProblem(core.totpCode, key)} /> } : {})}
            {...(browserFeatures().scanPage ? { totpTools: (set: (key: string) => void) => <ScanQr onKey={set} /> } : {})}
            onCancel={leave}
            onSave={async (item, vaultId) => {
              if (id) await save(id, item, base.current);
              else await create(item, vaultId);
            }}
          />
        </div>
      )}
      {gone && <GoneDialog name={gone.name} onClose={() => setGone(null)} onSave={() => saveAsNew(gone)} />}
      {changed && (
        <ChangedDialog
          key={changed.theirs.stamp}
          mine={changed.mine}
          theirs={changed.theirs.item}
          onClose={() => setChanged(null)}
          onLoad={() => {
            // A new item that is stored already: its own editor, with the version there is.
            if (changed.id !== id) {
              saveDraft(null);
              setDirty(false);
              return ctx.go({ tab: "vault", page: "edit", id: changed.id });
            }
            base.current = changed.theirs.stamp;
            saveDraft(null);
            setInit((i) => i && { ...i, item: structuredClone(changed.theirs.item) });
            setLoads((n) => n + 1);
            setDirty(false);
            setChanged(null);
          }}
          // Over exactly the version named here: changed again meanwhile, it asks again.
          onSave={() => save(changed.id, changed.mine, changed.theirs.stamp)}
        />
      )}
      {leaving && (
        <ConfirmDialog
          title="Discard your changes?"
          subtitle={init?.item.name || `New ${label}`}
          icon="edit"
          action="Discard changes"
          cancel="Keep editing"
          onClose={() => setLeaving(null)}
          onConfirm={() => {
            const go = leaving;
            setLeaving(null);
            setDirty(false);
            go();
          }}
        >
          <p className="card-text">What you changed in this {label} isn't saved yet.</p>
        </ConfirmDialog>
      )}
    </Page>
  );
}
