import { useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { ItemAttachments, NewItemFiles } from "../components/Attachments";
import { BulkDialog, FolderDialog, itemsText, MoveToFolderDialog, MoveToVaultDialog } from "../components/BulkItems";
import { GeneratorSheet } from "../components/GeneratorPanel";
import { ItemEditor } from "../components/ItemEditor";
import { ChangeMarker, ItemChangeBar, savedText } from "../components/OfflineChanges";
import { QrFromPicture } from "../components/QrRead";
import { ShareItemDialog, useMoveTargets } from "../components/ShareItem";
import { TrustBadge } from "../components/SignedSharing";
import { ConfirmDialog, CopyButton, ErrorText, Icon, Modal, SheetActions, SiteIcon, TotpView, toast, type IconName, type ToastAction } from "../components/ui";
import { errorMessage, friendlyError, hasFeature, usePublicConfig } from "../lib/api";
import { readAttachments } from "../lib/attachments";
import { forGood, outOfTrash, toTrash } from "../lib/bulk";
import { clearDraft, hasUnsavedEdit, setEditorDirty, useDraft } from "../lib/drafts";
import { attachFiles } from "../lib/files";
import { isWeak } from "../lib/health";
import { ROLLBACK_ITEM } from "../lib/item-revs";
import { DELETE_FOR_GOOD, DELETE_NEWER_BODY, DELETE_UNOPENABLE_BODY, NEWER_ITEM, NEWER_ITEM_NOTE, UNOPENABLE_ITEM } from "../lib/manifest";
import { itemMatches } from "../lib/item-search";
import { asNewItem, formQuestion, goOnFrom, openForm, sameAsForm, saveForm } from "../lib/item-form";
import { askLeave, forgetUnsaved } from "../lib/leave-guard";
import { newItemPlace, vaultNote, type NewItemPlace } from "../lib/new-item";
import { manageVault, NEW_VAULT, VAULT_SETTINGS } from "../lib/routes";
import { totpKeyProblem } from "../lib/totp-key";
import { ItemChanged, trashedText, trashRule, type ChangedHow } from "../lib/trash";
import { useBreachCheck, useHealthReport } from "../lib/health-session";
import { authorName, passkeysMissingFrom, versionLabel, type ItemVersion } from "../lib/history";
import { patternNote } from "../lib/patterns";
import {
  defaultVaultId,
  isPersonalVault,
  estimateBits,
  getState,
  listItemVersions,
  openItemVersion,
  purgeItem,
  purgeUnopenable,
  restoreItem,
  restoreItemVersion,
  totpCode,
  trashItem,
  updateItem,
  useVault,
  writableVaults,
} from "../lib/vault";
import { useSiteIconsShown } from "../lib/site-icons";
import { emptyItem, isTrashed, KIND_LABEL, kindOf, safeHref, siteHost, type Item, type ItemKind, type LoginUrl, type VaultEntry } from "../lib/types";
import * as core from "../wasm/passauth_core";
import type { HealthLinkState } from "./Health";
import { FilterSelect, filterPath, Notices } from "./Shell";

function matches(e: VaultEntry, filter: string): boolean {
  if (filter === "trash") return isTrashed(e);
  if (isTrashed(e)) return false;
  if (filter === "all") return true;
  if (filter === "favorites") return e.item.favorite;
  if (filter.startsWith("vault:")) return e.vaultId === filter.slice(6);
  if (filter.startsWith("folder:")) return e.item.folder === filter.slice(7);
  return kindOf(e.item) === filter;
}

function subtitle(i: Item): string {
  if (i.login) return i.login.username || hostOf(i.login.urls[0]?.url ?? "");
  if (i.card) return i.card.number ? `•••• ${i.card.number.slice(-4)}` : i.card.brand;
  if (i.identity) return [i.identity.first_name, i.identity.last_name].filter(Boolean).join(" ") || i.identity.email;
  if (i.ssh_key) return i.ssh_key.fingerprint;
  // Never the note itself: the list is what others see over your shoulder.
  return KIND_LABEL.note;
}

const KIND_ICON: Record<ItemKind, IconName> = { login: "globe", note: "note", card: "card", identity: "person", ssh_key: "terminal" };
const KIND_HINT: Record<ItemKind, string> = {
  login: "Password, verification codes and passkeys for a site or app",
  note: "Free text kept encrypted",
  card: "Number, expiry date and security code",
  identity: "Name, address and documents for filling forms",
  ssh_key: "Private and public key with its fingerprint",
};
const NEW_KIND: Record<ItemKind, string> = { login: "New login", note: "New secure note", card: "New card", identity: "New identity", ssh_key: "New SSH key" };
const KIND_PLURAL: Record<ItemKind, string> = { login: "Logins", note: "Secure notes", card: "Cards", identity: "Identities", ssh_key: "SSH keys" };

const formatWhen = (seconds: number) => new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const formatDay = (seconds: number) => new Date(seconds * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });

function hostOf(url: string) {
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).host;
  } catch {
    return url;
  }
}

/** What the empty details column says: with something in the list (also the trash) there is something to select. */
export const detailHint = (listed: number, items: VaultEntry[]) =>
  listed > 0 || items.some((e) => !isTrashed(e)) ? "Select an item to see its details." : "Items you add show their details here.";

export function VaultPage() {
  const params = useParams();
  const showIcons = useSiteIconsShown();
  const filter = params.filter ?? "all";
  const itemId = params.itemId;
  const nav = useNavigate();
  const { items, unopenable } = useVault();
  const [query, setQuery] = useState("");
  const [deleting, setDeleting] = useState<string | null>(null);
  // Filtering thousands of items on every keystroke would make typing lag: let React render it in the background.
  const deferredQuery = useDeferredValue(query);
  const [creating, setCreating] = useState(false);
  // Choosing several items: which ones, and the change asked for.
  const [selecting, setSelecting] = useState(false);
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [bulk, setBulk] = useState<Bulk | null>(null);
  const trashDays = usePublicConfig()?.trash_days;
  const draft = useDraft();

  const list = useMemo(() => {
    return items.filter((e) => matches(e, filter) && itemMatches(e.item, deferredQuery));
  }, [items, filter, deferredQuery]);
  // The search covers the open view only: when it finds nothing here, say what "All items" has.
  const elsewhere = useMemo(
    () => (filter !== "all" && !list.length && deferredQuery.trim() ? items.filter((e) => matches(e, "all") && itemMatches(e.item, deferredQuery)).length : 0),
    [items, filter, deferredQuery, list],
  );

  // Rows that can't be opened are listed where the item would be: in its vault (and "All items"), or in the trash.
  const broken = useMemo(
    () =>
      deferredQuery.trim()
        ? []
        : unopenable.filter((u) => (filter === "trash" ? u.deletedAt !== null : u.deletedAt === null && (filter === "all" || filter === `vault:${u.vaultId}`))),
    [unopenable, filter, deferredQuery],
  );
  const deletingRow = deleting ? unopenable.find((u) => u.id === deleting) : undefined;
  const found = items.find((e) => e.id === itemId);
  // Deleted on another device while its form is open: the form stays, so what was typed can be saved as a new item.
  const last = useRef(found);
  if (found) last.current = found;
  const selected = found ?? (last.current?.id === itemId && hasUnsavedEdit() ? last.current : undefined);
  const newKind = itemId?.startsWith("new-") ? (itemId.slice(4) as ItemKind) : null;
  // A prepared edit (desktop: a verification code from a link) shows while its item's route is open.
  const drafted = draft && draft.itemId === itemId && (selected || newKind) ? draft : null;
  const open = (id: string) => nav(`${filterPath(filter)}/${id}`);
  // Opened from Password health: Back goes there again.
  const fromHealth = (useLocation().state as Partial<HealthLinkState> | null)?.from === "/health";
  const close = () => nav(fromHealth ? "/health" : filterPath(filter));
  const showing = usePaneFocus(itemId);

  const { vaults } = useVault();
  const targets = useMoveTargets();
  const canEdit = new Set(targets.map((v) => v.id));
  const editable = list.filter((e) => canEdit.has(e.vaultId));
  // Only what is on the screen: an item the search hides is never changed with the others.
  const chosen = editable.filter((e) => picked.has(e.id)).map((e) => e.id);
  const inTrash = items.filter((e) => isTrashed(e) && canEdit.has(e.vaultId)).map((e) => e.id);
  const folders = [...new Set(items.map((e) => e.item.folder).filter((f): f is string => !!f))].sort();
  const place = newItemPlace(filter, vaults);
  const openVault = filter.startsWith("vault:") ? vaults.find((v) => v.id === filter.slice(6)) : undefined;
  const manages = openVault && (openVault.role === "owner" || openVault.role === "admin");
  const personal = openVault && isPersonalVault(openVault);
  const stopSelecting = () => {
    setSelecting(false);
    setPicked(new Set());
  };
  useEffect(() => {
    stopSelecting();
    setBulk(null);
  }, [filter]);
  const add = () => (place.kind ? nav(`${filterPath(filter)}/new-${place.kind}`) : setCreating(true));
  const title =
    filter === "trash"
      ? "Trash"
      : filter === "all"
        ? "All items"
        : filter === "favorites"
          ? "Favorites"
          : filter.startsWith("vault:")
            ? (vaults.find((v) => v.id === filter.slice(6))?.name ?? "Vault")
            : filter.startsWith("folder:")
              ? filter.slice(7)
              : (KIND_PLURAL[filter as ItemKind] ?? "Items");

  const searchLabel = `Search ${filter === "all" ? "all items" : title}`;

  return (
    <>
      <section className="list-pane" aria-label="Items">
        <div className="list-head">
          <div className="row-between">
            <h2 className="grow">{title}</h2>
            {openVault && <TrustBadge trust={openVault.trust} />}
            {filter !== "trash" && (
              <button className="btn btn-primary" data-new-item onClick={add}>
                <Icon name="plus" /> {place.kind ? NEW_KIND[place.kind] : "New item"}
              </button>
            )}
          </div>
          <FilterSelect filter={filter} />
          <Notices />
          <div className="input-group">
            <span className="input-lead">
              <Icon name="search" />
            </span>
            <input className="input" type="search" placeholder={searchLabel} aria-label={searchLabel} value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
          {selecting ? (
            <>
              <div className="row-between">
                <label className="check check-center">
                  <input
                    type="checkbox"
                    aria-label={`Select all (${editable.length.toLocaleString()})`}
                    checked={editable.length > 0 && chosen.length === editable.length}
                    disabled={!editable.length}
                    onChange={(e) => setPicked(new Set(e.target.checked ? editable.map((x) => x.id) : []))}
                  />
                  <span role="status">{chosen.length ? `${itemsText(chosen.length)} selected` : `Select all (${editable.length.toLocaleString()})`}</span>
                </label>
                <button type="button" className="btn btn-text btn-sm" onClick={stopSelecting}>
                  Done
                </button>
              </div>
              <div className="list-tools" role="group" aria-label="Change the selected items">
                {(filter === "trash"
                  ? ([
                      ["restore", "Restore"],
                      ["purge", "Delete forever…"],
                    ] as const)
                  : ([
                      ["vault", "Move to vault…"],
                      ["folder", "Move to folder…"],
                      ["trash", "Move to trash"],
                    ] as const)
                ).map(([kind, label]) => (
                  <button
                    key={kind}
                    type="button"
                    className={`btn btn-sm${kind === "purge" ? " btn-danger" : ""}`}
                    disabled={!chosen.length || (kind === "vault" && targets.length < 2)}
                    title={kind === "vault" && targets.length < 2 ? "You have no other vault you can add items to" : undefined}
                    onClick={() => setBulk({ kind, ids: chosen })}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </>
          ) : (
            (editable.length > 0 || openVault || filter.startsWith("folder:")) && (
              <div className="list-tools">
                {editable.length > 0 && (
                  <button type="button" className="btn btn-text btn-sm" onClick={() => setSelecting(true)}>
                    <Icon name="check" size={16} /> Select
                  </button>
                )}
                {filter === "trash" && inTrash.length > 0 && (
                  <button type="button" className="btn btn-text btn-danger btn-sm" onClick={() => setBulk({ kind: "empty", ids: inTrash })}>
                    <Icon name="trash" size={16} /> Empty trash…
                  </button>
                )}
                {openVault &&
                  (personal ? (
                    <Link className="btn btn-text btn-sm" to={VAULT_SETTINGS} state={NEW_VAULT}>
                      <Icon name="share" size={16} /> New shared vault
                    </Link>
                  ) : (
                    manages && (
                      <Link className="btn btn-text btn-sm" to={VAULT_SETTINGS} state={manageVault(openVault.id)}>
                        <Icon name="share" size={16} /> Share
                      </Link>
                    )
                  ))}
                {filter.startsWith("folder:") && (
                  <button type="button" className="btn btn-text btn-sm" onClick={() => setBulk({ kind: "rename", ids: [] })}>
                    <Icon name="edit" size={16} /> Rename or remove folder…
                  </button>
                )}
              </div>
            )
          )}
          {filter === "trash" && list.length > 0 && <p className="small muted">{trashRule(trashDays)}</p>}
        </div>
        <div className="list">
          {list.length === 0 && broken.length === 0 ? (
            <div className="empty">
              {query ? (
                <>
                  <p className="empty-title">No items match "{query}"</p>
                  <p>
                    {elsewhere > 0
                      ? `This looks only in ${title}. All items has ${elsewhere === 1 ? "1 match" : `${elsewhere.toLocaleString()} matches`}.`
                      : "Check the spelling, or search by name, user name, website, tag, folder or a word in the notes. Passwords and other hidden values aren't searched."}
                  </p>
                  {elsewhere > 0 && (
                    <button type="button" className="btn" onClick={() => nav(filterPath("all"))}>
                      Search all items
                    </button>
                  )}
                  <button type="button" className="btn btn-text" onClick={() => setQuery("")}>
                    Clear search
                  </button>
                </>
              ) : filter === "trash" ? (
                <>
                  <p className="empty-title">Trash is empty</p>
                  <p>{trashRule(trashDays)}</p>
                </>
              ) : (
                <>
                  <span className="tile" aria-hidden="true">
                    <Icon name={filter === "favorites" ? "star" : "vault"} size={22} />
                  </span>
                  <p className="empty-title">{filter === "all" ? "Your vault is empty" : filter === "favorites" ? "No favorites yet" : "Nothing here yet"}</p>
                  <p>{filter === "favorites" ? "Open an item and select the star to keep it here." : "Add your first item, or bring your passwords from another app."}</p>
                  {filter !== "favorites" && (
                    <div className="empty-actions">
                      <button type="button" className="btn" onClick={add}>
                        <Icon name="plus" /> Add an item
                      </button>
                      <Link className="btn btn-text" to="/import">
                        Import from another app
                      </Link>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            list.map((e) => {
              const row = (
                <>
                  <SiteIcon host={siteHost(e.item)} name={e.item.name} enabled={showIcons} />
                  <span className="grow">
                    <span className="title">{e.item.name || "Untitled"}</span>
                    <span className="sub">{selecting && !canEdit.has(e.vaultId) ? "In a vault you can only view" : subtitle(e.item)}</span>
                    <ChangeMarker itemId={e.id} />
                  </span>
                  {e.item.favorite && (
                    <span className="fav" title="Favorite">
                      <Icon name="star" size={14} />
                      <span className="sr-only">Favorite</span>
                    </span>
                  )}
                </>
              );
              return selecting ? (
                <label key={e.id} className="list-item list-item-pick" data-item={e.id}>
                  <input
                    type="checkbox"
                    checked={picked.has(e.id) && canEdit.has(e.vaultId)}
                    disabled={!canEdit.has(e.vaultId)}
                    onChange={(ev) => {
                      const next = new Set(picked);
                      if (ev.target.checked) next.add(e.id);
                      else next.delete(e.id);
                      setPicked(next);
                    }}
                  />
                  {row}
                </label>
              ) : (
                <button
                  key={e.id}
                  className="list-item"
                  data-item={e.id}
                  aria-current={e.id === itemId}
                  onClick={(ev) => {
                    // Opened with the keyboard (no press count): the focus goes on to the item. A mouse click leaves it here.
                    showing(ev.detail === 0);
                    // Open already: nothing changes, so nothing else would move the focus.
                    if (ev.detail === 0 && e.id === itemId) document.querySelector<HTMLElement>(".detail-pane h1")?.focus();
                    open(e.id);
                  }}
                >
                  {row}
                </button>
              );
            })
          )}
          {broken.map((u) => (
            <div key={u.id} className="list-item list-item-static" data-unopenable={u.id} data-kind={u.kind}>
              <span className="avatar" aria-hidden="true">
                <Icon name="lock" />
              </span>
              <span className="grow">
                <span className="title">{u.kind === "newer" ? NEWER_ITEM : UNOPENABLE_ITEM}</span>
                <span className="sub">
                  {u.kind === "newer" ? NEWER_ITEM_NOTE : [u.name, vaults.find((v) => v.id === u.vaultId)?.name ?? "Vault"].filter(Boolean).join(" · ")}
                </span>
              </span>
              {u.deletable && (
                <button type="button" className="btn btn-text btn-danger" onClick={() => setDeleting(u.id)}>
                  {DELETE_FOR_GOOD}
                </button>
              )}
            </div>
          ))}
        </div>
        {bulk && <BulkChange bulk={bulk} folder={filter.slice(7)} folders={folders} targets={targets} onClose={() => setBulk(null)} onDone={stopSelecting} />}
        {deleting && (
          <ConfirmDialog
            title={`${DELETE_FOR_GOOD}?`}
            subtitle={deletingRow?.kind === "newer" ? NEWER_ITEM : (deletingRow?.name ?? UNOPENABLE_ITEM)}
            icon="trash"
            action={DELETE_FOR_GOOD}
            busyAction="Deleting…"
            onClose={() => setDeleting(null)}
            onConfirm={async () => {
              await purgeUnopenable(deleting);
              setDeleting(null);
              toast("Item deleted");
            }}
          >
            <p className="card-text">{deletingRow?.kind === "newer" ? DELETE_NEWER_BODY : DELETE_UNOPENABLE_BODY}</p>
          </ConfirmDialog>
        )}
      </section>

      <section className="detail-pane" aria-label="Item details">
        {drafted ? (
          <Editor
            key={`draft-${drafted.seq}`}
            entry={selected}
            kind={newKind ?? kindOf(selected!.item)}
            prefill={drafted.apply}
            place={place}
            onDone={(id) => {
              clearDraft();
              showing();
              if (id) open(id);
              else close();
            }}
          />
        ) : newKind ? (
          <Editor
            key={itemId}
            kind={newKind}
            place={place}
            onDone={(id) => {
              showing();
              if (id) open(id);
              else close();
            }}
          />
        ) : selected ? (
          // Keyed by id only: a sync that changes the item must not throw away an edit in progress.
          <Detail key={selected.id} entry={selected} onOpen={open} onClose={close} />
        ) : (
          <div className="empty empty-fill">
            <p>{detailHint(list.length, items)}</p>
          </div>
        )}
      </section>

      {creating && (
        <Modal title="New item" subtitle="Choose what to add" icon="plus" onClose={() => setCreating(false)}>
          <div className="choices">
            {(Object.keys(KIND_LABEL) as ItemKind[]).map((k) => (
              <button
                key={k}
                type="button"
                className="choice"
                onClick={() => {
                  setCreating(false);
                  nav(`${filterPath(filter)}/new-${k}`);
                }}
              >
                <span className="tile" aria-hidden="true">
                  <Icon name={KIND_ICON[k]} />
                </span>
                <span className="choice-text">
                  <span className="choice-title">{KIND_LABEL[k]}</span>
                  <span className="choice-sub">{KIND_HINT[k]}</span>
                </span>
                <span className="choice-trail" aria-hidden="true">
                  <Icon name="chevron" size={16} />
                </span>
              </button>
            ))}
          </div>
          <SheetActions
            quiet={
              <button type="button" className="btn btn-text" onClick={() => setCreating(false)}>
                Cancel
              </button>
            }
          />
        </Modal>
      )}
      <ShellDetailFlag active={!!(selected || newKind || drafted)} />
    </>
  );
}

/**
 * Where the focus goes when an item opens or closes. Opened: to its heading, on narrow screens (they show either the
 * list or the item, so what had the focus disappears) and after `showing()` was called: the keyboard opened it, or a
 * form was saved. A form puts it in Name itself. Closed: back to the item's row, else to New item, when what had the
 * focus is gone. A mouse click or a sync never moves it.
 */
function usePaneFocus(itemId: string | undefined): (byKeyboard?: boolean) => void {
  const last = useRef<string | undefined>(undefined);
  const asked = useRef(false);
  useEffect(() => {
    const narrow = window.matchMedia("(max-width: 820px)").matches;
    const before = last.current;
    last.current = itemId;
    if (itemId) {
      if ((narrow || asked.current) && !document.querySelector(".detail-pane form")) document.querySelector<HTMLElement>(".detail-pane h1")?.focus();
    } else if (before && (narrow || focusLost()))
      (document.querySelector<HTMLElement>(`[data-item="${CSS.escape(before)}"]`) ?? document.querySelector<HTMLElement>("[data-new-item]"))?.focus();
    asked.current = false;
  }, [itemId]);
  return (byKeyboard = true) => {
    asked.current = byKeyboard;
  };
}

/** A change to several items, and the items it was asked for. */
interface Bulk {
  kind: "trash" | "restore" | "purge" | "empty" | "vault" | "folder" | "rename";
  ids: string[];
}

function BulkChange({
  bulk,
  folder,
  folders,
  targets,
  onClose,
  onDone,
}: {
  bulk: Bulk;
  /** The open folder (`rename`). */
  folder: string;
  folders: string[];
  targets: ReturnType<typeof useMoveTargets>;
  onClose: () => void;
  onDone: () => void;
}) {
  const n = bulk.ids.length;
  const common = { ids: bulk.ids, onClose, onDone };
  switch (bulk.kind) {
    case "rename":
      return <FolderDialog folder={folder} onClose={onClose} />;
    case "vault":
      return <MoveToVaultDialog {...common} vaults={targets} />;
    case "folder":
      return <MoveToFolderDialog {...common} folders={folders} />;
    case "trash":
      return (
        <BulkDialog {...common} title={`Move ${itemsText(n)} to the trash?`} icon="trash" action="Move to trash" act={() => toTrash} doneText={(k) => `${itemsText(k)} moved to the trash`}>
          <p className="card-text">You can restore them from the trash.</p>
        </BulkDialog>
      );
    case "restore":
      return (
        <BulkDialog {...common} title={`Restore ${itemsText(n)}?`} icon="restore" action="Restore" act={() => outOfTrash} doneText={(k) => `${itemsText(k)} restored`}>
          <p className="card-text">{n === 1 ? "It goes back to its vault and folder." : "They go back to their vaults and folders."}</p>
        </BulkDialog>
      );
    default:
      return (
        <BulkDialog
          {...common}
          title={bulk.kind === "empty" ? "Empty the trash?" : `Delete ${itemsText(n)} forever?`}
          subtitle={bulk.kind === "empty" ? itemsText(n) : undefined}
          icon="trash"
          danger
          action={bulk.kind === "empty" ? `Delete ${itemsText(n)} forever` : "Delete forever"}
          act={() => forGood}
          doneText={(k) => `${itemsText(k)} deleted`}
        >
          <p className="card-text">
            {n === 1 ? "It is" : "They are"} removed on every device and can't be restored.
            {bulk.kind === "empty" && " Items in vaults you can only view stay."}
          </p>
        </BulkDialog>
      );
  }
}

/** False once the component is gone: an answer that arrives later must not move the user. */
function useMounted() {
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return mounted;
}

/** The control that had the focus is gone (its form or item closed): nothing else is taken from the user then. */
const focusLost = () => !document.activeElement || document.activeElement === document.body;

/** Mobile: show the detail pane instead of the list while an item is open. */
function ShellDetailFlag({ active }: { active: boolean }) {
  useEffect(() => {
    const shell = document.querySelector("[data-shell]");
    shell?.classList.toggle("has-detail", active);
    return () => shell?.classList.remove("has-detail");
  }, [active]);
  return null;
}

// ------------------------------------------------------------------ detail

function Row({ label, value, secret, mono, children }: { label: string; value?: string; secret?: boolean; mono?: boolean; children?: ReactNode }) {
  const [show, setShow] = useState(false);
  if (!value && !children) return null;
  return (
    <div>
      <dl className="grow">
        <dt>{label}</dt>
        <dd className={mono || secret ? "mono" : undefined}>{children ?? (secret && !show ? "••••••••••••" : value)}</dd>
      </dl>
      {secret && value && (
        <button type="button" className="btn btn-icon" aria-label={show ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`} onClick={() => setShow(!show)}>
          <Icon name={show ? "eyeOff" : "eye"} />
        </button>
      )}
      {value && <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />}
    </div>
  );
}

/** Undo for a move to the trash, also while that move waits to be sent. */
function undoTrash(id: string): ToastAction {
  return {
    label: "Undo",
    run: () => {
      const s = getState();
      if (s.status !== "unlocked") return toast("Unlock PassAuth, then restore the item from the trash.");
      const entry = s.items.find((e) => e.id === id);
      if (!entry) return toast(new ItemChanged("deleted").message);
      restoreItem(entry).then(
        () => toast("Item restored"),
        (e) => toast(friendlyError(e)),
      );
    },
  };
}

function Detail({ entry, onOpen, onClose }: { entry: VaultEntry; onOpen: (id: string) => void; onClose: () => void }) {
  const { vaults } = useVault();
  const showIcons = useSiteIconsShown();
  const history = hasFeature(usePublicConfig(), "item_history");
  const wantsEdit = (useLocation().state as Partial<HealthLinkState> | null)?.edit === true;
  const [editing, setEditing] = useState(() => wantsEdit && !isTrashed(entry) && vaults.some((v) => v.id === entry.vaultId && v.role !== "read"));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The item as it was when the user was asked: that is what is deleted, or nothing.
  const [purging, setPurging] = useState<VaultEntry | null>(null);
  const [sharing, setSharing] = useState(false);
  const mounted = useMounted();
  const trashDays = usePublicConfig()?.trash_days;
  // Back from the form: the focus goes to the Edit button it came from.
  const wasEditing = useRef(editing);
  useEffect(() => {
    if (wasEditing.current && !editing && focusLost()) document.querySelector<HTMLElement>("[data-edit-item]")?.focus();
    wasEditing.current = editing;
  }, [editing]);
  const i = entry.item;
  const vault = vaults.find((v) => v.id === entry.vaultId);
  const canWrite = vault && vault.role !== "read";

  if (editing)
    return (
      <Editor
        entry={entry}
        kind={kindOf(i)}
        onDone={(id) => {
          setEditing(false);
          // Saved as a new item, or the item is gone: there is nothing of this one to go back to.
          if (id && id !== entry.id) onOpen(id);
          else if (!getState().items.some((e) => e.id === entry.id)) onClose();
        }}
      />
    );

  const run = async (fn: () => Promise<void>, msg: string | (() => string), then?: () => void, action?: () => ToastAction | undefined) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      toast(typeof msg === "string" ? msg : msg(), action?.());
      // Another item may be open by now: only this one's own page closes.
      if (mounted.current) then?.();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const where = `${KIND_LABEL[kindOf(i)]} in ${vault?.name ?? "a vault"}${i.folder ? `, folder ${i.folder}` : ""}`;

  return (
    <article className="detail">
      <div className="detail-top">
        <button type="button" className="btn btn-text back" onClick={onClose}>
          <Icon name="back" /> Back
        </button>
        <header className="detail-head grow">
          <SiteIcon host={siteHost(i)} name={i.name} enabled={showIcons} />
          <div className="grow">
            <h1 tabIndex={-1}>{i.name || "Untitled"}</h1>
            <p className="muted small">
              {where}
              {!canWrite && ", view only"}
            </p>
          </div>
        </header>
        {canWrite && (
          <div className="detail-actions">
            {isTrashed(entry) ? (
              <>
                <button type="button" className="btn" disabled={busy} onClick={() => run(() => restoreItem(entry), "Item restored")}>
                  <Icon name="restore" /> Restore
                </button>
                <button type="button" className="btn btn-text btn-danger" disabled={busy} onClick={() => setPurging(entry)}>
                  Delete forever
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className="btn btn-icon"
                  aria-pressed={i.favorite}
                  aria-label="Favorite"
                  title={i.favorite ? "Remove from favorites" : "Add to favorites"}
                  disabled={busy}
                  onClick={() => run(() => updateItem(entry, { ...i, favorite: !i.favorite }), () => savedText(entry.id, i.favorite ? "Removed from favorites" : "Added to favorites"))}
                >
                  <Icon name="star" />
                </button>
                <button type="button" className="btn btn-icon btn-quiet-danger" aria-label="Move to trash" title="Move to trash" disabled={busy} onClick={() => run(() => trashItem(entry), () => savedText(entry.id, "Moved to trash"), onClose, () => undoTrash(entry.id))}>
                  <Icon name="trash" />
                </button>
                <button type="button" className="btn btn-icon" aria-label="Share" title="Share" onClick={() => setSharing(true)}>
                  <Icon name="share" />
                </button>
                <button type="button" className="btn" data-edit-item onClick={() => setEditing(true)}>
                  <Icon name="edit" /> Edit
                </button>
              </>
            )}
          </div>
        )}
      </div>
      {isTrashed(entry) && (
        <div className="alert small" role="note">
          {trashedText(entry.deletedAt!, trashDays)}
        </div>
      )}
      {entry.rollback && (
        <div className="alert alert-warn small" role="alert">
          {ROLLBACK_ITEM}
        </div>
      )}
      <ItemChangeBar entry={entry} />
      <ErrorText error={error} />

      <ItemFields item={i} afterLogin={i.login && <PasswordNotes entry={entry} onChange={canWrite ? () => setEditing(true) : undefined} />} />

      <ItemAttachments entry={entry} canWrite={!!canWrite} />

      {history && <ItemHistory entry={entry} canWrite={!!canWrite} />}

      <p className="small muted">
        Last edited {formatWhen(i.updated_at || entry.revision / 1000)}
        {i.tags.length > 0 && `. Tags: ${i.tags.join(", ")}`}
      </p>

      {sharing && <ShareItemDialog entry={entry} onClose={() => setSharing(false)} />}
      {purging && (
        <ConfirmDialog
          title="Delete this item forever?"
          subtitle={i.name || "Untitled"}
          icon={<SiteIcon host={siteHost(i)} name={i.name} enabled={showIcons} />}
          action="Delete forever"
          busyAction="Deleting…"
          onClose={() => setPurging(null)}
          onConfirm={async () => {
            await purgeItem(purging);
            toast("Item deleted");
            if (mounted.current) onClose();
          }}
        >
          <p className="card-text">It is removed from the trash on every device and can't be restored.</p>
        </ConfirmDialog>
      )}
    </article>
  );
}

/** An item's fields, read-only, with copy and show buttons: the item view, an earlier version of it, and emergency access. */
export function ItemFields({ item: i, afterLogin }: { item: Item; afterLogin?: ReactNode }) {
  const href = (url: string) => safeHref(url);
  return (
    <>
      {i.login && (
        <div className="fields">
          <Row label="Username" value={i.login.username} />
          <Row label="Password" value={i.login.password} secret />
          {i.login.totp && (
            <Row label="Verification code">
              <TotpView secret={i.login.totp} />
            </Row>
          )}
          {i.login.urls
            .filter((u) => u.url)
            .map((u, n) => (
              <Row key={n} label={n === 0 ? "Website" : `Website ${n + 1}`} value={u.url}>
                {href(u.url) && u.match !== "regex" ? (
                  <a href={href(u.url)!} target="_blank" rel="noopener noreferrer">
                    {u.url}
                  </a>
                ) : (
                  u.url
                )}
              </Row>
            ))}
        </div>
      )}
      {afterLogin}

      {i.login && i.login.passkeys.length > 0 && (
        <section className="stack-s">
          <h2 className="section-title">Passkeys</h2>
          <div className="fields">
            {i.login.passkeys.map((p) => (
              <div key={p.credential_id}>
                <span className="tile" aria-hidden="true">
                  <Icon name="key" />
                </span>
                <dl className="grow">
                  <dt>{p.rp_id}</dt>
                  <dd>{p.user_name || p.user_display_name || "This account"}</dd>
                </dl>
                {p.created_at > 0 && <span className="trail">Added {formatDay(p.created_at)}</span>}
              </div>
            ))}
          </div>
        </section>
      )}

      {i.card && (
        <div className="fields">
          <Row label="Cardholder" value={i.card.cardholder_name} />
          <Row label="Card number" value={i.card.number} secret />
          <Row label="Brand" value={i.card.brand} />
          <Row label="Expires" value={i.card.exp_month || i.card.exp_year ? `${i.card.exp_month.padStart(2, "0")}/${i.card.exp_year}` : ""} />
          <Row label="Security code" value={i.card.code} secret />
        </div>
      )}

      {i.identity && (
        <div className="fields">
          <Row label="Name" value={[i.identity.title, i.identity.first_name, i.identity.middle_name, i.identity.last_name].filter(Boolean).join(" ")} />
          <Row label="Email" value={i.identity.email} />
          <Row label="Phone" value={i.identity.phone} />
          <Row label="Company" value={i.identity.company} />
          <Row
            label="Address"
            value={[i.identity.address1, i.identity.address2, i.identity.city, i.identity.state, i.identity.postal_code, i.identity.country].filter(Boolean).join(", ")}
          />
          <Row label="Username" value={i.identity.username} />
          <Row label="National ID" value={i.identity.ssn} secret />
          <Row label="Passport number" value={i.identity.passport_number} secret />
          <Row label="Licence number" value={i.identity.license_number} secret />
        </div>
      )}

      {i.ssh_key && (
        <div className="fields">
          <Row label="Public key" value={i.ssh_key.public_key} mono />
          <Row label="Fingerprint" value={i.ssh_key.fingerprint} mono />
          <Row label="Private key" value={i.ssh_key.private_key} secret />
        </div>
      )}

      {i.fields.length > 0 && (
        <section className="stack-s">
          <h2 className="section-title">Custom fields</h2>
          <div className="fields">
            {i.fields.map((f, n) => (
              <Row key={n} label={f.name || "Field"} value={f.type === "boolean" ? (f.value === "true" ? "Yes" : "No") : f.value} secret={f.type === "hidden"} />
            ))}
          </div>
        </section>
      )}

      {i.notes && (
        <section className="stack-s">
          <h2 className="section-title">Notes</h2>
          <div className="card pre-wrap">{i.notes}</div>
        </section>
      )}

      {i.password_history.length > 0 && (
        <details className="disclosure">
          <summary className="section-title">Password history ({i.password_history.length})</summary>
          <div className="fields">
            {i.password_history.map((h, n) => (
              <Row key={n} label={h.changed_at ? `Changed ${formatWhen(h.changed_at)}` : "Previous password"} value={h.password} secret />
            ))}
          </div>
        </details>
      )}
    </>
  );
}

// ----------------------------------------------------------------- history

/**
 * "Earlier versions (n)" (servers with `item_history`): the item as it was before each edit or move to the trash, kept
 * by the server encrypted. Listed again whenever the item changes, since each change keeps one more.
 */
function ItemHistory({ entry, canWrite }: { entry: VaultEntry; canWrite: boolean }) {
  const { userId } = useVault();
  const [versions, setVersions] = useState<ItemVersion[]>([]);
  const [opened, setOpened] = useState<ItemVersion | null>(null);

  useEffect(() => {
    let live = true;
    listItemVersions(entry.id)
      .then((list) => live && setVersions(list))
      // History is extra: without it (offline, the item gone) the item view simply doesn't offer it.
      .catch(() => live && setVersions([]));
    return () => {
      live = false;
    };
  }, [entry.id, entry.revision]);

  if (versions.length === 0) return null;
  return (
    <>
      <details className="disclosure">
        <summary className="section-title">Earlier versions ({versions.length})</summary>
        <div className="stack-s">
          <div className="choices choices-scroll">
            {versions.map((v) => {
              const by = authorName(v.savedBy, userId);
              return (
                <button key={v.seq} type="button" className="choice" onClick={() => setOpened(v)}>
                  <span className="tile" aria-hidden="true">
                    <Icon name="restore" />
                  </span>
                  <span className="choice-text">
                    <span className="choice-title">{formatWhen(v.savedAt)}</span>
                    {by && <span className="choice-sub">Saved by {by}</span>}
                  </span>
                  <span className="choice-trail" aria-hidden="true">
                    <Icon name="chevron" size={16} />
                  </span>
                </button>
              );
            })}
          </div>
          <p className="small muted">History starts over when the vault's key is replaced or the item moves to another vault.</p>
        </div>
      </details>
      {opened && <VersionSheet entry={entry} version={opened} canWrite={canWrite} onClose={() => setOpened(null)} />}
    </>
  );
}

/** One earlier version, read-only, with "Restore this version" for people who can edit the item. */
function VersionSheet({ entry, version, canWrite, onClose }: { entry: VaultEntry; version: ItemVersion; canWrite: boolean; onClose: () => void }) {
  const { userId } = useVault();
  const [item, setItem] = useState<Item | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    openItemVersion(entry.id, version.seq)
      .then((r) => live && setItem(r.item))
      .catch((e) => live && setError(friendlyError(e)));
    return () => {
      live = false;
    };
  }, [entry.id, version.seq]);

  const restorable = canWrite && !isTrashed(entry);
  const lost = item ? passkeysMissingFrom(item, entry.item) : [];
  const close = () => {
    if (!busy) onClose();
  };

  async function restore() {
    if (!item) return;
    setBusy(true);
    setError(null);
    try {
      // The item as shown now: a sync since the list opened is taken into account by the revision check.
      await restoreItemVersion(entry, item);
      toast("Earlier version restored");
      onClose();
    } catch (e) {
      setError(friendlyError(e));
      setBusy(false);
    }
  }

  return (
    <Modal title={item?.name || entry.item.name || "Untitled"} subtitle={versionLabel(version, userId, formatWhen)} icon="restore" onClose={close}>
      {!item && !error && (
        <p className="muted small" role="status">
          Opening this version…
        </p>
      )}
      {item && <ItemFields item={item} />}
      {item && restorable && (
        <p className="small muted">Restoring saves this content as the item's newest version. What the item holds now is kept in its earlier versions.</p>
      )}
      {item && restorable && lost.length > 0 && (
        <div className="alert alert-warn small" role="note">
          This version doesn't have {lost.length === 1 ? "a passkey" : `${lost.length} passkeys`} that the item has now. Restoring removes{" "}
          {lost.length === 1 ? "it" : "them"} from the item: you may no longer be able to sign in with {lost.length === 1 ? "it" : "them"}.
        </div>
      )}
      {item && canWrite && isTrashed(entry) && <p className="small muted">Restore the item from the trash first to bring back this version.</p>}
      <ErrorText error={error} />
      <SheetActions
        quiet={
          <button type="button" className="btn btn-text" onClick={close} disabled={busy}>
            Close
          </button>
        }
      >
        {item && restorable && (
          <button type="button" className="btn btn-primary btn-block" onClick={restore} disabled={busy}>
            {busy ? "Restoring…" : "Restore this version"}
          </button>
        )}
      </SheetActions>
    </Modal>
  );
}

/**
 * The web vault's notes under website entries (`patternNote`). The web vault keeps no default match of its own (the
 * "Default" option follows each extension's setting), so "default" counts as the core's own default, "domain": only
 * entries set to "Regular expression" are checked here.
 */
const websiteNote = (url: string, match: LoginUrl["match"]) => patternNote(core, url, match, "domain");

/** Under the setup key in the form: the code it makes now, or why it makes none. */
const totpNote = (key: string) => {
  const problem = totpKeyProblem(totpCode, key);
  return problem ? (
    <div className="alert alert-warn small" role="status">
      {problem}
    </div>
  ) : (
    <TotpView secret={key} />
  );
};

/**
 * Quiet notes about a login's password: weak, used by other logins, found in a data breach (only after a breach check
 * in this page session found it). Same rules as Password health.
 */
function PasswordNotes({ entry, onChange }: { entry: VaultEntry; onChange?: () => void }) {
  const { reuseCount } = useHealthReport();
  const { results } = useBreachCheck();
  const password = entry.item.login?.password ?? "";
  if (!password || isTrashed(entry)) return null;
  const weak = isWeak(password, estimateBits);
  const others = reuseCount.get(entry.id) ?? 0;
  const breached = (results?.get(password) ?? 0) > 0;
  if (!weak && !others && !breached) return null;
  return (
    <ul className="health-notes" aria-label="Password health">
      {weak && (
        <li>
          <Icon name="shield" size={14} /> Weak password
        </li>
      )}
      {others > 0 && (
        <li>
          <Icon name="shield" size={14} />
          <Link to="/health">
            Used in {others} other {others === 1 ? "login" : "logins"}
          </Link>
        </li>
      )}
      {breached && (
        <li data-tone="danger">
          <Icon name="shield" size={14} /> Found in a data breach
        </li>
      )}
      {onChange && (
        <li>
          <button type="button" className="link" onClick={onChange}>
            Change password
          </button>
        </li>
      )}
    </ul>
  );
}

// ------------------------------------------------------------------ editor

/** The item isn't what the form started from any more: nothing is saved over it before the user decides. */
const FORM_QUESTION: Record<ChangedHow, string> = {
  changed:
    "This item was changed meanwhile, on another device, by someone you share the vault with, or by another change on this device. If you keep yours, a password it replaces stays in the password history.",
  trashed: "This item was moved to the trash while you edited it. What you typed is still here.",
  deleted: "This item was deleted while you edited it. What you typed is still here.",
};

function Editor({
  entry,
  kind,
  prefill,
  place,
  onDone,
}: {
  entry?: VaultEntry;
  kind: ItemKind;
  prefill?: (item: Item) => Item;
  /** A new item: the view it is added in. */
  place?: NewItemPlace;
  onDone: (id?: string) => void;
}) {
  const writable = writableVaults();
  const { items } = useVault();
  const mounted = useMounted();
  /** Leave the form: nothing in it is unsaved any more. Not when another page is open by now (a slow save). */
  const finish = (id?: string) => {
    if (!mounted.current) return;
    forgetUnsaved();
    onDone(id);
  };
  // The dice waits for the generator's answer: a password, or null when it is closed.
  const [generating, setGenerating] = useState<{ answer: (password: string | null) => void } | null>(null);
  const answer = (password: string | null) => {
    generating?.answer(password);
    setGenerating(null);
  };
  const folders = [...new Set(items.map((e) => e.item.folder).filter(Boolean))] as string[];
  // What it saves and asks: `lib/item-form.ts`.
  const [form, setForm] = useState(() => openForm(entry));
  const [saving, setSaving] = useState(false);
  // Files picked for a new item: uploaded once the item exists on the server.
  const [files, setFiles] = useState<File[]>([]);
  const [initial] = useState(() => {
    const item = entry ? structuredClone(entry.item) : { ...emptyItem(kind), folder: place?.folder ?? null };
    return prefill ? prefill(item) : item;
  });
  const now = items.find((e) => e.id === form.id);
  useEffect(() => {
    if (form.base && now && now !== form.base && !saving && sameAsForm(form, now)) setForm(goOnFrom(form, now));
  }, [form, now, saving]);
  const question = useMemo(() => (saving ? null : formQuestion(form, now)), [form, now, saving]);
  // Save was pressed, but there is something to decide first: the question may be scrolled out of sight.
  const [refused, setRefused] = useState(0);
  const asked = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (refused) asked.current?.scrollIntoView({ block: "center" });
  }, [refused]);
  return (
    <>
      {question && (
        <div className="alert alert-warn small notice" role="alert" ref={asked} data-form-question={question}>
          <div className="grow">
            <span>{FORM_QUESTION[question]}</span>
            <div className="row">
              {question === "changed" ? (
                <button type="button" className="link" onClick={() => setForm(goOnFrom(form, now!))}>
                  Keep my changes (overwrite)
                </button>
              ) : (
                <button type="button" className="link" onClick={() => setForm(asNewItem(form, now))}>
                  Save mine as a new item
                </button>
              )}
              <button type="button" className="link" onClick={() => finish(now?.id)}>
                Discard my changes
              </button>
            </div>
          </div>
        </div>
      )}
      {form.copyOf && !question && (
        <div className="alert alert-info small notice" role="status">
          Save adds your version as a new item.{readAttachments(form.copyOf.item).length > 0 && " It doesn't have the attached files of the original."}
        </div>
      )}
      <ItemEditor
        initial={initial}
        isNew={!entry}
        vaults={writable}
        defaultVault={entry?.vaultId ?? place?.vaultId ?? defaultVaultId()}
        folders={folders}
        generate={() => new Promise((answer) => setGenerating({ answer }))}
        websiteNote={websiteNote}
        totpNote={totpNote}
        totpTools={(set) => <QrFromPicture onKey={set} />}
        vaultNote={(id) => {
          const v = writable.find((x) => x.id === id);
          return v ? vaultNote(v, entry?.vaultId) : null;
        }}
        startsDirty={!!prefill}
        focusName
        onDirtyChange={setEditorDirty}
        onCancel={() => askLeave(() => finish(entry?.id))}
        extra={!entry && <NewItemFiles files={files} onChange={setFiles} />}
        onSave={async (item, vaultId) => {
          setSaving(true);
          try {
            await saveForm(form, item, vaultId);
          } catch (e) {
            setSaving(false);
            if (!(e instanceof ItemChanged)) throw e;
            setRefused((n) => n + 1);
            throw new Error("Your changes aren't saved yet. Choose at the top of the form what to do with them.");
          }
          const { id } = form;
          if (entry && !form.copyOf) toast(savedText(id, "Changes saved"));
          else {
            const saved = `Item saved in ${writable.find((v) => v.id === vaultId)?.name ?? "your vault"}`;
            const waits = savedText(id, "") !== "";
            // The item exists now: its files upload in the background, shown on the item. An item that waits to be sent
            // can't have files yet (they need a connection).
            if (files.length && !waits) attachFiles(id, files);
            toast(waits ? (files.length ? "Saved on this device without its files. Add them again once you're online." : savedText(id, "")) : files.length ? `${saved}. Attaching files…` : saved);
          }
          finish(id);
        }}
      />
      {generating && <GeneratorSheet onUse={answer} onClose={() => answer(null)} />}
    </>
  );
}
