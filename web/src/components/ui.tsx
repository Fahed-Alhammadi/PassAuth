import { isValidElement, useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { friendlyError } from "../lib/api";
import { initialsOf, useAvatarUrl } from "../lib/avatar";
import { WEAK_BITS } from "../lib/health";
import { getDesktop } from "../lib/platform";
import { server as serverConfig } from "../lib/server";
import { estimateBits, generatePassword, totpCode } from "../lib/vault";
import { Icon, type IconName } from "./Icon";
import { LogoMark } from "./Logo";

export { Icon, type IconName } from "./Icon";

// ------------------------------------------------------------------ toast

/** An optional button in a toast (e.g. "Open combined login"); the toast then stays a little longer. */
export interface ToastAction {
  label: string;
  run: () => void;
}

let showToast: (msg: string, action?: ToastAction) => void = () => {};
export function toast(msg: string, action?: ToastAction) {
  showToast(msg, action);
}

/** The live region stays mounted so screen readers announce each message; only its text changes. */
export function ToastHost() {
  const [shown, setShown] = useState<{ msg: string; action?: ToastAction } | null>(null);
  useEffect(() => {
    let t: number | undefined;
    showToast = (msg, action) => {
      setShown({ msg, action });
      clearTimeout(t);
      t = window.setTimeout(() => setShown(null), Math.max(action ? 8000 : 4000, msg.length * 60));
    };
    return () => clearTimeout(t);
  }, []);
  return (
    <div className="toast-region" role="status" aria-live="polite">
      {shown && (
        <div className={shown.action ? "toast toast-with-action" : "toast"}>
          {shown.msg}
          {shown.action && (
            <button
              type="button"
              className="toast-action"
              onClick={() => {
                shown.action?.run();
                setShown(null);
              }}
            >
              {shown.action.label}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/** Copy without the async Clipboard API (missing on plain-http servers). */
function legacyCopy(value: string): boolean {
  const ta = document.createElement("textarea");
  ta.value = value;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;top:0;left:0;opacity:0;pointer-events:none";
  const active = document.activeElement as HTMLElement | null;
  document.body.append(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  ta.remove();
  active?.focus?.();
  return ok;
}

/**
 * Copy for someone who isn't signed in (the public Send page): no clipboard clearing, which would ask a visitor for
 * permission to read their clipboard. Never throws.
 */
export async function copyText(value: string, label = "Copied"): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      toast(label);
      return true;
    } catch {
      /* fall back below */
    }
  }
  if (legacyCopy(value)) {
    toast(label);
    return true;
  }
  toast("Copying isn't available here. Select the text and copy it yourself.");
  return false;
}

const digest = async (text: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))).join();

/** The last copy, if it couldn't be cleared yet: only its hash waits for the window's focus, never the secret. */
let uncleared: string | null = null;
/** Counts the copies: only the newest one's 30 seconds clear the clipboard (the same secret may be copied again). */
let copies = 0;

/** Empty the clipboard if it still holds the text with this hash. False: this page may not read it now. */
async function clearIfStill(hash: string): Promise<boolean> {
  try {
    if ((await digest(await navigator.clipboard.readText())) === hash) await navigator.clipboard.writeText("");
    return true;
  } catch {
    return false;
  }
}

if (typeof window !== "undefined" && typeof window.addEventListener === "function")
  window.addEventListener("focus", async () => {
    const hash = uncleared;
    if (!hash) return;
    // Only where reading is already allowed: anywhere else the browser would ask, or show a Paste button.
    const allowed = await navigator.permissions?.query({ name: "clipboard-read" as PermissionName }).then(
      (p) => p.state === "granted",
      () => false,
    );
    if (allowed && uncleared === hash && (await clearIfStill(hash)) && uncleared === hash) uncleared = null;
  });

/**
 * Copy a secret. The desktop app clears the clipboard after 30 s if it still holds it. A browser page often may not
 * read the clipboard (never while another window has the focus), and it must not overwrite what it can't read, so
 * there it is only tried: after 30 s, then when the window gets the focus back. The text promises nothing. Never throws.
 */
export async function copySecret(value: string, label = "Copied"): Promise<boolean> {
  label = label[0].toUpperCase() + label.slice(1);
  const desktop = getDesktop();
  if (desktop) {
    try {
      await desktop.copySecret(value);
      toast(`${label}. Clipboard clears in 30 seconds.`);
      return true;
    } catch {
      toast("Copying failed. Select the text and copy it yourself.");
      return false;
    }
  }
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      toast(`${label}. Clear your clipboard when you're done.`);
      uncleared = null;
      const copy = ++copies;
      void digest(value).then((hash) => {
        setTimeout(async () => {
          if (copy !== copies) return;
          uncleared = (await clearIfStill(hash)) ? null : hash;
        }, 30_000);
      });
      return true;
    } catch {
      /* fall back below */
    }
  }
  if (legacyCopy(value)) {
    toast(`${label}. Clear your clipboard when you're done: this connection doesn't allow PassAuth to do it.`);
    return true;
  }
  toast("Copying isn't available on this connection. Select the text and copy it yourself.");
  return false;
}

/** The account's picture in a circle (aspect-fill), or its initials when there is none. Decorative: the name is the label. */
export function AccountPicture({ name, email, size = "m" }: { name: string; email: string; size?: "s" | "m" }) {
  const url = useAvatarUrl();
  return (
    <span className={`account-pic account-pic-${size}${url ? " has-photo" : ""}`} aria-hidden="true">
      {url ? <img src={url} alt="" /> : initialsOf(name, email)}
    </span>
  );
}

/**
 * Website icon from the server's icon service, falling back to the item's initial when the icon can't be had. With
 * website icons turned off every login shows the same globe glyph instead (no letter, no request).
 */
export function SiteIcon({ host, name, server = serverConfig.base, enabled = true }: { host: string; name: string; server?: string; enabled?: boolean }) {
  const [loaded, setLoaded] = useState(false);
  useEffect(() => setLoaded(false), [host]);
  if (!enabled)
    return (
      <span className="avatar glyph" aria-hidden="true">
        <Icon name="globe" />
      </span>
    );
  return (
    <span className={loaded ? "avatar has-img" : "avatar"} aria-hidden="true">
      {host ? (
        <img
          src={`${server}/api/icons/${encodeURIComponent(host)}`}
          alt=""
          referrerPolicy="no-referrer"
          loading="lazy"
          className={loaded ? undefined : "pending"}
          onLoad={() => setLoaded(true)}
          onError={() => setLoaded(false)}
        />
      ) : null}
      {loaded ? null : (name.trim()[0] ?? "?").toUpperCase()}
    </span>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  return (
    <button type="button" className="btn-icon btn" title={label} aria-label={label} onClick={() => copySecret(value, `${label.replace(/^Copy /, "")} copied`)}>
      <Icon name="copy" />
    </button>
  );
}

// ------------------------------------------------------------- password

export function PasswordInput({
  value,
  onChange,
  generate,
  autoComplete = "current-password",
  autoFocus,
  id,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  /** true = the web vault's generator; a function supplies another (e.g. the extension's). Null keeps the value. */
  generate?: boolean | (() => Promise<string | null>);
  autoComplete?: string;
  autoFocus?: boolean;
  id?: string;
  placeholder?: string;
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="input-group">
      <input
        id={id}
        className="input mono"
        type={show ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        autoFocus={autoFocus}
        data-autofocus={autoFocus ? "" : undefined}
        spellCheck={false}
        placeholder={placeholder}
      />
      {generate && (
        <button
          type="button"
          className="btn btn-icon"
          title="Generate password"
          aria-label="Generate password"
          onClick={async () => {
            const made = typeof generate === "function" ? await generate() : generatePassword(undefined);
            if (made !== null) onChange(made);
          }}
        >
          <Icon name="dice" />
        </button>
      )}
      <button type="button" className="btn btn-icon" aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow(!show)}>
        <Icon name={show ? "eyeOff" : "eye"} />
      </button>
    </div>
  );
}

/**
 * Bits below which sign-up and password changes warn that a master password is easy to guess and the meter says
 * "Weak". The one threshold, defined in `lib/health.ts` (also used by the generator and password health).
 */
export { WEAK_BITS };

/** Strength label shared by the meter and the sign-up check, so they never disagree. */
export function strength(bits: number): { label: string; color: string; pct: number } {
  if (bits < WEAK_BITS) return { label: "Weak", color: "var(--danger)", pct: 25 };
  if (bits < 65) return { label: "Fair", color: "var(--warn)", pct: 50 };
  if (bits < 80) return { label: "Good", color: "var(--ok)", pct: 75 };
  return { label: "Strong", color: "var(--ok)", pct: 100 };
}

export function StrengthMeter({ password }: { password: string }) {
  if (!password) return null;
  const { label, color, pct } = strength(estimateBits(password));
  return (
    <div className="stack-s">
      <div className="meter" aria-hidden="true">
        <i style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="small muted" role="status">
        Strength: {label}
      </span>
    </div>
  );
}

/** A labelled password input (label outside the input group, so the buttons don't become part of its name). */
export function PasswordField({ label, hint, ...props }: { label: string; hint?: ReactNode } & Parameters<typeof PasswordInput>[0]) {
  const auto = useId();
  const id = props.id ?? `pw-${auto}`;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <PasswordInput {...props} id={id} />
      {hint}
    </div>
  );
}

// ------------------------------------------------------------------- TOTP

export function TotpView({ secret }: { secret: string }) {
  const gradient = `pa-ring-${useId().replace(/:/g, "")}`;
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, []);
  let code: { code: string; remaining: number; period: number };
  try {
    code = totpCode(secret, now);
  } catch {
    return <span className="small muted">Invalid setup key</span>;
  }
  const r = 16;
  const c = 2 * Math.PI * r;
  const pretty = code.code.length === 6 ? `${code.code.slice(0, 3)} ${code.code.slice(3)}` : code.code;
  const low = code.remaining <= 5;
  return (
    <div className="totp">
      <svg className={`totp-ring${low ? " low" : ""}`} width="40" height="40" viewBox="0 0 40 40" aria-hidden="true">
        <defs>
          {/* The shield gradient; userSpaceOnUse keeps it fixed while the arc shortens. */}
          <linearGradient id={gradient} gradientUnits="userSpaceOnUse" x1="0" y1="40" x2="40" y2="0">
            <stop offset="0" style={{ stopColor: "var(--ring-1)" }} />
            <stop offset="0.52" style={{ stopColor: "var(--ring-2)" }} />
            <stop offset="1" style={{ stopColor: "var(--ring-3)" }} />
          </linearGradient>
        </defs>
        <circle className="track" cx="20" cy="20" r={r} />
        <circle
          className="arc"
          cx="20"
          cy="20"
          r={r}
          strokeDasharray={c}
          strokeDashoffset={c * (1 - code.remaining / code.period)}
          style={low ? undefined : { stroke: `url(#${gradient})` }}
        />
      </svg>
      <span className="totp-code">{pretty}</span>
      <span className="totp-left">{code.remaining}s</span>
      <CopyButton value={code.code} label="Copy code" />
    </div>
  );
}

// ----------------------------------------------------------------- modal

/**
 * Dialog on the native <dialog>, laid out as a decision sheet: a brand bar with Close, a context row
 * (icon, title, what it is about), the content, then the actions (see SheetActions).
 * Focus is trapped inside, the page behind is inert, and focus returns to the opener on close. Mark the
 * control to focus first with `data-autofocus` (or autoFocus on PasswordInput); otherwise the first field
 * gets focus, then the first control of the content.
 */
export function Modal({
  title,
  subtitle,
  icon,
  tone,
  closable = true,
  onClose,
  children,
}: {
  title: string;
  /** What the decision is about: a site, an account, a vault. */
  subtitle?: ReactNode;
  /** Icon name for the tile beside the title, or an element (e.g. a site icon). */
  icon?: IconName | ReactNode;
  tone?: "danger";
  /** false hides Close for content that must be acknowledged (shown-once secrets). */
  closable?: boolean;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const opener = document.activeElement as HTMLElement | null;
    let mounted = true;
    if (!el.open) el.showModal();
    const first =
      el.querySelector<HTMLElement>("[data-autofocus]") ??
      el.querySelector<HTMLElement>("input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])") ??
      el.querySelector<HTMLElement>(".modal-body button:not([disabled]), .modal-body a[href]");
    first?.focus();
    // The browser can close a dialog on its own (e.g. repeated Escape): keep it open while it's rendered.
    const reopen = () => mounted && !el.open && el.isConnected && el.showModal();
    el.addEventListener("close", reopen);
    return () => {
      mounted = false;
      el.removeEventListener("close", reopen);
      if (el.open) el.close();
      if (opener?.isConnected) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className="modal"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        closeRef.current();
      }}
      onMouseDown={(e) => {
        // A press on the backdrop lands on the <dialog> itself, outside its box.
        if (e.target !== e.currentTarget) return;
        const r = e.currentTarget.getBoundingClientRect();
        if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) closeRef.current();
      }}
    >
      <div className="sheet-bar">
        <span className="sheet-brand">
          <span aria-hidden="true" className="row">
            <LogoMark size={18} />
          </span>
          PassAuth
        </span>
        {closable && (
          <button type="button" className="btn btn-icon" aria-label="Close" onClick={() => closeRef.current()}>
            <Icon name="close" />
          </button>
        )}
      </div>
      <div className="modal-body">
        <div className="sheet-context">
          {isValidElement(icon) ? (
            icon
          ) : typeof icon === "string" ? (
            <span className={tone === "danger" ? "tile tile-danger" : "tile"} aria-hidden="true">
              <Icon name={icon as IconName} size={20} />
            </span>
          ) : null}
          <div className="grow">
            <h2 id={titleId} className="sheet-title">
              {title}
            </h2>
            {subtitle && <p className="sheet-sub">{subtitle}</p>}
          </div>
        </div>
        {children}
      </div>
    </dialog>
  );
}

/** A sheet's actions: the one filled primary button (children), with the quiet text buttons on a row beneath. */
export function SheetActions({ children, quiet }: { children?: ReactNode; quiet?: ReactNode }) {
  return (
    <div className="sheet-actions">
      {children}
      {quiet && <div className="sheet-quiet">{quiet}</div>}
    </div>
  );
}

/** One row of a grouped `.choices` card that does something when pressed (download, print, open…). */
export function ActionRow({
  icon,
  title,
  sub,
  done,
  disabled,
  onClick,
}: {
  icon: IconName;
  title: string;
  sub?: ReactNode;
  /** Set once it has been done, e.g. "Downloaded"; replaces `sub`. */
  done?: string;
  /** Can't be used here: `sub` says why. */
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className="choice" onClick={onClick} disabled={disabled}>
      <span className="tile" aria-hidden="true">
        <Icon name={icon} />
      </span>
      <span className="choice-text">
        <span className="choice-title">{title}</span>
        {done ? <span className="choice-sub done">{done}</span> : sub && <span className="choice-sub">{sub}</span>}
      </span>
      <span className={done ? "choice-trail done" : "choice-trail"} aria-hidden="true">
        <Icon name={done ? "check" : "chevron"} size={done ? 18 : 16} />
      </span>
    </button>
  );
}

/** Ask for the master password before a sensitive action (the action gets it, for a reauth token). */
export function ConfirmPassword({
  title,
  subtitle,
  icon = "lock",
  children,
  action,
  busyAction = "Working…",
  danger,
  onConfirm,
  onClose,
}: {
  title: string;
  subtitle?: ReactNode;
  icon?: IconName;
  children?: ReactNode;
  action: string;
  busyAction?: string;
  danger?: boolean;
  onConfirm: (password: string) => Promise<void>;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = useCallback(() => {
    if (!busy) onClose();
  }, [busy, onClose]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!password) return setError("Enter your master password to continue.");
    setBusy(true);
    setError(null);
    try {
      await onConfirm(password);
    } catch (err) {
      setError(friendlyError(err));
      setBusy(false);
    }
  }

  return (
    <Modal title={title} subtitle={subtitle} icon={icon} tone={danger ? "danger" : undefined} onClose={close}>
      <form onSubmit={submit}>
        {children}
        <div className="field" data-passauth-no-save>
          <label htmlFor="confirm-password">Master password</label>
          <PasswordInput id="confirm-password" value={password} onChange={setPassword} autoFocus />
          <span className="field-hint">Confirms that it's you making this change.</span>
        </div>
        <ErrorText error={error} />
        <SheetActions
          quiet={
            <button type="button" className="btn btn-text" onClick={close} disabled={busy}>
              Cancel
            </button>
          }
        >
          <button type="submit" className={`btn btn-block ${danger ? "btn-danger-solid" : "btn-primary"}`} disabled={busy}>
            {busy ? busyAction : action}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}

/** Yes/no confirmation for an action that can't be undone or needs a second look. */
export function ConfirmDialog({
  title,
  subtitle,
  icon = "info",
  children,
  action,
  busyAction = "Working…",
  cancel = "Cancel",
  danger = true,
  confirmText,
  matchCase = true,
  disabled = false,
  onConfirm,
  onClose,
}: {
  title: string;
  subtitle?: ReactNode;
  icon?: IconName | ReactNode;
  children?: ReactNode;
  /** The primary button: a verb that says what happens. */
  action: string;
  busyAction?: string;
  cancel?: string;
  /** Destructive (the default): red primary, and Cancel gets the initial focus. */
  danger?: boolean;
  /** When set, the user must type this (e.g. the vault name) before the action is enabled. */
  confirmText?: string;
  /** false accepts any letter case for `confirmText` (email addresses). */
  matchCase?: boolean;
  /** true: the action can't be taken (the dialog says why); only Cancel works. */
  disabled?: boolean;
  onConfirm: () => void | Promise<void>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [typed, setTyped] = useState("");
  const typedId = useId();
  const fold = (v: string) => (matchCase ? v.trim() : v.trim().toLowerCase());
  const ready = !disabled && (!confirmText || fold(typed) === fold(confirmText));
  const close = useCallback(() => {
    if (!busy) onClose();
  }, [busy, onClose]);

  async function confirm() {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      // Usually closed by now; one that stays up can be used (and closed) again.
      setBusy(false);
    } catch (e) {
      setError(friendlyError(e));
      setBusy(false);
    }
  }

  return (
    <Modal title={title} subtitle={subtitle} icon={icon} tone={danger ? "danger" : undefined} onClose={close}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void confirm();
        }}
      >
        {children}
        {confirmText && (
          <div className="field">
            <label htmlFor={typedId}>Type {confirmText} to confirm</label>
            <input id={typedId} className="input" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
          </div>
        )}
        <ErrorText error={error} />
        <SheetActions
          quiet={
            // Cancel gets the initial focus: a stray Enter must never confirm a destructive action.
            <button type="button" className="btn btn-text" onClick={close} disabled={busy} data-autofocus={(danger || disabled) && !confirmText ? "" : undefined}>
              {cancel}
            </button>
          }
        >
          <button type="submit" className={`btn btn-block ${danger ? "btn-danger-solid" : "btn-primary"}`} disabled={busy || !ready} data-autofocus={danger || disabled ? undefined : ""}>
            {busy ? busyAction : action}
          </button>
        </SheetActions>
      </form>
    </Modal>
  );
}

export function ErrorText({ error }: { error: string | null }) {
  return error ? (
    <div className="alert alert-error" role="alert">
      {error}
    </div>
  ) : null;
}
