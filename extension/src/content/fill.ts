/**
 * Filling, page side: what the background sends to this one document (shared/protocol.ts `ContentCommandApi`).
 * The background decides with the core's site logic (a login's websites against this document's address, no
 * https → http downgrade, cards only on https pages, cards and identities only on the tab's site) and sends the
 * origin it checked; this document fills only while it still has exactly that origin (origin.ts), so a frame that
 * navigated in between gets nothing. A saved login never goes into a new-password field. Values are set the way
 * typing leaves them (input and change events), and the focus stays in the last field filled.
 */
import { MAX_USERNAME } from "../shared/limits";
import type { CardFillCommand, FillCommand, IdentityFillCommand } from "../shared/protocol";
import { markOwn, watchForm } from "./capture";
import { contextField } from "./context-field";
import { fieldKind, isPasswordField, loginPasswordField, otpBoxes, otpField, passwordRole, Scan, scopeOf, usernameFieldFor } from "./fields";
import { type CardPart, cardValue, type Field, type IdentityPart, identityValue } from "./forms";
import { menuField, suppressInlineMenu, targetField } from "./inline";
import { pageUrl } from "./origin";

/** The browser's own value setter (frameworks that wrap `value` on the element still see the change). */
function nativeSetter(el: Field): (v: string) => void {
  const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const set = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  return (v) => {
    if (set) set.call(el, v);
    else el.value = v;
  };
}

/** Set a field's value the way typing leaves it: focus, the native setter, input and change. The focus stays in it. */
export function setValue(el: Field, value: string) {
  el.focus();
  nativeSetter(el)(value);
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
}

/**
 * Whether this document is still at `origin`, the web origin the background checked before it sent a command (an
 * https one when `https`). No second copy of the site rules: an equality check of the origin this document has.
 */
export function atOrigin(origin: unknown, https = false): boolean {
  const url = pageUrl();
  if (!url || typeof origin !== "string") return false;
  const here = new URL(url).origin;
  return here === origin && (!https || here.startsWith("https:"));
}

/** A one-time code into `el`, or across the single-character boxes it starts. */
function fillCode(el: HTMLInputElement, code: string, scan: Scan): boolean {
  const boxes = otpBoxes(el, scan);
  if (boxes.length === 1) {
    setValue(el, code);
    return true;
  }
  const chars = [...code];
  for (const [i, box] of boxes.slice(0, chars.length).entries()) setValue(box, chars[i]!);
  return true;
}

/** fill: a login into this document. `focused`: at the focused field or the one the inline menu was opened on (and its form). */
export function fillLogin(cmd: FillCommand): boolean {
  if (!atOrigin(cmd.origin)) return false;
  const scan = new Scan();
  const focused = cmd.focused ? targetField() : null;
  suppressInlineMenu();
  // Only a code: the inline menu on a one-time-code field.
  if (!cmd.username && !cmd.password) {
    const target = focused?.isConnected ? focused : otpField(scan);
    return !!cmd.totp && !!target && fillCode(target, cmd.totp, scan);
  }
  let pw: HTMLInputElement | null;
  let user: HTMLInputElement | null;
  if (focused?.isConnected) {
    const scope = scopeOf(focused);
    const kind = fieldKind(focused, scan);
    // A one-time-code field: the code, nothing else.
    if (kind === "otp") return !!cmd.totp && fillCode(focused, cmd.totp, scan);
    if (isPasswordField(focused, scan)) {
      // A new-password field or a masked code: the form's current-password field, if it has one, never that field.
      pw = scan.loginPassword(focused) && passwordRole(focused, scan) === "current" ? focused : loginPasswordField(scan, scope);
      user = usernameFieldFor(pw ?? focused, scan);
    } else {
      pw = loginPasswordField(scan, scope);
      // The user name goes into the focused field only when it is the form's user name field.
      user = kind === "login" ? focused : usernameFieldFor(pw, scan, scope);
    }
  } else {
    pw = loginPasswordField(scan);
    user = usernameFieldFor(pw, scan);
  }
  let filled = false;
  if (user && cmd.username && !isPasswordField(user, scan)) {
    setValue(user, cmd.username);
    filled = true;
  }
  if (pw && cmd.password) {
    setValue(pw, cmd.password);
    filled = true;
  }
  const otp = pw ? null : otpField(scan);
  if (otp && cmd.totp) filled = fillCode(otp, cmd.totp, scan) || filled;
  return filled;
}

/** The form with the most fields `wanted` takes (null: fields outside any form, the document). */
function bestScope(scan: Scan, wanted: (f: Field) => boolean): HTMLFormElement | null {
  const counts = new Map<HTMLFormElement | null, number>();
  for (const f of scan.fields) if (scan.fillable(f) && wanted(f)) counts.set(f.form, (counts.get(f.form) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
}

/** Fill every field of `scope` the user can see that `valueFor` has a value for; true if any was. */
function fillParts(scan: Scan, scope: HTMLFormElement | null, valueFor: (f: Field) => string | null): boolean {
  let filled = false;
  for (const f of scan.in(scope)) {
    if (!scan.fillable(f)) continue;
    const v = valueFor(f);
    if (v === null) continue;
    setValue(f, v);
    filled = true;
  }
  return filled;
}

/** What an inline-menu fill of a card or identity came to after asking (`askFirst`). */
export type AskedFill = { filled: boolean; declined?: boolean; blocked?: boolean };

/**
 * `question` in the browser's own dialog (window.confirm from this isolated world: the page can't cover, hide, read or
 * answer it, and the browser names the site above it). "blocked": the browser didn't show it (a sandboxed frame, or
 * the user turned this page's dialogs off), which answers at once.
 */
export function askFirst(question: string): "yes" | "no" | "blocked" {
  const started = performance.now();
  if (window.confirm(question)) return "yes";
  return performance.now() - started < 40 ? "blocked" : "no";
}

/** What the question calls each part, in the order it lists them. */
const PART_WORDS: [string, readonly (CardPart | IdentityPart)[]][] = [
  ["card number", ["number"]],
  ["expiry date", ["exp", "exp-month", "exp-year"]],
  ["security code", ["csc"]],
  ["card type", ["type"]],
  ["name", ["name", "given", "middle", "family", "title"]],
  ["user name", ["username"]],
  ["company", ["company"]],
  ["email", ["email"]],
  ["phone", ["tel"]],
  ["address", ["street", "address1", "address2", "city", "state", "postal", "country"]],
];

/** What a fill will put into the page, for the question: "Fills: name, email, address." Only this document knows its fields. */
export function fillsText(parts: ReadonlySet<CardPart | IdentityPart>): string {
  const words = PART_WORDS.filter(([, of]) => of.some((p) => parts.has(p))).map(([word]) => word);
  return words.length ? `Fills: ${words.join(", ")}.` : "";
}

/**
 * Fill the fields `partOf` names a part for and `valueFor` has values for, in the scope of the focused field or the
 * best form, and only where the user can see them (`Scan.fillable`); with `ask`, only after the dialog said yes. The
 * question lists what will be filled, so a page asking for more than it seems to is noticed.
 */
function fillAsked<P extends CardPart | IdentityPart>(
  cmd: { focused: boolean; ask?: string },
  partOf: (scan: Scan, f: Field) => P | null,
  valueIn: (scan: Scan, f: Field, part: P) => string | null,
): AskedFill {
  const scan = new Scan();
  const focused = cmd.focused ? targetField() : null;
  const scope = focused?.isConnected ? scopeOf(focused) : bestScope(scan, (f) => partOf(scan, f) !== null);
  const valueFor = (f: Field) => {
    const part = partOf(scan, f);
    return part && valueIn(scan, f, part);
  };
  const fields = scan.in(scope).filter((f) => scan.fillable(f) && partOf(scan, f) !== null);
  const fits = fields.filter((f) => valueFor(f) !== null);
  // Nothing to fill here: no question either.
  if (!fits.length) return { filled: false };
  if (cmd.ask) {
    // A select may get its options only once another field is filled (the states of a country): named as well.
    const parts = new Set(fields.filter((f) => f instanceof HTMLSelectElement || fits.includes(f)).map((f) => partOf(scan, f)!));
    const answer = askFirst(`${cmd.ask}\n\n${fillsText(parts)}`);
    if (answer === "no") return { filled: false, declined: true };
    if (answer === "blocked") return { filled: false, blocked: true };
  }
  suppressInlineMenu();
  return { filled: fillParts(scan, scope, valueFor) };
}

/** fill:card: only on https pages, only into fields that ask for a card part (the security code only into a security-code field). */
export function fillCard(cmd: CardFillCommand): AskedFill {
  if (!atOrigin(cmd.origin, true)) return { filled: false };
  return fillAsked(
    cmd,
    (scan, f) => scan.cardPart(f),
    (scan, f, part) => cardValue(part, cmd.card, f, scan.hint(f)),
  );
}

/** fill:identity: name, contact and address fields. */
export function fillIdentity(cmd: IdentityFillCommand): AskedFill {
  if (!atOrigin(cmd.origin)) return { filled: false };
  return fillAsked(
    cmd,
    (scan, f) => scan.identityPart(f),
    (_scan, f, part) => identityValue(part, cmd.identity, f),
  );
}

/**
 * fill:generated: a generated password into the new-password field the inline menu was opened on (`field` "menu"),
 * or into the password field the right-click menu was opened on (`field` "context": any password field, the user
 * asked for it there), and the field's confirmation: when the field is a new password, the form's other
 * new-password fields (never its current password). The form is then watched for minutes, so the save prompt follows
 * the sign-up even when the submit wasn't seen.
 */
export function fillGenerated(password: string, origin: string, field: "menu" | "context" = "menu"): { filled: boolean; username: string } {
  const none = { filled: false, username: "" };
  if (!atOrigin(origin) || !password) return none;
  const scan = new Scan();
  const target = field === "context" ? contextField() : menuField();
  if (!target?.isConnected || !isPasswordField(target, scan)) return none;
  const role = passwordRole(target, scan);
  if (field === "menu" && role !== "new") return none;
  suppressInlineMenu();
  const targets = role === "new" && scan.loginPassword(target) ? scan.loginPasswords(scopeOf(target)).filter((p) => p === target || passwordRole(p, scan) === "new") : [target];
  for (const p of targets) {
    setValue(p, password);
    // PassAuth put it there for the user: the submit then counts like a typed one and brings the final user name.
    markOwn(p, password);
  }
  watchForm(target, 10 * 60_000);
  const username = usernameFieldFor(target, scan)?.value ?? "";
  return { filled: true, username: username.length <= MAX_USERNAME ? username : "" };
}
