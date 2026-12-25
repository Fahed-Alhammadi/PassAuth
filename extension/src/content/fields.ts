/**
 * Field detection shared by filling, save prompts and the inline menu: login fields (user name, current
 * password), new-password, one-time-code, card and identity fields. Each event handler takes one `Scan` of the
 * page: the fields are walked once (open shadow roots, and the closed ones of custom elements through
 * chrome.dom.openOrClosedShadowRoot), and each field's visibility and hint text (name, id, placeholder,
 * aria-label, aria-labelledby, <label>s, title) are worked out at most once. Unit-tested in test/fields.test.ts.
 */
import { outOfSight } from "./clipped";
import { autofillToken, type CardPart, cardPart, type Field, hasCardNumber, type IdentityPart, identityPart, identityPartCount } from "./forms";

export type { Field };

/** What a field is for: what the inline menu lists there and what a fill puts in. */
export type FieldKind = "login" | "new-password" | "otp" | "card" | "identity";

/**
 * Fields PassAuth leaves alone: no fill icon, no fill, no save offer. PassAuth's own pages put it on forms that edit
 * saved data (the web vault's item editor, Send, account security), so typing there isn't taken for a sign-in. A page
 * can only use it to turn PassAuth off for its own fields.
 */
export const IGNORE = "[data-passauth-ignore]";

/**
 * Forms whose password PassAuth never offers to save, and never makes up: PassAuth's own sign-in, sign-up and unlock
 * pages ask for the master password, which must not end up inside the vault it opens. Filling works there as anywhere.
 * A page can only use it to turn the question off for its own fields.
 */
export const NO_SAVE = "[data-passauth-no-save]";
/** The same pages of a server from before that mark: a PassAuth page (its logo) around a field named "Master password". */
const OWN_PAGE = "main.auth, [data-shell], dialog.modal";
const OWN_LOGO = 'svg[role="img"][aria-label="PassAuth"]';

/** Whether the password field `el` takes a PassAuth master password (`NO_SAVE`, or an older server's page). */
export function masterPasswordField(el: HTMLInputElement, scan: Scan): boolean {
  if (el.closest(NO_SAVE)) return true;
  return /master password/i.test(scan.hint(el)) && !!el.closest(OWN_PAGE)?.querySelector(OWN_LOGO);
}

/**
 * Whether the user can actually see the field. Fields that are tiny, placed off the page, transparent or hidden
 * by an ancestor are never filled or offered (a page could otherwise collect filled credentials from invisible
 * fields).
 */
export function visible(el: HTMLElement): boolean {
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0) return false;
  const s = getComputedStyle(el);
  if (s.visibility === "hidden" || s.visibility === "collapse" || s.display === "none" || parseFloat(s.opacity) < 0.1) return false;
  // Transparent or hidden ancestors (checkVisibility covers the whole flat tree).
  return el.checkVisibility?.({ opacityProperty: true, visibilityProperty: true, checkOpacity: true, checkVisibilityCSS: true } as CheckVisibilityOptions) ?? true;
}

const USER_HINT = /user|e-?mail|login|account|identifier|username|mail/;
const OTP_HINT = /otp|totp|2fa|mfa|one.?time|verification|auth.?code|security.?code|passcode|sms.?code/;
const SEARCH_HINT = /search|query/;
const PASSWORD_HINT = /pass|pwd|kennwort|contrase|mot.?de.?passe|senha/;
/** A password field that asks for a card's security code: these words name nothing else. */
const CARD_CODE_HINT = /(^|[^a-z])(cvc|cvv|cvn|csc|cid)\d?([^a-z]|$)|card.?(cvc|cvv|cvn|csc|code|verification)|pr[uü]fnummer|cryptogram/;
/** The same or a one-time code — or, on some sites, the real password: the form decides (`Scan.loginPassword`). */
const CODE_HINT = /security.?code|sicherheitscode|verification.?(code|number|value)/;
/** A masked one-time code or PIN: not the password while the form has another password field. */
const SECOND_CODE_HINT = /otp|2fa|mfa|one.?time|auth.?code|sms.?code|(^|[^a-z])pin([^a-z]|$)/;
const NEW_PASSWORD_HINT = /\bnew|confirm|repeat|retype|re-?enter|again|create|choose/;
const CURRENT_PASSWORD_HINT = /current|\bold|existing/;
const TEXT_TYPES = new Set(["text", "email", "tel", ""]);
const OTP_TYPES = new Set(["text", "tel", "number", ""]);

/**
 * The shadow root of `el`, open or closed. Closed ones are looked up (chrome.dom) only on custom elements: web
 * components are where closed roots with form fields live, and the lookup on every element of a page would cost.
 */
export function shadowOf(el: Element): ShadowRoot | null {
  if (el.shadowRoot) return el.shadowRoot;
  if (!el.localName.includes("-")) return null;
  try {
    // Chrome: chrome.dom; Firefox: the content script's view of the element has openOrClosedShadowRoot.
    return chrome.dom?.openOrClosedShadowRoot?.(el as HTMLElement) ?? (el as { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot ?? null;
  } catch {
    return null;
  }
}

/** The parent in the flat tree: the parent node, or a shadow root's host. */
export const composedParent = (n: Node): Node | null => n.parentNode ?? (n as Partial<ShadowRoot>).host ?? null;

/** Whether `node` is `container` or inside it, across shadow roots. */
export function composedContains(container: Node, node: Node): boolean {
  for (let n: Node | null = node; n; n = composedParent(n)) if (n === container) return true;
  return false;
}

/** The focused element, looking inside open shadow roots and the closed ones of custom elements. */
export function deepActiveElement(): Element | null {
  let a = document.activeElement;
  for (let s = a ? shadowOf(a) : null; a && s?.activeElement; s = shadowOf(a)) a = s.activeElement;
  return a;
}

/** The element an event really happened on: inside a closed shadow root the event's path stops at the host. */
export function eventTarget(e: Event): Element | null {
  const t = e.composedPath()[0];
  if (!(t instanceof Element)) return null;
  let a: Element = t;
  for (let s = shadowOf(a); s?.activeElement; s = shadowOf(a)) a = s.activeElement;
  return a;
}

/**
 * `fn` runs after a click, tap or Tab has moved the focus. A focus event between two elements of one shadow tree
 * stops at its shadow root, so the window hears nothing when a login form made as a web component goes from the user
 * name to the password. The right button is left out (it opens a menu; what it was pressed on counts there).
 */
export function onFocusMayHaveMoved(fn: () => void) {
  // The focus has settled once the event's own handling is over (a click on a label moves it last).
  const later = () => setTimeout(fn, 0);
  for (const type of ["pointerup", "click"] as const) {
    window.addEventListener(
      type,
      (e) => {
        if (e.isTrusted && e.button === 0 && !e.ctrlKey) later();
      },
      true,
    );
  }
  window.addEventListener(
    "keyup",
    (e) => {
      if (e.isTrusted && e.key === "Tab") later();
    },
    true,
  );
}

const isField = (el: Element): el is Field => el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement;

/** Every form field under `root` in document order, shadow roots included. */
function allFields(root: Node): Field[] {
  const out: Field[] = [];
  const visit = (node: Node) => {
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_ELEMENT);
    for (let el = walker.nextNode() as Element | null; el; el = walker.nextNode() as Element | null) {
      if (isField(el)) out.push(el);
      const shadow = shadowOf(el);
      if (shadow) visit(shadow);
    }
  };
  visit(root);
  return out;
}

/** A label's own words, without the options or values of fields inside it. */
function labelText(label: Element): string {
  let out = "";
  const walker = document.createTreeWalker(label, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n && out.length < 120; n = walker.nextNode()) {
    if (n.parentElement?.closest("select, textarea, option, button")) continue;
    out += ` ${n.nodeValue ?? ""}`;
  }
  return out;
}

/** Name, id, placeholder, aria-label, aria-labelledby, <label>s and title, in lower case. */
function hintText(el: Field): string {
  const parts = [el.name, el.id, el.getAttribute("placeholder"), el.getAttribute("aria-label"), el.getAttribute("title")];
  const ids = el.getAttribute("aria-labelledby");
  if (ids) {
    const root = el.getRootNode() as Document | ShadowRoot;
    for (const id of ids.split(/\s+/).slice(0, 4)) {
      const label = id ? root.getElementById?.(id) : null;
      if (label) parts.push(labelText(label));
    }
  }
  for (const label of Array.from(el.labels ?? []).slice(0, 3)) parts.push(labelText(label));
  return parts
    .map((p) => (p ?? "").replace(/\s+/g, " ").trim().slice(0, 120))
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
}

/** The form of `el` (null: the whole document is its scope). */
export const scopeOf = (el: Field): HTMLFormElement | null => el.form;

/** A password field: type "password", or one shown as text (a "show password" button) that still says so. */
export function isPasswordField(el: Element, scan?: Scan): boolean {
  if (!(el instanceof HTMLInputElement)) return false;
  if (el.type === "password") return true;
  if (el.type !== "text" || !/^(current|new)-password$/.test(autofillToken(el))) return false;
  return PASSWORD_HINT.test(scan ? scan.hint(el) : hintText(el));
}

/** One look at the page's fields for one event (see the file comment). Cheap to make: nothing is read before it is asked for. */
export class Scan {
  #fields: Field[] | null = null;
  readonly #usable = new Map<Field, boolean>();
  readonly #hints = new Map<Field, string>();
  readonly #scopes = new Map<Element | null, Field[]>();
  readonly #cardForms = new Map<Element | null, boolean>();
  readonly #identityForms = new Map<Element | null, boolean>();
  readonly #loginPasswords = new Map<HTMLInputElement, boolean>();
  readonly #reachable = new Map<Field, boolean>();

  /** Every form field of the document (and its shadow roots), in document order. */
  get fields(): readonly Field[] {
    this.#fields ??= allFields(document);
    return this.#fields;
  }

  /** The fields inside `scope` (a form or another element; null: all of them), in document order. */
  in(scope: Element | null): Field[] {
    let list = this.#scopes.get(scope);
    if (!list) {
      list = scope ? this.fields.filter((f) => (scope instanceof HTMLFormElement && f.form === scope) || composedContains(scope, f)) : [...this.fields];
      this.#scopes.set(scope, list);
    }
    return list;
  }

  inputs(scope: Element | null = null): HTMLInputElement[] {
    return this.in(scope).filter((f): f is HTMLInputElement => f instanceof HTMLInputElement);
  }

  /** Visible, enabled and editable, and not inside a form marked `data-passauth-ignore`. */
  usable(el: Field): boolean {
    let ok = this.#usable.get(el);
    if (ok === undefined) {
      ok = !el.disabled && !(el instanceof HTMLSelectElement ? false : el.readOnly) && !el.closest(IGNORE) && visible(el);
      this.#usable.set(el, ok);
    }
    return ok;
  }

  /** Usable, and not pushed out of sight by the page (content/clipped.ts): what a card or identity fill may write into. */
  fillable(el: Field): boolean {
    let ok = this.#reachable.get(el);
    if (ok === undefined) {
      ok = this.usable(el) && !outOfSight(el);
      this.#reachable.set(el, ok);
    }
    return ok;
  }

  hint(el: Field): string {
    let h = this.#hints.get(el);
    if (h === undefined) {
      h = hintText(el);
      this.#hints.set(el, h);
    }
    return h;
  }

  /** Usable password fields inside `scope` (null: the whole document), masked codes included (see `loginPasswords`). */
  passwords(scope: Element | null = null): HTMLInputElement[] {
    return this.inputs(scope).filter((i) => isPasswordField(i, this) && this.usable(i));
  }

  /** The password fields inside `scope` that take a login's password: never a card's security code, a one-time code or a PIN beside the password. */
  loginPasswords(scope: Element | null = null): HTMLInputElement[] {
    return this.passwords(scope).filter((p) => this.loginPassword(p));
  }

  /** Whether the password field `el` takes a login's password, and not a masked code (a card's security code, a one-time code, a PIN). */
  loginPassword(el: HTMLInputElement): boolean {
    let yes = this.#loginPasswords.get(el);
    if (yes === undefined) {
      yes = this.#isLoginPassword(el);
      this.#loginPasswords.set(el, yes);
    }
    return yes;
  }

  #isLoginPassword(el: HTMLInputElement): boolean {
    const token = autofillToken(el);
    if (token === "one-time-code" || this.cardPart(el)) return false;
    const hint = this.hint(el);
    const saysPassword = PASSWORD_HINT.test(hint);
    // The code of a card saved with the shop: no card number field beside it, so `cardPart` can't tell.
    if (!saysPassword && CARD_CODE_HINT.test(hint)) return false;
    if (/^(current|new)-password$/.test(token)) return true;
    const code = !saysPassword && CODE_HINT.test(hint);
    if (!code && !SECOND_CODE_HINT.test(hint)) return true;
    const scope = scopeOf(el);
    // Beside another password field it is the code; when every one is worded like this (changing a PIN), they are the passwords.
    if (this.passwords(scope).some((p) => p !== el && !codeWorded(this.hint(p)))) return false;
    // Alone: a "Security code" with a user name field is how some sites name the password; without one it is a code.
    return !code || !!usernameFieldFor(null, this, scope);
  }

  /** The card part `el` asks for (hint-text matches count only in a form with a card number field). */
  cardPart(el: Field): CardPart | null {
    return cardPart(el, this.hint(el), () => this.cardForm(scopeOf(el)));
  }

  /** Whether `scope` has a card number field. */
  cardForm(scope: Element | null): boolean {
    let yes = this.#cardForms.get(scope);
    if (yes === undefined) {
      yes = hasCardNumber(
        this.in(scope).filter((f) => this.usable(f)),
        (f) => this.hint(f),
      );
      this.#cardForms.set(scope, yes);
    }
    return yes;
  }

  /** Whether `scope` asks for two or more identity parts (name, address, phone, …). */
  identityForm(scope: Element | null): boolean {
    let yes = this.#identityForms.get(scope);
    if (yes === undefined) {
      yes =
        identityPartCount(
          this.in(scope).filter((f) => this.usable(f)),
          (f) => this.hint(f),
        ) >= 2;
      this.#identityForms.set(scope, yes);
    }
    return yes;
  }

  /** The identity part `el` asks for (hint-text matches count only in an identity form). */
  identityPart(el: Field): IdentityPart | null {
    return identityPart(el, this.hint(el), () => this.identityForm(scopeOf(el)));
  }
}

const codeWorded = (hint: string) => SECOND_CODE_HINT.test(hint) || (!PASSWORD_HINT.test(hint) && (CODE_HINT.test(hint) || CARD_CODE_HINT.test(hint)));

/** "new": a sign-up or new-password field (never filled from a saved login); "current": a sign-in password. */
export function passwordRole(pw: HTMLInputElement, scan: Scan): "new" | "current" {
  const token = autofillToken(pw);
  if (token === "new-password") return "new";
  if (token === "current-password") return "current";
  const hint = scan.hint(pw);
  if (CURRENT_PASSWORD_HINT.test(hint)) return "current";
  if (NEW_PASSWORD_HINT.test(hint)) return "new";
  // Without hints: two password fields are a password and its confirmation; with three, the first is the current one.
  const all = scan.loginPasswords(scopeOf(pw));
  if (all.length === 2) return "new";
  if (all.length >= 3) return all.indexOf(pw) === 0 ? "current" : "new";
  return "current";
}

/** The password field a saved login goes into: a current-password field, never a new-password one. */
export function loginPasswordField(scan: Scan, scope: Element | null = null): HTMLInputElement | null {
  const all = scan.loginPasswords(scope);
  return all.find((p) => autofillToken(p) === "current-password") ?? all.find((p) => passwordRole(p, scan) === "current") ?? null;
}

/** The username field for `pw` (or, without one, a likely username field in `scope`). */
export function usernameFieldFor(pw: HTMLInputElement | null, scan: Scan, scope: Element | null = pw ? scopeOf(pw) : null): HTMLInputElement | null {
  const inputs = scan.inputs(scope);
  const candidates = inputs.filter((i) => TEXT_TYPES.has(i.type) && !isPasswordField(i, scan) && scan.usable(i) && !OTP_HINT.test(scan.hint(i)) && !SEARCH_HINT.test(scan.hint(i)));
  const byAutocomplete = candidates.find((i) => /^(username|email)$/.test(autofillToken(i)));
  if (byAutocomplete) return byAutocomplete;
  if (pw) {
    // The closest text field before the password field.
    const at = inputs.indexOf(pw);
    return candidates.filter((i) => at < 0 || inputs.indexOf(i) < at).at(-1) ?? null;
  }
  return candidates.find((i) => USER_HINT.test(scan.hint(i))) ?? null;
}

/** Fields next to each other that `isBox` takes (four to eight), from the first of them. */
function groupOf(el: HTMLInputElement, scan: Scan, isBox: (i: HTMLInputElement) => boolean): HTMLInputElement[] {
  if (!isBox(el)) return [];
  const row = scan.inputs(scopeOf(el));
  let start = row.indexOf(el);
  if (start < 0) return [];
  while (start > 0 && isBox(row[start - 1]!)) start--;
  let end = start;
  while (end < row.length && isBox(row[end]!)) end++;
  const group = row.slice(start, end);
  return group.length >= 4 ? group.slice(0, 8) : [];
}

const singleBox = (scan: Scan) => (i: HTMLInputElement) => i.maxLength === 1 && OTP_TYPES.has(i.type) && scan.usable(i);

/** Single-character boxes in a row: a one-time code typed one digit per box. */
const boxGroup = (el: HTMLInputElement, scan: Scan) => groupOf(el, scan, singleBox(scan));

/** The same when the fields don't limit their length, but each is worded as one digit of a code. */
const digitGroup = (el: HTMLInputElement, scan: Scan) => groupOf(el, scan, (i) => (i.maxLength === 1 || i.maxLength < 0) && OTP_TYPES.has(i.type) && scan.usable(i) && DIGIT_HINT.test(scan.hint(i)));

/** A pattern that takes exactly one digit: "\\d", "[0-9]", "[0-9]{1}". */
const ONE_DIGIT = /^\^?(\\d|\[0-9\])(\{1\})?\$?$/;
/** Worded as one place of a code: "Digit 1", "Character 2 of 6". */
const DIGIT_HINT = /(digit|character|ziffer|chiffre|cifra)\D{0,12}\d/;
/** Numbered fields of a code: "otp-3", "code[0]", "pin4". */
const PLACE_HINT = /(otp|code|pin|token|2fa|mfa)[\s_.[-]{0,2}(input|field|box|digit)?[\s_.[-]{0,2}\d\]?(\s|$)/;

/** Drawn with room for about one character. A field for a word or a number is much wider than it is high. */
function digitSized(i: HTMLInputElement): boolean {
  const { width, height } = i.getBoundingClientRect();
  return width > 0 && width <= 80 && width <= height * 2;
}

/**
 * The boxes of a code when some of them don't say that they take one character: many sites leave `maxlength` out (or
 * give the first box the whole length) so that a pasted code reaches their own script, and a code filled whole into the
 * first box is then cut to its first digit. Asked only for a field that is a code field already.
 */
function looseGroup(el: HTMLInputElement, scan: Scan): HTMLInputElement[] {
  const single = singleBox(scan);
  const worded = (i: HTMLInputElement) => autofillToken(i) === "one-time-code" || DIGIT_HINT.test(scan.hint(i)) || PLACE_HINT.test(scan.hint(i));
  const place = (i: HTMLInputElement) => single(i) || (OTP_TYPES.has(i.type) && scan.usable(i) && (ONE_DIGIT.test(i.pattern) || i.size === 1 || (i.maxLength < 0 && (worded(i) || digitSized(i)))));
  const group = groupOf(el, scan, place);
  if (group.length) return group;
  // The first box alone takes the whole code: the boxes after it do say that they take one character each.
  const row = scan.inputs(scopeOf(el));
  const at = row.indexOf(el);
  const next = row[at + 1];
  const rest = at >= 0 && next ? groupFrom(row, at + 1, place) : [];
  if (rest.length >= 3 && rest.length <= 7 && (el.maxLength < 0 || el.maxLength === rest.length + 1)) return [el, ...rest];
  return [];
}

/** The fields from `row[at]` on that `isBox` takes, one after the other. */
function groupFrom(row: readonly HTMLInputElement[], at: number, isBox: (i: HTMLInputElement) => boolean): HTMLInputElement[] {
  let end = at;
  while (end < row.length && isBox(row[end]!)) end++;
  return row.slice(at, end);
}

/** The one-time-code boxes of the group `el` (a one-time-code field) belongs to, or just `el` when it is a single field. */
export function otpBoxes(el: HTMLInputElement, scan: Scan): HTMLInputElement[] {
  const group = looseGroup(el, scan);
  if (!group.length) return [el];
  // The focus in a later box: the first one may be the one that takes the whole code.
  const row = scan.inputs(scopeOf(el));
  const before = row[row.indexOf(group[0]!) - 1];
  const all = before && group.length < 8 && isOtpField(before, scan) ? looseGroup(before, scan) : [];
  return all.length > group.length ? all : group;
}

function isOtpField(el: HTMLInputElement, scan: Scan): boolean {
  if (autofillToken(el) === "one-time-code") return true;
  if (!OTP_TYPES.has(el.type)) return false;
  return OTP_HINT.test(scan.hint(el)) || boxGroup(el, scan).length > 0 || digitGroup(el, scan).length > 0;
}

/** The first one-time-code field on the page. */
export function otpField(scan: Scan): HTMLInputElement | null {
  return scan.inputs().find((i) => scan.usable(i) && !scan.cardPart(i) && isOtpField(i, scan)) ?? null;
}

/** What `el` is for, or null when PassAuth has nothing for it (see FieldKind). */
export function fieldKind(el: Element | null, scan: Scan): FieldKind | null {
  if (!(el instanceof HTMLInputElement) || !scan.usable(el)) return null;
  const token = autofillToken(el);
  if (token === "one-time-code") return "otp";
  // A card field, a security code typed into a password field included.
  if (scan.cardPart(el)) return "card";
  if (isPasswordField(el, scan)) {
    // A masked code that isn't the password (a saved card's security code, a PIN): nothing to offer there.
    if (!scan.loginPassword(el)) return null;
    if (passwordRole(el, scan) !== "new") return "login";
    // Nothing is saved for a new master password, so none is suggested either: it would be lost.
    return masterPasswordField(el, scan) ? null : "new-password";
  }
  if (token === "username") return "login";
  const hint = scan.hint(el);
  if (!OTP_TYPES.has(el.type) && !TEXT_TYPES.has(el.type)) return null;
  if (SEARCH_HINT.test(hint)) return null;
  if (isOtpField(el, scan)) return "otp";
  if (!TEXT_TYPES.has(el.type)) return null;
  const scope = scopeOf(el);
  const identity = scan.identityPart(el);
  const pw = scan.loginPasswords(scope)[0];
  if (pw) {
    // A sign-in or sign-up form: its user name field is a login field; its name or address fields are identity fields.
    if (usernameFieldFor(pw, scan) === el) return "login";
    return identity ? "identity" : null;
  }
  // E-mail and user name fields are the first step of a sign-in, unless the form asks for a name and address too.
  if (identity && ((identity !== "email" && identity !== "username") || scan.identityForm(scope))) return "identity";
  if (/^(username|email)$/.test(token) || USER_HINT.test(hint)) return "login";
  return null;
}

/** The kinds of fill a frame can take (for fill offers): whether it has a login, card or identity form. */
export function hasFields(scan: Scan, what: "login" | "card" | "identity"): boolean {
  // A user-name-first sign-in (Apple ID, Google, Microsoft) shows no password field until "Continue": its user name
  // field alone counts, the one fillLogin would fill there.
  if (what === "login") return scan.loginPasswords().length > 0 || !!otpField(scan) || !!usernameFieldFor(null, scan);
  if (what === "card") return scan.fields.some((f) => scan.fillable(f) && !!scan.cardPart(f));
  return scan.fields.some((f) => scan.fillable(f) && !!scan.identityPart(f));
}
