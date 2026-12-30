/**
 * "Send a copy by link" on an item: the text for a new Send, handed to the Send page in memory (never in the address
 * or the browser's history). The user sees and can change it there; nothing is sent before they create the Send.
 */
import { SEND_NAME_MAX } from "./sends";
import type { Item } from "./types";
import { getState, onVaultChange } from "./vault";

export interface SendDraft {
  name: string;
  text: string;
}

let draft: SendDraft | null = null;
export const setSendDraft = (d: SendDraft | null) => {
  draft = d;
};
export const sendDraft = () => draft;
// Nothing of an item stays behind a lock.
onVaultChange(() => {
  if (getState().status !== "unlocked") draft = null;
});

/** What a person needs to use the item. Left out: the setup key, passkeys, private keys, earlier passwords and files. */
export function sendDraftOf(i: Item): SendDraft {
  const lines: [string, string][] = [];
  if (i.login) lines.push(["Username", i.login.username], ["Password", i.login.password], ...i.login.urls.map((u): [string, string] => ["Website", u.match === "regex" ? "" : u.url]));
  if (i.card)
    lines.push(
      ["Cardholder", i.card.cardholder_name],
      ["Card number", i.card.number],
      ["Expires", i.card.exp_month || i.card.exp_year ? `${i.card.exp_month.padStart(2, "0")}/${i.card.exp_year}` : ""],
      ["Security code", i.card.code],
    );
  if (i.identity)
    lines.push(
      ["Name", [i.identity.title, i.identity.first_name, i.identity.middle_name, i.identity.last_name].filter(Boolean).join(" ")],
      ["Email", i.identity.email],
      ["Phone", i.identity.phone],
      ["Company", i.identity.company],
      ["Address", [i.identity.address1, i.identity.address2, i.identity.city, i.identity.state, i.identity.postal_code, i.identity.country].filter(Boolean).join(", ")],
    );
  if (i.ssh_key) lines.push(["Public key", i.ssh_key.public_key]);
  lines.push(...i.fields.map((f): [string, string] => [f.name || "Field", f.type === "boolean" ? (f.value === "true" ? "Yes" : "No") : f.value]));
  const text = lines.filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`);
  return { name: i.name.slice(0, SEND_NAME_MAX), text: [text.join("\n"), i.notes].filter(Boolean).join("\n\n") };
}
