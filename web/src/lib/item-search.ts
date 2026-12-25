/**
 * What the vault page's search looks at. Never a hidden value: passwords, verification codes, card numbers, security
 * codes, ID numbers, private keys and the values of custom fields (only their names) are left out, so typing part of
 * a secret shows nothing.
 */
import type { Item } from "./types";

function searchedText(i: Item): string[] {
  return [
    i.name,
    i.folder ?? "",
    i.notes,
    ...i.tags,
    ...i.fields.map((f) => f.name),
    ...(i.login ? [i.login.username, ...i.login.urls.map((u) => u.url)] : []),
    ...(i.card ? [i.card.brand, i.card.cardholder_name] : []),
    ...(i.identity ? [[i.identity.first_name, i.identity.middle_name, i.identity.last_name].filter(Boolean).join(" "), `${i.identity.first_name} ${i.identity.last_name}`, i.identity.email] : []),
  ];
}

/** Whether `item` matches `query` (any letter case; an empty query matches everything). */
export function itemMatches(item: Item, query: string): boolean {
  const q = query.trim().toLowerCase();
  return !q || searchedText(item).some((t) => t.toLowerCase().includes(q));
}
