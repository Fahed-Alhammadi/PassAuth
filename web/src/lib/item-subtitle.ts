/** The second line of an item in a list (the vault's list and the desktop app's tray panel): never a secret. */
import { KIND_LABEL, type Item } from "./types";

function hostOf(url: string) {
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).host;
  } catch {
    return url;
  }
}

export function subtitle(i: Item): string {
  if (i.login) return i.login.username || hostOf(i.login.urls[0]?.url ?? "");
  if (i.card) return i.card.number ? `•••• ${i.card.number.slice(-4)}` : i.card.brand;
  if (i.identity) return [i.identity.first_name, i.identity.last_name].filter(Boolean).join(" ") || i.identity.email;
  if (i.ssh_key) return i.ssh_key.fingerprint;
  // Never the note itself: the list is what others see over your shoulder.
  return KIND_LABEL.note;
}
