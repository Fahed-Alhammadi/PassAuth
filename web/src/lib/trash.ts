/** What the trash says about its deadline (admin setting `trash_days`; 0 or missing: items stay until someone deletes them). */
const DAY = 86_400;
const day = (seconds: number) => new Date(seconds * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
const known = (days: number | undefined): days is number => typeof days === "number" && days > 0;

/** Deleting for good is refused: the item was restored meanwhile, here or on another device. */
export const NOT_IN_TRASH = "It is no longer in the trash.";

/** What another device (or a change that waits on this one) did to an item since it was shown. */
export type ChangedHow = "changed" | "trashed" | "deleted";
const CHANGED: Record<ChangedHow, string> = {
  changed: "This item was changed on another device or by someone you share the vault with, so nothing was done. Check it, then try again.",
  trashed: "This item was moved to the trash meanwhile, so your change wasn't saved.",
  deleted: "This item is no longer in your vault. It may have been deleted on another device.",
};

/** The item isn't what the user saw when they changed it: nothing was written, and they decide. */
export class ItemChanged extends Error {
  constructor(readonly how: ChangedHow) {
    super(CHANGED[how]);
  }
}

/** "At the earliest": in a vault with a record of its changes an app deletes them, and only once it saw them there long enough. */
export const trashRule = (days: number | undefined): string =>
  known(days) ? `Items are deleted for good after ${days} ${days === 1 ? "day" : "days"} in the trash at the earliest.` : "Items you move to the trash stay here until you delete them forever.";

/** For one item. "At the earliest": the sweep runs from time to time, and the admin can change the setting. */
export const trashedText = (deletedAt: number, days: number | undefined): string =>
  known(days)
    ? `In the trash since ${day(deletedAt)}. It is deleted for good after ${day(deletedAt + days * DAY)} at the earliest. Restore it to use it again.`
    : "This item is in the trash. Restore it to use it again.";
