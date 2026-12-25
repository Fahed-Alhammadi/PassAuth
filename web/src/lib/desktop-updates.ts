/** When the desktop app looks for a new version by itself, and when it offers a downloaded one again (desktop/src/updater.tsx). Pure. */

export const HOUR_MS = 60 * 60_000;
export const DAY_MS = 24 * HOUR_MS;
/** A timer may fire a little early: a retry "after an hour" must not wait for the next hour because of that. */
const EARLY_MS = 5 * 60_000;

export interface UpdateTimes {
  /** The switch in Settings. */
  auto: boolean;
  /** The last check that got an answer (ms); 0: never. */
  checkedAt: number;
  /** The last check or download that failed in this run; 0: none since the last success. */
  failedAt: number;
  /** "Later" was chosen before the app was closed: this start looks again, whatever the time. */
  postponedBefore: boolean;
}

/** Whether `ms` have passed since `at`; a time ahead of the clock (it was set back) counts as long ago. */
const passed = (now: number, at: number, ms: number) => at > now || now - at >= ms;

/** Whether the app looks for a new version now: once a day, about an hour after a failure, never with the switch off. */
export function checkDue(now: number, t: UpdateTimes): boolean {
  if (!t.auto) return false;
  if (t.failedAt && !passed(now, t.failedAt, HOUR_MS - EARLY_MS)) return false;
  return t.postponedBefore || passed(now, t.checkedAt, DAY_MS);
}

/** Whether a downloaded version may be offered by itself: not within a day after "Later" (0: never postponed). */
export const mayOffer = (now: number, postponedAt: number): boolean => !postponedAt || passed(now, postponedAt, DAY_MS);
