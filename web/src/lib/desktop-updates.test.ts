import { describe, expect, it } from "vitest";
import { DAY_MS, HOUR_MS, checkDue, mayOffer, type UpdateTimes } from "./desktop-updates";

const NOW = 1_800_000_000_000;
const times = (t: Partial<UpdateTimes> = {}): UpdateTimes => ({ auto: true, checkedAt: NOW, failedAt: 0, postponedBefore: false, ...t });

describe("the desktop app's daily update check", () => {
  it("runs once a day, also in an app that stays open for weeks", () => {
    expect(checkDue(NOW, times({ checkedAt: 0 }))).toBe(true);
    expect(checkDue(NOW + DAY_MS - 1, times())).toBe(false);
    expect(checkDue(NOW + DAY_MS, times())).toBe(true);
  });
  it("tries again about an hour after a failure", () => {
    const failed = times({ checkedAt: 0, failedAt: NOW });
    expect(checkDue(NOW + 30 * 60_000, failed)).toBe(false);
    expect(checkDue(NOW + HOUR_MS - 1000, failed)).toBe(true);
  });
  it("never runs with the switch off", () => {
    expect(checkDue(NOW + 9 * DAY_MS, times({ auto: false, postponedBefore: true }))).toBe(false);
  });
  it("runs at the next start after Later, and when the clock was set back", () => {
    expect(checkDue(NOW, times({ postponedBefore: true }))).toBe(true);
    expect(checkDue(NOW - 1, times())).toBe(true);
  });
  it("doesn't offer a version again within a day after Later", () => {
    expect(mayOffer(NOW, 0)).toBe(true);
    expect(mayOffer(NOW + HOUR_MS, NOW)).toBe(false);
    expect(mayOffer(NOW + DAY_MS, NOW)).toBe(true);
  });
});
