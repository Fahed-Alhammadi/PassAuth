/** The web vault's idle lock: after `ms` without interaction, by the clock, so time the computer slept counts too. */
const ACTIVITY = ["pointerdown", "keydown", "wheel", "touchstart"];

/**
 * Call `lock` once `ms` have passed since the last activity in this page; returns the stop function. Browser timers can
 * stand still while the computer sleeps, so the time of the last activity is kept and checked whenever the page comes
 * back, and before anything counts as new activity: the first click after a long sleep locks instead of starting over.
 */
export function watchIdle(ms: number, lock: () => void, win: EventTarget = window, doc: EventTarget = document): () => void {
  let last = Date.now();
  let timer: ReturnType<typeof setTimeout>;
  const expired = () => Date.now() - last >= ms;
  const arm = () => {
    clearTimeout(timer);
    timer = setTimeout(lock, ms);
  };
  const check = () => {
    if (expired()) lock();
    // The clock was set back: count on from the new time, or the difference would come on top.
    else if (Date.now() < last) last = Date.now();
  };
  const active = () => {
    if (expired()) return lock();
    last = Date.now();
    arm();
  };
  arm();
  // Captured: the lock comes before what the click or key would do.
  const options = { passive: true, capture: true };
  ACTIVITY.forEach((e) => win.addEventListener(e, active, options));
  const back = ["focus", "pageshow"];
  back.forEach((e) => win.addEventListener(e, check));
  doc.addEventListener("visibilitychange", check);
  return () => {
    clearTimeout(timer);
    ACTIVITY.forEach((e) => win.removeEventListener(e, active, options));
    back.forEach((e) => win.removeEventListener(e, check));
    doc.removeEventListener("visibilitychange", check);
  };
}

/**
 * What activity at `now` means for a lock due at `deadline` that was last set at `armedAt` (the desktop app's timeout):
 * past the deadline the time is up, and activity never starts it over (the computer slept, the timers stood still).
 * Mouse moves arrive constantly, so the time starts over at most once a second. `deadline` 0: no time runs.
 */
export function activityStep(now: number, deadline: number, armedAt: number): "expired" | "restart" | "nothing" {
  if (!deadline) return "nothing";
  if (now >= deadline) return "expired";
  // A clock set back makes `armedAt` lie ahead: start over from the new time.
  return now - armedAt >= 1000 || now < armedAt ? "restart" : "nothing";
}
