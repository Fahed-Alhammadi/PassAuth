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
