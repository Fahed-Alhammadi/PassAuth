/** Open dialogs. `Modal` opens with `showModal`, so the page behind one can't be used, but native menus and links can. */

/** Whether a dialog is open. */
export const dialogOpen = (): boolean => document.querySelector("dialog[open]") !== null;

/** One dialog may lead to the next (a password, then the recovery codes): nothing goes in between. */
const SETTLE_MS = 400;

/** Call `fn` once when no dialog has been open for a moment; returns the cancel. */
export function whenNoDialog(fn: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const check = () => {
    clearTimeout(timer);
    timer = undefined;
    if (dialogOpen()) return;
    timer = setTimeout(() => {
      if (dialogOpen()) return;
      stop();
      fn();
    }, SETTLE_MS);
  };
  const watch = new MutationObserver(() => {
    if (timer === undefined || dialogOpen()) check();
  });
  const stop = () => {
    clearTimeout(timer);
    watch.disconnect();
  };
  watch.observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
  check();
  return stop;
}
