/** Whether the desktop app's window is in front of the user (desktop/src/bridge.ts; here so it is unit-tested). */

/** The shell's window; a call that fails says nothing. */
export interface ShellWindow {
  isFocused(): Promise<boolean>;
  isVisible(): Promise<boolean>;
  isMinimized(): Promise<boolean>;
}

/**
 * On Windows the shell calls its window focused only while the frame itself has the keyboard, not the web view in it,
 * so there the page's own answer counts. A window that is hidden or minimised is never in front, whatever the page says:
 * a question in it would go unseen.
 */
export async function windowInFront(shell: ShellWindow, pageHasFocus: () => boolean): Promise<boolean> {
  const page = pageHasFocus();
  const [focused, visible, minimized] = await Promise.all([
    shell.isFocused().catch(() => false),
    shell.isVisible().catch(() => false),
    shell.isMinimized().catch(() => true),
  ]);
  return visible && !minimized && (focused || page);
}
