/** What the Import page says when the core can't read a file. */
import { sentence } from "./import-run";
import { reloadText } from "./platform";

/** A KeePass database, by the first bytes of the file (every version has them). */
export const isKeePass = (file: Uint8Array): boolean => [0x03, 0xd9, 0xa2, 0x9a].every((b, i) => file[i] === b);

/**
 * The core stopped in the middle of its work: a WebAssembly trap, or a full call stack (a RangeError, in Firefox an
 * InternalError), which a damaged or crafted file can cause. The core's own errors are plain Errors. What the core holds
 * in memory isn't reliable after a crash, so the page has to be loaded again.
 */
export const isCrash = (e: unknown): boolean =>
  e instanceof WebAssembly.RuntimeError || e instanceof RangeError || (e instanceof Error && e.name === "InternalError");

/** `keyFile`: whether one was given with a KeePass database. */
export function importProblem(e: unknown, file: { keePass: boolean; keyFile: boolean }): string {
  if (isCrash(e))
    return reloadText("This file is damaged, and PassAuth stopped while reading it. Nothing was imported. Reload PassAuth before you go on, then export the file again.");
  const msg = e instanceof Error ? e.message : String(e);
  if (msg === "decrypt_failed") {
    if (!file.keePass) return "That password did not open the file. Check it and try again; it is the password set when the file was exported, not your PassAuth master password.";
    return file.keyFile
      ? "That password and key file did not open the database. Check both and try again. If the database has no password, leave the password empty."
      : "That password did not open the database. Check it and try again, or choose the key file if the database needs one.";
  }
  return `PassAuth could not read this file: ${sentence(msg)} Check that it is an unmodified export from Bitwarden, Vaultwarden, 1Password, Passbolt, KeePass, LastPass or a browser, then try again.`;
}
