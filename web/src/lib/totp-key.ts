/** Why an authenticator key can't make codes, for the item editor. `totp` is the core's `totpCode`, which decides. */
export function totpKeyProblem(totp: (key: string, now: number) => unknown, key: string): string | null {
  const typed = key.trim();
  if (!typed) return null;
  if (/^\d{3}[ -]?\d{3}$/.test(typed)) return "This looks like the 6-digit code. Paste the setup key instead: the letters and numbers the website shows under its QR code.";
  try {
    totp(key, Date.now() / 1000);
    return null;
  } catch {
    return "This key can't make codes. Copy the setup key from the website again. It has only letters and numbers.";
  }
}
