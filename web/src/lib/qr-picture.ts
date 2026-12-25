/**
 * Reads the setup key for verification codes from a picture of a QR code, on this device: the extension's "Scan QR code"
 * (a picture of the visible page) and the web vault's "Read from a picture" (a chosen file). Only an `otpauth://totp`
 * address with a secret counts. The picture is held in memory while it is read and never kept or sent. The decoder (npm
 * `qr`, no dependencies) is loaded when it is first used.
 */

/** Pixels as a canvas gives them (RGBA, 4 bytes each). */
export interface Pixels {
  width: number;
  height: number;
  data: Uint8ClampedArray;
}

/** What was found: the setup address, a QR code for something else, or none. */
export type QrFound = { key: string } | "other" | "none";

/** Larger pictures (photos) are made smaller before they are read: longest side in pixels. */
const MAX_SIDE = 3000;
/** No real setup address comes near this. */
const MAX_LENGTH = 2048;

/**
 * The setup address in `text`, if it is one of a time-based code with a base32 secret, as authenticator apps get it, else
 * null. Written the way every PassAuth app's code reader takes it, also in versions before the core read capitals and
 * escapes (crates/core/src/totp.rs): `otpauth://totp/` in small letters, the secret without escapes, spaces or padding,
 * nothing after a `#`. The rest stays as the website wrote it.
 */
export function totpAddress(text: string): string | null {
  const address = text.trim();
  const parts = address.length <= MAX_LENGTH ? /^otpauth:\/\/totp(?:\/([^?#]*))?\?([^#]*)/i.exec(address) : null;
  if (!parts) return null;
  let secret = "";
  const query = parts[2]!.split("&").map((pair) => {
    const [name, value] = [...new URLSearchParams(pair)][0] ?? [];
    if (name?.toLowerCase() !== "secret") return pair;
    secret = (value ?? "").replace(/[\s=-]/g, "").toUpperCase();
    return `secret=${secret}`;
  });
  return /^[A-Z2-7]+$/.test(secret) ? `otpauth://totp/${parts[1] ?? ""}?${query.join("&")}` : null;
}

function crop(image: Pixels, x: number, y: number, width: number, height: number): Pixels {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let row = 0; row < height; row++) {
    const from = ((y + row) * image.width + x) * 4;
    data.set(image.data.subarray(from, from + width * 4), row * width * 4);
  }
  return { width, height, data };
}

/** The whole picture, then overlapping parts of it: a page can show more than one QR code (its app's, say), and the decoder reads one. */
function* parts(image: Pixels): Generator<Pixels> {
  yield image;
  for (const n of [2, 3]) {
    const width = Math.floor(image.width / n);
    const height = Math.floor(image.height / n);
    if (width < 40 || height < 40) return;
    const steps = 2 * n - 2;
    for (let row = 0; row <= steps; row++) {
      for (let col = 0; col <= steps; col++) {
        yield crop(image, Math.floor(((image.width - width) * col) / steps), Math.floor(((image.height - height) * row) / steps), width, height);
      }
    }
  }
}

/** The setup key in `image`; `decode` reads one QR code and throws when it finds none. */
export function findSetupKey(image: Pixels, decode: (image: Pixels) => string): QrFound {
  let found: QrFound = "none";
  for (const part of parts(image)) {
    let text: string;
    try {
      text = decode(part);
    } catch {
      continue;
    }
    const key = totpAddress(text);
    if (key) return { key };
    found = "other";
  }
  return found;
}

/** Read `picture`. Throws when it isn't a picture this browser can open. */
export async function readSetupKey(picture: Blob): Promise<QrFound> {
  const [{ decodeQR }, bitmap] = await Promise.all([import("qr/decode.js"), createImageBitmap(picture)]);
  const canvas = document.createElement("canvas");
  try {
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = canvas.getContext("2d", { willReadFrequently: true });
    if (!context) throw new Error("No canvas.");
    // Transparent pictures: dark modules on white.
    context.fillStyle = "#fff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    return findSetupKey(context.getImageData(0, 0, canvas.width, canvas.height), (image) => decodeQR(image, { timeLimit: 100 }));
  } finally {
    bitmap.close();
    canvas.width = canvas.height = 0;
  }
}

/** Under the field when the QR code is for something else. */
export const OTHER_QR = "This QR code isn't a setup key for verification codes. Look for the one the website shows when you turn on two-step login.";
