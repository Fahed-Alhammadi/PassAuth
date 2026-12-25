/**
 * A profile picture from a file the user picked: centre-cropped to a square, drawn at 256×256 and re-encoded as JPEG
 * (which drops EXIF and location data: the original file is never uploaded), at quality 0.85, lowered until it fits
 * in 256 KiB.
 */

import { AVATAR_SIZE, encodeWithinLimit, squareCrop } from "@web/lib/avatar-image";

/** The 256×256 JPEG for `file`; a file that isn't an image the browser can read is refused with a message. */
export async function avatarJpeg(file: Blob): Promise<Uint8Array> {
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error("That file isn't an image PassAuth can read. Choose a JPEG, PNG or WebP picture.");
  }
  try {
    const { sx, sy, side } = squareCrop(bitmap.width, bitmap.height);
    const canvas = new OffscreenCanvas(AVATAR_SIZE, AVATAR_SIZE);
    const g = canvas.getContext("2d");
    if (!g || !side) throw new Error("That picture couldn't be used. Choose another image.");
    // JPEG has no transparency: transparent parts become white rather than black.
    g.fillStyle = "#fff";
    g.fillRect(0, 0, AVATAR_SIZE, AVATAR_SIZE);
    g.imageSmoothingQuality = "high";
    g.drawImage(bitmap, sx, sy, side, side, 0, 0, AVATAR_SIZE, AVATAR_SIZE);
    return await encodeWithinLimit((quality) => canvas.convertToBlob({ type: "image/jpeg", quality }), "That picture is too large. Choose a smaller image.");
  } finally {
    bitmap.close();
  }
}
