/**
 * Preparing a profile picture: the limits, the square crop and the falling-quality JPEG loop, shared by the web vault,
 * the desktop app and the extension (each draws on its own kind of canvas). No React and no requests here: the
 * extension's worker reads the limit from this file too.
 */

/** Largest picture the server and the core take (core `MAX_AVATAR_BYTES`). */
export const MAX_AVATAR_BYTES = 256 * 1024;
/** Side of the square picture, in pixels. */
export const AVATAR_SIZE = 256;
/** JPEG qualities tried in turn until the picture fits. */
const AVATAR_QUALITIES = [0.85, 0.75, 0.65, 0.55, 0.45, 0.35, 0.25] as const;

/** The centred square of a `width`×`height` image (its source rectangle). */
export function squareCrop(width: number, height: number): { sx: number; sy: number; side: number } {
  const side = Math.min(width, height);
  return { sx: Math.floor((width - side) / 2), sy: Math.floor((height - side) / 2), side };
}

export const AVATAR_TOO_BIG = "This picture can't be made small enough. Choose another one.";

/** Encode at falling qualities until the result is at most `MAX_AVATAR_BYTES`; throws `tooBig` when none is (or the encoder gives nothing). */
export async function encodeWithinLimit(encode: (quality: number) => Promise<Blob | null>, tooBig = AVATAR_TOO_BIG): Promise<Uint8Array> {
  for (const q of AVATAR_QUALITIES) {
    const blob = await encode(q);
    if (!blob) break;
    if (blob.size <= MAX_AVATAR_BYTES) return new Uint8Array(await blob.arrayBuffer());
  }
  throw new Error(tooBig);
}
