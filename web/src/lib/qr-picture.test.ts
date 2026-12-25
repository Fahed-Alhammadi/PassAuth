import QRCode from "qrcode";
import { decodeQR } from "qr/decode.js";
import { beforeAll, expect, test } from "vitest";
import { loadCore } from "./test-core";
import { totpCode } from "../wasm/passauth_core";
import { findSetupKey, type Pixels, totpAddress } from "./qr-picture";

beforeAll(loadCore);

const KEY = "otpauth://totp/Example%20Corp:alex@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Corp";

/** A page of text-like stripes on `paper`. */
function page(width: number, height: number, paper = 250): Pixels {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const ink = y % 24 < 9 && (x * 7 + y * 13) % 11 < 4 && x < width / 3;
      data.set([ink ? 90 : paper, ink ? 90 : paper, ink ? 90 : paper, 255], (y * width + x) * 4);
    }
  }
  return { width, height, data };
}

/** Draw the QR code of `text` at x, y with `size` pixels a module; `inverted`: light on dark. */
function draw(on: Pixels, text: string, x: number, y: number, size: number, inverted = false) {
  const { modules } = QRCode.create(text, { errorCorrectionLevel: "M" });
  const side = (modules.size + 8) * size;
  for (let dy = 0; dy < side; dy++) {
    for (let dx = 0; dx < side; dx++) {
      const [row, col] = [Math.floor(dy / size) - 4, Math.floor(dx / size) - 4];
      const dark = row >= 0 && col >= 0 && row < modules.size && col < modules.size && !!modules.get(row, col);
      const v = dark !== inverted ? 0 : 255;
      on.data.set([v, v, v, 255], ((y + dy) * on.width + x + dx) * 4);
    }
  }
}
const read = (image: Pixels) => findSetupKey(image, (i) => decodeQR(i, { timeLimit: 2000 }));

test("a setup code on a page, small or large, dark on light or light on dark", () => {
  for (const [size, inverted] of [[2, false], [4, false], [8, false], [4, true]] as const) {
    const p = page(1280, 800, inverted ? 20 : 250);
    draw(p, KEY, 620, 210, size, inverted);
    expect(read(p), `${size} px a module, inverted: ${inverted}`).toStrictEqual({ key: KEY });
  }
});

test("another QR code on the same page doesn't hide it", () => {
  const p = page(1280, 800);
  draw(p, "https://example.com/get-the-app", 460, 40, 6);
  draw(p, KEY, 900, 460, 4);
  expect(read(p)).toStrictEqual({ key: KEY });
});

test("no code, or a code for something else, is said as that", () => {
  expect(read(page(900, 600))).toBe("none");
  for (const text of ["https://example.com", "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1", "otpauth-migration://offline?data=AAAA", "JBSWY3DPEHPK3PXP"]) {
    const p = page(900, 600);
    draw(p, text, 400, 60, 5);
    expect(read(p), text).toBe("other");
  }
});

test("only the address of a time-based code with a secret counts", () => {
  expect(totpAddress(` ${KEY}\n`)).toBe(KEY);
  // Written so that every version of the apps reads it: earlier ones take only this prefix, and the secret unescaped.
  for (const [code, written] of [
    ["OTPAUTH://TOTP/Shop:Alex?SECRET=jbswy3dp&issuer=Shop", "otpauth://totp/Shop:Alex?secret=JBSWY3DP&issuer=Shop"],
    ["otpauth://totp?secret=JBSWY3DP", "otpauth://totp/?secret=JBSWY3DP"],
    ["otpauth://totp/a%20b?digits=8&secret=JBSW+Y3DP%3D%3D%3D#x", "otpauth://totp/a%20b?digits=8&secret=JBSWY3DP"],
  ] as const) {
    expect(totpAddress(code), code).toBe(written);
    expect(() => totpCode(written, 0), code).not.toThrow();
    expect(written, code).toMatch(/^otpauth:\/\/totp\/[^#]*[?&]secret=[A-Z2-7]+(&[^#]*)?$/);
  }
  for (const no of ["", "otpauth://totp/a", "otpauth://totp/a?secret=", "otpauth://totp/a?secret=%20", "otpauth://totp/a?secret=not-a-key!", "otpauth://totp/a#?secret=AB", "otpauth://totpx/a?secret=AB", "javascript:otpauth://totp/a?secret=AB", `otpauth://totp/a?secret=AB&x=${"y".repeat(2048)}`]) {
    expect(totpAddress(no), no).toBeNull();
  }
});
