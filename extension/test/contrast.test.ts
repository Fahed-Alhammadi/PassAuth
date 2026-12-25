// White text on the filled buttons is readable (WCAG AA, 4.5 to 1), at rest and under the pointer, in light and dark.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

const css = readFileSync(new URL("../../web/src/styles/app.css", import.meta.url), "utf8");

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  }) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

test("white on the accent fill, also on hover", () => {
  const fills = [...css.matchAll(/--accent-fill(?:-hover)?:\s*(#[0-9a-f]{6})/gi)].map((m) => m[1]!);
  // Light, dark by the system, dark by choice: a fill and its hover each.
  expect(fills).toHaveLength(6);
  for (const fill of fills) expect(1.05 / (luminance(fill) + 0.05), fill).toBeGreaterThanOrEqual(4.5);
});
