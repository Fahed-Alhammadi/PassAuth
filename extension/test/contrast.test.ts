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

type Rgb = [number, number, number];
const rgb = (hex: string): Rgb => [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16)) as Rgb;
const hexOf = (c: Rgb) => `#${c.map((n) => Math.round(n).toString(16).padStart(2, "0")).join("")}`;
/** `#rrggbb` or `rgb(r g b / a)` over what lies behind it. */
function over(color: string, below: Rgb): Rgb {
  const m = /^rgb\((\d+) (\d+) (\d+) \/ ([\d.]+)\)$/.exec(color);
  if (!m) return rgb(color);
  const a = Number(m[4]);
  return below.map((b, i) => a * Number(m[i + 1]) + (1 - a) * b) as Rgb;
}
const ratio = (a: Rgb, b: Rgb) => {
  const [x, y] = [luminance(hexOf(a)), luminance(hexOf(b))].sort((p, q) => q - p) as [number, number];
  return (x + 0.05) / (y + 0.05);
};

// Panels are clear, so text is measured where it is worst: over the strongest colours of the field behind them.
test.each([
  ["light", css.slice(css.indexOf(":root {"), css.indexOf("@media (prefers-color-scheme: dark)"))],
  ["dark", css.slice(css.indexOf(':root[data-theme="dark"] {'))],
])("text stays readable on the field of colour, on panels and on cards: %s", (_, block) => {
  const token = (name: string) => new RegExp(`--${name}:\\s*([^;]+);`).exec(block)![1]!.trim();
  const paper = rgb(token("paper"));
  const glows = [...token("ground").matchAll(/#[0-9a-f]{6}|rgb\([^)]*\)/gi)].map((m) => over(m[0], paper));
  expect(glows).toHaveLength(4);
  for (const field of [paper, ...glows]) {
    const panel = over(token("surface"), field);
    const card = over(token("surface"), panel);
    const places = { field, panel, card, row: over(token("surface-2"), panel), solid: rgb(token("solid")), bar: over(token("bar"), field) };
    for (const [place, below] of Object.entries(places)) {
      for (const text of ["ink", "ink-2", "ink-3", "accent-ink"]) expect(ratio(rgb(token(text)), below), `${text} on ${place}`).toBeGreaterThanOrEqual(4.5);
      expect(ratio(rgb(token("line-strong")), below), `control border on ${place}`).toBeGreaterThanOrEqual(3);
    }
    for (const tone of ["ok", "warn", "danger"])
      for (const below of [panel, card]) {
        expect(ratio(rgb(token(tone)), below), tone).toBeGreaterThanOrEqual(4.5);
        expect(ratio(rgb(token(tone)), over(token(`${tone}-soft`), below)), `${tone} on its own tint`).toBeGreaterThanOrEqual(4.5);
      }
  }
});

// The shadow is drawn round the frame, the panel inside it: with other corners a pale edge shows between the two.
test.each([
  ["inline menu", "content/inline.ts", "inline/inline.css"],
  ["save prompt", "content/save-prompt.ts", "save/save.css"],
])("the frame of the %s has the corners of its panel", (_, frameFile, panelFile) => {
  const read = (file: string) => readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8");
  const panel = read(panelFile);
  const name = /^main \{[^}]*border-radius: var\((--radius-[sml])\)/m.exec(panel)![1]!;
  const size = [panel, css].map((s) => new RegExp(`${name}:\\s*(\\d+px)`).exec(s)?.[1]).find(Boolean);
  expect(size).toBeDefined();
  expect(/iframe \{[^}]*border-radius: (\d+px)/.exec(read(frameFile).replaceAll(/\$\{[^}]*\}/g, ""))![1]).toBe(size);
});
