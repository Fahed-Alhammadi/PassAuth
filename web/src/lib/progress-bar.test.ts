import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

it("a progress bar shows its number at once", () => {
  // Parts can arrive faster than a transition runs: it then starts again with each one and the bar stays far behind.
  const css = readFileSync(new URL("../styles/tools.css", import.meta.url), "utf8");
  const bar = css.match(/\.progress > i \{([^}]*)\}/)![1];
  expect(bar).toContain("height");
  expect(bar).not.toMatch(/transition|animation/);
});
