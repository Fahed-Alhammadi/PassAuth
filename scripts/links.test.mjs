// Every link of the website and the guides that leads into this repository must have a target: pages, pictures, headings
// and the files the website links to on GitHub. Outside addresses are not opened.
//   node --test scripts/links.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { it } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const read = (file) => readFileSync(join(root, file), "utf8");
const SITE = "https://fahed-alhammadi.github.io/PassAuth/";
const REPO = /^https:\/\/github\.com\/Fahed-Alhammadi\/PassAuth\/(?:blob|tree)\/main\/(.+)$/;
const PAGES = ["website/index.html", "website/privacy.html", "website/support.html"];
const GUIDES = [
  ...["README", "CONTRIBUTING", "SECURITY", "SUPPORT", "CODE_OF_CONDUCT"].map((f) => `${f}.md`),
  ...["README", "SELF_HOSTING", "ARCHITECTURE", "IMPORT_FORMATS", "features", "tested", "guides/apps", "guides/everyday-use"].map((f) => `docs/${f}.md`),
  "relay/README.md",
];

/** The anchors of a file: ids in HTML; in Markdown also its headings, named the way GitHub names them. */
const anchors = new Map();
function anchorsOf(file) {
  if (anchors.has(file)) return anchors.get(file);
  const text = read(file);
  const found = new Set([...text.matchAll(/\b(?:id|name)="([^"]+)"/g)].map((m) => m[1]));
  if (file.endsWith(".md")) {
    const times = new Map();
    for (const [, heading] of text.replace(/^```[\s\S]*?^```/gm, "").matchAll(/^#{1,6} +(.+?) *$/gm)) {
      const plain = heading.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/<[^>]*>/g, "");
      const slug = plain.toLowerCase().replace(/[^\p{L}\p{N}\p{M}\p{Pc}\- ]/gu, "").replace(/ /g, "-");
      const n = times.get(slug) ?? 0;
      times.set(slug, n + 1);
      found.add(n ? `${slug}-${n}` : slug);
    }
  }
  anchors.set(file, found);
  return found;
}

/** What is wrong with `link` in `file`, or null. */
function problem(file, link) {
  let target;
  if (link.startsWith(SITE)) target = `website/${link.slice(SITE.length)}`;
  else if (REPO.test(link)) target = link.match(REPO)[1];
  else if (/^[a-z][a-z+.-]*:/i.test(link)) return null;
  else target = link.startsWith("#") ? file + link : join(dirname(file), link);
  const [path, hash] = target.split("#");
  let wanted = normalize(path.split("?")[0]);
  if (!existsSync(join(root, wanted))) return "there is no such file";
  if (statSync(join(root, wanted)).isDirectory()) {
    if (!wanted.startsWith("website")) return null;
    wanted = join(wanted, "index.html");
  }
  return hash && !anchorsOf(wanted).has(hash) ? `${wanted} has no heading or id "${hash}"` : null;
}

const linksOf = (file) => {
  const text = read(file).replace(/^```[\s\S]*?^```/gm, "").replace(/`[^`\n]*`/g, "");
  const html = [...text.matchAll(/\b(?:(?:href|src)="|content="(?=https:))([^"]+)"/g)].map((m) => m[1]);
  const markdown = file.endsWith(".md") ? [...text.matchAll(/\]\(([^)\s]+)(?: "[^"]*")?\)/g)].map((m) => m[1]) : [];
  return [...html, ...markdown].map((l) => l.replaceAll("&amp;", "&"));
};

for (const file of [...PAGES, ...GUIDES]) {
  it(file, () => {
    const links = linksOf(file);
    if (PAGES.includes(file) || file.endsWith("README.md") && file !== "relay/README.md") assert.ok(links.length > 5, "hardly any links found: is this test still right?");
    assert.deepEqual(
      links.map((l) => [l, problem(file, l)]).filter(([, p]) => p),
      [],
    );
  });
}

it("notices a missing file and a missing heading", () => {
  assert.match(problem("README.md", "docs/none.md"), /no such file/);
  assert.match(problem("README.md", "docs/SELF_HOSTING.md#none"), /no heading/);
  assert.match(problem("website/index.html", "support.html#none"), /no heading/);
  assert.equal(problem("website/support.html", "privacy.html#delete-account"), null);
});

// The store listings link to these, so they must not disappear.
it("keeps the addresses the store listings use", () => {
  for (const link of ["privacy.html", "privacy.html#delete-account", "support.html"]) assert.equal(problem("website/index.html", SITE + link), null);
});

it("the pictures of the website are in git", () => {
  let tracked;
  try {
    tracked = execFileSync("git", ["ls-files", "website"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return; // a copy without git
  }
  for (const l of PAGES.flatMap(linksOf).filter((l) => /^assets\//.test(l))) assert.ok(tracked.includes(`website/${l}`), l);
});
