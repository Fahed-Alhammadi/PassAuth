#!/usr/bin/env node
// Checks the desktop release's latest.json (the file installed apps read) before the release is published, and makes
// its download links plain ones. tauri-action uploads to a draft, whose files only have api.github.com links; GitHub
// allows 60 such requests an hour for each address, so an office or a VPN could fail to update.
//   node scripts/updater-json.mjs <latest.json> <assets.json> <owner/repo> <tag>
// assets.json: `gh release view <tag> --json assets`. Rewrites latest.json in place. Exits 1, changing nothing, when
// the version isn't the tag's, a system is missing, or an entry has no signature or names a file the release lacks.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const SYSTEMS = ["windows-x86_64", "linux-x86_64", "darwin-aarch64", "darwin-x86_64"];

export function checkedUpdaterJson(latest, assets, repo, tag) {
  if (latest.version !== tag.replace(/^v/, "")) throw new Error(`latest.json is for version ${latest.version}, not ${tag}`);
  const platforms = latest.platforms ?? {};
  const missing = SYSTEMS.filter((s) => !Object.hasOwn(platforms, s));
  if (missing.length) throw new Error(`latest.json lacks ${missing.join(", ")}`);
  const releaseUrl = (name) => `https://github.com/${repo}/releases/download/${tag}/${encodeURIComponent(name)}`;
  const out = {};
  for (const [system, entry] of Object.entries(platforms)) {
    if (!entry.signature) throw new Error(`latest.json has no signature for ${system}`);
    const asset = assets.find((a) => entry.url === a.apiUrl || entry.url === releaseUrl(a.name));
    if (!asset) throw new Error(`latest.json names a file for ${system} that isn't on the release: ${entry.url}`);
    out[system] = { ...entry, url: releaseUrl(asset.name) };
  }
  return { ...latest, platforms: out };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [file, assetsFile, repo, tag] = process.argv.slice(2);
  if (!tag) {
    console.error("usage: updater-json.mjs <latest.json> <assets.json> <owner/repo> <tag>");
    process.exit(2);
  }
  const read = (f) => JSON.parse(readFileSync(f, "utf8"));
  try {
    const json = checkedUpdaterJson(read(file), read(assetsFile).assets, repo, tag);
    writeFileSync(file, JSON.stringify(json, null, 2));
    for (const [system, { url }] of Object.entries(json.platforms)) console.log(`${system}: ${url}`);
  } catch (e) {
    console.error(`::error::${e.message}`);
    process.exit(1);
  }
}
