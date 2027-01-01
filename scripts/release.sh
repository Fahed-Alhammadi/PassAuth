#!/usr/bin/env bash
# Bump one part's version, commit only its version files, and tag it locally.
#
#   scripts/release.sh server    X.Y.Z   crates/server/VERSION                          -> server-X.Y.Z    (GHCR X.Y.Z + latest; notes added to CHANGELOG.md)
#   scripts/release.sh extension X.Y.Z   extension/package.json + manifest.json        -> extension-X.Y.Z (zips on the run, then the two stores)
#   scripts/release.sh ios       X.Y.Z   ios/VERSION                                    -> ios-X.Y.Z       (TestFlight, internal testers)
#   scripts/release.sh android   X.Y.Z   android/VERSION                                -> android-X.Y.Z   (Google Play, internal testing, then production)
#   scripts/release.sh desktop   X.Y.Z   desktop/package.json + src-tauri/Cargo.toml (+ Cargo.lock) -> vX.Y.Z (draft GitHub release with the installers, then Latest; the apps update from it). The macOS extensions (desktop/macos) read their version from desktop/package.json
#
# ios/android also need updated "What's new" notes, committed before running this:
# ios/whatsnew/en-US.txt (TestFlight "What to Test", ≤4000 chars) and
# android/whatsnew/whatsnew-en-US (Play release notes, ≤500 chars).
#
# Then push the commit in a pull request, because main takes only commits with the status "CI passed"; when it has that,
# push the same commit to main (not GitHub's merge button: the tag must be on main), then the tag (the release waits for
# this part's checks on main). The commands are printed at the end. Extension,
# android and desktop stop with finished files that nobody gets yet: check them, then scripts/publish.sh <part> X.Y.Z.
# The new version must be higher than the current one (stores reject lower build numbers).
# Runs on main only: the tag must be a commit that main gets. If a step fails or you stop it, the
# version files, the commit and the tag are put back as they were.
set -euo pipefail
cd "$(dirname "$0")/.."

part=${1:-} version=${2:-}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 server|extension|ios|android|desktop X.Y.Z" >&2; exit 1; }

[ "$(git branch --show-current)" = main ] || { echo "switch to main first: releases are tagged there" >&2; exit 1; }

json_version() { node -p "require('./$1').version"; }
# Replace only the top-level "version" value, keeping the file's formatting.
set_json_version() {
  node -e "const fs=require('fs'),f='$1',s=fs.readFileSync(f,'utf8'),t=s.replace(/^(  \"version\": )\"[^\"]*\"/m,'\$1\"$2\"');
    if(t===s||JSON.parse(t).version!=='$2')throw new Error('no top-level version in '+f);fs.writeFileSync(f,t)"
}

case "$part" in
  server)
    current=$(tr -d '[:space:]' < crates/server/VERSION)
    files=(crates/server/VERSION) ;;
  extension)
    current=$(json_version extension/package.json)
    files=(extension/package.json extension/public/manifest.json) ;;
  ios | android)
    current=$(tr -d '[:space:]' < "$part/VERSION")
    files=("$part/VERSION") ;;
  desktop)
    current=$(json_version desktop/package.json)
    files=(desktop/package.json desktop/src-tauri/Cargo.toml desktop/src-tauri/Cargo.lock) ;;
  *) echo "usage: $0 server|extension|ios|android|desktop X.Y.Z" >&2; exit 1 ;;
esac

if [ "$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -1)" != "$version" ] || [ "$current" = "$version" ]; then
  echo "$part is at $current; the new version must be higher (got $version)" >&2
  exit 1
fi
# The desktop app's tag is vX.Y.Z: its GitHub release is the one marked Latest.
if [ "$part" = desktop ]; then tag="v$version"; else tag="$part-$version"; fi
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && { echo "tag $tag already exists" >&2; exit 1; }

# Mobile releases carry "What's new" notes (TestFlight "What to Test", Play release notes):
# committed, non-empty, within the store limit, and changed since the previous release. Releases
# with only fixes all use the same standard line, so that one may repeat.
fixes_only='Bug fixes and performance improvements.'
case "$part" in
  ios) notes=ios/whatsnew/en-US.txt max=4000 ;;
  android) notes=android/whatsnew/whatsnew-en-US max=500 ;;
  *) notes="" ;;
esac
if [ -n "$notes" ]; then
  [ -s "$notes" ] || { echo "write the release notes in $notes first" >&2; exit 1; }
  len=$(LC_ALL=en_US.UTF-8 wc -m < "$notes" | tr -d ' ')
  [ "$len" -le "$max" ] || { echo "$notes is $len characters; the store limit is $max" >&2; exit 1; }
  git diff --quiet HEAD -- "$notes" || { echo "commit $notes first" >&2; exit 1; }
  prev=$(scripts/release-notes.sh --tags "$part" | tail -1)
  if [ "$(cat "$notes")" != "$fixes_only" ] && [ -n "$prev" ] && git cat-file -e "$prev:$notes" 2>/dev/null && git diff --quiet "$prev" HEAD -- "$notes"; then
    echo "$notes is unchanged since $prev: update it for $version" >&2
    exit 1
  fi
fi
# The Unreleased section of CHANGELOG.md, without its heading and surrounding blank lines.
unreleased() {
  awk '/^## Unreleased[[:space:]]*$/ { s = 1; next } s && /^## / { exit } s { print }' CHANGELOG.md |
    sed -e '/./,$!d' | awk '{ a[NR] = $0 } END { n = NR; while (n > 0 && a[n] == "") n--; for (i = 1; i <= n; i++) print a[i] }'
}
if [ "$part" = server ]; then
  grep -q '^## Unreleased[[:space:]]*$' CHANGELOG.md || { echo "CHANGELOG.md has no '## Unreleased' section" >&2; exit 1; }
  # Not "head": it stops reading, and with a long section the script would end right here without a word (pipefail).
  first=$(unreleased | sed -n 1p)
  [ -n "$first" ] || { echo "write this release's changes under '## Unreleased' in CHANGELOG.md first" >&2; exit 1; }
  case "$first" in
    '**'*'**') ;;
    *) echo "the Unreleased section must start with a bold one-line summary (**...**)" >&2; exit 1 ;;
  esac
fi
if ! git diff --quiet -- "${files[@]}" CHANGELOG.md || ! git diff --cached --quiet; then
  echo "commit or stash changes to ${files[*]} (and anything staged) first" >&2
  exit 1
fi

start=$(git rev-parse HEAD) entry=""
undo() {
  status=$?
  rm -f desktop/src-tauri/Cargo.toml.tmp CHANGELOG.md.tmp ${entry:+"$entry"}
  [ "$status" -ne 0 ] || return 0
  trap - EXIT
  trap '' INT TERM HUP
  git tag -d "$tag" >/dev/null 2>&1 || true
  # Only the files this script writes, which were clean at the start; other changes stay.
  git reset -q --soft "$start"
  git restore --staged --worktree -- "${files[@]}" CHANGELOG.md
  echo "Release $part $version failed; nothing was committed or tagged." >&2
  exit "$status"
}
trap undo EXIT
# Ctrl-C too: without these, bash runs the line above with the status of the last command, often 0.
trap 'exit 130' INT
trap 'exit 143' TERM HUP

case "$part" in
  server)
    echo "$version" > crates/server/VERSION ;;
  extension)
    set_json_version extension/package.json "$version"
    set_json_version extension/public/manifest.json "$version" ;;
  ios | android)
    echo "$version" > "$part/VERSION" ;;
  desktop)
    set_json_version desktop/package.json "$version"
    awk -v v="$version" '/^\[package\]/{s=1} /^\[/ && !/^\[package\]/{s=0}
      s && /^version *=/ && !done {sub(/"[^"]*"/, "\"" v "\""); done=1} {print}' desktop/src-tauri/Cargo.toml > desktop/src-tauri/Cargo.toml.tmp &&
      mv desktop/src-tauri/Cargo.toml.tmp desktop/src-tauri/Cargo.toml
    # Only the app's own entry in its lockfile changes (its own workspace, nothing fetched).
    cargo update --workspace --offline --quiet --manifest-path desktop/src-tauri/Cargo.toml ;;
esac

git add -- "${files[@]}"
git commit -q -m "Release $part $version"
git tag "$tag"

# Server: the Unreleased section of CHANGELOG.md becomes this version's entry (with a link to the
# commits since the previous server tag), and a new empty Unreleased section goes on top, in the
# same release commit.
if [ "$part" = server ]; then
  entry=$(mktemp)
  {
    echo "## $version ($(date -u +%F))"
    echo
    unreleased
    link=$(scripts/release-notes.sh "$tag" crates | sed -n 's/^\*\*Full changelog:\*\* \(.*\)$/[All changes](\1)/p')
    if [ -n "$link" ]; then echo; echo "$link"; fi
  } > "$entry"
  awk -v f="$entry" '
    /^## Unreleased[[:space:]]*$/ { print; print ""; while ((getline l < f) > 0) print l; print ""; skip = 1; next }
    skip && /^## / { skip = 0 }
    !skip { print }' CHANGELOG.md > CHANGELOG.md.tmp
  mv CHANGELOG.md.tmp CHANGELOG.md
  git add CHANGELOG.md
  git commit -q --amend --no-edit
  git tag -f "$tag" >/dev/null
fi
echo "Committed and tagged $tag ($part $current -> $version)."
echo "Next: git push origin main:refs/heads/release && gh pr create --head release --base main --title 'Release $part $version' --body ''"
echo "When it says \"CI passed\": git push origin main && git push origin --delete release, then: git push origin $tag"
case "$part" in extension | android | desktop) echo "When its run is green and the files are checked: scripts/publish.sh $part $version" ;; esac
