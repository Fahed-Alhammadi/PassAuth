#!/usr/bin/env bash
# Gives users the files a release tag has built, after somebody checked them. Nothing is built again.
#
#   scripts/publish.sh extension X.Y.Z   the zips of that tag's run go to the Chrome Web Store and Firefox Add-ons
#   scripts/publish.sh android   X.Y.Z   the build in Google Play's internal testing goes to production
#   scripts/publish.sh desktop   X.Y.Z   the draft GitHub release becomes public and Latest; installed apps update to it
#
# The server publishes itself once its image passed the checks, and the iPhone app stays in TestFlight.
# Needs gh, signed in. Refuses while the tag's run is not green.
set -euo pipefail

part=${1:-} version=${2:-}
usage() { echo "usage: $0 extension|android|desktop X.Y.Z" >&2; exit 64; }
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage
case "$part" in
  extension | android) tag="$part-$version" ;;
  desktop) tag="v$version" ;;
  *) usage ;;
esac

state=$(gh run list --workflow "$part.yml" --branch "$tag" --event push --limit 1 --json status,conclusion --jq '.[0] | "\(.status) \(.conclusion)"')
# A check that was itself at fault: `gh workflow run desktop.yml -f check=X.Y.Z` repeats it on the same files.
if [ "$part" = desktop ] && [ "$state" != "completed success" ]; then
  others=$(gh run view "$(gh run list --workflow desktop.yml --branch "$tag" --event push --limit 1 --json databaseId --jq '.[0].databaseId')" --json jobs \
    --jq '[.jobs[] | select((.name | startswith("Install and open") | not) and .conclusion != "success" and .conclusion != "skipped")] | length')
  again=$(gh run list --workflow desktop.yml --event workflow_dispatch --limit 20 --json displayTitle,status,conclusion \
    --jq "[.[] | select(.displayTitle == \"Check the files of $tag\")][0] | \"\(.status) \(.conclusion)\"")
  if [ "$state" = "completed failure" ] && [ "$others" = 0 ]; then state=$again; fi
fi
[ "$state" = "completed success" ] || { echo "the run of $tag is not green (${state:-no run}): nothing published" >&2; exit 1; }

if [ "$part" = desktop ]; then
  # With your own sign-in, not in a workflow: GitHub refuses its built-in token once main has another workflow file.
  [ "$(gh release view "$tag" --json isDraft --jq .isDraft)" = true ] || { echo "$tag is not a draft" >&2; exit 1; }
  gh release edit "$tag" --draft=false --prerelease=false --latest
  echo "Published. Look once at what users get: releases/latest/download/latest.json, and one update."
else
  gh workflow run "$part.yml" --ref main -f publish="$version"
  echo "Started: see the newest manual run of $part.yml."
fi
