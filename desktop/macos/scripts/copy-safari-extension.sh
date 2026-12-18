#!/bin/sh
# Build phase of the PassAuthSafari target (desktop/macos/project.yml): copies the Safari build of the
# extension (extension/dist-safari, made by `cd extension && pnpm build:safari`) into the extension
# bundle's Resources, where Safari reads manifest.json. PA_EXTENSION_DIST (a build setting) says where.
set -eu
src="${PA_EXTENSION_DIST:?the target sets PA_EXTENSION_DIST}"
if [ ! -f "$src/manifest.json" ]; then
  # Release (what ships) needs it. A Debug build of the Mac app (which embeds this extension) goes on without it,
  # so app work doesn't need the browser extension built; Safari then shows the dev extension as broken.
  if [ "${CONFIGURATION:-}" = Debug ]; then
    echo "warning: extension/dist-safari is missing: the Safari extension is empty in this Debug build (cd extension && pnpm build:safari)"
    exit 0
  fi
  echo "error: extension/dist-safari is missing. Run: cd extension && pnpm build:safari" >&2
  exit 1
fi
dest="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
mkdir -p "$dest"
# Contents/Resources: copy over, never delete.
cp -R "$src/." "$dest/"
