#!/usr/bin/env bash
# Build passauth-core for the browser and generate JS bindings.
# Usage: scripts/build-wasm.sh <out-dir> [<out-dir> ...]
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "usage: $0 <out-dir>..." >&2; exit 1; }

want="$(awk '$0 == "name = \"wasm-bindgen\"" { f = 1; next } f && /^version/ { gsub(/"/, "", $3); print $3; exit }' Cargo.lock)"
have="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}' || true)"
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen CLI $want required (found ${have:-none}): cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi

# Machine paths (this checkout, the cargo registry) end up in panic locations inside the .wasm: map them to fixed
# names, so the same source gives the same bytes on any computer (addons.mozilla.org rebuilds the add-on from its
# source and compares). These flags replace .cargo/config.toml's target rustflags, so its getrandom flag is repeated.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
CARGO_ENCODED_RUSTFLAGS="$(printf '%s\x1f' '--cfg' 'getrandom_backend="wasm_js"' "--remap-path-prefix=$cargo_home=/cargo" "--remap-path-prefix=$PWD=/src")"
export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%$'\x1f'}"
cargo build --release --locked -p passauth-core-wasm --target wasm32-unknown-unknown
for out in "$@"; do
  mkdir -p "$out"
  wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir "$out" --out-name passauth_core \
    target/wasm32-unknown-unknown/release/passauth_core_wasm.wasm
  if command -v wasm-opt >/dev/null; then
    wasm-opt -O3 --enable-bulk-memory --enable-nontrapping-float-to-int \
      "$out/passauth_core_bg.wasm" -o "$out/passauth_core_bg.wasm"
  fi
done
