# syntax=docker/dockerfile:1.29
#
# PassAuth server image.
# - Cross-compiles natively for amd64/arm64 (no QEMU emulation for Rust).
# - Runtime is distroless (no shell, no package manager). The server starts as root only
#   to create /data and give it to PUID:PGID (default 1000:1000, set in .env), then switches
#   to that user with no capabilities left (crates/server/src/privileges.rs). Started as
#   another user (old compose files with `user:`), it runs as that user directly.

# Base images are pinned by digest (Dependabot keeps them current). The Rust image and the runtime
# must be the same Debian release: a server linked against a newer glibc does not start on an older one.
# The build caches are named after the release too, so that builds on two releases never share them.

# ------------------------------------------------- core crypto → WebAssembly
FROM --platform=$BUILDPLATFORM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS wasm
RUN rustup target add wasm32-unknown-unknown
WORKDIR /src
COPY Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    v="$(grep -A3 'name = "wasm-bindgen"' Cargo.lock | grep -m1 version | cut -d'"' -f2)" && \
    cargo install wasm-bindgen-cli --version "$v" --locked
COPY Cargo.toml ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY scripts ./scripts
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=passauth-wasm-target-trixie \
    scripts/build-wasm.sh /wasm-out

# ---------------------------------------------------------------- web vault
FROM --platform=$BUILDPLATFORM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web
# web/ sits in a folder of its own: About imports the repo-root LICENSE and THIRD_PARTY_NOTICES.txt as ../../../<file>.
WORKDIR /repo/web
COPY LICENSE THIRD_PARTY_NOTICES.txt /repo/
COPY crates/server/VERSION /repo/crates/server/VERSION
COPY web/package.json web/pnpm-lock.yaml ./
# Node 25+ no longer ships corepack, so install pnpm with npm (the version CI uses). On 10 on purpose for
# now: 11 and 12 change the rules for install scripts and settings, so all places must move together.
RUN npm install -g pnpm@10.34.10 && pnpm install --frozen-lockfile
COPY web/ ./
COPY --from=wasm /wasm-out ./src/wasm
RUN pnpm build
# Pre-compressed copies next to each text asset; the server sends them to
# browsers that accept br/gzip (the WASM shrinks from ~2 MB to ~0.7 MB).
RUN apt-get update && apt-get install -y --no-install-recommends brotli && rm -rf /var/lib/apt/lists/* && \
    find dist -type f -size +1k \( -name '*.js' -o -name '*.css' -o -name '*.wasm' -o -name '*.html' \
      -o -name '*.svg' -o -name '*.json' -o -name '*.txt' -o -name '*.webmanifest' \) \
      -exec gzip -9 -k {} + -exec brotli -q 11 -k {} +

# ------------------------------------------------------------------- server
FROM --platform=$BUILDPLATFORM rust:1.100-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS builder
ARG TARGETARCH
ARG BUILDARCH
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-gnu; gcc=x86-64-linux-gnu; dpkg=amd64 ;; \
      arm64) target=aarch64-unknown-linux-gnu; gcc=aarch64-linux-gnu; dpkg=arm64 ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$gcc" "libc6-dev-$dpkg-cross"; \
      rm -rf /var/lib/apt/lists/*; \
      echo "$gcc-gcc" > /linker; \
    else \
      echo "gcc" > /linker; \
    fi; \
    echo "$target" > /target; \
    rustup target add "$target"

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=passauth-target-trixie-${TARGETARCH} \
    set -eux; \
    target="$(cat /target)"; linker="$(cat /linker)"; \
    env_target="$(echo "$target" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_TARGET_${env_target}_LINKER=$linker" "CC_$(echo "$target" | tr '-' '_')=$linker"; \
    cargo build --release --locked -p passauth-server --target "$target"; \
    cp "target/$target/release/passauth-server" /passauth-server

# /data owned by the default PUID:PGID, so the startup ownership fix has nothing to do.
RUN mkdir -p /rootfs/data /rootfs/tmp && chmod 1777 /rootfs/tmp

# ------------------------------------------------------------------ runtime
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a

ARG VERSION=dev
LABEL org.opencontainers.image.title="PassAuth" \
      org.opencontainers.image.description="Self-hosted, zero-knowledge password manager" \
      org.opencontainers.image.source="https://github.com/Fahed-Alhammadi/PassAuth" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder --chown=1000:1000 /rootfs/ /
COPY --from=builder /passauth-server /usr/local/bin/passauth-server
COPY --from=web /repo/web/dist /web-vault

# No ENV for BIND, DATABASE_URL or WEB_VAULT_DIR: the server's own defaults (config.rs) are
# the image's paths, and a value set here would clash with its _FILE form (Docker secrets).

VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/passauth-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/passauth-server"]
CMD ["serve"]
