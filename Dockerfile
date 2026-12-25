# syntax=docker/dockerfile:1.7
#
# PassAuth server image.
# - Cross-compiles natively for amd64/arm64 (no QEMU emulation for Rust).
# - Runtime is distroless (no shell, no package manager). The server starts as root only
#   to create /data and give it to PUID:PGID (default 1000:1000, set in .env), then switches
#   to that user with no capabilities left (crates/server/src/privileges.rs). Started as
#   another user (old compose files with `user:`), it runs as that user directly.

# Base images are pinned by digest (Dependabot keeps them current).

# ------------------------------------------------- core crypto → WebAssembly
FROM --platform=$BUILDPLATFORM rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS wasm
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
    --mount=type=cache,target=/src/target,id=passauth-wasm-target \
    scripts/build-wasm.sh /wasm-out

# ---------------------------------------------------------------- web vault
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS web
# web/ sits in a folder of its own: About imports the repo-root LICENSE and THIRD_PARTY_NOTICES.txt as ../../../<file>.
WORKDIR /repo/web
COPY LICENSE THIRD_PARTY_NOTICES.txt /repo/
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
FROM --platform=$BUILDPLATFORM rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder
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
    --mount=type=cache,target=/src/target,id=passauth-target-${TARGETARCH} \
    set -eux; \
    target="$(cat /target)"; linker="$(cat /linker)"; \
    env_target="$(echo "$target" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_TARGET_${env_target}_LINKER=$linker" "CC_$(echo "$target" | tr '-' '_')=$linker"; \
    cargo build --release --locked -p passauth-server --target "$target"; \
    cp "target/$target/release/passauth-server" /passauth-server

# /data owned by the default PUID:PGID, so the startup ownership fix has nothing to do.
RUN mkdir -p /rootfs/data /rootfs/tmp && chmod 1777 /rootfs/tmp

# ------------------------------------------------------------------ runtime
FROM gcr.io/distroless/cc-debian12@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa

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
