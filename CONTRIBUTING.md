# Contributing to PassAuth

Thank you for wanting to help. You do not have to write code for that: a clear bug report, or a word that confused you, is just as
useful.

| You want to | Do this |
| --- | --- |
| report a bug | [Open a bug report](https://github.com/Fahed-Alhammadi/PassAuth/issues/new?template=bug_report.yml) |
| suggest something | [Open a suggestion](https://github.com/Fahed-Alhammadi/PassAuth/issues/new?template=feature_request.yml) |
| report a security problem | [Report it privately](https://github.com/Fahed-Alhammadi/PassAuth/security/advisories/new), never in an issue |
| fix a text or a guide | Send a pull request right away |
| change how PassAuth works | Open an issue first, so that we agree on the way before you spend an evening on it |

## Set up

For the core, the server and everything that runs in a browser you need:

- Rust (stable) with the `wasm32-unknown-unknown` target
- `wasm-bindgen-cli`, in the version that `Cargo.lock` names for `wasm-bindgen`
- Node.js 26 and pnpm

Build the shared core for the browser first, then the part you want:

```bash
git clone https://github.com/Fahed-Alhammadi/PassAuth.git
cd PassAuth
scripts/build-wasm.sh web/src/wasm extension/src/wasm
(cd web && pnpm install && pnpm build)               # web vault
(cd extension && pnpm install && pnpm build)         # browser extension, in extension/dist
```

| Part | Also needed | Build |
| --- | --- | --- |
| Server image | Docker | `docker build -t ghcr.io/fahed-alhammadi/passauth:latest .` then `docker compose up -d` |
| Desktop app | The [Tauri 2 system dependencies](https://v2.tauri.app/start/prerequisites/): WebView2 on Windows, webkit2gtk on Linux. The `web` packages from above | `cd desktop && pnpm install && pnpm tauri dev` |
| macOS AutoFill and Safari extensions | Xcode 27, XcodeGen | `(cd extension && pnpm build:safari) && desktop/macos/build.sh` |
| iPhone and iPad app | Xcode 27, XcodeGen | `scripts/build-ios-core.sh && cd ios && xcodegen generate`, then open the project |
| Android app | JDK 17, the Android SDK and NDK | `PROFILE=debug scripts/build-android-core.sh && cd android && ./gradlew :app:assembleDebug` |

- To try the extension, open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose `extension/dist`.
- Unsigned, the macOS extensions build and load, but macOS doesn't offer them for AutoFill. The signed release build embeds them in the
  app.
- Use a test server and made-up logins. If PassAuth is installed on the same computer, give the development build its own identity, so
  that it leaves your real data alone: `pnpm tauri dev --config '{"identifier":"io.passauth.desktop.demo"}'`.

## Check your change

These are the checks CI runs. Run those of the parts you touched:

```bash
cargo fmt --all --check                                      # core and server
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node testdata/generate-vectors.mjs --check                   # the test values all clients share
(cd web && pnpm build && pnpm test)                          # web vault
(cd extension && pnpm lint && pnpm test && pnpm build)       # extension, after pnpm install in web/; pnpm format fixes the style
(cd desktop/src-tauri && cargo test)                         # desktop app, after pnpm build in desktop/
(cd android && ./gradlew :app:testDebugUnitTest)             # Android
(cd relay && npm ci && npm run typecheck && npx vp check --no-fmt && npm test)   # push relay
node --test scripts/release.test.mjs scripts/links.test.mjs  # release scripts, links of the website and guides
python3 scripts/testflight_notes_test.py
```

CI starts only the checks of the parts a change can break. Together they give one answer, "CI passed", which a pull request needs before it can be merged. It also runs actionlint on the workflows and shellcheck on the shell scripts. The iPhone and iPad tests run in Xcode, in the simulator.

## What a good pull request looks like

- **One thing at a time.** Two small pull requests are easier than one big one.
- **A test that fails without your change**, if the project has tests for that part.
- **Say how you tried it**, not only that the tests pass.
- **A line in [CHANGELOG.md](CHANGELOG.md)** under "Unreleased" when it changes the server or the web vault. The extension and the apps show
  their changes in their stores and releases.
- **A change to the cryptography or the protocol** is also described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **No secrets**, real logins, server addresses or names of real people in code, tests or pictures.

## How PassAuth is made

- **One core for everybody.** The cryptography and the importers are written once, in Rust. The web vault, the extension and the desktop app
  use it as WebAssembly; the phone apps and the macOS AutoFill extension through UniFFI.
- **The server is not trusted.** It stores sealed data and passes it on. The apps check signatures and vault records themselves, so a new
  feature may not depend on the server telling the truth.
- **One web interface, used three times.** `web/src` is the web vault and also the desktop app's window, and the extension shares its
  components. A change there shows up in all three.
- **Items are upgraded on the device.** A new item format gets an upgrade step in the core. The server can't rewrite items, because it can't
  read them.
- **Five parts, five versions.** The server (with the web vault), the extension, the desktop app and the two phone apps are released on
  their own. Server versions are published as the image `ghcr.io/fahed-alhammadi/passauth`, the desktop app as
  [GitHub releases](https://github.com/Fahed-Alhammadi/PassAuth/releases) tagged `vX.Y.Z`, the rest through their stores.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains it in full.

## Where things are

| Path | What |
| --- | --- |
| `crates/core` | Cryptography, item format, importers |
| `crates/core-wasm`, `crates/core-ffi` | The core for the browser, and for Swift and Kotlin |
| `crates/server` | API server (axum, sqlx) that also serves the web vault |
| `web/` | Web vault (React, Vite) |
| `extension/` | Browser extension for Chrome, Firefox and Safari (Manifest V3, TypeScript) |
| `desktop/` | Desktop app for macOS, Windows and Linux (Tauri: Rust shell and the web vault) |
| `desktop/macos/` | The desktop app's macOS AutoFill and Safari extensions (Swift, share code with `ios/`) |
| `android/`, `ios/` | Phone apps (Kotlin with Compose, SwiftUI) |
| `relay/` | Push relay for sign-in notifications (Cloudflare Worker) |
| `testdata/` | Test values that every client has to reproduce |
| `website/` | The project website (GitHub Pages) |
| `docs/`, `screenshots/` | Guides and pictures. Three scripts make them: `browser-pictures.mjs` (web vault and extension), `website-pictures.mjs`, and last `readme-pictures.mjs`, which cuts the pictures in `docs/assets/`. Each says at its top what it needs |
| `scripts/` | Build, release and test helpers |

## License

What you contribute is released under the [MIT License](LICENSE), like the rest of PassAuth.
