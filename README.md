<p align="center"><img src="assets/passauth-logo.svg" alt="" width="88"></p>

<h1 align="center">PassAuth</h1>

<p align="center">A password manager you host yourself.<br>Logins, verification codes and passkeys, encrypted on your devices and synced through your own server.</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/github/v/tag/Fahed-Alhammadi/PassAuth?filter=server-*&label=server&color=0866ED" alt="Latest server version"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/releases/latest"><img src="https://img.shields.io/github/v/release/Fahed-Alhammadi/PassAuth?label=desktop&color=0866ED" alt="Latest desktop app release"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/pkgs/container/passauth"><img src="https://img.shields.io/badge/image-ghcr.io-0866ED?logo=docker&logoColor=white" alt="Container image on GHCR"></a>
  <a href="https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan"><img src="https://img.shields.io/chrome-web-store/v/pnofinkalfnjjgofaikljeikjaoogaan?label=Chrome%20Web%20Store&color=0866ED" alt="Chrome Web Store"></a>
  <a href="https://addons.mozilla.org/firefox/addon/passauth/"><img src="https://img.shields.io/amo/v/passauth?label=Firefox%20Add-ons&color=0866ED" alt="Firefox Add-ons"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-082052" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/core.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/core.yml/badge.svg?branch=main" alt="Core and server checks"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/server.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/server.yml/badge.svg?branch=main" alt="Server image checks"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/extension.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/extension.yml/badge.svg?branch=main" alt="Extension checks"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/desktop.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/desktop.yml/badge.svg?branch=main" alt="Desktop app checks"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/android.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/android.yml/badge.svg?branch=main" alt="Android app checks"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/ios.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/ios.yml/badge.svg?branch=main" alt="iPhone and iPad app checks"></a>
</p>

<p align="center">
  <a href="https://play.google.com/store/apps/details?id=io.passauth.app&hl=en"><img src="website/assets/google-play-badge.png" alt="Get it on Google Play" height="80"></a>
  <br>
  iPhone and iPad: <a href="https://testflight.apple.com/join/MGBhGbhp"><b>join the beta on TestFlight</b></a> to test the app before it's in the App Store.
</p>

<p align="center">
  <a href="https://fahed-alhammadi.github.io/PassAuth/">Website</a> ·
  <a href="#install-the-server">Install</a> ·
  <a href="#features">Features</a> ·
  <a href="CHANGELOG.md">What's new</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://fahed-alhammadi.github.io/PassAuth/support.html">Support</a>
</p>

<p align="center"><img src="assets/screenshot-extension.png" alt="The PassAuth extension open on a sign-in page, showing the saved login for the site." width="860"></p>

PassAuth is a password manager you run on your own server. Your logins, verification codes, passkeys, cards and notes are encrypted on your devices before they are synced, so the server stores only data it can't read. One small container serves the API and the web vault; apps for browsers, Mac, Windows, Linux, Android, iPhone and iPad fill your logins everywhere.

> **Status:** every part is before version 1.0. PassAuth is in daily use and gets regular releases, but it has had no independent security audit yet, and the iPhone and iPad app is in beta on TestFlight. Keep an export of your vault (Export in the web vault sidebar) as a backup of your own.

## Why PassAuth

- **Your server, your data.** One small container with the web vault built in. SQLite by default, PostgreSQL if you prefer.
- **Zero knowledge.** Items are encrypted on your device. The server never sees your master password and can't read your vault, including item names and website addresses.
- **Notices a dishonest server.** Shares are signed and every vault keeps a record of its items, so your apps warn you when a server adds a member, hides a change or serves an older copy.
- **Every platform.** Browser extension for Chrome, Firefox and Safari, apps for Mac, Windows, Linux, Android, iPhone and iPad, with system autofill and passkeys.
- **Open and portable.** MIT licensed, imports from other password managers and exports at any time.

## Contents

- [Features](#features) · [Apps](#apps) · [Desktop app](#desktop-app)
- [Install the server](#install-the-server) · [Everyday use](#everyday-use) · [Updating](#updating) · [Backup and restore](#backup-and-restore) · [Configuration](#configuration)
- [Screenshots](#screenshots) · [Tech stack](#tech-stack) · [Project structure](#project-structure) · [Build from source](#build-from-source)
- [Known limitations](#known-limitations) · [Security](#security) · [Support](#support) · [Contributing](#contributing) · [License](#license)

## Features

- **Your server, your data.** One small container with the web vault built in. SQLite by default, PostgreSQL if you prefer.
- **Zero knowledge.** Items are encrypted on your device. The server never sees your master password and can't read your vault, including item names and website addresses.
- **Everything in one place.** Logins, verification codes, passkeys, cards, identities and notes.
- **Made for sharing.** Share vaults with family or a team. Each share is signed by the person who made it and checked by your apps, so your server can't add people or slip in a vault of its own.
- **Notices tampering.** Your apps keep a record of every vault's items and check the server against it. If a server hides a change, brings back a deleted item or serves an older copy of a vault or an item, you get a warning.
- **Files and Send.** Attach files to items, and share text through encrypted links that expire. A Send with a password can only be opened with that password, not with the link alone.
- **Profile pictures.** Add a picture to your account. It's encrypted like your items, so the server can't see it.
- **Emergency access.** Let someone you trust ask for view-only access to your personal vaults after a waiting period you choose.
- **Password health.** Find weak and reused passwords, and check them against known breaches without sending the passwords anywhere.
- **Sign in with another device.** Approve a new device from one where you're already signed in, with a matching phrase and code.
- **Easy to switch.** Import exports from other password managers, read and encrypted in your browser.
- **Works offline.** The extension and the apps keep an encrypted copy of your vault on the device, so you can unlock it and fill logins when your server is out of reach.
- **Yours to take with you.** Export your vault at any time, and print an Emergency Kit (Settings → Account) with what you need to get back in: your server's address, your email and your Secret Key.
- **Strong passwords.** A generator for passwords and passphrases, with the EFF word list, in every app.

### Apps

| App | What it does | Get it |
|---|---|---|
| Web vault | Manage items, share vaults, import, two-step login, admin page | Built into every server |
| Browser extension | Menu under login fields and autofill, codes copied for you, saves new logins, passkeys, offline copy, up to five accounts, badge with the logins for the open site | [Chrome Web Store](https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan) (Chrome, Edge, Brave and other Chromium browsers), [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passauth/) |
| Desktop | Your vault on your computer: a native Mac app, and an app for Windows and Linux; lives in the menu bar or tray, syncs in the background, updates itself; on macOS: Touch ID, AutoFill for Safari and apps, and the PassAuth extension in Safari | [Downloads](#desktop-app) below |
| Android | Autofill in apps and browsers, passkey provider, verification codes (scan or paste), password history, live and background sync | <a href="https://play.google.com/store/apps/details?id=io.passauth.app&hl=en"><img src="website/assets/google-play-badge.png" alt="Get it on Google Play" height="54"></a> |
| iPhone and iPad | AutoFill for passwords, codes and passkeys; saves new logins and suggests strong passwords; password history, live and background sync | Beta: [join the test on TestFlight](https://testflight.apple.com/join/MGBhGbhp) |

Browsers: the extension runs in Chrome, Edge, Brave and other Chromium browsers, and in Firefox ([Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passauth/)). On a Mac, the PassAuth Mac app also brings it to Safari. On iPhone and iPad, the PassAuth app fills logins in Safari through AutoFill.

The Android app is on [Google Play](https://play.google.com/store/apps/details?id=io.passauth.app&hl=en). The iPhone and iPad app isn't in the App Store yet: to try it before the official release, join the beta on TestFlight from the link above; you'll get updates automatically. Feedback is welcome in [GitHub Issues](https://github.com/Fahed-Alhammadi/PassAuth/issues).

### Desktop app

There are two desktop apps: a native Mac app, and an app for Windows and Linux that shows the web vault in its own window. Both remember your server's address, your email and your Secret Key on the computer, never your master password. The vault locks after the time you choose; if you choose "Never", the key material is kept in the system keychain (Windows: Credential Manager) so the vault opens without the master password.

- Lives in the menu bar (macOS) or system tray (Windows, Linux), can start at login and keeps running when you close the window. On macOS the Dock icon is optional, and the menu bar icon has a search to copy a user name, password or code.
- Syncs in the background every 2 hours by default.
- Opens `otpauth://` links ("Set Up Codes In" on macOS) to add a verification code to a login.
- Checks for updates once a day, downloads a new version in the background and offers "Restart to update" (a switch in Settings turns the daily check off).

**The Mac app** (macOS 14 or later, Apple silicon and Intel) is built with SwiftUI and shares its code with the iPhone app. One window holds the sidebar (items, types, folders, vaults, trash and tools such as the generator, Send, password health, sharing and emergency access), the list and the item. The Tools menu has import, the activity log, item history, duplicate logins, website matching and opening a Send link you received. Settings (Command+comma) has your account, account security with Touch ID, AutoFill on this Mac, vault options, This Mac (start at login, Dock icon), appearance and software updates. The vault can also lock when the screen locks or the Mac sleeps ("On system lock"). Copied passwords and codes are cleared from the clipboard after the delay you choose. The admin page and adding a security key for two-step login stay in the web vault.

**AutoFill on macOS.** The Mac app includes an AutoFill extension for Safari and apps: turn on PassAuth in System Settings → General → AutoFill & Passwords (Settings → AutoFill on this Mac in the app shows the way). It fills passwords, passkeys and one-time codes. It uses the Mac app's sign-in, so there's nothing to set up again: it unlocks on its own with your master password or Touch ID, for the time you choose. A code it copies stays on the clipboard until you copy something else, because macOS ends the extension right after it fills.

**Safari extension on macOS.** The Mac app also brings the PassAuth browser extension to Safari: open Safari → Settings → Extensions and turn on PassAuth. It adds the menu under login fields, the right-click menu and keyboard shortcuts (fill: Shift+Command+P), saves new logins and adds a site to a login you already have. Your server, email and Secret Key come from the Mac app, so you only type the master password. Passkeys stay with AutoFill.

- macOS (Apple silicon and Intel): [PassAuth-macOS.dmg](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-macOS.dmg)
- Windows (64-bit): [PassAuth-Windows-x64-setup.exe](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Windows-x64-setup.exe)
- Linux (x86_64): [PassAuth-Linux-x86_64.AppImage](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.AppImage), or [.deb](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-amd64.deb) for Debian and Ubuntu and [.rpm](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.rpm) for Fedora and openSUSE

Updates: the apps check GitHub for new versions once a day, download a new one in the background, and install it when you choose "Restart to update" (they never restart by themselves; on a Mac, an update you haven't installed yet is installed when you quit PassAuth). Every update is signed with the project's update key, and the apps install only updates with a valid signature. The Mac app updates through Sparkle and the Windows and Linux app through the Tauri updater. Every version is on the [releases page](https://github.com/Fahed-Alhammadi/PassAuth/releases). The Mac app is signed and notarized, so it opens without warnings. Windows shows a SmartScreen warning on first run until the builds are code-signed; choose "More info" → "Run anyway".

Moving from an earlier macOS version: versions before the native Mac app don't update to it. Download the new app once from the link above, replace the old one in Applications and sign in again.

## Install the server

You need a machine with Docker and Docker Compose, and a domain with HTTPS to use PassAuth from other devices. You only edit two short files.

`docker-compose.yml`:

```yaml
services:
  passauth:
    image: ghcr.io/fahed-alhammadi/passauth:latest
    container_name: passauth
    restart: unless-stopped
    ports:
      - "8080:8080"                 # behind a reverse proxy on this host: "127.0.0.1:8080:8080"
    env_file: .env
    volumes:
      - ./data:/data                # PassAuth's database, icon cache and attachments
    read_only: true
    tmpfs: [/tmp]
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    cap_add: [CHOWN, SETUID, SETGID]  # used only at startup to switch to PUID/PGID
```

`.env` (copy [`.env.example`](.env.example); `id -u` and `id -g` give your PUID and PGID):

```env
PUID=1000
PGID=1000
PASSAUTH_ADMIN_USERNAME=admin
PASSAUTH_ADMIN_PASSWORD=change-me-to-a-long-password
```

Then start it:

```bash
docker compose up -d
```

Put it behind HTTPS (the apps require it), open your domain and create your account. The admin page is at `/admin`: users, invitations, sign-ups, email and server settings, plus two-step login for the admin page itself. The [self-hosting guide](docs/SELF_HOSTING.md) covers every step: HTTPS with a reverse proxy, email, push notifications and all settings.

## Everyday use

- **Sign in** in the web vault at your server's address, then in each app with the same server, email and master password (and Secret Key, if you turned it on).
- **Fill logins** from the menu under login fields in your browser, from system AutoFill on Mac, iPhone and iPad, and from Android's autofill. Passkeys are offered by the same menus.
- **Save logins** when the extension or the phone asks after you sign in somewhere new, or add them in any app.
- **Share** a vault with family or a team from the web vault, desktop or phone apps (Sharing), and compare fingerprints once.
- **Lock and unlock** with the master password, or with Touch ID, Face ID, fingerprint or a PIN where the app offers it.

### Import

In the web vault, open **Import** and choose the export file from your old password manager. JSON (including password-protected), CSV, `.1pux` and KDBX exports are supported. Files are read and encrypted in your browser; nothing unencrypted reaches the server. Supported formats: [docs/IMPORT_FORMATS.md](docs/IMPORT_FORMATS.md).

## Updating

```bash
docker compose pull && docker compose up -d
```

Database changes apply on start. Update the server before the apps: current apps need server 0.12 or later and tell you when a server is too old. Read [CHANGELOG.md](CHANGELOG.md) first: an entry says **Before you update** when you must do something. Going back to an older server doesn't work once a newer one has upgraded the database. The apps update through their stores, and the desktop apps update themselves (see [Desktop app](#desktop-app)). Servers installed before 0.8 can move to the short files: [Move to the short files](docs/SELF_HOSTING.md#move-to-the-short-files).

## Backup and restore

All data is in `./data`. Make a consistent copy while PassAuth keeps running:

```bash
docker compose exec passauth passauth-server backup /data/passauth-backup-$(date +%F).db
```

It holds every account's encrypted vault and the server's sign-in key, so store it as carefully as the server. To restore, stop the container, put the copy back as `data/passauth.db` (and its `.attachments` folder as `data/attachments`) and start it again. Each device then asks once per changed vault to accept the server's copy. PostgreSQL, copied folders and `reset-sync`: [Back up](docs/SELF_HOSTING.md#back-up).

## Configuration

Only `PUID`, `PGID` and the admin user name and password are needed in `.env`. Optional settings are listed, commented out, in [`.env.example`](.env.example): `DOMAIN` (needed for email links and security keys), `DATABASE_URL` for PostgreSQL, `IP_HEADER` and `TRUSTED_PROXIES` behind a reverse proxy, `PASSAUTH_ADMIN_ALLOWED_NETWORKS`, attachment storage and push notifications. Sign-ups, email, website icons, limits and policies are set on the admin page and apply without a restart. Every setting is described in the [configuration reference](docs/SELF_HOSTING.md#configuration-reference).

### Docker secrets

Any setting can be read from a file instead of `.env`: add `_FILE` to its name. With Compose secrets:

```yaml
services:
  passauth:
    # ... as above
    environment:
      PASSAUTH_ADMIN_PASSWORD_FILE: /run/secrets/passauth_admin_password
    secrets:
      - passauth_admin_password

secrets:
  passauth_admin_password:
    file: ./secrets/admin_password.txt
```

Remove `PASSAUTH_ADMIN_PASSWORD` from `.env` then. The file is read at start while the container is still root, so a file only root can read works. PassAuth refuses a setting and its `_FILE` form together, a missing file and an empty file. Details: [Docker secrets](docs/SELF_HOSTING.md#docker-secrets).

## Screenshots

| | |
|---|---|
| <img src="screenshots/desktop/macos-vault.png" alt="The PassAuth Mac app: sidebar, item list and an open login with its verification code." width="420"> | <img src="screenshots/windows/vault.png" alt="The PassAuth app on Windows: sidebar, item list and an open login." width="420"> |
| <img src="screenshots/desktop/macos-password-health.png" alt="Password health in the Mac app, showing two reused passwords." width="420"> | <img src="website/assets/popup-vault.png" alt="The browser extension popup with the logins for the open site." width="420"> |
| <img src="screenshots/ios/iphone-6.9/01-vault.png" alt="The vault on iPhone." width="200"> <img src="screenshots/ios/iphone-6.9/08-password-health.png" alt="Password health on iPhone." width="200"> | <img src="website/assets/android-vault.png" alt="The vault on Android." width="200"> <img src="screenshots/android/about-light.png" alt="The About screen on Android." width="200"> |

More in [`screenshots/`](screenshots/). All of them use made-up demo data.

## Tech stack

- **Core:** Rust (Argon2id, OPAQUE, XChaCha20-Poly1305, X25519, Ed25519), shared by every app: WebAssembly in the browser, UniFFI for Swift and Kotlin.
- **Server:** Rust with axum and sqlx, SQLite or PostgreSQL, one distroless container image for amd64 and arm64.
- **Web vault and extension:** React, TypeScript and Vite; Manifest V3 for Chrome, Firefox and Safari.
- **Desktop:** SwiftUI with Sparkle on Mac; Tauri 2 on Windows and Linux.
- **Phones:** SwiftUI on iPhone and iPad, Kotlin with Jetpack Compose on Android.
- **Push relay:** a small Cloudflare Worker (`relay/`) that forwards sign-in notifications and stores nothing.

## Project structure

The Rust core (crypto and importers) is shared by every client: compiled to WebAssembly for the web vault, the extension and the Windows and Linux app, and bound through UniFFI for the mobile apps and the Mac app.

| Path | What |
|---|---|
| `crates/core` | Crypto, item format, importers |
| `crates/server` | API server (axum, sqlx) that also serves the web vault |
| `web/` | Web vault (React, Vite) |
| `extension/` | Browser extension for Chrome, Firefox and Safari (Manifest V3, TypeScript) |
| `desktop/` | Desktop app for Windows and Linux (Tauri: Rust shell + the web vault) |
| `desktop/macos/` | Mac app (SwiftUI, shares `ios/` code) with its AutoFill and Safari extensions |
| `android/`, `ios/` | Mobile apps (Kotlin/Compose, SwiftUI) |
| `relay/` | Push relay for sign-in notifications (Cloudflare Worker) |
| `website/` | The project website (GitHub Pages) |
| `docs/` | Architecture, self-hosting guide, import formats |
| `scripts/` | Build, release and test helpers |

## Build from source

```bash
cargo test --workspace                       # crypto, importers and server API tests
scripts/build-wasm.sh web/src/wasm && (cd web && pnpm install && pnpm build)
scripts/build-wasm.sh extension/src/wasm && (cd extension && pnpm install && pnpm build)
scripts/build-wasm.sh web/src/wasm && (cd web && pnpm install) && (cd desktop && pnpm install && pnpm tauri dev)   # Windows and Linux app
scripts/build-macos-core.sh && (cd desktop/macos && xcodegen generate)   # Mac app: then open PassAuthAutoFill.xcodeproj, scheme PassAuthMac
docker build -t ghcr.io/fahed-alhammadi/passauth:latest . && docker compose up -d   # build and run the image locally
```

Requires Rust (stable, with the `wasm32-unknown-unknown` target), `wasm-bindgen-cli` matching the version in `Cargo.lock`, Node.js 26 and pnpm. The Windows and Linux app also needs the Tauri 2 system dependencies: WebView2 on Windows and webkit2gtk on Linux (`pnpm tauri dev` also runs on a Mac for development). The Mac app needs Xcode 27 and XcodeGen. A Debug build is called "PassAuth Dev" and has its own identifiers, so it never touches an installed PassAuth. Unsigned, it runs without AutoFill and without the shared sign-in; `desktop/macos/scripts/sign-dev.sh` signs it with the project's Developer ID certificate and development profiles, which aren't in the repository. For the Safari extension inside it, build `extension/dist-safari` first (`cd extension && pnpm build:safari`).

To try an extension build, open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose `extension/dist`.

The server, the extension, the desktop app and the two mobile apps each have their own version (five parts). Server versions are published as the Docker image `ghcr.io/fahed-alhammadi/passauth`, with their changes in [CHANGELOG.md](CHANGELOG.md); the desktop app as [GitHub releases](https://github.com/Fahed-Alhammadi/PassAuth/releases) tagged `vX.Y.Z`, which the installed app updates from; the extension and the mobile apps through their stores.

## Known limitations

- **No independent security audit yet.** The design is documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), including the limits it accepts on purpose.
- **iPhone and iPad:** beta on TestFlight, not in the App Store yet.
- **Windows:** the installer isn't code-signed, so SmartScreen warns on first run ("More info" → "Run anyway").
- **English only.** The apps and the web vault aren't translated yet.
- **Web vault only:** the admin page, and adding a security key for two-step login (every app can use one).
- **One server instance per database.** Sign-ins in progress, rate limits and live sync live in the server process, so PassAuth can't run behind a load balancer.
- **Safari and Firefox:** the extension can't detect a fully transparent layer placed over its in-page menu (Chrome can); it still fills only logins saved for that site.
- **Tests:** every test suite runs in CI on every push. AutoFill and passkey flows inside real Safari, Chrome and on real phones are tested by hand before releases, not in CI.

## Security

- **Sign-in:** OPAQUE, so your master password is never sent to the server. Guessing it from stolen server data is slowed by Argon2id, and blocked if you turn on the Secret Key. Two-step login by authenticator app, email code, security key or passkey (WebAuthn; added in the web vault, used in every app), or recovery code.
- **Keys:** Argon2id from your master password, optionally mixed with a 128-bit Secret Key that never leaves your devices.
- **Encryption:** every item has its own key and is sealed with XChaCha20-Poly1305, bound to its item and vault.
- **Sharing:** vault keys are sealed to each member's X25519 key, and every share and member list is signed (Ed25519, bound to the X25519 key). Apps check the signatures, remember the keys they've seen and refuse an older vault key, so a server can't plant a vault, add a member or roll a key back. Fingerprints let you confirm who you share with.
- **Vault records:** every vault carries an encrypted record of its items, chained by hashes from one version to the next. Apps check each answer from the server against it and warn when items are missing, deleted items come back, or a vault or an item is older than one they've already seen. After you restore your server from a backup, each device asks you once per changed vault to accept the server's copy.
- **Filling in web pages:** the extension's menu inside a page closes if the page covers, hides or moves it. Logins fill only on the site they were saved for; cards and identities fill only after your browser's own dialog asks you to confirm, which a page can't fake or hide.
- **Server:** runs as your PUID:PGID user on a read-only filesystem with no Linux capabilities (it starts as root only to prepare its data folder).
- **Admin page:** user name and password, optional two-step login with an authenticator app and recovery codes, and optionally reachable only from your own networks (`PASSAUTH_ADMIN_ALLOWED_NETWORKS`).

The full design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Support

Questions and bug reports: [GitHub Issues](https://github.com/Fahed-Alhammadi/PassAuth/issues). Please don't include passwords, codes or other vault contents. Security problems go privately through [SECURITY.md](SECURITY.md). More help: [support page](https://fahed-alhammadi.github.io/PassAuth/support.html).

## Contributing

Bug reports and ideas are welcome in [GitHub Issues](https://github.com/Fahed-Alhammadi/PassAuth/issues). For a change, open an issue first so we can agree on it, then a pull request: keep it focused, add tests for what it changes, and make sure `cargo test --workspace` and the checks of the parts you touched pass (see [Build from source](#build-from-source)). Crypto and protocol changes need a description in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). By contributing you agree that your work is released under the MIT License.

## License

PassAuth is released under the [MIT License](LICENSE).

Third-party components keep their own licenses:

- The passphrase word list is the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
- Site matching uses the [Public Suffix List](https://publicsuffix.org/) maintained by Mozilla and contributors, licensed under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/) (kept unchanged in `crates/core/src/site/public_suffix_list.dat`).
- The web vault, extension and website use the [IBM Plex](https://github.com/IBM/plex) fonts, licensed under the [SIL Open Font License 1.1](https://openfontlicense.org).
- Rust and JavaScript dependencies are under their own licenses (mostly MIT or Apache-2.0); see `Cargo.lock` and the `pnpm-lock.yaml` files.

Google Play and the Google Play logo are trademarks of Google LLC.

© 2026 Fahed Alhammadi. All rights reserved.
