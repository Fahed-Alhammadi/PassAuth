<h1 align="center">
  <a href="https://fahed-alhammadi.github.io/PassAuth/"><img src="docs/assets/header.png" alt="PassAuth: you can read it, your server can't. One login, readable on the phone and sealed on the server." width="100%"></a>
</h1>

<p align="center">
  <b>The password manager that doesn't trust its own server.</b><br>
  You host it yourself. Logins, verification codes and passkeys, with apps for your browser, computer and phone.
</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/github/v/tag/Fahed-Alhammadi/PassAuth?filter=server-*&label=server&color=0866ED" alt="Latest server version"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/releases/latest"><img src="https://img.shields.io/github/v/release/Fahed-Alhammadi/PassAuth?label=desktop&color=0866ED" alt="Latest desktop app release"></a>
  <a href="https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan"><img src="https://img.shields.io/chrome-web-store/v/pnofinkalfnjjgofaikljeikjaoogaan?label=extension&color=0866ED" alt="Extension version in the Chrome Web Store"></a>
  <a href="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/core.yml"><img src="https://github.com/Fahed-Alhammadi/PassAuth/actions/workflows/core.yml/badge.svg?branch=main" alt="Core and server checks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-082052" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="https://fahed-alhammadi.github.io/PassAuth/">Website</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="CHANGELOG.md">What's new</a> ·
  <a href="SUPPORT.md">Get help</a>
</p>

---

Your passwords open everything you have, and most password managers keep them on a company's computers. PassAuth keeps them on yours.
You run one small container at home or on a rented server, and your devices sync through it. Everything is encrypted before it leaves a
device, so somebody who breaks into that server can't read a single login.

> **Status:** every part is before version 1.0. PassAuth is in daily use and gets regular releases, but it has had no independent security
> audit yet, and the iPhone and iPad app is in beta on TestFlight. Keep an export of your vault as a backup of your own.

## Contents

- [Why PassAuth](#why-passauth)
- [Quick start](#quick-start): [install the server](#install-the-server), [get the apps](#get-the-apps), [desktop app](#desktop-app)
- [Features](#features), [how it works](#how-it-works), [updating](#updating) and [backup](#backup-and-restore)
- [Documentation](#documentation), [screenshots](#screenshots), [development](#development), [security](#security), [support](#support),
  [contributing](#contributing) and [license](#license)

## Why PassAuth

- **The server can't read your vault.** Items are sealed on your device, including their names and website addresses. Your master password
  is never sent.
- **It notices a dishonest server.** Shares are signed and every vault keeps a record of its items. Your apps warn you when a server adds a
  member, hides a change or serves an older copy.
- **It fills everywhere.** An extension for Chrome, Firefox and Safari, and apps for Mac, Windows, Linux, Android, iPhone and iPad.
- **It is small.** One container with the web vault built in, two short files to set up, SQLite by default and PostgreSQL if you prefer.
- **You can leave.** Import from other password managers, export at any time, and read all of the code. MIT licensed, nothing to pay.

## Quick start

### Install the server

You need a machine with Docker and Docker Compose. Get the two files:

```bash
mkdir passauth && cd passauth
curl -fsSLO https://raw.githubusercontent.com/Fahed-Alhammadi/PassAuth/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/Fahed-Alhammadi/PassAuth/main/.env.example -o .env
```

Open `.env` and set your own admin password, at least 12 characters long. `PUID` and `PGID` are the numbers that `id -u` and `id -g`
print. Then start PassAuth:

```bash
docker compose up -d
```

Open `http://localhost:8080` on the same machine and create your account. The admin page, for users, invitations and email, is at
`/admin`.

> [!IMPORTANT]
> The apps connect only over HTTPS, so your server needs a domain and a reverse proxy before you use it from other devices. The
> [HTTPS part of the guide](docs/SELF_HOSTING.md#https) shows a setup of three lines. And write your master password down somewhere safe:
> nobody can recover it for you.

### Get the apps

| Where | Get PassAuth |
| --- | --- |
| **Chrome, Edge, Brave** and other Chromium browsers | [Chrome Web Store](https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan) |
| **Firefox** | [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passauth/) |
| **Android** 14 or later | [Google Play](https://play.google.com/store/apps/details?id=io.passauth.app&hl=en) |
| **iPhone and iPad**, version 17 or later | [TestFlight beta](https://testflight.apple.com/join/MGBhGbhp). Not in the App Store yet |
| **Mac, Windows, Linux** | The desktop app, below |

Sign in with your server's address, your email and your master password. [The apps](docs/guides/apps.md) shows how to turn on autofill on each
system.

### Desktop app

| System | Download |
| --- | --- |
| **macOS** 14 or later | [PassAuth-macOS.dmg](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-macOS.dmg). Brings Touch ID, AutoFill and the Safari extension |
| **Windows**, 64-bit | [PassAuth-Windows-x64-setup.exe](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Windows-x64-setup.exe). Not code-signed: on the first run choose **More info**, then **Run anyway** |
| **Linux**, x86_64 | [AppImage](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.AppImage), [.deb](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-amd64.deb) or [.rpm](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.rpm) |

Using version 0.19 on a Mac? It doesn't find updates any more: [download the new one once](docs/guides/apps.md#updates).

## Features

### Sign in without typing

<img src="docs/assets/fill.png" alt="The email field of a shop's sign-in page with the PassAuth menu open under it, offering the saved login Copperleaf" width="100%">

- Choose a login from the menu under the field, with a keyboard shortcut or from the right-click menu
- Logins fill only on the site they were saved for, so a fake page gets nothing
- Verification codes are copied after you fill, ready to paste
- Create passkeys and sign in with them, and save new logins as you go

### Keep everything in one place

<img src="docs/assets/vault.png" alt="The desktop app with a list of logins, and Northwind Mail open: username, hidden password, a verification code with six seconds left, website and attachments" width="100%">

- Logins, cards, identities, secure notes and SSH keys, sorted in folders. Tidy up several at once
- Files attached to the item they belong to, encrypted before they are uploaded
- Earlier versions of an item, to look back at an old password
- Import from other password managers: JSON, CSV, `.1pux` and KDBX, also with a key file

### Take it with you

<p align="center">
  <img src="docs/assets/iphone-vault.png" width="260" alt="The vault on an iPhone, with favorites and the list of all items">
  <img src="docs/assets/iphone-generator.png" width="260" alt="The password generator on an iPhone">
  <img src="docs/assets/android-vault.png" width="260" alt="The vault on Android, with two favorites and the list of all items">
</p>

- Unlock with your fingerprint or face, also the extension in Chrome, Edge and Brave ([what was tested](docs/tested.md))
- Fill through the phone's own autofill, also when the server is out of reach
- Approve a new device from one you're already signed in on

### Share it, check it, get back in

<img src="docs/assets/health.png" alt="Password health: two reused and two weak passwords among nine logins, and a button to check for exposed passwords" width="100%">

- Share a vault with family or a team. Every share is signed, so the server can't add anybody
- Send a text to anyone through an encrypted link that expires
- Find weak, reused and exposed passwords without sending them anywhere
- Print an Emergency Kit, and choose somebody who may ask for access in an emergency

[**See the full list of features**](docs/features.md), with the [known limitations](docs/features.md#known-limitations).

## How it works

```mermaid
flowchart LR
    devices["<b>Your devices</b><br>browser, computer, phone<br>readable after you unlock"]
    server[("<b>Your server</b><br>stores what<br>it can't read")]
    push["<b>Push relay</b><br>wakes your phones for<br>a sign-in request"]
    devices <-->|"sealed items"| server
    server -.-> push
```

Your master password makes the keys on your device, and proves who you are without being sent. Every item is sealed with its own key before
it goes to the server. The server passes sealed items on to your other devices, and each app checks what comes back against signatures and
the vault's own record.

What goes out to others: your server fetches website icons, sends email if you set it up, and asks a small push relay run by this project to
wake your phones for a sign-in request. The relay never learns your account or anything in your vault. The desktop app looks on GitHub for
updates, and the breach check asks Have I Been Pwned when you press the button. You can turn each of these off.
[What the server can see](docs/features.md#what-the-server-can-see).

## Updating

```bash
docker compose pull && docker compose up -d
```

Read [CHANGELOG.md](CHANGELOG.md) first: an entry says **Before you update** when you have to do something. Update the server before the apps.
Going back to an older server doesn't work once a newer one has upgraded the database, so make a [backup](#backup-and-restore) before. The
apps update through their stores, and the desktop app updates itself.

## Backup and restore

Everything is in the `data` folder. This makes a consistent copy while PassAuth keeps running:

```bash
docker compose exec passauth passauth-server backup /data/passauth-backup-$(date +%F).db
```

Copy the file and the `.attachments` folder next to it, if there is one, to another machine, and keep them as safe as the server: they hold
every encrypted vault and the server's sign-in key. [Back up](docs/SELF_HOSTING.md#back-up) explains how to restore, and what to do with
PostgreSQL.

## Documentation

| | |
| --- | --- |
| [Self-hosting](docs/SELF_HOSTING.md) | Install, HTTPS, email, push notifications, updates, backups, [every setting](docs/SELF_HOSTING.md#configuration-reference) and [Docker secrets](docs/SELF_HOSTING.md#docker-secrets) |
| [The apps](docs/guides/apps.md) | What each app does, how to turn on autofill, AutoFill and Safari on a Mac |
| [Everyday use](docs/guides/everyday-use.md) | Fill, save, share, export, the Emergency Kit, and [import](docs/IMPORT_FORMATS.md) field by field |
| [All features](docs/features.md) | The full list, security in short, and the known limitations |
| [What was tested](docs/tested.md) | What runs on every change, what is tried by hand, and what isn't tested |
| [Architecture](docs/ARCHITECTURE.md) | The complete design: cryptography, protocol and every client |

## Screenshots

<details>
<summary><b>Show more of PassAuth</b></summary>

<img src="screenshots/windows/vault-dark.png" alt="The desktop app on Windows in dark mode" width="100%">

<p align="center">
  <img src="website/assets/popup-vault.png" alt="The browser extension's popup with the login for the open site, favorites and all items" width="260">
  <img src="screenshots/ios/iphone-6.3/02-login.png" alt="A login on an iPhone with its username, hidden password and verification code" width="260">
  <img src="screenshots/ios/iphone-6.3/06-password-health.png" alt="Password health on an iPhone" width="260">
</p>

</details>

All pictures show real screens with made-up logins. More are in [`screenshots/`](screenshots/).

## Development

Rust for the shared core and the server, React and TypeScript for the web vault and the extension, Tauri 2 for the desktop app, SwiftUI for
iPhone and iPad, Kotlin with Jetpack Compose for Android. `cargo test --workspace` runs the tests of the core and the server.
[CONTRIBUTING.md](CONTRIBUTING.md) has the setup of every part, the checks and a map of the code.

Thank you to the people behind [RustCrypto](https://github.com/RustCrypto), [opaque-ke](https://github.com/facebook/opaque-ke),
[axum](https://github.com/tokio-rs/axum), [sqlx](https://github.com/launchbadge/sqlx), [React](https://react.dev) and [Tauri](https://tauri.app).

## Security

Found a weak spot? Please [report it privately](https://github.com/Fahed-Alhammadi/PassAuth/security/advisories/new), not in an issue.
[SECURITY.md](SECURITY.md) says what happens then, and how to run your server safely.

## Support

Questions and problems go to [GitHub Issues](https://github.com/Fahed-Alhammadi/PassAuth/issues). [SUPPORT.md](SUPPORT.md) has a few things to
look at first, which often solve it. Please never post passwords, codes or other vault contents.

## Contributing

Bug reports, ideas and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and please keep to the
[code of conduct](CODE_OF_CONDUCT.md).

## License

PassAuth is free and open source under the [MIT License](LICENSE), and comes without warranty of any kind. What it is built with keeps its own
license: the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation
([CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/)), the [Public Suffix List](https://publicsuffix.org/) by Mozilla and contributors
([MPL 2.0](https://mozilla.org/MPL/2.0/), unchanged in `crates/core/src/site/public_suffix_list.dat`), the
[IBM Plex](https://github.com/IBM/plex) fonts ([OFL 1.1](https://openfontlicense.org)), and the libraries in `Cargo.lock` and the
`pnpm-lock.yaml` files, mostly MIT or Apache-2.0.

© 2026 Fahed Alhammadi. All rights reserved.
