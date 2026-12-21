# Security policy

PassAuth keeps people's passwords, verification codes and passkeys, so security reports get priority. Thank you for
helping keep PassAuth and its users safe.

## Supported versions

Only the latest release of each part gets security fixes. Please update before you report, and check that the
problem still exists there.

| Part | Supported | Where to get it |
|---|---|---|
| Server and web vault (container image) | Latest release | `ghcr.io/fahed-alhammadi/passauth:latest`, notes in [CHANGELOG.md](CHANGELOG.md) |
| Browser extension | Latest store version | [Chrome Web Store](https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan), [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passauth/) |
| Desktop app (Mac, Windows, Linux; Safari extension on Mac) | Latest release | [GitHub releases](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest) |
| Android app | Latest Google Play version | [Google Play](https://play.google.com/store/apps/details?id=io.passauth.app) |
| iPhone and iPad app | Latest TestFlight build | [TestFlight](https://testflight.apple.com/join/MGBhGbhp) |

Update the server with `docker compose pull && docker compose up -d`. The desktop app updates itself; the stores
update the extension and the phone apps.

## Reporting a vulnerability

**Please don't open a public issue for security problems.**

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/Fahed-Alhammadi/PassAuth/security/advisories/new)
(Security tab → *Report a vulnerability*). Only the maintainer can see it.

Please include:

- the affected part (server, web vault, extension, desktop app, Android or iPhone app) and its version (Settings →
  About in every app; the server's version is on the admin page);
- what an attacker can do, and what they need first (nothing, network access, a signed-in account, a vault member's
  account, control of the server);
- steps to reproduce, ideally against a fresh test server;
- any proof-of-concept code or requests.

Please **don't** include real passwords, Secret Keys, vault exports, session tokens or the address of a server that
holds real data. Test only against servers and accounts you own.

## What happens next

- You get an answer within a few days, saying whether the report is confirmed.
- Confirmed issues are fixed in a new release of each affected part, usually together with a GitHub security
  advisory. Server fixes are listed in [CHANGELOG.md](CHANGELOG.md), with a note when admins must act before or after
  updating.
- With your permission, you're credited in the advisory.
- Please keep the details private until a fixed release is out.

## Scope

PassAuth is built so that the server can't read your vault. A way for the server, or someone who controls it, to
read or change items unnoticed is in scope and especially welcome. How the design protects your data is described in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), together with the limits it accepts.

In scope:

- the cryptography in `crates/core` (key derivation, item encryption, sharing, signed rosters, vault records, Send,
  attachments, emergency access, sign-in approval);
- the server: its API, sign-in (password, two-step login, security keys, sessions, rate limits), the admin page,
  attachment storage and the push relay it calls;
- the web vault, the browser extension (filling, the inline menu, the save prompt, passkeys) and the desktop, Android
  and iPhone apps, including their AutoFill and passkey providers;
- the container image and the workflows in this repository that build and publish it and the apps.

Out of scope:

- problems that need the server's admin account to harm the same server's availability (the admin already controls
  it), unless they reveal vault contents;
- limits the design states openly in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), unless you find a way past what
  it describes;
- servers that ignore the setup advice below, for example reachable from the internet over plain HTTP;
- a device that is already compromised (malware, a malicious browser extension with full page access, an unlocked
  device in someone else's hands);
- your reverse proxy, TLS setup or operating system;
- denial of service through sheer traffic volume;
- reports from automated scanners without a working example.

## Running PassAuth safely

PassAuth is self-hosted, so the admin's setup matters as much as the code:

- **Use HTTPS.** Put PassAuth behind a reverse proxy with TLS and set `DOMAIN` to the address people open (see the
  [self-hosting guide](docs/SELF_HOSTING.md)). Security keys and passkeys need it.
- **Don't expose the HTTP port directly.** With the proxy on the same host, publish it only there:
  `"127.0.0.1:8080:8080"` in `docker-compose.yml`. Set `TRUSTED_PROXIES` to your proxy and nothing wider.
- **Protect the admin page.** Set a long, unique `PASSAUTH_ADMIN_PASSWORD` (or keep it in a Docker secret with
  `PASSAUTH_ADMIN_PASSWORD_FILE`), turn on two-step login for the admin page, and limit it to your own networks with
  `PASSAUTH_ADMIN_ALLOWED_NETWORKS`.
- **Close sign-ups** on the admin page once everyone who should have an account has one, or limit them to your email
  domains.
- **Keep the hardened container settings** from `docker-compose.yml` (`cap_drop: [ALL]`, the three `cap_add`
  capabilities, `no-new-privileges`), and never mount the Docker socket.
- **Back up the data folder** and keep the backups as safe as the server: they hold encrypted vaults and account
  data.
- **Keep every part updated**: the server and the apps. Read the changelog before you update the server.
