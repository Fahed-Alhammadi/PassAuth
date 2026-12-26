# All features

The full list of what PassAuth does, and [what it doesn't do](#known-limitations). How to use it: [Everyday use](guides/everyday-use.md) and
[The apps](guides/apps.md).

## Your vault

- Logins with several websites, verification codes and passkeys; secure notes, cards, identities and SSH keys
- Custom fields, folders, favorites and trash
- Move, restore or delete several items at once, and rename folders, in the web vault and the desktop app
- File attachments, encrypted on your device before they are uploaded (up to 100 MB each, unless the admin changes it). On iPhone and iPad they
  open inside the app
- Item history: earlier versions of an item, 10 by default, to look back at an old password and restore it in the web vault
- An edit you didn't finish comes back after PassAuth locked (iPhone and iPad, for 10 minutes)
- A generator for passwords and passphrases in every app, with the EFF word list. The browser extension also lists the ones you
  used lately until it locks
- A profile picture that is encrypted like your items, so the server can't see it
- Unlock the browser extension with your computer's fingerprint, face or device PIN check, if you turn it on (Chrome, Edge and Brave;
  Firefox and Safari don't offer it to extensions, a PIN works there)
- Or unlock the extension with a PIN of 6 or more digits, also after a browser restart. Your server counts the wrong tries and turns the PIN
  off after 5, so a copied browser profile can't be used to guess it (extension 0.22 and server 0.24 or later)
- Several accounts in the extension and the phone apps, up to five, on the same or different servers. AutoFill on iPhone and iPad uses the account that is active in the app

## Filling and saving

- Menu under login fields, right-click menu, toolbar and keyboard shortcuts in the browser
- System AutoFill on Mac, iPhone and iPad, and autofill on Android
- Passkeys: create them and sign in with them, also from the menu under a website's user name field (Chrome, Edge and Firefox)
- Setup keys for verification codes read from the website's QR code: with the phone's camera, from the page (browser extension,
  not in Safari) or from a picture (web vault and desktop app)
- Verification codes copied after filling
- Offers to save new logins, update changed passwords, or add a site to a login you already have. The browser extension also offers a
  login you typed while it was locked, once you unlock it
- Rules for which addresses a login belongs to: base domain, host, starts with, exact or regular expression
- Logins fill only on the site they were saved for. From the menu inside a page, cards and identities fill only after your
  browser's own dialog asks you to confirm; from the extension's popup they fill at once

## Sharing

- Share vaults with family or a team, with people who can edit or only view
- Every share is signed by the person who made it and checked by your apps
- Fingerprints to confirm who you share with
- **Send:** a text through an encrypted link that expires, with a password if you like
- **Emergency access:** view-only access to your personal vaults for a person you trust, after a waiting period you choose. The web
  vault and the phone apps, iPhone and Android, show a waiting request above your items. A vault you shared before counts as
  personal again once everyone is out and it has a new key; PassAuth names a vault that still needs one

## Checking and getting back in

- **Password health:** weak and reused passwords, found on your device
- **Breach check** against Have I Been Pwned, which gets only the first five characters of each password's hash
- **Duplicate logins** can be combined in the web vault and the desktop app
- **Emergency Kit** to print, with your server's address, your email and your Secret Key; you can save it again in the web vault and on
  iPhone and iPad
- **Sign in with another device:** approve a new device from one you're signed in on, with a matching phrase and a code
- Change your email address: PassAuth sends a code to the new one, tells the old one, and people you share vaults with see that you moved
- Two-step login with an authenticator app, an email code, a security key or a passkey, and recovery codes
- A list of signed-in devices that you can sign out

## Moving in and out

- Import JSON (including password-protected and the zip with attachments, without its files), CSV, `.1pux` and KDBX exports (with a password, a key file or both); the [list of formats](IMPORT_FORMATS.md)
- Export your vault at any time, unless the server's admin turned it off

## The server

- One small container with the web vault built in, for `amd64` and `arm64`. The database is SQLite, or PostgreSQL if you prefer
- Runs as your own user on a read-only filesystem, with no Linux capabilities left after the start
- Admin page: users, invitations, sign-ups, email, limits, storage quotas, policies and an activity log that never holds vault contents
- The admin page can have its own two-step login and be open only to your networks
- Policies: require two-step login or a Secret Key, a minimum master password length, the longest time a vault stays open
- Live sync between devices, and push notifications to phones for sign-in requests
- Every setting can come from a file ([Docker secrets](SELF_HOSTING.md#docker-secrets))
- A backup command that makes a consistent copy while PassAuth runs

Every setting is explained in [Self-hosting](SELF_HOSTING.md).

## Security

- **Sign-in:** OPAQUE, so your master password is never sent to the server. Guessing it from stolen server data is slowed by Argon2id,
  and blocked if you turn on the Secret Key. Two-step login by authenticator app, email code, security key or passkey (WebAuthn; added in
  the web vault, used in every app), or recovery code.
- **Keys:** Argon2id from your master password, optionally mixed with a 128-bit Secret Key that never leaves your devices.
- **Encryption:** every item has its own key and is sealed with XChaCha20-Poly1305, bound to its item and vault.
- **Sharing:** vault keys are sealed to each member's X25519 key, and every share and member list is signed (Ed25519, bound to the X25519
  key). Apps check the signatures, remember the keys they've seen and refuse an older vault key, so a server can't plant a vault, add a
  member or roll a key back. Fingerprints let you confirm who you share with.
- **Vault records:** every vault carries an encrypted record of its items, chained by hashes from one version to the next. Apps check each
  answer from the server against it and warn when items are missing, deleted items come back, or a vault or an item is older than one
  they've already seen. A vault starts its record when the apps of all members who can edit it
  [are recent enough](SELF_HOSTING.md#vaults-that-dont-start-keeping-a-record-of-changes). After you restore your server from a backup,
  each device asks you once per changed vault to accept the server's copy.
- **Filling in web pages:** the extension's menu inside a page closes if the page covers, hides or moves it. Logins fill only on the site
  they were saved for; cards and identities picked in that menu fill only after your browser's own dialog asks you to confirm and lists what goes in,
  which a page can't fake or hide. From the toolbar and the right-click menu they fill at once.
- **Server:** runs as your PUID:PGID user on a read-only filesystem with no Linux capabilities (it starts as root only to prepare its data
  folder).
- **Admin page:** user name and password, optional two-step login with an authenticator app and recovery codes, and optionally reachable
  only from your own networks (`PASSAUTH_ADMIN_ALLOWED_NETWORKS`).

### What the server can see

Your email address (and the ones you had before), the name you add, how many items you have, their types and when they change, which vaults you share and with whom,
your IP address when a device connects, the websites whose icons you ask it to fetch (icons can be turned off),
and whether a browser has a PIN set and when that PIN is used after a restart (never the PIN).

The full design, with the limits it accepts on purpose, is in [Architecture](ARCHITECTURE.md).

## Known limitations

- **No independent security audit yet.** The design is documented in [Architecture](ARCHITECTURE.md), including the limits it accepts on
  purpose.
- **iPhone and iPad:** beta on TestFlight, not in the App Store yet.
- **Windows:** the installer isn't code-signed, so SmartScreen warns on the first run ("More info", then "Run anyway").
- **Changing your email address** works in the web vault and the desktop app; the phone apps and the extension follow the change. Your old
  address keeps signing you in, and your server keeps it for your account until its admin releases it or the account is deleted. Letters
  outside the basic Latin alphabet aren't possible in the new address.
- **English only.** The apps and the web vault aren't translated yet.
- **After an email change on a phone:** signing in there once more with the old address asks for the Secret Key, if you use one.
- **Desktop app:** it needs your server to open the vault; the extension and the phone apps also work without it. "On system lock" is
  offered on Linux only where the desktop tells PassAuth about its screen lock.
- **Not in the phone apps:** creating and sharing vaults, and importing. The phone apps open the web vault for that.
- **Slow connections:** a file has to reach the server within one minute plus one second for every 32 KB. Below about 260 kbit/s, larger
  files are refused (at 100 kbit/s from about 1.2 MB). This keeps slow uploads from blocking everyone else's.
- **Very large vaults:** the web vault and the desktop app can give a vault of any size they can load a new key (tested with 100 MB of
  items). The phone apps send people to them for a vault above about 60 MB. AutoFill on iPhone and iPad gets little memory from iOS:
  when a vault is too large for it, it says so.
- **Web vault only:** the admin page, and adding a security key for two-step login (every app can use one).
- **One server instance per database.** Sign-ins in progress, rate limits and live sync live in the server process, so PassAuth can't run
  behind a load balancer.
- **Safari and Firefox:** the extension can't detect a fully transparent layer placed over its in-page menu (Chrome can); it still fills
  only logins saved for that site.
- **Tests:** some things are tested by hand, not on every change. See [What was tested](tested.md).
