# Changelog

Changes to the PassAuth server and web vault, newest first. Each version is published as the Docker image `ghcr.io/fahed-alhammadi/passauth:X.Y.Z`, and `:latest` always points to the newest one. Update with `docker compose pull && docker compose up -d`.

The desktop app has its own releases on GitHub; the browser extension and the mobile apps show their changes in their stores.

Write the changes of the next server release under **Unreleased** as they land: a bold one-line summary first, a **Before you update** note when you must do something, then the details. `scripts/release.sh server X.Y.Z` turns it into the new version's entry.

<!-- scripts/release.sh server X.Y.Z turns the Unreleased section below into the new version. -->

## Unreleased

## 0.25.0 (2026-12-30)

**A new look, safer invitations, and fixes from an outside security review.**

**Before you update:**

- Make a backup first. This version changes the database (migration 24), and an older server can't open it afterwards. Going back needs that backup.
- If your server has no email set up, or doesn't ask new accounts to confirm their address, a new invitation works only through its full link. The admin page shows that link once, when you invite someone; "New link" makes another. Invitations made before the update keep working.

**New**

- The web vault has a new look: clear panels on a soft field of colour, in light and dark. The logo, your account and a switch between light, dark and the system's setting stay in view while the sidebar scrolls. If your device asks for less transparency or more contrast, the panels are solid.

**Security**

- An invitation holds a secret now. Until now, on a server without email, anyone who knew an invited address could register it first. Where the address is confirmed by email, an account made without the link can't sign in until that is done, and the invited person can still register with their link.
- If someone else was the first to sign the member list of a vault you own, PassAuth shows you every member before you sign, and asks before it takes a new key from them.
- Only a vault's owner can make someone an admin, also in vaults that aren't signed yet.
- The vault also locks after the lock time while the admin page is open, and a sign-in left at its second step is dropped.
- An export is written with the items as they are at that moment, and not at all once the vault has locked.
- A lock also removes a printed Emergency Kit, a copy waiting for Send and the names of failed uploads from the page.
- Shortening the session lifetime also ends open connections and notifications.
- Two-step methods changed at the same moment can no longer leave an account without the one your server requires.
- Password guesses on a Send are counted correctly when many arrive at once.
- Replacing a vault key can't be used to get around the storage limit or the free disk space. Removing someone from a vault still works when the disk is nearly full, except for very large vaults, which get their new key in parts. Saved website icons respect the free disk space too.
- Confirmation emails to one address are limited to 5 an hour. New accounts and invitations refuse addresses with invisible characters or a second @.

**Fixed**

- When you confirm an emergency contact, the fingerprint to compare now comes before the warnings, so it is in view on a small screen.
- After you ended a contact's emergency access, their card no longer says only that you rejected their request.
- An item and a settings page open at their top, however far the one before was scrolled.
- With an item open, **All items** stays marked in the sidebar.
- In a narrow window the fields of the item form go under each other, and the Tab key never stops behind the bar with **Save changes**.
- An emergency contact you removed is shown as removed, never as ready, when an older list comes back from the server.
- In Windows' high contrast themes, switches, dialogs and what is selected can be seen.
- While a file is being uploaded, several items are being changed or a vault gets its new key, **Lock**, **Sign out** and **Change server** ask first. Until now only an import and an unsaved item did.
- The preview of combined logins follows your website icon setting.
- A form asks before another vault you chose or picked files are lost, and copying the same secret again keeps its full 30 seconds.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.24.0...server-0.25.0)

## 0.24.0 (2026-12-26)

**The browser extension's PIN can keep working after a browser restart.**

**Before you update:**

- Make a backup first. This version changes the database (migration 23), and an older server can't open it afterwards. Going back needs that backup.

**New**

- The browser extension (0.22.0 or later) can unlock with its PIN after the browser was closed. The server helps: it holds one part of the key, gives it only for the right PIN and turns the PIN off after 5 wrong ones in a row, so a copied browser profile can't be used to guess the PIN. The server never gets the PIN and can't open a vault with its part. A PIN set earlier has to be turned off and set again once.
- A PIN ends with its session: when you sign that browser out from another device, when the master password or Secret Key changes, and when an admin signs the user out or disables the account.
- The activity log shows when a PIN was turned on or off, and when it was turned off after too many wrong ones.
- `passauth-server backup` leaves these PINs out of the copy, and `reset-sync` removes them. After a restore, people set their PIN again.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.23.0...server-0.24.0)

## 0.23.0 (2026-12-26)

**Change your email address, see emergency requests in the web vault, and remove people from very large vaults.**

**Before you update:**

- Make a backup first. This version changes the database (migrations 19 to 22), and an older server can't open it afterwards. Going back needs that backup.
- If `IP_HEADER` is set, check `TRUSTED_PROXIES`. Set it to exactly the addresses of your proxies when two proxies on private addresses stand in a row, when your proxy adds to the header instead of replacing it, when you use `PASSAUTH_ADMIN_ALLOWED_NETWORKS`, or when you don't trust everyone on your home network. Without it, visitors from your home network can count as the inner proxy: they share one rate limit, and the allowed networks can shut you out of the admin page or let everyone at home in. See [HTTPS](docs/SELF_HOSTING.md#https).
- While email is off on the server, accounts that never confirmed their address can sign in, also when you require a confirmed address.
- Giving a vault above 8 MB a new key, also when someone is removed from it, needs free disk space of about two and a half times the vault's size, on top of the free-disk reserve.
- The Docker image is now based on Debian 13. There is nothing to do, unless you build your own image on top of it: then rebuild it.

**New in the web vault**

- Change your email address under Settings → Account. If the server can send email, PassAuth sends a code to the new address and tells the old one. The old address keeps signing you in if it was confirmed, and nobody else on the server can take it. People you share vaults with see "now uses" and the new address; older apps say "listed by your server as". Your keys and fingerprint stay the same.
- When an emergency contact asks for access, a notice stays above your items until you answer. The Emergency access page shows the key fingerprint to compare, and it stays in Settings when the server has the feature turned off, so you can still reject a request or remove a contact.
- Removing someone from a large vault, or replacing its key, works in parts, also behind a proxy that accepts only small requests. It shows its progress and can be stopped. The person keeps access until it is done. If it can't be done now, you can take the person's access away first.
- PassAuth asks before unsaved changes to an item are lost, and before Lock or Sign out stops a running import.
- Select several items to move, trash, restore or delete them. Empty the trash at once, and undo a move to the trash. The trash says when items are deleted for good.
- Rename or remove a folder; its items stay.
- Share is on your items and vaults, and a member's access can be changed in the member list, which updates by itself.
- Choose when the web vault locks: after 1, 5 or 15 minutes, within the server's limit.
- Search also looks in notes, folders, custom field names, card names and identities, never in passwords or other hidden values.
- A new item goes into the vault, folder or type you have open, and the form says where it is saved.
- Read from a picture takes the setup key for verification codes from a screenshot of the QR code. The picture stays on your device.
- The generator opens from the item form with a preview, remembers its options, takes a typed length and can save a password as a new login.
- The sign-in page says which entries can be wrong, sends a new confirmation link and has a "Can't sign in?" help. Two-step login by email has a clear button to send the code.
- On phones, a More page holds Lock, Password health, Send, Import, Export, Trash and Sign out.
- Settings have clearer names: Lock after, Website matching, Setup key.
- Keyboard: opened items and forms get the focus, and there is a "Skip to content" link.

**Import and export**

- KDBX databases that use a key file can be opened, with or without a password. The zip export with attachments is read, without its files.
- Setup keys for verification codes, websites, tags, earlier passwords and unknown CSV columns are kept. The preview lists what could not be kept.
- Deleted KDBX entries no longer come back as logins. Secure notes and nested folders from CSV files arrive as notes and folders. Cards and identities no longer hold values twice, and the numbers and PINs of bank accounts, cards, licences and passports are hidden.
- You can use other pages while an import runs. An import that stops can continue without duplicates, as long as you stay on the import page.
- A wrong password is no longer reported as a broken file, and damaged or far too large files get a clear message. Limits: 500,000 items in one file, and folder names of 500 characters.
- The export page says which items a file leaves out. Website addresses with a comma stay whole in a CSV file.

**New for admins**

- The Overview lists what is left to set up on a new server, and warns when `DOMAIN` doesn't lead to the address people open. The test email has a button that opens the server.
- Every invitation has a link to copy and can be sent again. The page says when the email wasn't sent, and why. An address that already has an account is refused.
- Search and filter users, send a new confirmation link, mark an address as confirmed, and release a user's former address.
- One save button for everything on the Features page.
- The page says when the admin token is stored as plain text, or when the server can't store attachments.

**Fixed**

- A new Secret Key can no longer get lost when the connection drops. PassAuth keeps showing it until you confirm that you saved it.
- A lost connection while an app renews its sign-in no longer signs you out, as long as the app tries again within a minute.
- A long save or a database error during sign-in no longer uses up a recovery code or another code: the same one works on the next try.
- SQLite: while a very large vault gets a new key on a slow disk, reading, syncing and the health check go on. A sign-in that has to wait longer than 10 seconds is told that the server is busy, and nobody is signed out.
- Empty trash and Delete forever never delete an item that was restored on another device.
- Saving again after a lost connection no longer says that another device changed the item, and no password is lost from its history.
- If a new item was saved although an error was shown, and it was changed on another device since, saving the form again asks which version to keep. Two open forms of one item ask as well.
- A form stays open when its item is moved to the trash or deleted elsewhere, and you can save what you typed as a new item.
- An item that was changed on another device is not moved, trashed or deleted for good before you have seen that change.
- A passkey, website or tag from a save that seemed to fail is no longer pushed out by the next save, and a file you attached is no longer deleted when only the server's answer got lost.
- If the web vault locks while an item is being saved, the unlock page tells you to check that item.
- If the answer to a new master password gets lost, PassAuth says that the change may have been made.
- Unlocking says when the server can't be reached or is busy, instead of calling your password wrong.
- "Mark as verified" no longer hangs, and "Verify…" no longer warns about changed keys for someone you see for the first time.
- When removing someone from a vault fails, PassAuth always says so.
- A slow save no longer closes the item you opened meanwhile.
- Emergency access works again for a vault you shared before. Once everyone is removed and the vault has a new key, you can confirm a contact, and contacts you confirmed earlier get the vault back. If someone who was in it may still know its key, PassAuth names the vault and asks you to replace its key first.
- After you remove an emergency contact, PassAuth names every vault that didn't get a new key.
- The fingerprint to compare with an emergency contact is the right one now. The text pointed to a different one before.
- Send links have a Try again button after a connection problem.
- The web vault catches up as soon as the connection is back.
- When the server is busy saving a large change, the web vault says so and you stay signed in. The page of a Send says it too.
- A short message such as "Item saved" no longer blocks the button under it.
- Admin page: the list of users fits its page, also in a narrow window. The two-step state stands under each name.
- Small texts: the trash asks you to select an item when it has some, an invitation names its signer once, and the note about security keys in the apps says what your server needs.
- A shared vault that waits for your OK can still be accepted after a sync that couldn't check it.
- A new account opens its vault right away when the server doesn't require a confirmed address.
- Near the storage limit, history no longer stops you from saving a password: the item's own oldest versions make room for it.
- An invitation to an account that was just being deleted no longer blocks key replacement. Vaults already affected are repaired and ask for a new key.
- Docker: `DATABASE_URL_FILE`, `BIND_FILE` and `WEB_VAULT_DIR_FILE` work, and a database restored as root is given to `PUID:PGID` at start.
- Names in Arabic and other scripts can be up to 100 letters long. Website icons come back a few minutes after a network problem. An empty `LOG_LEVEL=` line means info again.

**Security**

- Lock and Sign out take effect at once, also while a sign-in is still running or the server doesn't answer. The automatic lock counts the time your computer was asleep.
- Emergency access is not granted while the owner's account is disabled. The waiting period starts again when the account is enabled.
- A new master password also ends sign-ins that are still under way, and removing a two-step method ends the ones waiting for it.
- Stricter limits for two-step codes and for the emails that carry them. After 10 wrong 6-digit codes in an hour, the admin page pauses these codes for an hour; a recovery code still works.
- New limits for vault invitations, vault names and new vaults.
- The new-device email is also sent when all your old devices were forgotten.
- The item list no longer shows the text of secure notes.

**Changed**

- The web vault no longer promises to clear the clipboard after 30 seconds, because browsers often don't allow it.
- API: while the database is busy with a long write, the answer is 503 with the code `busy` and a `Retry-After` header.
- API: the answer to removing a member no longer has `rotation_required`, and the admin user list no longer has `items`; `item_count` stays.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.22.1...server-0.23.0)

## 0.22.1 (2026-12-22)

**An account can be deleted before setting up two-step login.**

- When the server requires two-step login, someone without a method can now delete their account (after confirming the master password) without setting one up first. Before, they could only set one up or sign out.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.22.0...server-0.22.1)

## 0.22.0 (2026-12-21)

**Docker secrets: every setting can come from a file, now also one only root can read.**

**Before you update:** if your `.env` (or compose file) sets a setting both directly and with `_FILE`, for example `PASSAUTH_ADMIN_PASSWORD` and `PASSAUTH_ADMIN_PASSWORD_FILE`, remove one of them: the server now refuses to start with both. Before, the file silently won. A secret file must not be empty, and spaces at its start or end now count as part of the value.

- Docker image: `PASSAUTH_ADMIN_PASSWORD_FILE` and the other `<NAME>_FILE` settings are read when the container starts, while it is still root, so a secret file only root can read works. A file only `PUID` can read works too.
- The server now stops with a one-line error (exit code 64) when a setting and its `_FILE` form are both set, when the file can't be read or when it is empty, and it removes the `_FILE` variables once read. One trailing line ending (also a Windows one) is removed from the file; spaces are kept.
- `.env.example` and the self-hosting guide show how to use Compose secrets.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.21.2...server-0.22.0)

## 0.21.2 (2026-12-18)

**Web vault: the browser extension leaves the item editor alone.**

- Web vault: the browser extension no longer shows its fill icon in the item editor, and no longer offers to save a login you just saved in the vault for the vault's own address. The sign-in and unlock pages still fill as before.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.21.1...server-0.21.2)

## 0.21.1 (2026-12-15)

**Sign-in renewal fix and a note when the desktop app has no keychain.**

- Sign-in: when saving the device's "last seen" time fails after a session renewal, the app still gets its new tokens. Before, the app kept its old token, and its next try ended the whole session.
- Desktop app's web vault: Settings → Preferences → "This app" says when the computer has no keychain service and secrets are kept in memory only.
- Updates: the Node base image, web dependencies and Rust dependencies (minor versions).

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.21.0...server-0.21.1)

## 0.21.0 (2026-12-14)

**New About page in the web vault and email library security fixes.**

- Web vault: new About page under Settings (version you can copy, help, feedback, website, source code, changelog, privacy policy). The MIT license and the third-party notices open inside the vault.
- Docker image: the web vault build now includes the license texts.
- Security: the email library is updated to lettre 0.11.26, which fixes SMTP command and header injection through line breaks, a slow line-ending conversion and other issues (RUSTSEC-2026-0665 to 0669). The P-521 library used by security-key checks is updated to 0.14.1 (RUSTSEC-2026-0662); the server never signs with it.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.20.2...server-0.21.0)

## 0.20.2 (2026-12-07)

**Security updates for the JSON and RSA libraries.**

- Security: the JSON library is updated to serde_json 1.0.157, which fixes a crash from deeply nested JSON sent to the server (RUSTSEC-2026-0650) and a validation gap (RUSTSEC-2026-0649).
- Security: the RSA library used to check security keys is updated to 0.10.0, which fixes a timing weakness (RUSTSEC-2023-0071). The server never held an RSA private key, so nothing could be recovered.
- Updated libraries for email (lettre), TLS (rustls), hashing (sha2), the import reader (keepass 0.18.5) and the web vault.
- Docker image rebuilt on fresh Rust and Node base images.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.20.1...server-0.20.2)

## 0.20.1 (2026-12-06)

**Rebuild with no changes.**

- Maintenance release.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.20.0...server-0.20.1)

## 0.20.0 (2026-12-05)

**Calmer web vault design in light and dark mode.**

- Web vault: calmer design: neutral grey colours in light and dark mode (dark was navy), a grey sidebar instead of solid navy, lighter highlighting of the open item and section, steadier spacing and type (#78) (2ea3208)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.19.4...server-0.20.0)

## 0.19.4 (2026-12-01)

**Library updates, including a fix for the curve25519 library.**

- Rust deps: Bump the rust-minor group across 1 directory with 3 updates (#76) (1c7bbf9)
- Rust deps: Bump uniffi from 0.32.2 to 0.33.0 (#70) (bcc0cd3)
- Image: Bump node from `5df7998` to `0042e17` (#64) (7c97052)
- Image: Bump rust from `7c7d4eb` to `bb875b0` (#63) (a8c1578)
- Web deps: Bump the web-minor group in /web with 4 updates (#67) (306fbc3)
- Core: curve25519-dalek 5.1.0 (RUSTSEC-2026-0620) (33e36d5)
- Desktop: download updates in the background, then offer the restart (#61) (b34a486)
- macOS AutoFill: no Safari suggestions for base domains with logins on several hosts (94713a3)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.19.3...server-0.19.4)

## 0.19.3 (2026-11-25)

**Better password strength checks and a large clean-up.**

- Core: pattern-aware password strength estimate (8a9563c)
- Rust deps: Bump zip from 9.7.3 to 9.8.0 in the rust-minor group (#53) (a621cb6)
- Web vault and extension: remove paths for servers older than 0.12 (d97fb1d)
- Rust deps: Bump zip from 9.6.1 to 9.7.3 in the rust-minor group (#51) (66f38af)
- Web deps: Bump the web-minor group in /web with 2 updates (#44) (60a33ba)
- Update url to 2.5.9 (RUSTSEC-2026-0592) (98732a9)
- Clean-up 2/6: core wrappers: remove exports no app calls (bfffe97)
- Clean-up 2/3/5: web vault and desktop: remove unused code and two unreachable fallbacks (4cc1e2e)
- Clean-up 4: use sqlx 0.9.1 and remove the vendored sqlx-sqlite patch (ec6f7da)
- Clean-up 1: stale docs, ignore entries, unused CSS and assets (f055c90)
- AutoFill: suggest every login by default; both AutoFill switches in the desktop app's Settings (6ab5b86)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.19.2...server-0.19.3)

## 0.19.2 (2026-11-21)

**Website matching tools in Password health.**

- AutoFill matching: same-name logins by host, bulk Default, desktop setting (#40) (b6aac22)
- Extension: Firefox build and addons.mozilla.org submission (#34) (fce93d8)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.19.1...server-0.19.2)

## 0.19.1 (2026-11-20)

**Library and base image updates.**

- Image: Bump rust (#19) (dbbfec1)
- Image: Bump node from `add5c17` to `5df7998` (#20) (d8a9e46)
- Web deps: Bump the web-minor group in /web with 3 updates (#22) (1b4d9fc)
- Rust deps: Bump tokio-tungstenite from 0.29.0 to 0.30.0 (#29) (8707fca)
- Rust deps: Bump the rust-minor group with 5 updates (#28) (dfe38cd)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.19.0...server-0.19.1)

## 0.19.0 (2026-11-20)

**Duplicate logins in Password health; offline changes in the apps.**

- Phone search covers every website; web vault Duplicate logins in Password health (458ba15)
- Offline changes in iOS, Android, desktop and extension; Android identifier-first and Credential Manager saves (2514916)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.18.0...server-0.19.0)

## 0.18.0 (2026-11-20)

**Sign-in request notifications for Android.**

- Android sign-in request notifications (FCM) through the push relay (26d6306)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.17.0...server-0.18.0)

## 0.17.0 (2026-11-20)

**Sign-in request notifications for iPhone and iPad.**

- Sign-in request push notifications (iOS first) via a push relay (d7f41de)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.16.1...server-0.17.0)

## 0.16.1 (2026-11-19)

**A device sign-in you approve on another device skips two-step login.**

- Server: an approved device sign-in skips two-step login (e844c9a)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.16.0...server-0.16.1)

## 0.16.0 (2026-11-19)

**Security keys for two-step login in every app.**

- Web + desktop: two-step key page and desktop hand-off (7fd1afa)
- Server: security-key key page for apps, sign-in context endpoint; WASM byte params only Uint8Array (b096101)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.15.0...server-0.16.0)

## 0.15.0 (2026-11-19)

**Vault records that let the apps notice a server hiding changes.**

- Last fixes before release: owners can delete newer-version items, longer log catch-up, sealed picture at rest in the extension (bab9a6b)
- Security review round 3: warnings kept with the copy, honest handling of unopenable items, root sign-in (262dede)
- Security review round 2: every warning has a way out, verified copy never replaced (ee5e8bc)
- Security review round 1: manifest hash chain and client hardening (106ac72)
- Apps: verify and keep vault manifests; require signed sharing on the server (1e1379a)
- Vault manifests: authenticated record of each vault's item set (core, server) (0b835c3)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.14.0...server-0.15.0)

## 0.14.0 (2026-11-18)

**Stronger account keys, password-protected Sends and item version checks.**

- Apps: bound wraps, Send v2 and item rollback warnings (260e0ac)
- Security: epoch-bound account wraps, password-keyed Sends, item edit counter (24282f5)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.13.1...server-0.14.0)

## 0.13.1 (2026-11-18)

**Fix: profile pictures could not be uploaded in 0.13.0.**

- Server: allow blob: images in the web vault CSP (profile pictures) (2cfc7ae)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.13.0...server-0.13.1)

## 0.13.0 (2026-11-18)

**Profile pictures.**

- Apps: profile pictures and a globe tile when website icons are off (107d7ea)
- Profile pictures: sealed avatar in core, server storage and sync version (84c5010)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.12.1...server-0.13.0)

## 0.12.1 (2026-11-17)

**Settings and the admin page sorted into sections.**

- Web vault: reorganize Settings and the admin page into sections (8c73bd9)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.12.0...server-0.12.1)

## 0.12.0 (2026-11-16)

**Signed vault sharing.**

- Apps: adopt core round 5: authenticated session restore, last-known pin merges, safe declines, unsent pins kept (fa84a4b)
- Core, server: pinned rosters always carry their hash, first signatures need consent, no merge across own identities (20c162d)
- Apps: accept what was shown, never offer Decline for unsigned vaults, tombstone only confirmed removals (a30a2ff)
- Core, server: key pins never un-retire a key, re-joins are explicit, keys first signed by an unknown account need consent (ad22a28)
- Web vault, desktop: check and sign shared vaults (1b23e3a)
- Core, server: signed vault sharing (423142f)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.11.0...server-0.12.0)

## 0.11.0 (2026-11-16)

**Emergency access with its own key per contact.**

- Web vault, desktop: emergency access with a key per contact, a sealed contact list and new keys on removal (1a2e06d)
- Core, server: emergency contacts get a key to the personal vaults only, and removing one replaces those keys (8545515)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.10.0...server-0.11.0)

## 0.10.0 (2026-11-16)

**Send, attachments, emergency access, sign-in approval and much more.**

- Web vault, desktop: Send, attachments, emergency access, sign-in approval, password health, invitations, activity log and item history (1fcef6b)
- Server: delta sync, vault invitations, activity log, item history, Send, attachments, emergency access, sign-in approval, policies and limits on the admin page (ce04bb0)
- Core: crypto for Send, attachments, emergency access and sign-in from another device; site matching with the full Public Suffix List (25e9189)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.9.0...server-0.10.0)

## 0.9.0 (2026-11-14)

**Two-step login and allowed networks for the admin page.**

- Server: two-step login and allowed networks for the admin page (2c7ddc8)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.8.0...server-0.9.0)

## 0.8.0 (2026-11-14)

**Short docker-compose.yml and .env, admin sign-in with a password.**

- Server: short docker-compose.yml + .env, admin sign-in with user name and password, settings on the admin page (d7feb17)
- Bump vite from 8.3.5 to 8.3.6 in /web (f897e0c)
- Bump zip from 9.2.2 to 9.4.2 (1ad2298)
- Bump uuid from 1.29.0 to 1.29.1 (5c92062)
- Bump node from `bc0a2af` to `add5c17` (f1c18b0)
- Bump rust from `ed2c95c` to `f2c004e` (98b4a79)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.7.0...server-0.8.0)

## 0.7.0 (2026-11-10)

**Redesigned dialogs, sign-in and settings.**

- Web vault and desktop: redesigned dialogs, sign-in and settings; changing the master password keeps this device signed in (f4526f7)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.6.4...server-0.7.0)

## 0.6.4 (2026-11-10)

**Admins can reset two-step login; removing a vault member changes the keys in one step.**

- Admin 2FA reset, remove member with key change in one step, doc fixes (6b89ffa)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.6.3...server-0.6.4)

## 0.6.3 (2026-11-10)

**Delete saved passkeys and two-step security keys.**

- Delete saved passkeys and two-step security keys in every app (095d97f)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.6.2...server-0.6.3)

## 0.6.2 (2026-11-10)

**Security fix: bundled SQLite 3.54.1.**

- server: bundle SQLite 3.54.1 (fixes RUSTSEC-2026-0459) (f8843d6)
- ci: ignore RUSTSEC-2026-0459 until sqlx allows libsqlite3-sys 0.39 (10e82ad)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.6.1...server-0.6.2)

## 0.6.1 (2026-11-09)

**Fill and save logins on the web vault like on any site.**

- Fill and save logins on the PassAuth web vault like on any site (bd361b2)
- Review round: AutoFill efficiency, desktop resource use, docs (1144623)
- Desktop: AutoFill host entitlement, start at login, Dock, background sync; Android background sync (93568c6)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.6.0...server-0.6.1)

## 0.6.0 (2026-11-08)

**Security keys as a two-step login method.**

- Security keys as a two-step method; desktop vault timeout (daab5bd)
- Desktop: macOS AutoFill extension + verification-code links (47687d8)
- Bump zip from 9.2.1 to 9.2.2 (170e701)
- Bump aes from 0.9.3 to 0.9.4 (a89191e)
- Bump @vitejs/plugin-react from 6.1.2 to 6.2.1 in /web (64b14e1)
- Desktop app for macOS, Windows and Linux (Tauri 2) (f787a6d)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-0.5.1...server-0.6.0)

## 0.5.1 (2026-11-05)

**Node 26 base image.**

- Node 26: install pnpm with npm in the image, build CI on Node 26 (1d9faf7)
- Bump node from 24-bookworm-slim to 26-bookworm-slim (9b4f54c)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-v0.5.0...server-0.5.1)

## 0.5.0 (2026-11-04)

**Review fixes for sharing, concurrency and hardening.**

- Web vault and website: review fixes, accessibility and phone layout (267f41d)
- Server and core: review fixes for sharing, concurrency and hardening (e79d195)

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/server-v0.4.5...server-v0.5.0)

## 0.4.5 (2026-11-03)

**Rebuild with no changes.**

- Maintenance release.

[All changes](https://github.com/Fahed-Alhammadi/PassAuth/compare/v0.4.3...server-v0.4.5)
