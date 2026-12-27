# What was tested

So you know what to rely on, and where to look twice.

## On every change

GitHub Actions runs the tests of each part that a change touches, on every pull request and on `main`:

- **Core:** the cryptography, item format and importers, with fixed test values that every client has to reproduce
- **Server:** its API tests, on SQLite and on PostgreSQL
- **Server image:** built for `linux/amd64` and `linux/arm64`. The `amd64` image is started with only the settings of `.env.example`: it
  has to run as your user, show the web vault, let the admin sign in, read secrets from files and refuse a wrong setup
- **Web vault and browser extension:** unit tests, type check, and builds for Chrome, Firefox and Safari
- **Desktop app:** tests on Linux, Windows and macOS, and the tests of the macOS AutoFill extension
- **Android app:** unit tests and a debug build
- **iPhone and iPad app:** tests in the iOS Simulator
- **Push relay:** its unit tests
- **Release scripts:** with the stores faked. Also the links of the website and the guides

The dependencies are checked for known security problems when they change, and once a week.

## By hand

For server 0.23.0, extension 0.21.0 and the current apps (desktop 0.21.0, iPhone and iPad 0.19.0, Android 0.18.0), on development builds
made just before the release (2026-12-25 and 26):

- **Server update** from 0.22.1, on SQLite and on PostgreSQL, with 3 accounts and 309 items of every kind, a shared vault, files, Sends,
  emergency contacts and two-step login with an authenticator: everything was the same afterwards and went on working. Going back without
  a backup is refused and changes nothing in your vaults. Restoring the backup worked
- **Server on ARM:** the `linux/arm64` image was built and its server started under emulation, not on ARM hardware
- **Desktop app**, the real app with a test server: on Windows from the installer, on Linux from the `.deb` on a virtual screen, on a Mac
  as an unsigned test build. Sign in, items, files, offline changes, locking, quitting, **Change server**. On Windows and Linux also
  two-step login, a shared vault, emergency access, a changed email address, a new Secret Key, a KDBX import and a busy server; on Linux
  also a vault with 5000 items
- **Desktop update** from 0.20.1 on Windows and Linux, by installing the new version over it. Account, settings and unsent changes stayed
- **Web vault and browser extension** in Chromium with test servers: among others sign-in, saving and filling, passkeys, import and locking
- **Extension in Firefox:** connect, sign in, fill, save a login, create a passkey and lock
- **Extension update** from 0.20.4 in Chromium, with a change that still waited: account and settings stayed, and the change was sent
- **Older apps with the new server:** extension 0.20.4, desktop 0.20.1, iPhone 0.18.1 and Android 0.17.1 go on working, also after the email
  address was changed
- **Removing people from a large shared vault** (3000 items, 40 MB) behind nginx with its usual limit of 1 MB for each request
- **Emergency access after sharing**, web vault in Chromium: a vault was shared, everyone removed, a contact confirmed on a new device, and
  the contact opened the vault. When someone had left without a new key, PassAuth asked for one first. The Android app
  (emulator) and the iPhone app (simulator) did the same with test servers: refused by name, new key, contact confirmed, vault opened
- **Android** as a release build on an Android 15 emulator, also with a vault of 70 MB, and updated from 0.17.1 with changes that still
  waited. On Android 17 only starting, signing in, opening an item and locking
- **iPhone and iPad** in the simulator, with AutoFill in Safari there: filling a login and its code, and saving a new password

For server 0.24.0 and extension 0.22.0 (2026-12-27), a release with one new feature, only that feature was tried by hand:

- **PIN after a browser restart**, in Firefox and Chromium with test servers: set a PIN, close the browser, open it again and unlock. Also with
  the server switched off, with 5 wrong PINs and a restart in between, and with server 0.23.0, where the PIN still ends with the browser
- **Server update** of an empty test account from 0.23.0, and a backup, which leaves the PINs out

For desktop 0.22.0 (2026-12-27), a release with one new feature, only that feature was tried by hand, with a test server:

- **The panel at the tray or menu bar icon**: open and close it with either mouse button, a double click, open an item, copy a password and
  lock. On Windows 11 with a release build, on a Mac as an unsigned test build, on Linux in KDE Plasma 6 and with the short menu of GNOME 48,
  both on a virtual X11 screen. On Windows also with the lock time over and after the vault's page had crashed: no names were shown

For desktop 0.22.1 (2026-12-27), with test builds and test servers:

- **Restart to update**, a real update from one test version to the next: on a Mac, on Windows with the installer, and on Linux with the
  AppImage, the `.deb` on Debian 13 and the `.rpm` on Fedora 43 and 45. The new version started once, after the old one had ended
- **The panel** on Linux with Wayland (KDE, and the short menu of GNOME), on two screens in KDE, and with display scaling on Windows and Linux
- **The short menu** on XFCE, MATE, LXQt and Cinnamon. On MATE and LXQt it opens with the right button only
- **Lock while something runs**: during an upload, a change to 155 items and a vault key replacement it asks first, and both answers do what they say
- **PIN after a restart** in Safari
- **Links** that open in the browser: from the released AppImage and `.deb` in KDE Plasma 6 with Wayland, and with test builds from a vault item
  and the Help menu on Linux and from the app on Windows 11
- **Touch ID unlock of the browser extension** (0.22.1) in Chrome on a real Mac, with the passkey saved in Apple's Passwords

Earlier, and not repeated for this version:

- The commands under [Quick start](../README.md#quick-start) and the backup command, with server 0.22.1 on an x86-64 Linux machine in a
  new, empty folder (2026-12-22). HTTPS and a restore were not part of that run
- Autofill and passkeys on real phones. CI can't do this, and not every release is repeated on every device

## Not tested, or not on every release

- The `linux/arm64` image is built for every release, but the automatic tests don't start it
- **Real phones and tablets:** the newest iPhone, iPad and Android versions ran only in the simulator and on an emulator. Face ID or
  fingerprint, the camera, notifications and autofill on a real device are where to look twice. Updating a password through AutoFill in
  Safari was not tested from start to end
- **Desktop app:** the signed Mac app, a panel on a Mac with two screens, "On system lock" and sleep on a
  real computer, and AutoFill and the Safari extension on a Mac by hand
- **Browser extension** in Safari, Edge and Brave, and with a real security key
- **Unlock with fingerprint, face or device PIN** in the browser extension: tested with Chromium's simulated authenticator and
  with Touch ID on one Mac, not yet with Windows Hello or Google Password Manager, and not in Edge or Brave. Whether it works depends on where the
  passkey is saved, so PassAuth tests it when you turn it on, and your master password always works
- PassAuth has had no independent security audit

If something doesn't work for you, a short [report](https://github.com/Fahed-Alhammadi/PassAuth/issues/new/choose) helps.
