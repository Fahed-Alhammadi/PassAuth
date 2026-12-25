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

- The commands under [Quick start](../README.md#quick-start) and the backup command, with server 0.22.1 on an x86-64 Linux machine in a
  new, empty folder (2026-12-22). HTTPS and a restore were not part of that run
- Autofill and passkeys in real browsers and on real phones. CI can't do this, and not every release is repeated on every device
- The Android release build, started once on an emulator before it is published

## Not tested, or not on every release

- The `linux/arm64` image is built for every release, but the tests don't start it on ARM hardware
- The newest iPhone and iPad version runs in the simulator first. Face ID, the camera and AutoFill in Safari on a real device are where to
  look twice
- **Unlock with fingerprint, face or device PIN** in the browser extension: tested with Chromium's simulated authenticator only, not yet
  with a real Touch ID, Windows Hello or Google Password Manager, and not in Edge or Brave. Whether it works depends on where the
  passkey is saved, so PassAuth tests it when you turn it on, and your master password always works
- PassAuth has had no independent security audit

If something doesn't work for you, a short [report](https://github.com/Fahed-Alhammadi/PassAuth/issues/new/choose) helps.
