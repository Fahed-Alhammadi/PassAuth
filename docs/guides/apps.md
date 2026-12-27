# The apps

Every PassAuth server has a web vault built in. The apps add what a website can't do: the extension and the phone apps fill your
logins and work offline, and the phones, AutoFill on a Mac and the extension in Chrome, Edge and Brave can unlock with your
fingerprint or face. Set up a [server](../SELF_HOSTING.md) first, or ask the person who runs yours for its address.

- [Which app for what](#which-app-for-what)
- [Sign in](#sign-in)
- [Browser extension](#browser-extension)
- [Desktop app](#desktop-app): [AutoFill on macOS](#autofill-on-macos), [Safari on macOS](#safari-on-macos), [updates](#updates)
- [Android](#android)
- [iPhone and iPad](#iphone-and-ipad)

## Which app for what

| App | What it does | Runs on | Get it |
| --- | --- | --- | --- |
| Web vault | Manage items, share vaults, import, two-step login, admin page | Any current browser | Built into every server |
| Browser extension | Menu under login fields, autofill, codes copied for you, saves new logins, passkeys, offline copy, up to five accounts, badge with the logins for the open site | Chrome 120 or later, Edge, Brave and other Chromium browsers; Firefox 140 or later | [Chrome Web Store](https://chromewebstore.google.com/detail/passauth/pnofinkalfnjjgofaikljeikjaoogaan), [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/passauth/) |
| Desktop | Your vault in its own window, in the menu bar or tray, synced in the background. On a Mac also Touch ID, AutoFill for Safari and apps, and the PassAuth extension in Safari | macOS 14 or later, Windows (64-bit), Linux (x86_64) | [Downloads](#desktop-app) |
| Android | Autofill in apps and browsers, passkeys, verification codes (scan or paste), password history, live and background sync | Android 14 or later | [Google Play](https://play.google.com/store/apps/details?id=io.passauth.app&hl=en) |
| iPhone and iPad | AutoFill for passwords, codes and passkeys, saves new logins, suggests strong passwords, password history, live and background sync | iOS and iPadOS 17 or later | Beta: [TestFlight](https://testflight.apple.com/join/MGBhGbhp) |

## Sign in

Every app asks for the same things: your server's address (it must start with `https://`), your email and your master password. If
you turned on the Secret Key, a new device asks for that too. It is in your
[Emergency Kit](everyday-use.md#the-emergency-kit).

If you're already signed in on another device, you can approve the new one from there: compare a short phrase, then type a code on
the new device.

## Browser extension

- Click into a login field and choose a login from the menu under it. The menu also offers verification codes, cards, identities
  and new passwords where they fit.
- Fill with the keyboard: Ctrl+Shift+L (⌘+Shift+L on a Mac). Press it again within five seconds for the next login. Open the
  extension with Ctrl+Shift+Y (⌘+Shift+Y), and copy a new password with Ctrl+Shift+9 (⌘+Shift+9).
- After you sign in somewhere new, it offers to save the login, or to add the site to a login you already have.
- The popup closes when you click elsewhere. To keep it open, use **Open in a window** at the top right: the window follows the tab
  you are on and stays open after filling.
- Passwords you copied from the generator stay under **Recent** on the Generator page until PassAuth locks.
- To unlock faster, set a PIN under **Settings → Account security** (extension 0.22 or later with server 0.24 or later: it also works after
  you restart the browser; before that, until you close it). Your server counts the wrong tries after a restart and turns the PIN off after 5,
  so PassAuth must be able to reach it then; without the server, use your master password. With "When time is up" on **Sign out** the PIN ends
  with the browser, and with "Lock after" on **Never** there is no PIN.
- In Chrome, Edge and Brave you can also turn on **Unlock with fingerprint, face or device PIN** there. It keeps working after you
  restart the browser. PassAuth creates a passkey for this and tests it at once; if your computer or the place where you save the
  passkey can't do it, nothing is turned on. On a Mac, save it in Apple's Passwords
  (iCloud Keychain), not in PassAuth or Chrome. If Passwords isn't offered, turn it on in **System Settings → General → AutoFill &
  Passwords**. Your master password always works. Anyone who can pass your computer's check, also with its PIN or password, can open your vault. Firefox and Safari don't
  offer this to extensions.
- If PassAuth was locked while you signed in, or the site sent you on to another one, a dot shows on its toolbar icon. Unlock and open
  PassAuth within two minutes to save the login.
- If a website asks for a passkey while PassAuth is locked, its window asks you to unlock first. You can also use the browser instead.
- What you copy from PassAuth is cleared from the clipboard after 30 seconds, and so is anything you copied in the meantime. To keep
  that, turn on **Only clear what PassAuth copied** under **Settings → Account security** (not in Safari); your browser asks whether PassAuth
  may read the clipboard.
- The vault locks after the time you choose under **Lock after**. **On system lock** works in Chrome, Edge and other Chromium browsers. Firefox and Safari
  don't tell extensions when the computer locks, so choose a time there.
- To stop the browser from offering to save passwords itself, turn on **Make PassAuth your default password manager** in the
  extension's settings.

On a Mac, the desktop app also brings the extension to [Safari](#safari-on-macos). On iPhone and iPad, the PassAuth app fills logins in
Safari through AutoFill.

## Desktop app

- **macOS** (Apple silicon and Intel): [PassAuth-macOS.dmg](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-macOS.dmg)
- **Windows** (64-bit): [PassAuth-Windows-x64-setup.exe](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Windows-x64-setup.exe)
- **Linux** (x86_64): [PassAuth-Linux-x86_64.AppImage](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.AppImage),
  [.deb](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-amd64.deb) for Debian and Ubuntu, or
  [.rpm](https://github.com/Fahed-Alhammadi/PassAuth/releases/latest/download/PassAuth-Linux-x86_64.rpm) for Fedora and openSUSE

The macOS app is signed and notarized, so it opens without warnings. The Windows installer isn't code-signed: SmartScreen warns on
the first run. If you downloaded it from the link above, choose **More info**, then **Run anyway**.

The desktop app is the web vault in its own window, the same app on all three systems. It remembers your server's address, your email
and your Secret Key on the computer, never your master password. **Change server** removes them from the computer again.

- **Locking.** The vault locks after the time you choose under **Lock after**. "On system lock" locks it when the screen locks,
  the computer sleeps or you switch user: on macOS, Windows and Linux desktops with a screen lock PassAuth can see (such as GNOME
  and KDE; elsewhere the choice isn't offered). If you choose "Never", the key material is kept in the system keychain (on Windows
  the Credential Manager), so the vault opens without the master password.
- **In the background.** It lives in the menu bar (macOS) or system tray (Windows, Linux), can start at login, and keeps running
  when you close the window. It says so the first time. Quitting asks first if something isn't saved yet. On macOS the Dock icon
  is optional. It syncs every 2 hours by default; change that in **Settings → Preferences → This app**.
- **The icon in the menu bar or tray.** A click opens a small panel: whether the vault is open, your first four favorites with a
  button to copy the password, and Search, New item, Generator, Lock and Settings. A double click opens the window. While the vault is
  locked, the panel shows no names. Desktops that draw the menu themselves, such as GNOME, show a short menu instead.
- **Keyboard.** Find (Ctrl+F), New Item (Ctrl+N), Lock Vault (Ctrl+L) and Settings (Ctrl+,). Make the text larger or smaller with
  Ctrl and + or -, back with Ctrl+0. On a Mac use ⌘ instead of Ctrl. All of it is in the menus too.
- **Saving a file** while the vault locks: a save dialog that was still open then saves nothing, and the app says so.
- **Copied passwords** are cleared from the clipboard after 30 seconds, or when you quit. On Linux, only clipboard history tools
  that honour the password mark leave them out.
- **Without your server** it can't open the vault: it loads the vault from the server each time.
- **Verification codes.** It opens `otpauth://` links (on macOS "Set Up Codes In") to add a code to a login.

### AutoFill on macOS

The app includes an AutoFill extension for Safari and other apps. Turn on PassAuth in **System Settings → General → AutoFill &
Passwords**. It fills passwords, passkeys and verification codes, and unlocks with your master password or Touch ID for the time you
choose.

It signs in once on its own. The server address, email and Secret Key come from the desktop app, so you only type the master password.
Its settings, such as **Website matching**, are also in the app: **Settings → Preferences → This app → AutoFill on this
Mac**.

A code it copies stays on the clipboard until you copy something else, because macOS ends the extension right after it fills.

### Safari on macOS

The app also brings the PassAuth browser extension to Safari: open **Safari → Settings → Extensions** and turn on PassAuth. It adds the
menu under login fields, the right-click menu and keyboard shortcuts (fill: Shift+⌘+P), saves new logins, and adds a site to a login
you already have. Your server, email and Secret Key come from the desktop app, so you only type the master password. Passkeys stay
with AutoFill.

### Updates

The app checks GitHub for a new version once a day while it runs, downloads it in the background and offers **Restart to update**.
It never restarts by itself, and a switch in Settings turns the daily check off. Every update is signed with the project's update
key, and the app installs only updates with a valid signature. Every version is on the
[releases page](https://github.com/Fahed-Alhammadi/PassAuth/releases).

**Coming from desktop 0.19 on a Mac:** versions 0.19.0 to 0.19.5 were a separate native Mac app and don't update to 0.20. Quit the app,
move it to the Trash, download the new one once from the link above and sign in again (also once in AutoFill).

## Android

Install PassAuth from [Google Play](https://play.google.com/store/apps/details?id=io.passauth.app&hl=en), sign in, then open
**Settings → Autofill** in the app. It takes you to the system setting where you choose PassAuth. If you use Chrome, turn on its own
switch too: the same page has a button for it. Updates come through Google Play.

- **Without a connection** you can add, change and delete items. They wait on the phone and go out when the server answers. Signing in
  to another account on the same phone asks before it deletes changes that still wait.
- **If you changed your Secret Key** on another device, sign in or unlock with your master password. When the key on the phone no
  longer fits, a field for the new one appears.
- **Signing out:** the phone keeps your Secret Key so that signing in again is easy. Turn on **Also forget the Secret Key on this phone**
  in the sign-out question to remove it; you then need your Emergency Kit to sign in there again.
- **Emergency access:** when a contact asks for access, a notice stays above your items until you answer it.

When an app shows a web page inside itself, PassAuth offers the app's login there only if the page is on the app's own website, or if the
login is saved for that website too. On other pages it stays quiet, so a link opened in an app can't ask for that app's password. If
PassAuth stays quiet on an app's real sign-in page, add the page's website to that login.

## iPhone and iPad

The app isn't in the App Store yet. To use it now, [join the beta on TestFlight](https://testflight.apple.com/join/MGBhGbhp); updates
arrive by themselves. Sign in, then turn on PassAuth in the iPhone's **Settings → General → AutoFill & Passwords**
(on iOS 17: **Settings → Passwords → Password Options**). **Settings → AutoFill** in the app takes you there.

With the usual key settings, AutoFill on iPhone and iPad opens with Face ID or Touch ID only, because iOS gives it too little memory for
the master password. Turn it on in the app under **Settings → Account security**. With several accounts, AutoFill uses the one that is
active in the app.

- **When it locks:** **Settings → Account security → Lock after**, and what happens **When time is up**. An item you were editing comes
  back after you unlock, for 10 minutes.
- **On which pages a login is suggested:** **Settings → AutoFill → Website matching**. A single website can have its own choice in the
  item.
- **Verification codes at a glance:** choose **With verification code** in the vault's filter menu.
- **Without a connection** you can add, change and delete items. They wait on the device and go out when the server answers.
- **Emergency access:** when a contact asks for access, a notice stays above your items until you answer it.
- **Your Secret Key again:** **Settings → Account security → Emergency Kit**, on a device that has the key.
- **Signing out:** the phone keeps your Secret Key so that signing in again is easy. Turn on **Also forget the Secret Key on this phone**
  in the sign-out question to remove it; you then need your Emergency Kit to sign in there again.
- **iPad with a keyboard:** hold Command to see the shortcuts, such as Command-F to search and Shift-Command-P to copy the password.
