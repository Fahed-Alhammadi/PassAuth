# Everyday use

- [Create your account](#create-your-account)
- [Fill and save logins](#fill-and-save-logins)
- [Verification codes and passkeys](#verification-codes-and-passkeys)
- [Keep your vault tidy](#keep-your-vault-tidy)
- [Import](#import) and [export](#export)
- [Share a vault](#share-a-vault)
- [Send a secret to anyone](#send-a-secret-to-anyone)
- [Find weak passwords](#find-weak-passwords)
- [The Emergency Kit](#the-emergency-kit) and [emergency access](#emergency-access)
- [Lock and unlock](#lock-and-unlock)
- [When the server is out of reach](#when-the-server-is-out-of-reach)

## Create your account

Open your server's address in a browser and create the account in the web vault. Then sign in to each [app](apps.md) with the same
server, email and master password.

**Nobody can recover your master password**, also not the person who runs the server. Print the
[Emergency Kit](#the-emergency-kit) on the first day and keep it somewhere safe.

## Fill and save logins

- **In a browser:** click into a login field and choose from the menu under it.
- **On a Mac, iPhone and iPad:** through the system's AutoFill.
- **On Android:** through Android's autofill.

After you sign in somewhere new, the extension or the phone asks whether to save the login. You can also add one by hand in any app.
A login fills only on the site it was saved for. If you use one account on several sites, add the site to the login you already have.

## Verification codes and passkeys

Add a code to a login by reading the QR code the website shows, or paste the setup key under it (any app):

- **In the phone apps:** scan it with the camera.
- **In the browser extension** (Chrome, Edge and Firefox): open the login's form from the toolbar and choose **Scan QR code** while the code is visible on the page.
- **In the web vault:** choose **Read from a picture** and pick a screenshot of it.

The picture is read on your device and isn't kept. The code counts down next to the password, and is copied for you after you fill. Keep the
recovery codes a website gives you as well.

On phones and on a Mac, passkeys are offered in the same menus as passwords. In the browser extension (Chrome, Edge and Firefox):

- When a website asks for a passkey, PassAuth opens a small window where you confirm. If it is locked, it asks you to unlock first.
- Some websites also take a passkey in their user name field. While PassAuth is unlocked, the menu under that field lists your passkeys
  for the site above your logins. Your browser may show its own passkeys there too.

Passkeys sync to your devices with the rest of your vault.

## Keep your vault tidy

In the web vault and the desktop app:

- **Several items at once:** choose **Select** above the list, then move the items to a vault, a folder or the trash. In the trash you can
  restore them, delete them forever, or empty the trash.
- **Folders:** type a new name in an item's **Folder** field to create one. The menu next to a folder renames or removes it; its items stay.
- **New items** go into the vault, folder or type you have open. The form says which vault it saves to.
- **Search** looks in names, user names, websites, tags, folders and notes of the open view, never in passwords or other hidden values.

On a phone's browser, **More** holds Lock, Password health, Send, Import, Export, Trash and Sign out.

## Import

In the web vault or the desktop app, open **Import** and choose the export file from your old password manager. JSON (including
password-protected and the zip with attachments), CSV, `.1pux` and KDBX exports are supported. For a KeePass database that uses a key
file, choose that file in the password step. Attached files are not imported; the preview says how many there are and lists everything else
PassAuth could not keep as it was. Read these notes before you delete the export. The file is read and encrypted on your device; nothing unencrypted
reaches the server. Which field goes where is in [Import formats](../IMPORT_FORMATS.md).

If an import stops halfway, choose **Continue** on the same page: nothing is saved twice. After you leave the page you'd have to import the
file again and delete the duplicates.

Delete the export file afterwards: it holds all your passwords, readable by anyone.

## Export

**Export** in the sidebar of the web vault and the desktop app saves your vault as a file: encrypted (PassAuth JSON), or readable by other
programs (JSON or CSV). Keep an encrypted one as a backup of your own: a CSV holds only logins and secure notes,
without passkeys, custom fields, tags and password history. The page says what a file leaves out. The server's admin can hide export
in the apps.

## Share a vault

You share a whole vault, not a single item. Create a vault with **+** next to **Vaults** in the sidebar and invite people in
**Settings → Vaults**, in the web vault or the desktop app. **Share** on an item moves it to such a vault. The phone apps show
invitations and shared vaults, but open the web vault to create and share them.

Compare fingerprints with the other person once, over the phone or in person. After that, the apps remember their key and warn you if
the server shows a different one.

To change what someone may do, choose another access next to their name in the vault's member list.

When you remove someone, PassAuth gives the vault a new key and encrypts every item again, so they can't read what is saved later. A
large vault shows its progress: keep PassAuth open and unlocked until it is done. They keep access until then, and nothing changes if
you stop it.

## Send a secret to anyone

**Send** shares a text through an encrypted link that expires, also with people who don't use PassAuth. The key is in the part of the
link the server never sees. With a password, the link alone isn't enough: tell them the password another way.

## Find weak passwords

**Password health** lists weak and reused passwords. That happens on your device. **Check for exposed passwords** compares them with
known data breaches at Have I Been Pwned: only the first five characters of each password's hash are sent, and only when you ask.

## The Emergency Kit

The Emergency Kit is a page with your server's address, your email and your Secret Key, and room to write your master password. In the
web vault it is in **Settings → Password and keys → Emergency Kit**. Print it or save it as a PDF, and keep it offline together with the recovery
codes of your two-step login.

The desktop app has the kit in the same place and saves it as a file, which you can print.

When you turn on a Secret Key, PassAuth keeps showing the new key until you confirm that you saved it, also if the connection dropped
in the middle or the vault locked first.

## Change your email address

In the web vault or the desktop app: **Settings → Account → Change email address**. Enter the new address and your master password, then
the code PassAuth sends to the new address. If your server can't send email there is no code, so check the spelling twice.

- You sign in with the new address from then on. The old one keeps working too, also in apps you haven't updated yet (unless you had never
  confirmed it).
- Security alerts and sign-in codes go to the new address. The old one gets a last email that says it was changed.
- Your saved Emergency Kit still shows the old address. Make a new one when PassAuth offers it.
- People you share vaults with keep seeing the address they know, with "now uses" and the new one below it. In older apps it says "listed
  by your server as" instead. Your keys and fingerprint stay the same.

## Emergency access

You can let someone you trust, with an account on the same server, ask for view-only access to your personal vaults. You choose how
many days they wait (1 to 90), and you can say no in that time. When someone asks, the web vault and the phone apps, iPhone and
Android, show it above your items, and you get an email if your server is set up to send email. Without email, open PassAuth more often
than the waiting period is long. The waiting period is kept by the server, not by encryption.

Before you confirm a contact, compare fingerprints: they read you **Your key fingerprint** from their own **Emergency access** page. The
fingerprint on their Account page is a different one.

A contact gets only vaults that are yours alone. If you shared a vault before, take everyone out and give it a new key. PassAuth names
a vault whose key somebody may still know: replace its key in **Settings → Vaults** in the web vault and the desktop app, or in
**Settings → Emergency access** on the phones. Contacts you confirmed earlier then get the vault back by themselves.

## Lock and unlock

Unlock with the master password, or with Touch ID, Face ID, a fingerprint or a PIN where the app offers it. The browser extension can
use your computer's own check in Chrome, Edge and Brave (see [Apps](apps.md#browser-extension)). How long the vault stays
open is **Lock after** in each app's settings. In the web vault it is in **Settings → Preferences**: 1, 5 or 15 minutes without activity, or less if
the server's admin set a shorter limit.

**You can't sign in?** Choose **Can't sign in?** on the web vault's sign-in page. It lists what still helps when you forgot the master
password, don't have the Secret Key, lost your second step, or never got the confirmation email.

## When the server is out of reach

The extension and the phone apps keep an encrypted copy of your vault on the device, and so does AutoFill on a Mac. You can unlock it and
fill logins without the server. The web vault and the desktop app need the server to open your vault.

In the extension and the phone apps you can also add, change and delete items meanwhile, and in the desktop app while your vault is open.
They say **Waiting to sync** and are sent when the server answers. If an item was changed on another device too, PassAuth asks you which
version to keep.

If PassAuth locks while an item is being saved, the extension and the desktop app keep what you typed and finish the save after you
unlock. If another change to that item was still waiting, it can come back as a second item with "(offline copy)" in its name: compare
the two and delete the one you don't need.

On a phone, changes that still wait are kept, encrypted, when PassAuth signs you out because the time is up, and are sent after you sign
in again. When you sign out yourself, PassAuth first tells you how many changes would be lost.
