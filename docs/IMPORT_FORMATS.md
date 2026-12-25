# Import formats

Every importer runs on the client, in `crates/core`, which is compiled to WASM. Plaintext exports never reach the server. Formats are learned from public docs and from reading open-source importers; no code is copied.

Rules for every importer:
- **Nothing is lost silently.** What has no place of its own in PassAuth becomes a custom field (hidden when it is a secret); what can't be kept at all (attached files, expiry dates, deleted entries) is a note in the preview. When an item isn't a login, its user name, password, websites and setup key are kept as custom fields.
- **A wrong password is its own error** (`decrypt_failed`), never "broken file".
- **Files can be hostile.** Sizes and key-derivation settings are limited before any work starts, and a value out of range is "no value". Groups nested more than 200 deep are refused, a CSV column name is cut at 100 characters, and the name of a folder, group or vault (a whole path too) at 500, because every item carries a copy. What is compressed may be 256 MiB unpacked, in a zip file and in a KDBX file. Things are counted too (`limits.rs`), because a few characters can take far more memory once read: 500,000 items in any file, 8 million values and 2 million objects (empty ones too) or lists with something in them in a JSON document (also inside a protected export; a name that comes twice counts twice), 2 million fields, tags and websites and 1 million columns in a CSV file, and 256 MiB of copied folder and column names. More is "too large to import". Measured in WebAssembly, small files made to be just below a limit take up to 1.3 GiB, and one with a single text of 255 MB up to 1.7 GiB. Known gap: the `keepass` crate (0.18.9) stops with a panic on a date outside its range in a KDBX 4 file; the page then says that the file is damaged and asks for a reload.
- Rows and entries without any content are skipped. An item without a name is named after its website, else "Untitled" (the JSON formats keep an empty name).

## Bitwarden / Vaultwarden
Vaultwarden has no export format of its own; it uses the Bitwarden clients' format.

### Plain JSON
`{"encrypted":false,"folders":[{id,name}],"items":[…]}`. An organization export has `collections:[{id,organizationId,name}]` instead of `folders`. Nested folders are written in the name with `/`, as in `Work/Infra`.

Item fields:
- `id, folderId, collectionIds[], type, name, notes, favorite, reprompt (0|1)`
- `fields[{name,value,type,linkedId}]`
- `passwordHistory[{password,lastUsedDate}]`
- `revisionDate, creationDate, deletedDate, archivedDate`

`type` decides which sub-object the item has:

| `type` | Sub-object |
|---|---|
| 1 | `login` |
| 2 | `secureNote` |
| 3 | `card{cardholderName,brand,number,expMonth,expYear,code}` |
| 4 | `identity{…}` |
| 5 | `sshKey{privateKey,publicKey,keyFingerprint}` |
| 6 | `bankAccount` |
| 7 | `driversLicense` |
| 8 | `passport` |

Types 6 to 8 and unknown later types become notes with custom fields: the keys as words ("Account number"), account, card, licence, passport and identification numbers, PIN and IBAN hidden.

Dates are ISO 8601. `creationDate` (also of passkeys) and `lastUsedDate` are kept; `revisionDate` isn't, because an import is the item's last change.

The `login` object:
- `{username,password,totp,uris[{uri,match}],fido2Credentials[]}`
- `match`: null default, 0 Domain, 1 Host, 2 StartsWith, 3 Exact, 4 RegEx, 5 Never.
- `fido2Credentials[]`:
  - Fields: `{credentialId ("<uuid>" or "b64.<b64url>"), keyType, keyAlgorithm:"ECDSA", keyCurve:"P-256", keyValue (b64url PKCS#8), rpId, rpName, userHandle (b64url), userName, userDisplayName, counter, discoverable, creationDate}`.
  - `counter` and `discoverable` are **strings**.
  - Only ES256 on P-256 can be kept. Any other passkey is counted in a note.

Custom field `type` values:
- 0 Text, 1 Hidden, 2 Boolean (`"true"` or `"false"`).
- 3 Linked: `linkedId` 100 means username, 101 means password, and there is no value.

The zip export contains `data.json` plus `attachments/<item>/<file>`. PassAuth reads `data.json` (plain or password-protected) and says how many attached files were not imported.

### CSV
- Header: `folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp`. An organization export has `collections` instead of `folder,favorite`.
- Columns: look them up by header name, because older exports lack `archivedDate`. A date there gives the item the tag `archived`.
- `type`: `login` or `note`.
- `login_uri`: comma-joined, so parse that cell as its own CSV row.
- `fields`: newline-separated `name: value`; split each line on the **last** `": "`.

### Encrypted JSON
- **Account-restricted** has `encrypted:true` and no `passwordProtected`. It can't be decrypted outside Bitwarden; tell the user to export password-protected or plain instead.
- **Password-protected** looks like `{"encrypted":true,"passwordProtected":true,"salt","kdfType","kdfIterations","kdfMemory","kdfParallelism","encKeyValidation_DO_NOT_EDIT","data"}`. To decrypt it:
  1. Treat `salt` as UTF-8 bytes. It is **not** base64.
  2. Derive the key:
     - `kdfType` 0: PBKDF2-HMAC-SHA256(pw, salt, iterations, 32).
     - `kdfType` 1: Argon2id v0x13(pw, salt=SHA256(salt), t=iterations, m=kdfMemory MiB, p=parallelism, 32).
  3. Clamp the parameters before deriving: PBKDF2 5k–2M; Argon2 t 2–10, m 16–1024 MiB, p 1–16.
  4. Stretch the key: encKey = HKDF-Expand-SHA256(k, "enc", 32) and macKey = HKDF-Expand(k, "mac", 32).
  5. Read each EncString `2.` as base64 `iv|ct|mac`. Verify HMAC-SHA256(macKey, iv‖ct) in constant time, then decrypt AES-256-CBC with PKCS7.
  6. Decrypt `encKeyValidation_DO_NOT_EDIT` first; if that fails, the password is wrong. Then `data` decrypts to the plain JSON above.

## 1Password

### .1pux
A zip containing `export.attributes`, `export.data` (JSON) and `files/<documentId>__<fileName>`. Inside `export.data`:
- `accounts[].vaults[{attrs{uuid,name,type}, items[]}]`
- Each item: `{uuid,favIndex,createdAt,updatedAt,state:"active|archived",categoryUuid,overview{title,url,urls[{label,url}],tags[]},details{loginFields[],notesPlain,password,passwordHistory[{value,time}],sections[{title,fields[{title,id,value{…}}]}],documentAttributes}}`

`categoryUuid` codes:

| Code | Category | Code | Category |
|---|---|---|---|
| 001 | Login | 104 | OutdoorLicense |
| 002 | CreditCard | 105 | Membership |
| 003 | SecureNote | 106 | Passport |
| 004 | Identity | 107 | Rewards |
| 005 | Password (secret in `details.password`) | 108 | SSN |
| 006 | Document | 109 | WirelessRouter |
| 100 | SoftwareLicense | 110 | Server |
| 101 | BankAccount | 111 | EmailAccount |
| 102 | Database | 112 | API Credential |
| 103 | DriversLicense | 113 | MedicalRecord |
| | | 114 | SSH Key |

`loginFields[]`:
- `designation` `username` or `password` marks the main credentials.
- `fieldType` codes: T text, E email, U url, N number, P password, A textarea, TEL phone, C checkbox (checked when `value` is non-empty).

Section field `value` objects have exactly one key:
- Text: `string`, `concealed`, `email{email_address}`, `phone`, `url`.
- Dates: `date` (unix seconds), `monthYear` (YYYYMM).
- `totp`: an `otpauth://` URL or a bare seed. Wrap a bare seed as `otpauth://totp/<title>?secret=`.
- Structured: `address{street,city,state,zip,country}`, `sshKey{privateKey,metadata{publicKey,fingerprint}}`.
- Other: `menu`, `creditCardType`, `creditCardNumber`, `reference`, `file{fileName,documentId}`.

Mapping:
- Values that go into a card, identity or SSH key are not kept a second time as custom fields. Of several phone numbers the first goes to the identity, the others stay fields. `address` fills the identity's address parts.
- `date` is shown as `YYYY-MM-DD` (UTC), `monthYear` as `MM/YYYY`.
- The first setup key goes to the login, the keys of others to hidden fields.
- Categories without a type of their own stay logins only with a user name, a password or a setup key; a website alone is not enough (a membership has one too). For databases, servers, email accounts and API credentials with a code, the user name and password come from the section fields.

Folders: none. Use the vault name, falling back to `tags[0]`. Passkeys are **not** included in 1PUX exports.

### CSV (1Password 8)
- Header: `Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes`.
- Tags are `;`-separated; Favorite and Archived are `true`/`false`.
- 1Password 7 CSVs (`UUID,TITLE,USERNAME,…`) are legacy; support them best-effort.

## LastPass CSV
- Header: `url,username,password,totp,extra,name,grouping,fav`.
- Secure notes have no type column: their `url` is exactly `http://sn`.
- Nested folders in `grouping` are separated with `\`.
- Passbolt has a variant with the same header, with `/` paths and ` / ` for a literal slash; both are read the same way.

## Other CSV files
- Columns are matched by name, in any case: `name`/`title`, `username`/`user name`/`login`, `password`, `url`/`uri`/`website`, `totp`/`otpauth`/`otp`/`otpsecret`, `notes`/`note`/`comments`, `folder`/`group`/`category`, `tags`, `favorite`, `type`. `email` is the user name only when there is no user name column.
- Any other column with content becomes a custom field with the column's name, hidden when the name suggests a secret (password, PIN, key, token, code…); a note lists these columns.
- Left out, because they mean nothing outside the exporting app: `httpRealm`, `formActionOrigin`, `guid`, `uuid`, `timeCreated`, `timeLastUsed`, `timePasswordChanged`, `created`, `last modified`, `icon`, `reprompt`.

## Passbolt

### CSV
- Every cell is quoted, lines end in CRLF, and there is a single URL.
- Folder paths use `/`; a literal `/` inside a folder name appears as ` / `.
- Variant headers:
  - KeePass-style: `"Title","Username","URL","Password","Notes","Group","TOTP"` (TOTP is an `otpauth://` URL).
  - Bitwarden-style: `name,login_username,login_uri,login_password,notes,folder,login_totp`.
  - LastPass-style: `url,username,password,totp,extra,name,grouping,fav`.
  - 1Password-style: `Title,Username,Url,Password,Notes,Type`.
  - Chromium-style: `name,url,username,password`.

### KDBX (Passbolt, KeePass, KeePassXC)
- KDBX4 written by kdbxweb. Root group `passbolt export`, with nested groups for folders.
- Unlocked with a password and/or a key file; the import page takes both. A database without a password is not one with an empty password: with a key file, an empty password box means "no password". Read it with the Rust `keepass` crate (pin the version).
- The crate unpacks without a limit, so `kdbx.rs` opens the outer layers itself first and unpacks in a stream, keeping nothing: at most 256 MiB of content, the same for the attachments compressed inside a KDBX 3 document together, 500,000 entries (earlier versions count) and groups, 8 million XML elements, 32 MiB of tags and 100,000 attachments in front of a KDBX 4 document. More is "too large to import". An attachment that is both compressed and protected is refused: we know of no program that writes that, and its size can't be told. What passes goes to the crate with the same content under a fixed key, so the slow key derivation runs once.
- Entry fields: `Title, UserName, Password, URL, Notes`.
- Extra URLs: `KP2A_URL`, `KP2A_URL_2`, …
- Custom fields are other strings; Passbolt renames duplicates to `Name (1)`.
- TOTP is the first of these that gives codes:
  - `otp` = an `otpauth://` URL,
  - `TimeOtp-Secret-Base32`, `-Hex`, `-Base64` or `TimeOtp-Secret` (text), with `TimeOtp-Algorithm`, `TimeOtp-Length`, `TimeOtp-Period`,
  - `TOTP Seed` (base32) with `TOTP Settings` = `period;digits`, sometimes with a third part. Settings such as `30;S` mean another kind of code: no key is made from them.
  - Only fields whose value went into the key are left out of the custom fields. Unused ones stay as hidden fields, with a note when the entry got no key.
- Entries in the recycle bin (the group `Meta` names, and groups inside it) are left out, with a note.
- Tags and the last 20 different passwords of the history are kept, each dated with the time the next one was saved. Attached files are counted in a note.
- Expiry: only `Times.Expires` = true counts (some programs write an `ExpiryTime` on every entry). It isn't kept; a note says how many entries have one.
- KeePass 1 files (`.kdb`) start with the same four bytes and open too; the limit on key-derivation rounds covers them, and nothing in them is compressed.

## Mapping to the PassAuth item model

| PassAuth | BW JSON | BW CSV | 1PUX | 1P CSV | KDBX | Passbolt CSV |
|---|---|---|---|---|---|---|
| name | name | name | overview.title | Title | Title | Title |
| username | login.username | login_username | loginField designation=username | Username | UserName | Username |
| password | login.password | login_password | designation=password or details.password | Password | Password | Password |
| urls | login.uris[].uri | login_uri | overview.urls[].url, else url | Url | URL, KP2A_URL* | URL |
| totp | login.totp | login_totp | section value.totp | OTPAuth | otp, TimeOtp-* or TOTP Seed | TOTP |
| notes | notes | notes | details.notesPlain | Notes | Notes | Notes |
| fields | fields[] | fields | other loginFields + sections | other columns | other strings | other columns |
| tags | - | - | overview.tags | Tags | Tags | - |
| password history | passwordHistory[] | - | details.passwordHistory | - | History | - |
| folder | folders[].name | folder | vault name / tags[0] | Tags | group path | Group |
| passkeys | login.fido2Credentials | - | - | - | - | - |

## PassAuth export (`crates/core/src/export.rs`)

Every client exports through the core, and `import::import` reads the results back (format `pass_auth_json`).

- **JSON:** `{"format":"passauth","version":1,"exported_at":<unix>,"items":[<Item>…]}`. Contains every item kind, as the same item JSON the clients encrypt.
- **Password-protected JSON:** `{"format":"passauth-encrypted","version":1,"kdf":{memory_kib,iterations,parallelism,salt},"data":"<base64url>"}`.
  - `data` is the JSON above, encrypted with XChaCha20-Poly1305 (AAD `passauth/export/v1`) under a key derived from the export password by Argon2id with the account defaults.
  - Export passwords need at least 10 characters.
- **CSV:** columns `folder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp`, containing logins and secure notes only. Several website addresses share a cell that is a CSV row of its own: joined with commas, and an address with a comma or a quote is quoted.
