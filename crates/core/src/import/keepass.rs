//! KeePass KDBX databases (Passbolt's KDBX export, KeePassXC, KeePass 2).

use std::io::Cursor;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use data_encoding::{BASE32_NOPAD, HEXLOWER_PERMISSIVE};
use keepass::db::{Entry, GroupId, Value};
use keepass::error::{CryptographyError, DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};
use sha2::{Digest, Sha256};

use super::limits::Taken;
use super::{Format, ImportResult, count, err, field, folder_name, kdbx, login_item};
use crate::item::PasswordHistory;
use crate::totp::Totp;
use crate::{Error, Result};

const STANDARD: &[&str] = &["Title", "UserName", "Password", "URL", "Notes"];

/// How many earlier passwords the clients keep for an item.
const HISTORY_KEPT: usize = 20;

/// Upper bounds for the key-derivation settings a KDBX file may ask for. A
/// hostile file could otherwise make the import allocate gigabytes or spin
/// for hours before the password is even checked.
const MAX_ARGON2_MEMORY: u64 = 1 << 30;
const MAX_ARGON2_ITERATIONS: u64 = 1_000;
const MAX_ARGON2_PARALLELISM: u64 = 64;
/// Memory times passes: each may be large, both together would run for hours.
const MAX_ARGON2_WORK: u64 = 64 * MAX_ARGON2_MEMORY;
const MAX_AES_ROUNDS: u64 = 1_000_000_000;

/// How deep groups may be nested. Every entry carries its whole path, so a file with tens of
/// thousands of levels would take memory without end.
const MAX_GROUP_DEPTH: usize = 200;

/// `password` and `key_file` (its content): at least one. With a key file an empty password is
/// left out of the key: a database without a password isn't one with an empty password.
pub fn parse(data: &[u8], password: Option<&str>, key_file: Option<&[u8]>) -> Result<ImportResult> {
    let password = password.filter(|p| key_file.is_none() || !p.is_empty());
    if password.is_none() && key_file.is_none() {
        return Err(Error::PasswordRequired);
    }
    check_kdf_bounds(data)?;
    let db = if is_version_1(data) {
        let mut key = DatabaseKey::new();
        if let Some(password) = password {
            key = key.with_password(password);
        }
        if let Some(content) = key_file {
            let hash;
            let mut content = content;
            if password.is_none() && !is_plain_key(content) {
                // KeePass 1 takes the hash of any other file. The crate would look for a key
                // inside it (the XML key files of KeePass 2) and stop with a panic unless that
                // has 32 bytes.
                hash = Sha256::digest(content);
                content = &hash;
            }
            key = key
                .with_keyfile(&mut content)
                .map_err(|_| err("could not read the key file"))?;
        }
        // Nothing in this format is compressed.
        Database::open(&mut Cursor::new(data), key).map_err(open_error)?
    } else {
        let checked = kdbx::checked(data, password, key_file)?;
        let key = DatabaseKey::new().with_password(kdbx::HANDED_ON);
        Database::open(&mut Cursor::new(checked), key)
            .map_err(|e| err(format!("could not open the KeePass database: {e}")))?
    };

    let bin = db
        .recycle_bin()
        .map(|g| g.id())
        .filter(|id| *id != db.root().id());
    let (mut deleted, mut files, mut expiring) = (0, 0, 0);
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut taken = Taken::default();
    for entry in db.iter_all_entries() {
        let groups = groups_of(&db, entry.parent().id())?;
        if bin.is_some_and(|bin| groups.contains(&bin)) {
            deleted += 1;
            continue;
        }
        files += entry.attachments().count();
        // Some programs write an expiry time on every entry; only this says that it expires.
        if entry.times.expires == Some(true) {
            expiring += 1;
        }

        let get = |k: &str| entry.get(k).unwrap_or("").to_owned();
        let mut urls = vec![get("URL")];
        let mut extra: Vec<(&String, String)> = entry
            .fields
            .iter()
            .filter(|(k, _)| k.starts_with("KP2A_URL"))
            .map(|(k, v)| (k, v.get().to_string()))
            .collect();
        extra.sort();
        urls.extend(extra.into_iter().map(|(_, v)| v));

        let code = one_time_code(&entry);
        let used = code.as_ref().map_or(&[][..], |c| &c.used);
        let mut item = login_item(
            &get("Title"),
            &get("UserName"),
            &get("Password"),
            urls,
            code.as_ref().map(|c| c.key.clone()),
            &get("Notes"),
        );
        item.folder = group_path(&db, &groups);
        taken.item(item.folder.as_deref())?;
        item.tags = entry
            .tags
            .iter()
            .filter(|t| !t.is_empty())
            .cloned()
            .collect();
        item.password_history = password_history(&entry);

        let mut unread_code = false;
        for (k, v) in &entry.fields {
            let k = k.as_str();
            if STANDARD.contains(&k) || k.starts_with("KP2A_URL") || used.contains(&k) {
                continue;
            }
            let code_setting = is_code_setting(k);
            // An empty setting is nothing to keep (some programs write them all).
            if code_setting && v.get().trim().is_empty() {
                continue;
            }
            unread_code |= code_setting && code.is_none();
            let hidden = code_setting || k.starts_with("TOTP ") || matches!(v, Value::Protected(_));
            item.fields.push(field(k, v.get().as_str(), hidden));
        }
        item.fields.sort_by(|a, b| a.name.cmp(&b.name));
        if unread_code {
            warnings.push(format!(
                "\"{}\": its verification code settings could not be used and are kept as hidden fields",
                item.name
            ));
        }
        items.push(item);
    }

    if deleted > 0 {
        let what = count(
            deleted,
            "entry in the recycle bin was",
            "entries in the recycle bin were",
        );
        warnings.push(format!("{what} left out"));
    }
    if files > 0 {
        let what = count(files, "attached file was", "attached files were");
        warnings.push(format!("{what} not imported"));
    }
    if expiring > 0 {
        let what = count(
            expiring,
            "entry has an expiry date",
            "entries have an expiry date",
        );
        warnings.push(format!("{what}, which PassAuth does not keep"));
    }
    Ok(ImportResult {
        format: Format::Kdbx,
        items,
        warnings,
    })
}

/// Why a KeePass 1 file didn't open. A wrong key shows only in what comes out, nearly always
/// as bad padding.
fn open_error(e: DatabaseOpenError) -> Error {
    match e {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => Error::Decrypt,
        DatabaseOpenError::Cryptography(CryptographyError::InvalidPadding(_)) => Error::Decrypt,
        e => err(format!("could not open the KeePass database: {e}")),
    }
}

/// A key file that is the key itself: 32 bytes, also written as 64 hex digits.
fn is_plain_key(content: &[u8]) -> bool {
    content.len() == 32 || (content.len() == 64 && content.iter().all(u8::is_ascii_hexdigit))
}

/// A group and the groups around it, the root group last.
fn groups_of(db: &Database, mut id: GroupId) -> Result<Vec<GroupId>> {
    let mut out = vec![id];
    while let Some(parent) = db.group(id).and_then(|g| g.parent().map(|p| p.id())) {
        if out.len() > MAX_GROUP_DEPTH {
            return Err(err("the groups in this KeePass file are nested too deeply"));
        }
        out.push(parent);
        id = parent;
    }
    Ok(out)
}

/// Earlier passwords, newest first. Each was replaced when the next newer version was saved.
fn password_history(entry: &Entry) -> Vec<PasswordHistory> {
    let Some(history) = &entry.history else {
        return Vec::new();
    };
    let mut versions: Vec<&Entry> = history.get_entries().iter().collect();
    // Programs write them oldest first.
    versions.reverse();
    versions.sort_by_key(|v| std::cmp::Reverse(v.times.last_modification));
    let mut out = Vec::new();
    let mut newer = entry;
    for version in versions {
        let password = version.get_password().unwrap_or("");
        if !password.is_empty() && password != newer.get_password().unwrap_or("") {
            out.push(PasswordHistory {
                extra: Default::default(),
                password: password.to_owned(),
                changed_at: newer
                    .times
                    .last_modification
                    .map_or(0, |t| t.and_utc().timestamp().max(0)),
            });
        }
        newer = version;
    }
    out.truncate(HISTORY_KEPT);
    out
}

/// An entry's one-time-code key, and the fields whose values are all in it.
struct Code {
    key: String,
    used: Vec<&'static str>,
}

/// The fields programs keep one-time-code settings in.
fn is_code_setting(name: &str) -> bool {
    matches!(name, "otp" | "TOTP Seed" | "TOTP Settings") || name.starts_with("TimeOtp-")
}

/// The first of the entry's one-time-code settings that gives codes: `otp` (an `otpauth://`
/// link), `TimeOtp-*`, then `TOTP Seed` with `TOTP Settings`.
fn one_time_code(entry: &Entry) -> Option<Code> {
    let get = |name: &str| entry.get(name).map(str::trim).filter(|v| !v.is_empty());
    let usable =
        |key: String, used: Vec<&'static str>| Totp::parse(&key).ok().map(|_| Code { key, used });
    if let Some(code) = get("otp").and_then(|v| usable(v.to_owned(), vec!["otp"])) {
        return Some(code);
    }

    type Decode = fn(&str) -> Option<Vec<u8>>;
    let secrets: [(&'static str, Decode); 4] = [
        ("TimeOtp-Secret-Base32", |v| {
            let v = v.replace(['-', '='], "").to_ascii_uppercase();
            BASE32_NOPAD.decode(v.as_bytes()).ok()
        }),
        ("TimeOtp-Secret-Hex", |v| {
            HEXLOWER_PERMISSIVE.decode(v.as_bytes()).ok()
        }),
        ("TimeOtp-Secret-Base64", |v| BASE64.decode(v).ok()),
        ("TimeOtp-Secret", |v| Some(v.as_bytes().to_vec())),
    ];
    for (name, decode) in secrets {
        let Some(value) = get(name) else { continue };
        // Only the text variant may hold spaces that count.
        let compact: String = value.split_whitespace().collect();
        let Some(secret) = decode(if name == "TimeOtp-Secret" {
            value
        } else {
            &compact
        }) else {
            continue;
        };
        let mut used = vec![name];
        let mut setting = |name: &'static str| {
            let value = get(name);
            used.extend(value.map(|_| name));
            value
        };
        let uri = totp_uri(
            &BASE32_NOPAD.encode(&secret),
            setting("TimeOtp-Algorithm"),
            setting("TimeOtp-Length"),
            setting("TimeOtp-Period"),
        );
        if let Some(code) = usable(uri, used) {
            return Some(code);
        }
    }

    // "period;digits", sometimes with a third part (a server to correct the clock with). Other
    // digits ("30;S") mean another kind of code: a key made with the defaults would be wrong.
    let seed = get("TOTP Seed")?;
    let seed: String = seed.split_whitespace().collect();
    let Some(settings) = get("TOTP Settings") else {
        return usable(totp_uri(&seed, None, None, None), vec!["TOTP Seed"]);
    };
    let mut parts = settings.split(';').map(str::trim);
    let (period, digits) = (parts.next()?, parts.next()?);
    let numeric = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    if !numeric(period) || !numeric(digits) {
        return None;
    }
    let mut used = vec!["TOTP Seed"];
    if parts.next().is_none() {
        used.push("TOTP Settings");
    }
    usable(totp_uri(&seed, None, Some(digits), Some(period)), used)
}

/// An `otpauth://` link from separate settings.
fn totp_uri(
    secret: &str,
    algorithm: Option<&str>,
    digits: Option<&str>,
    period: Option<&str>,
) -> String {
    let mut uri = format!("otpauth://totp/PassAuth?secret={secret}");
    if let Some(a) = algorithm {
        let a = a.to_ascii_uppercase().replace("HMAC-", "").replace('-', "");
        uri.push_str(&format!("&algorithm={a}"));
    }
    if let Some(d) = digits {
        uri.push_str(&format!("&digits={d}"));
    }
    if let Some(p) = period {
        uri.push_str(&format!("&period={p}"));
    }
    uri
}

/// A database of KeePass 1 (`.kdb`), which starts with the same four bytes.
fn is_version_1(data: &[u8]) -> bool {
    data.get(4..8) == Some(&[0x65, 0xfb, 0x4b, 0xb5])
}

/// Read the KDF settings from the unencrypted KDBX header and reject values
/// outside sane bounds. Unknown or unparsable headers are left to the parser.
pub(super) fn check_kdf_bounds(data: &[u8]) -> Result<()> {
    let too_costly = || {
        err("this KeePass file asks for key-derivation settings that are too costly to open here")
    };
    let le = |b: &[u8]| {
        b.iter()
            .rev()
            .fold(0u64, |acc, x| (acc << 8) | u64::from(*x))
    };
    if data.len() < 12 || data[..4] != [0x03, 0xd9, 0xa2, 0x9a] {
        return Ok(());
    }
    if is_version_1(data) {
        // A fixed header: the AES rounds are its last field.
        let rounds = data.get(120..124).map_or(0, le);
        return if rounds > MAX_AES_ROUNDS {
            Err(too_costly())
        } else {
            Ok(())
        };
    }
    let major = le(&data[10..12]);
    let mut pos = 12;
    loop {
        let Some(&id) = data.get(pos) else {
            return Ok(());
        };
        let (len, start) = if major >= 4 {
            (data.get(pos + 1..pos + 5).map(le), pos + 5)
        } else {
            (data.get(pos + 1..pos + 3).map(le), pos + 3)
        };
        let Some(len) = len.and_then(|l| usize::try_from(l).ok()) else {
            return Ok(());
        };
        let Some(value) = data.get(start..start.saturating_add(len)) else {
            return Ok(());
        };
        // The crate reads these as fixed-size numbers and would stop with a panic.
        let wants = match id {
            3 | 10 if major < 4 => 4,
            6 if major < 4 => 8,
            3 => 4,
            _ => 0,
        };
        if value.len() < wants {
            return Err(err("this KeePass file is damaged"));
        }
        match id {
            0 => return Ok(()),
            // KDBX 3: AES-KDF transform rounds.
            6 if major < 4 && le(value) > MAX_AES_ROUNDS => return Err(too_costly()),
            // KDBX 4: KDF parameters (a VariantDictionary).
            11 if major >= 4 => {
                let (mut memory, mut passes) = (0, 0);
                for (key, v) in variant_dictionary(value) {
                    let n = le(v);
                    let over = match key {
                        b"M" => n > MAX_ARGON2_MEMORY,
                        b"I" => n > MAX_ARGON2_ITERATIONS,
                        b"P" => n > MAX_ARGON2_PARALLELISM,
                        b"R" => n > MAX_AES_ROUNDS,
                        _ => false,
                    };
                    if over {
                        return Err(too_costly());
                    }
                    match key {
                        b"M" => memory = n,
                        b"I" => passes = n,
                        _ => {}
                    }
                }
                if memory * passes > MAX_ARGON2_WORK {
                    return Err(too_costly());
                }
            }
            _ => {}
        }
        pos = start + len;
    }
}

/// `(key, value)` pairs of a KDBX 4 VariantDictionary (values as raw bytes).
pub(super) fn variant_dictionary(mut b: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    if b.len() < 2 {
        return out;
    }
    b = &b[2..];
    let read = |b: &[u8], at: usize| -> Option<usize> {
        let n = b.get(at..at + 4)?;
        usize::try_from(u32::from_le_bytes(n.try_into().ok()?)).ok()
    };
    while let Some(&kind) = b.first() {
        if kind == 0 {
            break;
        }
        let Some(klen) = read(b, 1) else { break };
        let Some(key) = b.get(5..5 + klen) else { break };
        let Some(vlen) = read(b, 5 + klen) else { break };
        let vstart = 9 + klen;
        let Some(value) = b.get(vstart..vstart + vlen) else {
            break;
        };
        out.push((key, value));
        b = &b[vstart + vlen..];
    }
    out
}

/// `Parent/Child` path of these groups (innermost first), without the database root.
fn group_path(db: &Database, groups: &[GroupId]) -> Option<String> {
    let names: Vec<String> = groups
        .iter()
        .rev()
        .skip(1)
        .filter_map(|id| Some(folder_name(&db.group(*id)?.name)))
        .collect();
    (!names.is_empty()).then(|| folder_name(&names.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{FieldType, Item};
    use keepass::db::EntryMut;

    /// The import of a database whose root group `fill` fills.
    fn import(fill: impl FnOnce(&mut Database)) -> ImportResult {
        let mut db = Database::new();
        fill(&mut db);
        super::super::import(
            &saved(&db, DatabaseKey::new().with_password("kp")),
            Some("kp"),
            None,
        )
        .unwrap()
    }

    fn saved(db: &Database, key: DatabaseKey) -> Vec<u8> {
        let mut out = Vec::new();
        db.save(&mut out, key).unwrap();
        out
    }

    fn set(e: &mut EntryMut<'_>, values: &[(&str, &str)]) {
        for (k, v) in values {
            e.set_unprotected(*k, *v);
        }
    }

    fn named<'a>(r: &'a ImportResult, name: &str) -> &'a Item {
        r.items.iter().find(|i| i.name == name).unwrap()
    }

    fn fields(i: &Item) -> Vec<(&str, &str, bool)> {
        i.fields
            .iter()
            .map(|f| {
                let hidden = f.field_type == FieldType::Hidden;
                (f.name.as_str(), f.value.as_str(), hidden)
            })
            .collect()
    }

    #[test]
    fn kdbx_roundtrip() {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            group.name = "Work".into();
            let mut e = group.add_entry();
            e.set("Title", Value::Unprotected(String::from("Mail")));
            e.set("UserName", Value::Unprotected(String::from("me")));
            e.set("Password", Value::protected("pw"));
            e.set(
                "URL",
                Value::Unprotected(String::from("https://mail.example")),
            );
            e.set(
                "KP2A_URL_1",
                Value::Unprotected(String::from("https://alt.example")),
            );
            e.set(
                "TimeOtp-Secret-Base32",
                Value::Unprotected(String::from("JBSWY3DPEHPK3PXP")),
            );
            e.set("TimeOtp-Period", Value::Unprotected(String::from("30")));
            e.set("PIN", Value::protected("1234"));
        }
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("kp"))
            .unwrap();

        assert!(matches!(
            parse(&out, None, None),
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            parse(&out, Some("wrong"), None),
            Err(Error::Decrypt)
        ));
        let r = super::super::import(&out, Some("kp"), None).unwrap();
        assert_eq!(r.format, Format::Kdbx);
        let item = &r.items[0];
        assert_eq!(item.folder.as_deref(), Some("Work"));
        let l = item.login.as_ref().unwrap();
        assert_eq!(
            (l.username.as_str(), l.password.as_str(), l.urls.len()),
            ("me", "pw", 2)
        );
        let totp = crate::totp::Totp::parse(l.totp.as_deref().unwrap()).unwrap();
        assert_eq!(totp.period, 30);
        assert_eq!(item.fields[0].name, "PIN");
        assert_eq!(item.fields[0].field_type, FieldType::Hidden);
    }

    /// Header values the crate would panic on.
    #[test]
    fn short_header_values_are_an_error() {
        let start = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00];
        for (major, id) in [(3u8, 3u8), (3, 6), (3, 10), (4, 3)] {
            let mut file = start.to_vec();
            file.extend([major, 0, id]);
            file.extend(if major == 3 {
                vec![1, 0]
            } else {
                vec![1, 0, 0, 0]
            });
            file.push(1);
            let e = parse(&file, Some("pw"), None).unwrap_err();
            assert!(e.to_string().contains("damaged"), "{major} {id}: {e}");
        }
    }

    /// A key file with its own idea of a key must not crash a KeePass 1 file.
    #[test]
    fn xml_key_file_with_version_1() {
        let mut file = vec![0u8; 124 + 32];
        file[..8].copy_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5]);
        file[8] = 2;
        file[120] = 1;
        let long = b"<KeyFile><Key><Data>short</Data></Key></KeyFile>";
        // 64 characters, but no hex digits.
        let exact = b"<KeyFile><Key><Data>AAAAAAAAAAAAAAAAAAAAA</Data></Key></KeyFile>";
        assert_eq!(exact.len(), 64);
        for key in [&long[..], &exact[..], &[7; 32], &[b'a'; 64], b""] {
            assert!(parse(&file, None, Some(key)).is_err());
        }
    }

    /// Every entry carries its whole path, however long the names in it are.
    #[test]
    fn long_group_names_are_cut() {
        let r = import(|db| {
            let mut root = db.root_mut();
            let mut outer = root.add_group();
            outer.name = "ä".repeat(100_000);
            let mut inner = outer.add_group();
            inner.name = "b".repeat(100_000);
            set(&mut inner.add_entry(), &[("Title", "A")]);
        });
        assert_eq!(r.items[0].folder, Some("ä".repeat(500)));
    }

    #[test]
    fn deeply_nested_groups_are_an_error() {
        let mut db = Database::new();
        let mut id = db.root().id();
        for depth in 0..=MAX_GROUP_DEPTH {
            let mut group = db.group_mut(id).unwrap();
            let mut group = group.add_group();
            group.name = "g".into();
            if depth + 1 == MAX_GROUP_DEPTH {
                group.add_entry();
            }
            id = group.id();
        }
        let deepest = groups_of(&db, db.iter_all_entries().next().unwrap().parent().id()).unwrap();
        assert_eq!(
            group_path(&db, &deepest).unwrap().len(),
            2 * MAX_GROUP_DEPTH - 1
        );
        assert!(groups_of(&db, id).is_err());
    }

    #[test]
    fn rejects_costly_kdf_settings() {
        // KDBX 4 header whose Argon2 memory ("M") asks for 64 GiB.
        let mut dict = vec![0x00, 0x01];
        dict.push(0x05);
        dict.extend(1u32.to_le_bytes());
        dict.extend(b"M");
        dict.extend(8u32.to_le_bytes());
        dict.extend((64u64 << 30).to_le_bytes());
        dict.push(0);
        let mut file = vec![
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00,
        ];
        file.push(11);
        file.extend((dict.len() as u32).to_le_bytes());
        file.extend(&dict);
        file.push(0);
        file.extend(4u32.to_le_bytes());
        file.extend([0x0d, 0x0a, 0x0d, 0x0a]);
        let e = parse(&file, Some("pw"), None).unwrap_err();
        assert!(e.to_string().contains("too costly"), "{e}");
    }

    /// core-18: the same limit for KeePass 1 files.
    #[test]
    fn rejects_costly_kdf_settings_of_version_1() {
        let mut file = vec![0u8; 200];
        file[..8].copy_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5]);
        file[120..124].copy_from_slice(&u32::MAX.to_le_bytes());
        let e = check_kdf_bounds(&file).unwrap_err();
        assert!(e.to_string().contains("too costly"), "{e}");
        file[120..124].copy_from_slice(&6000u32.to_le_bytes());
        assert!(check_kdf_bounds(&file).is_ok());
        assert!(check_kdf_bounds(&file[..60]).is_ok());
        assert!(parse(&file[..60], Some("pw"), None).is_err());
    }

    /// core-9: a KDBX 3 file, where a wrong password shows only as bad padding.
    #[test]
    fn wrong_password_of_kdbx_3() {
        let mut file = vec![
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
        ];
        let aes = [
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ];
        let headers: [(u8, &[u8]); 10] = [
            (2, &aes),
            (3, &[0; 4]),
            (4, &[1; 32]),
            (5, &[2; 32]),
            (6, &[1, 0, 0, 0, 0, 0, 0, 0]),
            (7, &[3; 16]),
            (8, &[4; 32]),
            (9, &[5; 32]),
            (10, &[2, 0, 0, 0]),
            (0, &[0x0d, 0x0a, 0x0d, 0x0a]),
        ];
        for (id, value) in headers {
            file.push(id);
            file.extend((value.len() as u16).to_le_bytes());
            file.extend(value);
        }
        file.extend([6; 64]);
        let r = parse(&file, Some("pw"), None);
        assert!(matches!(r, Err(Error::Decrypt)), "{r:?}");
        // Cut short, it is a broken file.
        assert!(matches!(
            parse(&file[..60], Some("pw"), None),
            Err(Error::Import(_))
        ));
    }

    /// core-10: databases with a key file.
    #[test]
    fn key_files() {
        let mut db = Database::new();
        set(&mut db.root_mut().add_entry(), &[("Title", "A")]);
        let file: &[u8] = b"any file can be a key";
        let with_file = || DatabaseKey::new().with_keyfile(&mut &file[..]).unwrap();

        let both = saved(&db, with_file().with_password("kp"));
        let open = |data: &[u8], password, key_file| super::super::import(data, password, key_file);
        assert_eq!(open(&both, Some("kp"), Some(file)).unwrap().items.len(), 1);
        for (password, key) in [
            (Some("kp"), None),
            (None, Some(file)),
            (Some(""), Some(file)),
            (Some("kp"), Some(&b"another"[..])),
        ] {
            assert!(matches!(open(&both, password, key), Err(Error::Decrypt)));
        }

        // The key file alone: no password and an empty one are the same.
        let only = saved(&db, with_file());
        assert_eq!(open(&only, None, Some(file)).unwrap().items.len(), 1);
        assert_eq!(open(&only, Some(""), Some(file)).unwrap().items.len(), 1);
        assert!(matches!(
            open(&only, None, None),
            Err(Error::PasswordRequired)
        ));
    }

    /// core-2: every way programs write one-time-code settings.
    #[test]
    fn one_time_code_settings() {
        // "Hello!\xde\xad\xbe\xef" and "12345678901234567890" (RFC 6238).
        let hello = "JBSWY3DPEHPK3PXP";
        let rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let link = format!("otpauth://totp/x?secret={hello}");
        let entries: &[(&str, &[(&str, &str)])] = &[
            (
                "hex",
                &[
                    ("TimeOtp-Secret-Hex", "48656c6c6f21DEADBEEF"),
                    ("TimeOtp-Algorithm", "HMAC-SHA-256"),
                    ("TimeOtp-Length", "8"),
                    ("TimeOtp-Period", "60"),
                ],
            ),
            ("base64", &[("TimeOtp-Secret-Base64", "SGVsbG8h3q2+7w==")]),
            ("text", &[("TimeOtp-Secret", "12345678901234567890")]),
            (
                "seed",
                &[
                    ("TOTP Seed", "jbsw y3dp ehpk 3pxp"),
                    ("TOTP Settings", "60;8"),
                ],
            ),
            ("empty otp", &[("otp", ""), ("TOTP Seed", hello)]),
            (
                "clock",
                &[
                    ("TOTP Seed", hello),
                    ("TOTP Settings", "30;6;https://t.example"),
                ],
            ),
            ("steam", &[("TOTP Seed", hello), ("TOTP Settings", "30;S")]),
            ("two", &[("otp", &link), ("TOTP Seed", rfc)]),
            ("user field", &[("TOTP recovery codes", "a b c")]),
            ("broken", &[("otp", "steam://x")]),
        ];
        let r = import(|db| {
            for (title, values) in entries {
                let mut root = db.root_mut();
                let mut e = root.add_entry();
                set(&mut e, &[("Title", title)]);
                set(&mut e, values);
            }
        });
        let code = |name: &str| {
            let key = named(&r, name).login.as_ref().unwrap().totp.clone();
            key.map(|k| Totp::parse(&k).unwrap())
        };
        let hello = Totp::parse(hello).unwrap();
        let slow = Totp {
            digits: 8,
            period: 60,
            ..hello.clone()
        };
        assert_eq!(
            code("hex"),
            Some(Totp {
                algorithm: crate::totp::Algorithm::Sha256,
                ..slow.clone()
            })
        );
        assert_eq!(code("base64"), Some(hello.clone()));
        assert_eq!(code("text"), Some(Totp::parse(rfc).unwrap()));
        assert_eq!(code("seed"), Some(slow));
        for name in ["hex", "base64", "text", "seed", "empty otp"] {
            assert!(named(&r, name).fields.is_empty(), "{name}");
        }
        assert_eq!(code("empty otp"), Some(hello.clone()));
        assert_eq!(code("clock"), Some(hello.clone()));
        assert_eq!(
            fields(named(&r, "clock")),
            [("TOTP Settings", "30;6;https://t.example", true)]
        );
        assert_eq!(code("steam"), None);
        assert_eq!(
            fields(named(&r, "steam")),
            [
                ("TOTP Seed", "JBSWY3DPEHPK3PXP", true),
                ("TOTP Settings", "30;S", true)
            ]
        );
        assert_eq!(code("two"), Some(hello));
        assert_eq!(fields(named(&r, "two")), [("TOTP Seed", rfc, true)]);
        assert_eq!(
            fields(named(&r, "user field")),
            [("TOTP recovery codes", "a b c", true)]
        );
        assert_eq!(fields(named(&r, "broken")), [("otp", "steam://x", true)]);
        let mut warned: Vec<&str> = r.warnings.iter().map(|w| &w[..8]).collect();
        warned.sort_unstable();
        assert_eq!(warned, ["\"broken\"", "\"steam\":"]);
    }

    /// core-3: what is in the recycle bin stays out.
    #[test]
    fn deleted_entries_are_left_out() {
        let r = import(|db| {
            let bin = {
                let mut root = db.root_mut();
                set(&mut root.add_entry(), &[("Title", "Live")]);
                let mut bin = root.add_group();
                bin.name = "Trash".into();
                set(&mut bin.add_entry(), &[("Title", "Old")]);
                set(&mut bin.add_group().add_entry(), &[("Title", "Older")]);
                bin.id().uuid()
            };
            db.meta.recyclebin_uuid = Some(bin);
        });
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].name, "Live");
        assert_eq!(r.warnings, ["2 entries in the recycle bin were left out"]);
        // A file that calls its root group the bin loses nothing.
        let r = import(|db| {
            set(&mut db.root_mut().add_entry(), &[("Title", "Live")]);
            db.meta.recyclebin_uuid = Some(db.root().id().uuid());
        });
        assert_eq!(r.items.len(), 1);
    }

    /// core-4: tags and earlier passwords are kept, files and expiry dates reported.
    #[test]
    fn tags_history_files_and_expiry() {
        let time = |s: u64| Some(keepass::db::Times::epoch() + std::time::Duration::from_secs(s));
        let r = import(|db| {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            set(&mut e, &[("Title", "A"), ("Password", "p0")]);
            e.times.last_modification = time(1_700_000_000);
            for (n, password) in ["p1", "p1", "p2"].into_iter().enumerate() {
                e.edit_tracking(|t| t.set_unprotected("Password", password));
                e.times.last_modification = time(1_700_000_100 + 100 * n as u64);
            }
            e.tags = vec!["bank".into(), String::new(), "home".into()];
            e.times.expires = Some(true);
            e.add_attachment("scan.pdf", Value::unprotected(vec![1, 2, 3]));
            let mut many = root.add_entry();
            set(&mut many, &[("Title", "Many")]);
            for n in 0..30 {
                many.edit_tracking(|t| t.set_unprotected("Password", format!("p{n}")));
            }
        });
        let a = named(&r, "A");
        assert_eq!(a.tags, ["bank", "home"]);
        let history: Vec<_> = a
            .password_history
            .iter()
            .map(|h| (h.password.as_str(), h.changed_at))
            .collect();
        assert_eq!(history, [("p1", 1_700_000_300), ("p0", 1_700_000_100)]);
        assert_eq!(named(&r, "Many").password_history.len(), HISTORY_KEPT);
        assert_eq!(
            r.warnings,
            [
                "1 attached file was not imported",
                "1 entry has an expiry date, which PassAuth does not keep"
            ]
        );
    }

    /// A KDBX 4 header with Argon2 settings: memory in bytes and passes.
    fn argon2_header(memory: u64, passes: u64) -> Vec<u8> {
        let mut dict = vec![0x00, 0x01];
        for (key, value) in [(b"M", memory), (b"I", passes)] {
            dict.push(0x05);
            dict.extend(1u32.to_le_bytes());
            dict.extend(key);
            dict.extend(8u32.to_le_bytes());
            dict.extend(value.to_le_bytes());
        }
        dict.push(0);
        let mut file = vec![
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00, 11,
        ];
        file.extend((dict.len() as u32).to_le_bytes());
        file.extend(&dict);
        file.push(0);
        file.extend(4u32.to_le_bytes());
        file.extend([0x0d, 0x0a, 0x0d, 0x0a]);
        file
    }

    /// Outside review H3: each setting within its bound, but hours of work together.
    #[test]
    fn rejects_costly_memory_and_passes_together() {
        const MIB: u64 = 1 << 20;
        for (memory, passes) in [(1024 * MIB, 1_000), (1024 * MIB, 65), (512 * MIB, 129)] {
            let e = check_kdf_bounds(&argon2_header(memory, passes)).unwrap_err();
            assert!(e.to_string().contains("too costly"), "{e}");
        }
        // What people really set: much memory with few passes, or the other way round.
        for (memory, passes) in [(1024 * MIB, 20), (64 * MIB, 1_000), (MIB, 1_000)] {
            check_kdf_bounds(&argon2_header(memory, passes)).unwrap();
        }
    }
}
