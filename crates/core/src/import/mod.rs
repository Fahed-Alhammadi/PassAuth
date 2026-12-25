//! Import vault exports from other password managers. Runs on the client
//! only; plaintext exports never reach the server. Format details:
//! `docs/IMPORT_FORMATS.md`.

mod bitwarden;
mod csv_generic;
mod dates;
mod kdbx;
mod keepass;
pub(crate) mod limits;
mod onepassword;
mod zip_export;

use serde::Serialize;

use crate::item::{Field, FieldType, Item, Login, LoginUrl};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// PassAuth's own export (plain or password-protected), see `crate::export`.
    PassAuthJson,
    BitwardenJson,
    BitwardenCsv,
    OnePassword1pux,
    OnePasswordCsv,
    PassboltCsv,
    Kdbx,
    LastpassCsv,
    ChromeCsv,
    GenericCsv,
}

#[derive(Debug, Serialize)]
pub struct ImportResult {
    pub format: Format,
    pub items: Vec<Item>,
    /// Non-fatal notes for the user (skipped entries, unsupported data).
    pub warnings: Vec<String>,
}

/// Detect the export format and parse it. `password` unlocks password-protected JSON
/// exports and KDBX files. `key_file`: the content of the key file a KDBX file may need as
/// well; with one, an empty `password` means the database has none (KeePass makes another key
/// from an empty password than from no password).
pub fn import(
    data: &[u8],
    password: Option<&str>,
    key_file: Option<&[u8]>,
) -> Result<ImportResult> {
    let mut result = if data.starts_with(b"PK\x03\x04") {
        zip_export::parse(data, password)?
    } else if data.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        keepass::parse(data, password, key_file)?
    } else {
        let text = std::str::from_utf8(data)
            .map_err(|_| {
                err("file is not UTF-8 text, a .1pux or .zip export or a KeePass database")
            })?
            .trim_start_matches('\u{feff}');
        if text.trim_start().starts_with('{') {
            json(text, password)?
        } else {
            csv_generic::parse(text)?
        }
    };
    result.items.retain(|i| !is_empty(i));
    // Only now: a name made up here must not make an empty row look like an item. Formats that
    // always write a name (also PassAuth's own) keep what the file says.
    if !matches!(result.format, Format::PassAuthJson | Format::BitwardenJson) {
        for item in result.items.iter_mut().filter(|i| i.name.is_empty()) {
            item.name = fallback_name(item);
        }
    }
    if result.items.is_empty() {
        result.warnings.push("no items found in this file".into());
    }
    Ok(result)
}

/// A JSON export: PassAuth's own or the Bitwarden format.
fn json(text: &str, password: Option<&str>) -> Result<ImportResult> {
    limits::json(text.as_bytes())?;
    match passauth_export(text, password)? {
        Some(r) => Ok(r),
        None => bitwarden::parse_json(text, password),
    }
}

/// PassAuth's own export formats; `None` when the JSON is something else.
fn passauth_export(text: &str, password: Option<&str>) -> Result<Option<ImportResult>> {
    use crate::export::{Encrypted, FORMAT, FORMAT_ENCRYPTED, Plain, decrypt};
    let v: serde_json::Value = serde_json::from_str(text)?;
    let plain = match v.get("format").and_then(|f| f.as_str()) {
        Some(FORMAT) => serde_json::from_value::<Plain>(v)?,
        Some(FORMAT_ENCRYPTED) => {
            let password = password.ok_or(Error::PasswordRequired)?;
            decrypt(&serde_json::from_value::<Encrypted>(v)?, password)?
        }
        _ => return Ok(None),
    };
    Ok(Some(ImportResult {
        format: Format::PassAuthJson,
        items: plain.items,
        warnings: vec![],
    }))
}

pub(crate) fn err(msg: impl Into<String>) -> Error {
    Error::Import(msg.into())
}

fn is_empty(i: &Item) -> bool {
    i.name.is_empty()
        && i.notes.is_empty()
        && i.login.as_ref().is_none_or(|l| {
            l.username.is_empty()
                && l.password.is_empty()
                && l.urls.is_empty()
                && l.totp.is_none()
                && l.passkeys.is_empty()
        })
        && i.card.is_none()
        && i.identity.is_none()
        && i.ssh_key.is_none()
        && i.fields.is_empty()
        && i.password_history.is_empty()
}

/// The name of an item the file has no name for: its website's host, else "Untitled".
fn fallback_name(i: &Item) -> String {
    i.login
        .as_ref()
        .and_then(|l| l.urls.first())
        .map(|u| host_of(&u.url))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "Untitled".into())
}

/// Build a login item from the common columns every format has. An empty name stays empty:
/// `import` names what is left after the empty rows are gone.
pub(crate) fn login_item(
    name: &str,
    username: &str,
    password: &str,
    urls: Vec<String>,
    totp: Option<String>,
    notes: &str,
) -> Item {
    let urls: Vec<LoginUrl> = urls
        .into_iter()
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .map(|url| LoginUrl {
            url,
            ..Default::default()
        })
        .collect();
    Item {
        name: name.trim().to_owned(),
        notes: notes.to_owned(),
        login: Some(Login {
            extra: Default::default(),
            username: username.to_owned(),
            password: password.to_owned(),
            urls,
            totp: totp.filter(|t| !t.trim().is_empty()),
            passkeys: vec![],
        }),
        ..Default::default()
    }
}

pub(crate) fn field(name: impl Into<String>, value: impl Into<String>, hidden: bool) -> Field {
    Field {
        extra: Default::default(),
        name: name.into(),
        value: value.into(),
        field_type: if hidden {
            FieldType::Hidden
        } else {
            FieldType::Text
        },
    }
}

/// The name of a custom field that holds a one-time-code key.
pub(crate) const SETUP_KEY: &str = "Verification code setup key";

/// Turn a login into another kind of item. What only a login can hold (user name, password,
/// one-time-code key, websites) stays as custom fields.
pub(crate) fn drop_login(item: &mut Item) {
    let Some(login) = item.login.take() else {
        return;
    };
    let texts = [
        ("Username", login.username, false),
        ("Password", login.password, true),
        (SETUP_KEY, login.totp.unwrap_or_default(), true),
    ];
    let urls = login.urls.into_iter().map(|u| ("Website", u.url, false));
    item.fields.extend(
        texts
            .into_iter()
            .chain(urls)
            .filter(|(_, value, _)| !value.is_empty())
            .map(|(name, value, hidden)| field(name, value, hidden)),
    );
}

/// The lower-case words of a column or JSON key: "accountNumber", "account_number" and
/// "Account number" are all `["account", "number"]`.
pub(crate) fn words(key: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut before = ' ';
    for c in key.chars() {
        let boundary = !c.is_alphanumeric() || (c.is_uppercase() && before.is_lowercase());
        if boundary && !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
        before = c;
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// How much of a folder's name an item carries (a whole path too).
const FOLDER_CHARS: usize = 500;

/// The name of a folder, group or vault as its items carry it. Each of them gets a copy, so a
/// file with a name of megabytes would take memory without end.
pub(crate) fn folder_name(name: &str) -> String {
    name.chars().take(FOLDER_CHARS).collect()
}

/// "1 passkey", "2 passkeys".
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or(rest)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_binary_garbage() {
        assert!(import(&[0xff, 0xfe, 0x00, 0x01], None, None).is_err());
    }

    #[test]
    fn untitled_name_from_url() {
        let csv = "name,url,username,password\n,https://login.example.com/a,u,p\n,,u,p\n";
        let r = import(csv.as_bytes(), None, None).unwrap();
        assert_eq!(r.items[0].name, "login.example.com");
        assert_eq!(r.items[1].name, "Untitled");
    }

    /// core-13: rows of commas are no items; an unnamed item is one with whatever it holds.
    #[test]
    fn blank_rows_go_and_unnamed_items_stay() {
        let csv = "name,url,username,password\nMail,,me,pw\n,,,\n , ,,\n";
        let r = import(csv.as_bytes(), None, None).unwrap();
        assert_eq!(r.items.len(), 1);

        let json = r#"{"encrypted":false,"items":[
          {"type":1,"name":"","login":{"totp":"JBSWY3DPEHPK3PXP"}},
          {"type":1,"name":"","login":{"fido2Credentials":[{"credentialId":"b64.AAEC","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"MIGH","rpId":"a.example"}]}},
          {"type":1,"name":"","login":{},"passwordHistory":[{"password":"old","lastUsedDate":"2024-01-01T00:00:00Z"}]},
          {"type":1,"name":"","login":{}}]}"#;
        let r = import(json.as_bytes(), None, None).unwrap();
        assert_eq!(r.items.len(), 3);
        assert!(r.items.iter().all(|i| i.name.is_empty()));
    }

    #[test]
    fn words_of_a_key() {
        assert_eq!(words("accountNumber"), ["account", "number"]);
        assert_eq!(words("Account_number 2"), ["account", "number", "2"]);
        assert_eq!(words("PIN"), ["pin"]);
        assert_eq!(words("shipping"), ["shipping"]);
        assert!(words(" -- ").is_empty());
    }
}
