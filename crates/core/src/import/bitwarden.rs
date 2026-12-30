//! Bitwarden / Vaultwarden JSON exports, plain or password-protected.

use std::collections::HashMap;

use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::dates::iso_to_unix;
use super::limits::{self, Taken};
use super::{Format, ImportResult, count, err, folder_name, words};
use crate::item::{
    Card, Field, FieldType, Identity, Item, Login, LoginUrl, Passkey, PasswordHistory, SshKey,
    UrlMatch,
};
use crate::{Error, Result};

pub fn parse_json(text: &str, password: Option<&str>) -> Result<ImportResult> {
    let v: Value = serde_json::from_str(text).map_err(|e| err(format!("invalid JSON: {e}")))?;
    if v["encrypted"].as_bool() == Some(true) {
        if v["passwordProtected"].as_bool() != Some(true) {
            return Err(err(
                "this Bitwarden export is locked to the Bitwarden account. Export again choosing \"Password protected\" or unencrypted JSON",
            ));
        }
        let mut plain = decrypt_protected(&v, password.ok_or(Error::PasswordRequired)?)?;
        let inner: Result<Value> = limits::json(plain.as_bytes()).and_then(|()| {
            serde_json::from_str(&plain).map_err(|_| err("decrypted export is not valid JSON"))
        });
        plain.zeroize();
        return parse_plain(&inner?);
    }
    if v.get("items").is_none() {
        return Err(err(
            "unrecognized JSON file: expected a Bitwarden or Vaultwarden export",
        ));
    }
    parse_plain(&v)
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn parse_plain(v: &Value) -> Result<ImportResult> {
    let mut folders: HashMap<String, String> = HashMap::new();
    for key in ["folders", "collections"] {
        for f in v[key].as_array().into_iter().flatten() {
            folders.insert(s(&f["id"]), folder_name(&s(&f["name"])));
        }
    }
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut taken = Taken::default();
    for it in v["items"].as_array().into_iter().flatten() {
        if !it["deletedDate"].is_null() {
            continue;
        }
        let mut item = Item {
            name: s(&it["name"]),
            notes: s(&it["notes"]),
            favorite: it["favorite"].as_bool().unwrap_or(false),
            folder: it["folderId"]
                .as_str()
                .or_else(|| it["collectionIds"][0].as_str())
                .and_then(|id| folders.get(id).cloned()),
            created_at: iso_to_unix(&s(&it["creationDate"])),
            ..Default::default()
        };
        taken.item(item.folder.as_deref())?;
        if !it["archivedDate"].is_null() {
            item.tags.push("archived".into());
        }
        item.fields = it["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(field)
            .collect();
        item.password_history = it["passwordHistory"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| PasswordHistory {
                extra: Default::default(),
                password: s(&h["password"]),
                changed_at: iso_to_unix(&s(&h["lastUsedDate"])),
            })
            .collect();
        match it["type"].as_i64() {
            Some(1) => {
                let l = login(&it["login"]);
                let listed = it["login"]["fido2Credentials"]
                    .as_array()
                    .map_or(0, Vec::len);
                let lost = listed.saturating_sub(l.passkeys.len());
                if lost > 0 {
                    warnings.push(format!(
                        "\"{}\": {} could not be imported",
                        item.name,
                        count(lost, "passkey", "passkeys")
                    ));
                }
                item.login = Some(l);
            }
            Some(2) => {}
            Some(3) => {
                let c = &it["card"];
                item.card = Some(Card {
                    extra: Default::default(),
                    cardholder_name: s(&c["cardholderName"]),
                    brand: s(&c["brand"]),
                    number: s(&c["number"]),
                    exp_month: s(&c["expMonth"]),
                    exp_year: s(&c["expYear"]),
                    code: s(&c["code"]),
                });
            }
            Some(4) => item.identity = Some(identity(&it["identity"])),
            Some(5) => {
                let k = &it["sshKey"];
                item.ssh_key = Some(SshKey {
                    extra: Default::default(),
                    private_key: s(&k["privateKey"]),
                    public_key: s(&k["publicKey"]),
                    fingerprint: s(&k["keyFingerprint"]),
                });
            }
            other => {
                // Newer types (bank account, licence, passport…) keep their data as fields.
                if let Some(obj) = it.as_object() {
                    for (k, val) in obj {
                        if let Some(inner) = val.as_object().filter(|_| {
                            !matches!(
                                k.as_str(),
                                "login" | "card" | "identity" | "sshKey" | "secureNote"
                            )
                        }) {
                            for (key, v) in inner {
                                let value = match v {
                                    Value::Array(_) | Value::Object(_) => v.to_string(),
                                    _ => s(v),
                                };
                                if !value.is_empty() {
                                    item.fields.push(super::field(
                                        label(key),
                                        value,
                                        is_secret(key),
                                    ));
                                }
                            }
                        }
                    }
                }
                let kind = match other {
                    Some(6) => "bank account".to_owned(),
                    Some(7) => "driver's license".to_owned(),
                    Some(8) => "passport".to_owned(),
                    other => format!("unknown item type {}", other.unwrap_or(0)),
                };
                warnings.push(format!(
                    "\"{}\": {kind} imported as a note with custom fields",
                    item.name
                ));
            }
        }
        items.push(item);
    }
    Ok(ImportResult {
        format: Format::BitwardenJson,
        items,
        warnings,
    })
}

/// A JSON key as a field name: "accountNumber" is "Account number".
fn label(key: &str) -> String {
    let words: Vec<String> = words(key)
        .into_iter()
        .map(|w| match w.as_str() {
            "pin" | "iban" | "ssn" | "id" => w.to_uppercase(),
            _ => w,
        })
        .collect();
    let text = words.join(" ");
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => key.to_owned(),
    }
}

/// Whether a value of a bank account, licence, passport or later type (or of a CSV column) is
/// hidden on the item page. Whole words only: a country code or a "shipping" key is no secret.
pub(super) fn is_secret(key: &str) -> bool {
    let words = words(key);
    let has = |w: &str| words.iter().any(|x| x == w);
    ["pin", "iban", "ssn", "password", "secret", "cvv"]
        .iter()
        .any(|w| has(w))
        || (has("number")
            && [
                "account",
                "card",
                "license",
                "licence",
                "passport",
                "identification",
                "id",
            ]
            .iter()
            .any(|w| has(w)))
}

fn field(f: &Value) -> Option<Field> {
    let field_type = match f["type"].as_i64() {
        Some(1) => FieldType::Hidden,
        Some(2) => FieldType::Boolean,
        Some(3) => return None, // linked fields point at username/password, which we already keep
        _ => FieldType::Text,
    };
    Some(Field {
        extra: Default::default(),
        name: s(&f["name"]),
        value: s(&f["value"]),
        field_type,
    })
}

fn login(l: &Value) -> Login {
    let urls = l["uris"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|u| LoginUrl {
            extra: Default::default(),
            url: s(&u["uri"]),
            match_type: match u["match"].as_i64() {
                Some(1) => UrlMatch::Host,
                Some(2) => UrlMatch::StartsWith,
                Some(3) => UrlMatch::Exact,
                Some(0) => UrlMatch::Domain,
                Some(4) => UrlMatch::Regex,
                Some(5) => UrlMatch::Never,
                _ => UrlMatch::Default,
            },
        })
        .filter(|u| !u.url.is_empty())
        .collect();
    let passkeys = l["fido2Credentials"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(passkey)
        .collect();
    Login {
        extra: Default::default(),
        username: s(&l["username"]),
        password: s(&l["password"]),
        urls,
        totp: Some(s(&l["totp"])).filter(|t| !t.is_empty()),
        passkeys,
    }
}

fn passkey(p: &Value) -> Option<Passkey> {
    if s(&p["keyAlgorithm"]) != "ECDSA"
        || s(&p["keyCurve"]) != "P-256"
        || s(&p["keyValue"]).is_empty()
    {
        return None;
    }
    let raw_id = s(&p["credentialId"]);
    let credential_id = match raw_id.strip_prefix("b64.") {
        Some(b) => b.to_owned(),
        None => URL_SAFE_NO_PAD.encode(uuid::Uuid::parse_str(&raw_id).ok()?.as_bytes()),
    };
    Some(Passkey {
        extra: Default::default(),
        credential_id,
        rp_id: s(&p["rpId"]),
        rp_name: s(&p["rpName"]),
        user_handle: s(&p["userHandle"]),
        user_name: s(&p["userName"]),
        user_display_name: s(&p["userDisplayName"]),
        algorithm: -7,
        private_key: s(&p["keyValue"]),
        counter: s(&p["counter"]).parse().unwrap_or(0),
        discoverable: s(&p["discoverable"]) == "true",
        created_at: iso_to_unix(&s(&p["creationDate"])),
    })
}

fn identity(i: &Value) -> Identity {
    Identity {
        extra: Default::default(),
        title: s(&i["title"]),
        first_name: s(&i["firstName"]),
        middle_name: s(&i["middleName"]),
        last_name: s(&i["lastName"]),
        company: s(&i["company"]),
        email: s(&i["email"]),
        phone: s(&i["phone"]),
        address1: s(&i["address1"]),
        address2: s(&i["address2"]),
        city: s(&i["city"]),
        state: s(&i["state"]),
        postal_code: s(&i["postalCode"]),
        country: s(&i["country"]),
        username: s(&i["username"]),
        ssn: s(&i["ssn"]),
        passport_number: s(&i["passportNumber"]),
        license_number: s(&i["licenseNumber"]),
    }
}

// ------------------------------------------------- password-protected export

fn decrypt_protected(v: &Value, password: &str) -> Result<String> {
    let salt = s(&v["salt"]);
    // A number too large for the range checks below becomes 0, which they refuse.
    let number = |key: &str| {
        v[key]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0)
    };
    let iterations = number("kdfIterations");
    let mut key = [0u8; 32];
    match v["kdfType"].as_i64() {
        Some(0) => {
            if !(5_000..=2_000_000).contains(&iterations) {
                return Err(err("export has out-of-range PBKDF2 iterations"));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salt.as_bytes(),
                iterations,
                &mut key,
            );
        }
        Some(1) => {
            let memory = number("kdfMemory");
            let parallelism = number("kdfParallelism");
            if !(2..=10).contains(&iterations)
                || !(16..=1024).contains(&memory)
                || !(1..=16).contains(&parallelism)
            {
                return Err(err("export has out-of-range Argon2 parameters"));
            }
            let salt = Sha256::digest(salt.as_bytes());
            Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                Params::new(memory * 1024, iterations, parallelism, Some(32))
                    .map_err(|_| Error::Kdf)?,
            )
            .hash_password_into(password.as_bytes(), &salt, &mut key)
            .map_err(|_| Error::Kdf)?;
        }
        _ => return Err(err("unknown KDF in export")),
    }
    let hk = Hkdf::<Sha256>::from_prk(&key).map_err(|_| Error::Kdf)?;
    key.zeroize();
    let (mut enc, mut mac) = ([0u8; 32], [0u8; 32]);
    hk.expand(b"enc", &mut enc).map_err(|_| Error::Kdf)?;
    hk.expand(b"mac", &mut mac).map_err(|_| Error::Kdf)?;

    let result = decrypt_enc_string(&s(&v["encKeyValidation_DO_NOT_EDIT"]), &enc, &mac)
        // `Decrypt` here is a wrong password: this value only exists to check it.
        .and_then(|_| {
            decrypt_enc_string(&s(&v["data"]), &enc, &mac).map_err(|e| match e {
                Error::Decrypt => err("the export is damaged"),
                e => e,
            })
        });
    enc.zeroize();
    mac.zeroize();
    String::from_utf8(result?).map_err(|_| err("decrypted export is not text"))
}

/// Bitwarden type-2 EncString: `2.<iv>|<ct>|<mac>` (standard base64),
/// AES-256-CBC with HMAC-SHA256 over iv‖ct.
fn decrypt_enc_string(s: &str, enc: &[u8; 32], mac_key: &[u8; 32]) -> Result<Vec<u8>> {
    let body = s
        .strip_prefix("2.")
        .ok_or(err("unsupported encryption type in export"))?;
    let parts: Vec<&str> = body.split('|').collect();
    let [iv, ct, mac] = parts[..] else {
        return Err(err("malformed encrypted value"));
    };
    let (iv, ct, mac) = (b64std(iv)?, b64std(ct)?, b64std(mac)?);
    let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(mac_key).expect("any key length");
    m.update(&iv);
    m.update(&ct);
    m.verify_slice(&mac).map_err(|_| Error::Decrypt)?;
    let iv: [u8; 16] = iv.try_into().map_err(|_| err("bad IV"))?;
    let mut buf = ct;
    let len = cbc::Decryptor::<Aes256>::new(enc.into(), &iv.into())
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| Error::Decrypt)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn b64std(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|_| err("malformed base64 in export"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockModeEncrypt;

    const PLAIN: &str = r#"{"encrypted":false,
      "folders":[{"id":"f1","name":"Work"}],
      "items":[
        {"type":1,"name":"GitHub","folderId":"f1","favorite":true,"notes":"n",
         "fields":[{"name":"PIN","value":"1234","type":1},{"name":"l","value":null,"type":3,"linkedId":100}],
         "login":{"username":"octo","password":"pw","totp":"JBSWY3DPEHPK3PXP",
           "uris":[{"uri":"https://github.com","match":null},{"uri":"https://x.io","match":3},{"uri":"^https://a\\\\.b/","match":4}],
           "fido2Credentials":[{"credentialId":"b64.AAEC","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256",
             "keyValue":"MIGH","rpId":"github.com","userHandle":"dQ","userName":"octo","counter":"5","discoverable":"true"}]}},
        {"type":3,"name":"Visa","card":{"cardholderName":"O C","number":"4111","expMonth":"1","expYear":"2030","code":"123"}},
        {"type":2,"name":"Note","notes":"secret","secureNote":{"type":0}},
        {"type":1,"name":"Gone","deletedDate":"2024-01-01T00:00:00Z","login":{}}
      ]}"#;

    #[test]
    fn plain_json() {
        let r = parse_json(PLAIN, None).unwrap();
        assert_eq!(r.items.len(), 3);
        let gh = &r.items[0];
        assert_eq!(gh.folder.as_deref(), Some("Work"));
        assert_eq!(gh.fields.len(), 1);
        assert_eq!(gh.fields[0].field_type, FieldType::Hidden);
        let l = gh.login.as_ref().unwrap();
        assert_eq!(l.urls[0].match_type, UrlMatch::Default);
        assert_eq!(l.urls[1].match_type, UrlMatch::Exact);
        assert_eq!(l.urls[2].match_type, UrlMatch::Regex);
        assert_eq!(l.passkeys[0].credential_id, "AAEC");
        assert_eq!(l.passkeys[0].counter, 5);
        assert!(l.passkeys[0].discoverable);
        assert_eq!(r.items[1].card.as_ref().unwrap().code, "123");
        assert!(r.items[2].login.is_none());
    }

    fn enc_string(data: &[u8], enc: &[u8; 32], mac_key: &[u8; 32]) -> String {
        let iv = [7u8; 16];
        let mut buf = data.to_vec();
        buf.resize(data.len() + 16, 0);
        let ct = cbc::Encryptor::<Aes256>::new(enc.into(), &iv.into())
            .encrypt_padded::<Pkcs7>(&mut buf, data.len())
            .unwrap()
            .to_vec();
        let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(mac_key).unwrap();
        m.update(&iv);
        m.update(&ct);
        let mac = m.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(ct),
            STANDARD.encode(mac)
        )
    }

    #[test]
    fn password_protected_json() {
        let salt = "c2FsdHNhbHQ=";
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"export-pw", salt.as_bytes(), 5000, &mut key);
        let hk = Hkdf::<Sha256>::from_prk(&key).unwrap();
        let (mut enc, mut mac) = ([0u8; 32], [0u8; 32]);
        hk.expand(b"enc", &mut enc).unwrap();
        hk.expand(b"mac", &mut mac).unwrap();
        let file = serde_json::json!({
            "encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": 0, "kdfIterations": 5000,
            "encKeyValidation_DO_NOT_EDIT": enc_string(b"validation", &enc, &mac),
            "data": enc_string(PLAIN.as_bytes(), &enc, &mac),
        })
        .to_string();
        assert!(matches!(
            parse_json(&file, None),
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            parse_json(&file, Some("nope")),
            Err(Error::Decrypt)
        ));
        assert_eq!(parse_json(&file, Some("export-pw")).unwrap().items.len(), 3);

        // Not the password's fault: a damaged content or an unreadable check value.
        let mut v: Value = serde_json::from_str(&file).unwrap();
        v["data"] = enc_string(PLAIN.as_bytes(), &enc, &[1; 32]).into();
        let e = parse_json(&v.to_string(), Some("export-pw")).unwrap_err();
        assert!(matches!(e, Error::Import(_)), "{e}");
        v["encKeyValidation_DO_NOT_EDIT"] = "7.abc".into();
        let e = parse_json(&v.to_string(), Some("export-pw")).unwrap_err();
        assert!(matches!(e, Error::Import(_)), "{e}");
    }

    /// core-7: dates in the file are kept.
    #[test]
    fn dates_are_kept() {
        let r = parse_json(
            r#"{"encrypted":false,"items":[{"type":1,"name":"A","creationDate":"2023-11-14T22:13:20.000Z",
              "revisionDate":"2024-01-01T00:00:00.000Z",
              "passwordHistory":[{"password":"old","lastUsedDate":"2023-11-14T22:13:21.5Z"},{"password":"older","lastUsedDate":null}],
              "login":{"fido2Credentials":[{"credentialId":"b64.AAEC","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"MIGH",
                "creationDate":"2023-11-14T22:13:22.000Z"}]}}]}"#,
            None,
        )
        .unwrap();
        let i = &r.items[0];
        assert_eq!(i.created_at, 1_700_000_000);
        assert_eq!(i.password_history[0].changed_at, 1_700_000_001);
        assert_eq!(i.password_history[1].changed_at, 0);
        assert_eq!(
            i.login.as_ref().unwrap().passkeys[0].created_at,
            1_700_000_002
        );
    }

    /// core-20: the secrets of the newer types are hidden, their names readable.
    #[test]
    fn newer_types_hide_their_secrets() {
        let r = parse_json(
            r#"{"encrypted":false,"items":[
              {"type":6,"name":"Bank","bankAccount":{"bankName":"B","accountNumber":"12345","pin":"9876","iban":"XX00","countryCode":"AE","shipping":"no","contacts":["a"],"branch":null}},
              {"type":7,"name":"Car","driversLicense":{"licenseNumber":"L1"}},
              {"type":8,"name":"Pass","passport":{"passportNumber":"P1","nationalIdentificationNumber":"N1"}},
              {"type":99,"name":"New","thing":{"a":"b"}}]}"#,
            None,
        )
        .unwrap();
        let fields = |n: usize| -> Vec<(String, String, bool)> {
            let mut out: Vec<_> = r.items[n]
                .fields
                .iter()
                .map(|f| {
                    let hidden = f.field_type == FieldType::Hidden;
                    (f.name.clone(), f.value.clone(), hidden)
                })
                .collect();
            out.sort();
            out
        };
        let f = |n: &str, v: &str, h: bool| (n.to_owned(), v.to_owned(), h);
        assert_eq!(
            fields(0),
            [
                f("Account number", "12345", true),
                f("Bank name", "B", false),
                f("Contacts", "[\"a\"]", false),
                f("Country code", "AE", false),
                f("IBAN", "XX00", true),
                f("PIN", "9876", true),
                f("Shipping", "no", false),
            ]
        );
        assert_eq!(fields(1), [f("License number", "L1", true)]);
        assert!(fields(2).iter().all(|f| f.2));
        assert_eq!(
            r.warnings,
            [
                "\"Bank\": bank account imported as a note with custom fields",
                "\"Car\": driver's license imported as a note with custom fields",
                "\"Pass\": passport imported as a note with custom fields",
                "\"New\": unknown item type 99 imported as a note with custom fields",
            ]
        );
    }

    /// core-21: a passkey that can't be converted is reported.
    #[test]
    fn lost_passkeys_are_reported() {
        let good = r#"{"credentialId":"b64.AAEC","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"MIGH"}"#;
        let bad = [
            r#"{"credentialId":"b64.AAEC","keyAlgorithm":"RSA","keyCurve":"P-256","keyValue":"MIGH"}"#,
            r#"{"credentialId":"odd","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"MIGH"}"#,
            r#"{"credentialId":"b64.AAEC","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":""}"#,
        ];
        let file = |keys: &str| {
            format!(
                r#"{{"encrypted":false,"items":[{{"type":1,"name":"Site","login":{{"fido2Credentials":[{keys}]}}}}]}}"#
            )
        };
        let r = parse_json(&file(good), None).unwrap();
        assert!(r.warnings.is_empty());
        let r = parse_json(&file(&format!("{good},{}", bad[0])), None).unwrap();
        assert_eq!(r.items[0].login.as_ref().unwrap().passkeys.len(), 1);
        assert_eq!(r.warnings, ["\"Site\": 1 passkey could not be imported"]);
        let r = parse_json(&file(&bad.join(",")), None).unwrap();
        assert_eq!(r.warnings, ["\"Site\": 3 passkeys could not be imported"]);
    }

    #[test]
    fn account_restricted_rejected() {
        let e = parse_json(
            r#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.x","items":[]}"#,
            None,
        )
        .unwrap_err();
        assert!(e.to_string().contains("Password protected"));
    }

    /// Every item gets a copy of its folder's name: a huge one must not multiply. (2,000 items
    /// in a folder with a name of 1 MB took 2 GB.)
    #[test]
    fn long_folder_names_are_cut() {
        let name = "é".repeat(50_000);
        let json = format!(
            r#"{{"encrypted":false,"folders":[{{"id":"f","name":"{name}"}}],
              "collections":[{{"id":"c","name":"{name}"}}],"items":[
              {{"type":2,"name":"A","folderId":"f"}},{{"type":2,"name":"B","collectionIds":["c"]}}]}}"#
        );
        let r = parse_json(&json, None).unwrap();
        assert_eq!(r.items.len(), 2);
        assert!(r.items.iter().all(|i| i.folder == Some("é".repeat(500))));
    }

    /// A number that only fits after losing its top half isn't taken for a small one.
    #[test]
    fn oversized_kdf_numbers_are_refused() {
        const WRAP: u64 = 1 << 32;
        for kdf in [
            serde_json::json!({ "kdfType": 0, "kdfIterations": WRAP + 5_000 }),
            serde_json::json!({ "kdfType": 1, "kdfIterations": WRAP + 3, "kdfMemory": 64, "kdfParallelism": 1 }),
            serde_json::json!({ "kdfType": 1, "kdfIterations": 3, "kdfMemory": WRAP + 64, "kdfParallelism": 1 }),
            serde_json::json!({ "kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": WRAP + 1 }),
        ] {
            let e = decrypt_protected(&kdf, "pw").unwrap_err();
            assert!(e.to_string().contains("out-of-range"), "{e}");
        }
    }
}
