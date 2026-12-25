//! 1Password `.1pux` exports: the `export.data` JSON (`zip_export` reads it from the archive).

use serde_json::Value;

use super::dates::{unix_seconds, unix_to_date};
use super::limits::{self, Taken};
use super::{Format, ImportResult, SETUP_KEY, drop_login, err, field, folder_name, login_item};
use crate::Result;
use crate::item::{Card, Field, Identity, Item, PasswordHistory, SshKey};

pub fn parse(json: &str) -> Result<ImportResult> {
    limits::json(json.as_bytes())?;
    let v: Value = serde_json::from_str(json).map_err(|_| err("export.data is not valid JSON"))?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut taken = Taken::default();
    for account in v["accounts"].as_array().into_iter().flatten() {
        for vault in account["vaults"].as_array().into_iter().flatten() {
            let vault_name = folder_name(&s(&vault["attrs"]["name"]));
            for it in vault["items"].as_array().into_iter().flatten() {
                if s(&it["state"]) == "deleted" {
                    continue;
                }
                taken.item(Some(&vault_name))?;
                let item = convert(it, &vault_name, &mut warnings);
                items.push(item);
            }
        }
    }
    Ok(ImportResult {
        format: Format::OnePassword1pux,
        items,
        warnings,
    })
}

fn s(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// A field of an item's sections.
struct SectionField {
    id: String,
    title: String,
    /// The value object's key ("concealed", "address", "date"…).
    kind: String,
    value: Value,
    text: String,
    hidden: bool,
    /// Its value went into the item's typed part, so it isn't a custom field too.
    used: bool,
}

struct Sections(Vec<SectionField>);

impl Sections {
    /// The first of these field ids that has a value (the last field with that id counts).
    fn find(&mut self, ids: &[&str]) -> Option<&mut SectionField> {
        let at = ids
            .iter()
            .find_map(|id| self.0.iter().rposition(|f| f.id.eq_ignore_ascii_case(id)))?;
        self.0.get_mut(at)
    }

    /// The text of [`Self::find`], for the item's typed part.
    fn take(&mut self, ids: &[&str]) -> String {
        self.find(ids).map_or_else(String::new, |f| {
            f.used = true;
            f.text.clone()
        })
    }

    /// A card's `(month, year)`; left as a custom field when it isn't a month.
    fn take_expiry(&mut self) -> (String, String) {
        let Some(f) = self.find(&["expiry"]) else {
            return Default::default();
        };
        let Some((year, month)) = year_month(&s(&f.value)) else {
            return Default::default();
        };
        f.used = true;
        (month.trim_start_matches('0').to_owned(), year)
    }

    /// An identity's address: its parts, or one line when it isn't in parts.
    fn take_address(&mut self, to: &mut Identity) {
        let Some(f) = self.find(&["address"]) else {
            return;
        };
        f.used = true;
        if f.kind != "address" {
            to.address1 = f.text.clone();
            return;
        }
        let part = |key: &str| s(&f.value[key]).trim().to_owned();
        let street = part("street");
        let mut lines = street.lines().map(str::trim).filter(|l| !l.is_empty());
        to.address1 = lines.next().unwrap_or("").to_owned();
        to.address2 = lines.collect::<Vec<_>>().join(", ");
        to.city = part("city");
        to.state = part("state");
        to.postal_code = part("zip");
        to.country = part("country");
    }

    fn into_fields(self) -> impl Iterator<Item = Field> {
        self.0.into_iter().filter(|f| !f.used).map(|f| {
            let name = if f.title.is_empty() { f.id } else { f.title };
            field(name, f.text, f.hidden)
        })
    }
}

fn convert(it: &Value, vault: &str, warnings: &mut Vec<String>) -> Item {
    let ov = &it["overview"];
    let d = &it["details"];
    let category = s(&it["categoryUuid"]);
    let title = s(&ov["title"]);

    let mut urls: Vec<String> = ov["urls"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|u| s(&u["url"]))
        .collect();
    if urls.is_empty() {
        urls.push(s(&ov["url"]));
    }
    let (mut username, mut password) = (String::new(), s(&d["password"]));
    let mut fields = Vec::new();
    for lf in d["loginFields"].as_array().into_iter().flatten() {
        let value = s(&lf["value"]);
        match s(&lf["designation"]).as_str() {
            "username" => username = value,
            "password" => password = value,
            _ if value.is_empty() => {}
            _ => fields.push(field(s(&lf["name"]), value, s(&lf["fieldType"]) == "P")),
        }
    }

    // Section fields: well-known values go to the item's typed part, the rest stay as custom
    // fields. A login holds one one-time code; the keys of any others are kept as hidden fields.
    let mut totp: Option<String> = None;
    let mut sections = Sections(Vec::new());
    for section in d["sections"].as_array().into_iter().flatten() {
        for f in section["fields"].as_array().into_iter().flatten() {
            let id = s(&f["id"]);
            let title = s(&f["title"]);
            let (text, mut hidden, kind) = field_value(&f["value"]);
            if text.is_empty() {
                continue;
            }
            if kind == "totp" || id.starts_with("TOTP_") {
                if totp.is_none() {
                    totp = Some(text);
                    continue;
                }
                hidden = true;
            }
            sections.0.push(SectionField {
                title: if title.is_empty() && kind == "totp" {
                    SETUP_KEY.to_owned()
                } else {
                    title
                },
                value: f["value"][kind.as_str()].clone(),
                id,
                kind,
                text,
                hidden,
                used: false,
            });
        }
    }

    let mut item = login_item(
        &title,
        &username,
        &password,
        urls,
        totp,
        &s(&d["notesPlain"]),
    );
    item.folder = Some(vault.to_owned()).filter(|v| !v.is_empty());
    item.tags = ov["tags"].as_array().into_iter().flatten().map(s).collect();
    item.favorite = it["favIndex"].as_i64().unwrap_or(0) > 0;
    item.created_at = unix_seconds(&it["createdAt"]);
    if s(&it["state"]) == "archived" {
        item.tags.push("archived".into());
    }
    item.password_history = d["passwordHistory"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| PasswordHistory {
            extra: Default::default(),
            password: s(&h["value"]),
            changed_at: unix_seconds(&h["time"]),
        })
        .collect();

    let mut keep_login = false;
    match category.as_str() {
        "001" | "005" => keep_login = true,
        "002" => {
            let (exp_month, exp_year) = sections.take_expiry();
            item.card = Some(Card {
                extra: Default::default(),
                cardholder_name: sections.take(&["cardholder"]),
                brand: sections.take(&["type"]),
                number: sections.take(&["ccnum", "number"]),
                exp_month,
                exp_year,
                code: sections.take(&["cvv"]),
            });
        }
        "004" => {
            let mut identity = Identity {
                first_name: sections.take(&["firstname"]),
                middle_name: sections.take(&["initial"]),
                last_name: sections.take(&["lastname"]),
                company: sections.take(&["company"]),
                email: sections.take(&["email"]),
                phone: sections.take(&["defphone", "cellphone", "homephone"]),
                username: sections.take(&["username"]),
                ..Default::default()
            };
            sections.take_address(&mut identity);
            item.identity = Some(identity);
        }
        "114" => {
            item.ssh_key = sections.0.iter_mut().find_map(|f| {
                (f.kind == "sshKey" && f.value.is_object()).then(|| {
                    f.used = true;
                    SshKey {
                        extra: Default::default(),
                        private_key: s(&f.value["privateKey"]),
                        public_key: s(&f.value["metadata"]["publicKey"]),
                        fingerprint: s(&f.value["metadata"]["fingerprint"]),
                    }
                })
            });
        }
        "003" => {}
        other => {
            // Bank accounts, licences, servers, databases…: keep the data as fields. A website
            // alone doesn't make a login (a membership has one too); a one-time code does.
            if let Some(l) = &mut item.login {
                keep_login = !l.username.is_empty() || !l.password.is_empty() || l.totp.is_some();
                // Databases, servers, email accounts and API credentials.
                if keep_login && matches!(other, "102" | "110" | "111" | "112") {
                    if l.username.is_empty() {
                        l.username = sections.take(&["username", "pop_username"]);
                    }
                    if l.password.is_empty() {
                        l.password = sections.take(&["password", "credential", "pop_password"]);
                    }
                }
            }
            if !matches!(other, "") {
                warnings.push(format!(
                    "\"{title}\": 1Password category {other} imported with custom fields"
                ));
            }
        }
    }
    fields.extend(sections.into_fields());
    item.fields = fields;
    if !keep_login {
        drop_login(&mut item);
    }
    item
}

/// `(year, month)` of a `monthYear` value (YYYYMM), both as written.
fn year_month(v: &str) -> Option<(String, String)> {
    let digits = v.len() == 6 && v.bytes().all(|b| b.is_ascii_digit());
    let (year, month) = (v.get(..4)?, v.get(4..)?);
    let known = digits && (1..=12).contains(&month.parse::<u8>().ok()?);
    known.then(|| (year.to_owned(), month.to_owned()))
}

/// `(text, hidden, kind)` for a section field's single-key value object.
fn field_value(v: &Value) -> (String, bool, String) {
    let Some((kind, inner)) = v.as_object().and_then(|o| o.iter().next()) else {
        return (String::new(), false, String::new());
    };
    let text = match kind.as_str() {
        "email" if inner.is_object() => s(&inner["email_address"]),
        "address" if inner.is_object() => ["street", "city", "state", "zip", "country"]
            .iter()
            .map(|k| s(&inner[*k]))
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        "sshKey" => s(&inner["privateKey"]),
        "file" => String::new(),
        "date" => inner
            .as_i64()
            .and_then(unix_to_date)
            .unwrap_or_else(|| s(inner)),
        "monthYear" => match year_month(&s(inner)) {
            Some((year, month)) => format!("{month}/{year}"),
            None => s(inner),
        },
        _ => s(inner),
    };
    let hidden = matches!(kind.as_str(), "concealed" | "creditCardNumber" | "sshKey");
    (text, hidden, kind.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::FieldType;

    fn pux(json: &str) -> Vec<u8> {
        super::super::zip_export::tests::archive(&[
            ("export.data", json.as_bytes()),
            ("files/", b""),
            ("files/d1__scan.pdf", b"x"),
        ])
    }

    /// An export with these items (JSON objects).
    fn items(json: &str) -> ImportResult {
        let data = pux(&format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"V"}},"items":[{json}]}}]}}]}}"#
        ));
        super::super::import(&data, None, None).unwrap()
    }

    /// Every item gets a copy of its vault's name: a huge one must not multiply.
    #[test]
    fn long_vault_names_are_cut() {
        let name = "é".repeat(50_000);
        let data = pux(&format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"{name}"}},
               "items":[{{"overview":{{"title":"A"}}}},{{"overview":{{"title":"B"}}}}]}}]}}]}}"#
        ));
        let r = super::super::import(&data, None, None).unwrap();
        assert_eq!(r.items.len(), 2);
        assert!(r.items.iter().all(|i| i.folder == Some("é".repeat(500))));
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
    fn parses_login_card_and_totp() {
        let data = pux(
            r#"{"accounts":[{"attrs":{"name":"me"},"vaults":[{"attrs":{"name":"Private"},"items":[
          {"uuid":"a","favIndex":1,"state":"active","categoryUuid":"001",
           "overview":{"title":"GitHub","urls":[{"label":"","url":"https://github.com"}],"tags":["dev"]},
           "details":{"loginFields":[{"value":"octo","designation":"username","fieldType":"T"},
                                    {"value":"pw","designation":"password","fieldType":"P"}],
             "notesPlain":"n","sections":[{"title":"","fields":[{"title":"one-time password","id":"TOTP_1","value":{"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}},
                                                               {"title":"PIN","id":"pin","value":{"concealed":"9999"}}]}]}},
          {"uuid":"b","favIndex":0,"state":"active","categoryUuid":"002","overview":{"title":"Visa"},
           "details":{"sections":[{"fields":[{"title":"number","id":"ccnum","value":{"creditCardNumber":"4111"}},
             {"title":"expiry","id":"expiry","value":{"monthYear":203007}},{"title":"cvv","id":"cvv","value":{"concealed":"123"}}]}]}}
        ]}]}]}"#,
        );
        let r = super::super::import(&data, None, None).unwrap();
        assert_eq!(r.format, Format::OnePassword1pux);
        let gh = &r.items[0];
        assert_eq!(gh.folder.as_deref(), Some("Private"));
        assert!(gh.favorite);
        let l = gh.login.as_ref().unwrap();
        assert_eq!((l.username.as_str(), l.password.as_str()), ("octo", "pw"));
        assert!(l.totp.as_deref().unwrap().contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(gh.fields[0].field_type, FieldType::Hidden);
        let card = r.items[1].card.as_ref().unwrap();
        assert_eq!(
            (
                card.number.as_str(),
                card.exp_month.as_str(),
                card.exp_year.as_str()
            ),
            ("4111", "7", "2030")
        );
        assert!(r.items[1].login.is_none());
        // core-14: nothing twice.
        assert!(r.items[1].fields.is_empty());
        assert_eq!(r.warnings, ["1 attached file was not imported"]);
    }

    const URI: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";

    /// core-1: a one-time-code key and websites survive in every kind of item.
    #[test]
    fn codes_and_websites_of_items_that_are_no_logins() {
        let r = items(
            r#"{"categoryUuid":"003","overview":{"title":"Note","urls":[{"url":"https://a.example"}]},
                "details":{"notesPlain":"n","sections":[{"fields":[{"id":"TOTP_1","title":"","value":{"totp":"KEY1"}}]}]}},
               {"categoryUuid":"112","overview":{"title":"API"},
                "details":{"sections":[{"fields":[{"id":"username","title":"username","value":{"string":"svc"}},
                  {"id":"credential","title":"credential","value":{"concealed":"tok"}},
                  {"id":"hostname","title":"hostname","value":{"string":"h"}},
                  {"id":"TOTP_1","title":"code","value":{"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}}]}]}},
               {"categoryUuid":"112","overview":{"title":"API 2"},
                "details":{"sections":[{"fields":[{"id":"credential","title":"credential","value":{"concealed":"tok"}}]}]}},
               {"categoryUuid":"106","overview":{"title":"Passport","urls":[{"url":"https://gov.example"}]},"details":{}},
               {"categoryUuid":"001","overview":{"title":"Two"},
                "details":{"sections":[{"fields":[{"id":"TOTP_0","title":"empty","value":{"totp":""}},
                  {"id":"TOTP_1","title":"one","value":{"totp":"KEY1"}},
                  {"id":"TOTP_2","title":"two","value":{"totp":"KEY2"}},
                  {"id":"x","title":"","value":{"totp":"KEY3"}}]}]}}"#,
        );
        let note = &r.items[0];
        assert!(note.login.is_none());
        assert_eq!(
            fields(note),
            [
                (SETUP_KEY, "KEY1", true),
                ("Website", "https://a.example", false)
            ]
        );
        let api = &r.items[1];
        let l = api.login.as_ref().unwrap();
        assert_eq!((l.username.as_str(), l.password.as_str()), ("svc", "tok"));
        assert_eq!(l.totp.as_deref(), Some(URI));
        assert_eq!(fields(api), [("hostname", "h", false)]);
        assert!(r.items[2].login.is_none());
        assert_eq!(fields(&r.items[2]), [("credential", "tok", true)]);
        assert!(r.items[3].login.is_none(), "a website makes no login");
        assert_eq!(
            fields(&r.items[3]),
            [("Website", "https://gov.example", false)]
        );
        let two = &r.items[4];
        assert_eq!(two.login.as_ref().unwrap().totp.as_deref(), Some("KEY1"));
        assert_eq!(
            fields(two),
            [("two", "KEY2", true), (SETUP_KEY, "KEY3", true)]
        );
    }

    /// core-14: typed values once, addresses in parts, readable dates; core-7: the item's date.
    #[test]
    fn typed_values_are_not_doubled() {
        let r = items(
            r#"{"categoryUuid":"004","createdAt":1700000000,"overview":{"title":"Me"},"details":{"sections":[{"fields":[
                 {"id":"firstname","title":"first name","value":{"string":"Sam"}},
                 {"id":"cellphone","title":"cell","value":{"phone":"2"}},
                 {"id":"defphone","title":"default phone","value":{"phone":"1"}},
                 {"id":"birthdate","title":"birth date","value":{"date":1893456000}},
                 {"id":"address","title":"address","value":{"address":{"street":"1 High St\nFlat 2","city":"Town","state":"ST","zip":"123","country":"ae"}}}]}]}},
               {"categoryUuid":"114","overview":{"title":"Key"},"details":{"sections":[{"fields":[
                 {"id":"private_key","title":"private key","value":{"sshKey":{"privateKey":"PRIV","metadata":{"publicKey":"PUB","fingerprint":"FP"}}}}]}]}},
               {"categoryUuid":"002","overview":{"title":"Card"},"details":{"sections":[{"fields":[
                 {"id":"validFrom","title":"valid from","value":{"monthYear":202401}},
                 {"id":"expiry","title":"expiry date","value":{"monthYear":203099}},
                 {"id":"far","title":"far","value":{"date":9223372036854775807}},
                 {"id":"pin","title":"PIN","value":{"concealed":"1"}}]}]}}"#,
        );
        let me = &r.items[0];
        let id = me.identity.as_ref().unwrap();
        assert_eq!(me.created_at, 1_700_000_000);
        assert_eq!((id.first_name.as_str(), id.phone.as_str()), ("Sam", "1"));
        assert_eq!(
            [
                &id.address1,
                &id.address2,
                &id.city,
                &id.state,
                &id.postal_code,
                &id.country
            ],
            ["1 High St", "Flat 2", "Town", "ST", "123", "ae"]
        );
        assert_eq!(
            fields(me),
            [("cell", "2", false), ("birth date", "2030-01-01", false)]
        );
        let key = &r.items[1];
        assert_eq!(key.ssh_key.as_ref().unwrap().public_key, "PUB");
        assert!(key.fields.is_empty());
        let card = &r.items[2];
        assert_eq!(card.card.as_ref().unwrap().exp_year, "");
        assert_eq!(
            fields(card),
            [
                ("valid from", "01/2024", false),
                ("expiry date", "203099", false),
                ("far", "9223372036854775807", false),
                ("PIN", "1", true)
            ]
        );
    }
}
