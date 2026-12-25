//! CSV exports. Columns are looked up by header name (never position), so
//! Bitwarden, Passbolt (all variants), 1Password, LastPass and browser CSVs
//! share one parser.

use std::collections::HashMap;

use super::bitwarden::is_secret;
use super::limits::{self, Taken};
use super::{Format, ImportResult, drop_login, err, field, folder_name, login_item, words};
use crate::Result;
use crate::item::{Field, FieldType};

struct Columns(HashMap<String, usize>);

impl Columns {
    fn find(&self, aliases: &[&str]) -> Option<usize> {
        aliases.iter().find_map(|a| self.0.get(*a).copied())
    }
    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
}

/// Columns that describe the entry inside the exporting app: nothing a user would miss.
const TECHNICAL: &[&str] = &[
    // Browsers
    "httprealm",
    "formactionorigin",
    "guid",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
    // Password managers
    "uuid",
    "reprompt",
    "icon",
    "created",
    "last modified",
];

/// How many column names the note about them lists.
const NAMES_SHOWN: usize = 20;

/// How much of a column's name its fields carry. Every row repeats the name, so a file with a
/// name of megabytes would take memory without end.
const NAME_CHARS: usize = 100;

/// A column as a custom field.
struct Extra {
    /// Read as part of the item, or not worth keeping.
    skip: bool,
    name: String,
    hidden: bool,
    /// Some row had a value in it.
    seen: bool,
}

/// Whether a column PassAuth has no place for is kept as a hidden field.
fn holds_secrets(header: &str) -> bool {
    const WORDS: &[&str] = &[
        "pin",
        "key",
        "keys",
        "token",
        "code",
        "codes",
        "cvv",
        "cvc",
        "seed",
        "iban",
        "ssn",
        "passwd",
        "passphrase",
        "recovery",
        "backup",
    ];
    let words = words(header);
    let joined = words.concat();
    words.iter().any(|w| WORDS.contains(&w.as_str()))
        || ["password", "secret", "otp"]
            .iter()
            .any(|part| joined.contains(part))
        || is_secret(header)
}

pub fn parse(text: &str) -> Result<ImportResult> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| err(format!("invalid CSV: {e}")))?
        .clone();
    limits::columns(headers.len())?;
    let cols = Columns(
        headers
            .iter()
            .enumerate()
            .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
            .collect(),
    );
    let format = detect(&cols);

    let name = cols.find(&["name", "title"]);
    // Many files have an address besides the user name: it is the user name only without one.
    let user = cols
        .find(&["login_username", "username", "user name", "login"])
        .or_else(|| cols.find(&["email"]));
    let pass = cols.find(&["login_password", "password"]);
    let url = cols.find(&["login_uri", "url", "uri", "website", "web site"]);
    let totp = cols.find(&["login_totp", "totp", "otpauth", "otp", "otpsecret"]);
    let notes = cols.find(&["notes", "extra", "note", "comments"]);
    let folder = cols.find(&["folder", "group", "grouping", "collections", "category"]);
    let tags = cols.find(&["tags"]);
    let fav = cols.find(&["favorite", "fav"]);
    let kind = cols.find(&["type"]);
    let fields = (format == Format::BitwardenCsv)
        .then(|| cols.find(&["fields"]))
        .flatten();
    let archived = cols.find(&["archived"]);
    let archived_date = cols.find(&["archiveddate"]);
    if name.is_none() && user.is_none() && pass.is_none() && url.is_none() {
        return Err(err(
            "unrecognized CSV: expected columns like name, username, password, url",
        ));
    }

    // Columns read above or not worth keeping; every other one becomes a custom field.
    let read = [
        name,
        user,
        pass,
        url,
        totp,
        notes,
        folder,
        tags,
        fav,
        kind,
        fields,
        archived,
        archived_date,
    ];
    let mut extra: Vec<Extra> = headers
        .iter()
        .map(str::trim)
        .enumerate()
        .map(|(i, header)| Extra {
            skip: read.contains(&Some(i))
                || TECHNICAL.contains(&header.to_ascii_lowercase().as_str()),
            name: column_name(header, i),
            hidden: holds_secrets(header),
            seen: false,
        })
        .collect();

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut taken = Taken::default();
    for (row, rec) in rdr.records().enumerate() {
        let rec = match rec {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!("row {}: skipped ({e})", row + 2));
                continue;
            }
        };
        limits::columns(rec.len())?;
        // Lists in one cell, counted before they are taken apart.
        let marks = |c: Option<usize>, marks: &[u8]| {
            let cell = c.and_then(|i| rec.get(i)).unwrap_or("");
            cell.bytes().filter(|b| marks.contains(b)).count()
        };
        taken.parts(marks(tags, b";,") + marks(fields, b"\n"))?;
        if format == Format::BitwardenCsv {
            taken.parts(marks(url, b",\r\n"))?;
        }
        let get = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").to_owned();

        let kind_v = get(kind).to_ascii_lowercase();
        // Bitwarden's login_uri holds several URIs in one comma-joined cell.
        let urls = if format == Format::BitwardenCsv {
            split_csv_cell(&get(url))
        } else {
            vec![get(url)]
        };
        let mut item = login_item(
            &get(name),
            &get(user),
            &get(pass),
            urls,
            Some(get(totp)),
            &get(notes),
        );

        if format == Format::BitwardenCsv {
            item.fields = parse_bitwarden_fields(&get(fields));
        }
        for (i, cell) in rec.iter().enumerate() {
            if i == extra.len() {
                // A row longer than the header.
                extra.push(Extra {
                    skip: false,
                    name: column_name("", i),
                    hidden: false,
                    seen: false,
                });
            }
            let column = &mut extra[i];
            if !column.skip && !cell.trim().is_empty() {
                column.seen = true;
                taken.parts(1)?;
                taken.copy(&column.name)?;
                item.fields.push(field(&column.name, cell, column.hidden));
            }
        }

        if format == Format::LastpassCsv && get(url).trim() == "http://sn" {
            // This format has no type column: the address "http://sn" marks a secure note.
            if let Some(login) = &mut item.login {
                login.urls.clear();
            }
            drop_login(&mut item);
        } else if kind_v == "note" || kind_v == "secure note" || kind_v == "securenote" {
            drop_login(&mut item);
        } else if !kind_v.is_empty() && !matches!(kind_v.as_str(), "login" | "password") {
            warnings.push(format!("row {}: imported {kind_v:?} as a login", row + 2));
        }

        let folder_v = get(folder);
        item.folder =
            (!folder_v.is_empty()).then(|| folder_name(&normalize_folder(&folder_v, format)));
        let tags_v = get(tags);
        if !tags_v.is_empty() {
            item.tags = tags_v
                .split([';', ','])
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
            if item.folder.is_none() {
                item.folder = item.tags.first().map(|t| folder_name(t));
            }
        }
        item.favorite = matches!(get(fav).to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        if get(archived).eq_ignore_ascii_case("true") || !get(archived_date).trim().is_empty() {
            item.tags.push("archived".into());
        }
        taken.item(item.folder.as_deref())?;
        items.push(item);
    }
    let kept: Vec<String> = extra
        .iter()
        .filter(|c| c.seen)
        .map(|c| format!("\"{}\"", c.name))
        .collect();
    if !kept.is_empty() {
        let mut names = kept[..kept.len().min(NAMES_SHOWN)].join(", ");
        if kept.len() > NAMES_SHOWN {
            names.push_str(&format!(" and {} more", kept.len() - NAMES_SHOWN));
        }
        warnings.push(format!("these columns were kept as custom fields: {names}"));
    }
    Ok(ImportResult {
        format,
        items,
        warnings,
    })
}

/// The name of the field a column becomes ("Column 5" for one without a header).
fn column_name(header: &str, index: usize) -> String {
    if header.is_empty() {
        format!("Column {}", index + 1)
    } else {
        header.chars().take(NAME_CHARS).collect()
    }
}

fn detect(c: &Columns) -> Format {
    if c.has("login_uri") && c.has("type") {
        Format::BitwardenCsv
    } else if c.has("login_uri") || (c.has("title") && c.has("group") && c.has("totp")) {
        Format::PassboltCsv
    } else if c.has("otpauth") && c.has("archived")
        || c.has("title") && c.has("url") && c.has("type")
    {
        Format::OnePasswordCsv
    } else if c.has("grouping") && c.has("extra") {
        Format::LastpassCsv
    } else if c.0.len() == 4
        && c.has("name")
        && c.has("url")
        && c.has("username")
        && c.has("password")
    {
        Format::ChromeCsv
    } else {
        Format::GenericCsv
    }
}

/// PassAuth folders are `/`-separated paths. Passbolt writes a literal `/` inside a folder name
/// as ` / `, so such a name becomes a nested folder. LastPass separates nested folders with `\`;
/// Passbolt's variant of that format has the same header and its own separators.
fn normalize_folder(v: &str, format: Format) -> String {
    let v = v.trim();
    match format {
        Format::PassboltCsv => v.replace(" / ", "/"),
        Format::LastpassCsv => v.replace('\\', "/").replace(" / ", "/"),
        _ => v.to_owned(),
    }
}

fn split_csv_cell(cell: &str) -> Vec<String> {
    if cell.is_empty() {
        return vec![];
    }
    csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(cell.as_bytes())
        .records()
        .next()
        .and_then(|r| r.ok())
        .map(|r| r.iter().map(str::to_owned).collect())
        .unwrap_or_else(|| vec![cell.to_owned()])
}

/// Bitwarden CSV `fields`: newline-separated `name: value`, split on the last `": "`.
fn parse_bitwarden_fields(cell: &str) -> Vec<Field> {
    cell.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (name, value) = l.rsplit_once(": ").unwrap_or((l, ""));
            Field {
                extra: Default::default(),
                name: name.to_owned(),
                value: value.to_owned(),
                field_type: FieldType::Text,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitwarden_csv() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   Work,1,login,GitHub,hi,\"Team: core\nPIN: 1: 2\",0,\"https://github.com,https://gist.github.com\",octo,pw,JBSWY3DPEHPK3PXP\n\
                   ,,note,Wifi,the code,,0,,,,\n";
        let r = parse(csv).unwrap();
        assert_eq!(r.format, Format::BitwardenCsv);
        let gh = &r.items[0];
        assert_eq!(gh.folder.as_deref(), Some("Work"));
        assert!(gh.favorite);
        let login = gh.login.as_ref().unwrap();
        assert_eq!(login.urls.len(), 2);
        assert_eq!(login.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(gh.fields[1].name, "PIN: 1");
        assert_eq!(gh.fields[1].value, "2");
        assert!(r.items[1].login.is_none());
    }

    #[test]
    fn passbolt_csv() {
        let csv = "\"Title\",\"Username\",\"URL\",\"Password\",\"Notes\",\"Group\",\"TOTP\"\r\n\
                   \"Mail\",\"me\",\"https://mail.example\",\"pw\",\"\",\"Root/A / B\",\"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\"\r\n";
        let r = parse(csv).unwrap();
        assert_eq!(r.format, Format::PassboltCsv);
        assert_eq!(r.items[0].folder.as_deref(), Some("Root/A/B"));
        assert!(
            r.items[0]
                .login
                .as_ref()
                .unwrap()
                .totp
                .as_deref()
                .unwrap()
                .starts_with("otpauth://")
        );
    }

    #[test]
    fn onepassword_csv() {
        let csv = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
                   Bank,https://bank.example,me,pw,,true,false,Finance;Personal,note\n";
        let r = parse(csv).unwrap();
        assert_eq!(r.format, Format::OnePasswordCsv);
        assert_eq!(r.items[0].folder.as_deref(), Some("Finance"));
        assert_eq!(r.items[0].tags, vec!["Finance", "Personal"]);
        assert!(r.items[0].favorite);
    }

    #[test]
    fn chrome_csv() {
        let r = parse("name,url,username,password\nsite,https://s.example,a,b\n").unwrap();
        assert_eq!(r.format, Format::ChromeCsv);
        assert_eq!(r.items[0].login.as_ref().unwrap().password, "b");
    }

    fn fields(i: &crate::item::Item) -> Vec<(&str, &str, FieldType)> {
        i.fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str(), f.field_type))
            .collect()
    }

    /// core-5: no column disappears.
    #[test]
    fn unknown_columns_are_kept() {
        let csv = "username,username2,title,password,note,url,category,otpSecret,Recovery Codes,guid,empty,\n\
                   me,me2,Shop,pw,n,https://shop.example,Work,JBSWY3DPEHPK3PXP,a b,{1},,x\n\
                   you,,Blog,pw,,https://blog.example,,,,{2},,\n";
        let r = parse(csv).unwrap();
        let i = &r.items[0];
        let l = i.login.as_ref().unwrap();
        assert_eq!(l.username, "me");
        assert_eq!(l.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(i.folder.as_deref(), Some("Work"));
        assert_eq!(
            fields(i),
            [
                ("username2", "me2", FieldType::Text),
                ("Recovery Codes", "a b", FieldType::Hidden),
                ("Column 12", "x", FieldType::Text),
            ]
        );
        assert!(r.items[1].fields.is_empty());
        assert_eq!(
            r.warnings,
            [
                "these columns were kept as custom fields: \"username2\", \"Recovery Codes\", \"Column 12\""
            ]
        );
    }

    #[test]
    fn numbers_of_accounts_and_cards_are_hidden() {
        let csv = "name,password,Account Number,cardNumber,Phone number\nA,pw,12,34,56\n";
        let r = parse(csv).unwrap();
        let hidden: Vec<bool> = r.items[0]
            .fields
            .iter()
            .map(|f| f.field_type == FieldType::Hidden)
            .collect();
        assert_eq!(hidden, [true, true, false]);
    }

    /// Every row repeats a column's name: a huge one must not multiply.
    #[test]
    fn long_column_names_are_cut() {
        let csv = format!("name,{}\nA,x\nB,y\n", "é".repeat(5_000));
        let r = parse(&csv).unwrap();
        assert_eq!(r.items[1].fields[0].name, "é".repeat(NAME_CHARS));
    }

    #[test]
    fn long_folder_names_are_cut() {
        let csv = format!("name,folder\nA,{}\n", "é".repeat(5_000));
        let r = parse(&csv).unwrap();
        assert_eq!(r.items[0].folder, Some("é".repeat(500)));
    }

    #[test]
    fn email_is_the_user_name_only_without_one() {
        let r = parse("name,email,password\nA,a@example.com,pw\n").unwrap();
        assert_eq!(r.items[0].login.as_ref().unwrap().username, "a@example.com");
        assert!(r.warnings.is_empty());
        let r = parse("name,username,email,password\nA,me,a@example.com,pw\n").unwrap();
        assert_eq!(r.items[0].login.as_ref().unwrap().username, "me");
        assert_eq!(
            fields(&r.items[0]),
            [("email", "a@example.com", FieldType::Text)]
        );
    }

    #[test]
    fn browser_columns_make_no_fields() {
        let csv = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
                   \"https://a.example\",\"me\",\"pw\",,\"https://a.example\",\"{g}\",\"1\",\"2\",\"3\"\n";
        let r = parse(csv).unwrap();
        assert!(r.items[0].fields.is_empty());
        assert!(r.warnings.is_empty());
    }

    /// core-6: secure notes and nested folders of the LastPass format.
    #[test]
    fn lastpass_notes_and_folders() {
        let csv = "url,username,password,totp,extra,name,grouping,fav\n\
                   http://sn,,,,the code,Wifi,Work\\Servers,0\n\
                   http://sn,,,,only text,,,0\n\
                   https://sn.example,me,pw,,,Site,A / B,1\n";
        let r = super::super::import(csv.as_bytes(), None, None).unwrap();
        assert_eq!(r.format, Format::LastpassCsv);
        let wifi = &r.items[0];
        assert!(wifi.login.is_none());
        assert!(wifi.fields.is_empty());
        assert_eq!(wifi.notes, "the code");
        assert_eq!(wifi.folder.as_deref(), Some("Work/Servers"));
        assert_eq!(r.items[1].name, "Untitled");
        assert!(r.items[2].login.is_some());
        assert_eq!(r.items[2].folder.as_deref(), Some("A/B"));
    }

    #[test]
    fn a_note_keeps_what_only_a_login_holds() {
        let r = parse("name,type,username,password,url\nN,note,me,pw,https://a.example\n").unwrap();
        assert!(r.items[0].login.is_none());
        assert_eq!(
            fields(&r.items[0]),
            [
                ("Username", "me", FieldType::Text),
                ("Password", "pw", FieldType::Hidden),
                ("Website", "https://a.example", FieldType::Text),
            ]
        );
    }

    /// core-22: the date column marks archived items.
    #[test]
    fn archived_date() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\n\
                   ,,login,Old,,,0,2025-01-01T00:00:00Z,,me,pw,\n\
                   ,,login,New,,,0,,,me,pw,\n";
        let r = parse(csv).unwrap();
        assert_eq!(r.items[0].tags, ["archived"]);
        assert!(r.items[1].tags.is_empty());
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    /// A file with very many columns takes time in proportion to its size.
    #[test]
    fn many_columns() {
        let wide = 200_000;
        let header = (0..wide).map(|n| format!("c{n}")).collect::<Vec<_>>();
        let csv = format!(
            "name,{}\nA,{}\n",
            header.join(","),
            vec!["x"; wide].join(",")
        );
        let start = std::time::Instant::now();
        let r = parse(&csv).unwrap();
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
        assert_eq!(r.items[0].fields.len(), wide);
        assert!(r.warnings[0].ends_with("\"c19\" and 199980 more"));
    }
}
