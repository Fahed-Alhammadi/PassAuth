//! Zip exports: `.1pux` (`export.data`) and the JSON export with attachments (`data.json` plus
//! `attachments/<item>/<file>`).

use std::io::{Cursor, Read};

use super::{ImportResult, count, err, json, onepassword};
use crate::Result;

/// A zip bomb would otherwise expand without limit in the browser or app. (KeePass files have
/// the same limit, `kdbx.rs`.)
pub(super) const MAX_JSON: u64 = 256 * 1024 * 1024;

type Archive<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

pub fn parse(data: &[u8], password: Option<&str>) -> Result<ImportResult> {
    let mut zip = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|_| err("not a valid .1pux or .zip export"))?;
    let has = |name: &str| zip.index_for_name(name).is_some();
    let (mut result, folder) = if has("export.data") {
        let text = read_json(&mut zip, "export.data")?;
        (onepassword::parse(&text)?, "files/")
    } else if has("data.json") {
        let text = read_json(&mut zip, "data.json")?;
        let text = text.trim_start_matches('\u{feff}');
        (json(text, password)?, "attachments/")
    } else {
        return Err(err(
            "this zip file is not an export PassAuth knows (no export.data or data.json inside)",
        ));
    };
    let files = zip
        .file_names()
        .filter(|n| {
            n.as_ref()
                .is_ok_and(|n| n.starts_with(folder) && !n.ends_with('/'))
        })
        .count();
    if files > 0 {
        result.warnings.push(format!(
            "{} not imported",
            count(files, "attached file was", "attached files were")
        ));
    }
    Ok(result)
}

fn read_json(zip: &mut Archive<'_>, name: &str) -> Result<String> {
    let too_big = || err(format!("{name} is too large to import"));
    let unreadable = || err(format!("could not read {name}"));
    let entry = zip.by_name(name).map_err(|_| unreadable())?;
    if entry.size() > MAX_JSON {
        return Err(too_big());
    }
    let mut text = String::new();
    entry
        .take(MAX_JSON + 1)
        .read_to_string(&mut text)
        .map_err(|_| unreadable())?;
    if text.len() as u64 > MAX_JSON {
        return Err(too_big());
    }
    Ok(text)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{Format, import};
    use super::*;
    use crate::Error;
    use std::io::Write;

    /// A zip file with these entries.
    pub fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        for (name, content) in entries {
            z.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(content).unwrap();
        }
        z.finish().unwrap();
        buf.into_inner()
    }

    /// core-11: the JSON export with attachments.
    #[test]
    fn data_json_with_attachments() {
        let json = br#"{"encrypted":false,"items":[{"type":2,"name":"Note","notes":"n"}]}"#;
        let data = archive(&[
            ("data.json", json),
            ("attachments/i1/scan.pdf", b"x"),
            ("attachments/i1/key.txt", b"y"),
        ]);
        let r = import(&data, None, None).unwrap();
        assert_eq!(r.format, Format::BitwardenJson);
        assert_eq!(r.items[0].name, "Note");
        assert_eq!(r.warnings, ["2 attached files were not imported"]);

        // A protected export inside asks for its password.
        let own = crate::export::encrypted(&r.items, "correct horse battery").unwrap();
        let data = archive(&[("data.json", own.as_bytes())]);
        assert!(matches!(
            import(&data, None, None),
            Err(Error::PasswordRequired)
        ));
        assert_eq!(
            import(&data, Some("correct horse battery"), None)
                .unwrap()
                .items
                .len(),
            1
        );
    }

    #[test]
    fn other_archives_are_refused() {
        let e = import(&archive(&[("readme.txt", b"hi")]), None, None).unwrap_err();
        assert!(e.to_string().contains("not an export"), "{e}");
        assert!(import(b"PK\x03\x04rubbish", None, None).is_err());
        assert!(import(&archive(&[("data.json", b"\xff\xfe")]), None, None).is_err());
    }
}
