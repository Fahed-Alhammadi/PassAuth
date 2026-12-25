//! How much an import file may hold. A few characters of a file can take tens or hundreds of
//! bytes once it is read, and compressed they take next to nothing, so a small file could use
//! up the memory of the browser or app. So things are counted, not only bytes, and before they
//! are kept. (KeePass files are measured in `kdbx.rs`.)

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::err;
use crate::{Error, Result};

/// Items of one file.
pub(super) const ITEMS: usize = 500_000;
/// Values in a JSON document.
const VALUES: usize = 8_000_000;
/// Objects, and arrays that aren't empty, among them: each takes memory of its own.
const CONTAINERS: usize = 2_000_000;
/// Fields, tags and websites taken from the cells of a CSV file.
const PARTS: usize = 2_000_000;
/// Bytes of names that every item of a folder, or every row of a column, gets a copy of.
const COPIED: usize = 256 * 1024 * 1024;
/// Columns of a CSV file.
const COLUMNS: usize = 1_000_000;

fn too_large() -> Error {
    err("this file is too large to import")
}

fn within(n: usize, limit: usize) -> Result<()> {
    if n > limit { Err(too_large()) } else { Ok(()) }
}

/// Refuses a JSON document with too much in it, keeping nothing of it. What isn't valid JSON
/// passes: the parser says what is wrong.
pub(crate) fn json(text: &[u8]) -> Result<()> {
    json_within(text, VALUES, CONTAINERS, ITEMS)
}

fn json_within(text: &[u8], values: usize, containers: usize, items: usize) -> Result<()> {
    let left = Left {
        values: Cell::new(values),
        containers: Cell::new(containers),
        items: Cell::new(items),
        spent: Cell::new(false),
    };
    let mut reader = serde_json::Deserializer::from_slice(text);
    let _ = Count(&left, At::Document).deserialize(&mut reader);
    if left.spent.get() {
        return Err(too_large());
    }
    Ok(())
}

struct Left {
    values: Cell<usize>,
    containers: Cell<usize>,
    items: Cell<usize>,
    /// Something ran out.
    spent: Cell<bool>,
}

impl Left {
    fn take<E: serde::de::Error>(&self, of: &Cell<usize>) -> std::result::Result<(), E> {
        match of.get().checked_sub(1) {
            Some(left) => {
                of.set(left);
                Ok(())
            }
            None => {
                self.spent.set(true);
                Err(E::custom("too large"))
            }
        }
    }
}

/// Where in the document a value is.
#[derive(Clone, Copy, PartialEq)]
enum At {
    Document,
    /// The document's `items`: the list both JSON formats keep their items in. Every one
    /// counts when the name comes more than once; the parser keeps the last.
    Items,
    Inside,
}

/// Counts a value and everything inside it.
#[derive(Clone, Copy)]
struct Count<'a>(&'a Left, At);

impl<'de> DeserializeSeed<'de> for Count<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        self.0.take::<D::Error>(&self.0.values)?;
        d.deserialize_any(self)
    }
}

/// Whether an object's key is `items`, without keeping it.
struct IsItems;

impl<'de> DeserializeSeed<'de> for IsItems {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for IsItems {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a key")
    }
    fn visit_str<E>(self, key: &str) -> std::result::Result<bool, E> {
        Ok(key == "items")
    }
}

impl<'de> Visitor<'de> for Count<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        let Self(left, at) = self;
        let inside = Count(left, At::Inside);
        let mut empty = true;
        while seq.next_element_seed(inside)?.is_some() {
            if at == At::Items {
                left.take::<A::Error>(&left.items)?;
            }
            if std::mem::take(&mut empty) {
                left.take::<A::Error>(&left.containers)?;
            }
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        let Self(left, at) = self;
        // An empty one too: `{}` can become a passkey or website with all its parts.
        left.take::<A::Error>(&left.containers)?;
        while let Some(items) = map.next_key_seed(IsItems)? {
            let place = if items && at == At::Document {
                At::Items
            } else {
                At::Inside
            };
            map.next_value_seed(Count(left, place))?;
        }
        Ok(())
    }
}

/// What an import has taken from its file so far.
#[derive(Default)]
pub(super) struct Taken {
    items: usize,
    parts: usize,
    copied: usize,
}

impl Taken {
    /// One more item, with a copy of its folder's name.
    pub fn item(&mut self, folder: Option<&str>) -> Result<()> {
        self.items += 1;
        within(self.items, ITEMS)?;
        self.copy(folder.unwrap_or_default())
    }

    /// `n` more fields, tags or websites.
    pub fn parts(&mut self, n: usize) -> Result<()> {
        self.parts += n;
        within(self.parts, PARTS)
    }

    /// Another copy of `name`.
    pub fn copy(&mut self, name: &str) -> Result<()> {
        self.copied += name.len();
        within(self.copied, COPIED)
    }
}

/// Refuses a CSV row (or header) with too many cells.
pub(super) fn columns(n: usize) -> Result<()> {
    within(n, COLUMNS)
}

#[cfg(test)]
mod tests {
    use super::super::import;
    use super::super::zip_export::tests::archive;
    use super::*;

    fn refused(data: &[u8]) {
        match import(data, None, None) {
            Err(e) => assert!(e.to_string().contains("too large to import"), "{e}"),
            Ok(r) => panic!("{} items were imported", r.items.len()),
        }
    }

    /// `head`, then `n` times `one` with commas between, then `tail`.
    fn many(head: &str, one: &str, n: usize, tail: &str) -> String {
        let mut text = String::with_capacity(head.len() + (one.len() + 1) * n + tail.len());
        text.push_str(head);
        for i in 0..n {
            if i > 0 {
                text.push(',');
            }
            text.push_str(one);
        }
        text.push_str(tail);
        text
    }

    const PUX: (&str, &str) = (
        r#"{"accounts":[{"vaults":[{"attrs":{"name":"x"},"items":["#,
        "]}]}]}",
    );

    /// A file of a few kilobytes whose items would take gigabytes.
    #[test]
    fn small_archives_with_endless_json_are_refused() {
        for (one, n) in [("0", 9_000_000), ("[0]", 2_100_000), ("0", 500_001)] {
            let data = archive(&[("export.data", many(PUX.0, one, n, PUX.1).as_bytes())]);
            assert!(data.len() < 100_000, "{} bytes", data.len());
            refused(&data);
        }
        for one in ["{}", "0"] {
            let text = many(r#"{"encrypted":false,"items":["#, one, 500_001, "]}");
            refused(&archive(&[("data.json", text.as_bytes())]));
            refused(text.as_bytes());
        }
        let own = r#"{"format":"passauth","version":1,"items":["#;
        refused(many(own, "{}", 500_001, "]}").as_bytes());
        // A first list with nothing in it doesn't hide the one that is read.
        let twice = r#"{"format":"passauth","version":1,"items":[],"items":["#;
        refused(many(twice, "{}", 500_001, "]}").as_bytes());
        // One item with endless parts: each `{}` is a whole passkey once read.
        let keys = r#"{"format":"passauth","version":1,"items":[{"login":{"passkeys":["#;
        let text = many(keys, "{}", 2_000_001, "]}}]}");
        refused(&archive(&[("data.json", text.as_bytes())]));
    }

    /// The same inside PassAuth's own protected export.
    #[test]
    fn a_protected_export_is_measured_too() {
        let own = r#"{"format":"passauth","version":1,"items":["#;
        let text = many(own, "{}", 500_001, "]}");
        let e = crate::export::parse_plain(text.as_bytes()).err().unwrap();
        assert!(e.to_string().contains("too large to import"), "{e}");
    }

    #[test]
    fn json_is_counted_by_values_containers_and_items() {
        let ok = |text: &str, values, containers, items| {
            json_within(text.as_bytes(), values, containers, items).is_ok()
        };
        let text = r#"{"a":[1,"b",null,{}],"items":[{"c":1.5},true]}"#;
        // Itself, 2 lists, 4 + 2 values in them, and the one inside "c".
        assert!(ok(text, 10, 5, 2));
        assert!(!ok(text, 9, 5, 2));
        assert!(!ok(text, 10, 4, 2));
        assert!(!ok(text, 10, 5, 1));
        // The parser takes the last of two lists, however its name is written.
        for name in ["items", r"\u0069tems"] {
            let text = format!(r#"{{"items":[],"{name}":[1,2]}}"#);
            assert!(ok(&text, 10, 5, 2));
            assert!(!ok(&text, 10, 5, 1), "{name}");
        }
        // Items are the document's own list only.
        assert!(ok(r#"{"items":[{"items":[1,2,3]}]}"#, 10, 5, 1));
        // Not JSON: for the parser to say.
        assert!(ok("{\"a\":[1,2", 10, 5, 2));
        assert!(ok("nonsense", 10, 5, 2));
    }

    #[test]
    fn csv_files_with_too_much_in_them_are_refused() {
        // Rows.
        let mut text = String::from("name,password\n");
        text.push_str(&"a\n".repeat(500_001));
        refused(text.as_bytes());
        // Cells that become fields.
        let mut text = String::from("name");
        text.push_str(&",c".repeat(1_000));
        text.push_str(&format!("\nx{}", ",v".repeat(1_000)).repeat(2_001));
        refused(text.as_bytes());
        // Copies of the columns' names.
        let column = format!(",{}", "\u{1f511}".repeat(100));
        let text = format!(
            "name{}\n{}",
            column.repeat(1_000),
            format!("x{}\n", ",v".repeat(1_000)).repeat(700)
        );
        refused(text.as_bytes());
        // Columns.
        refused(format!("name{}\nx\n", ",".repeat(1_000_001)).as_bytes());
        refused(format!("name\nx{}\n", ",".repeat(1_000_001)).as_bytes());
        // Lists inside one cell.
        for (head, row, one) in [
            ("name,tags", "x,", "a;"),
            ("name,login_uri,type,fields", "x,", "a,"),
            ("name,login_uri,type,fields", "x,,login,", "a\n"),
        ] {
            let text = format!("{head}\n{row}\"{}\"\n", one.repeat(2_000_001));
            refused(text.as_bytes());
        }
        // Copies of a folder's name.
        let folder = "\u{1f511}".repeat(500);
        let text = format!("name,folder\n{}", format!("x,{folder}\n").repeat(134_300));
        refused(text.as_bytes());
    }
}
