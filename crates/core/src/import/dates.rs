//! Dates in export files, as unix seconds. Every value comes from a file, so anything out of
//! range is "no date" (0), never a panic.

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// Unix seconds of an ISO 8601 date and time (`2024-05-06T07:08:09.123Z`, also with an offset
/// such as `+02:00`; without one it counts as UTC). 0 for anything else or before 1970.
pub fn iso_to_unix(s: &str) -> i64 {
    parse_iso(s.trim()).unwrap_or(0).max(0)
}

fn parse_iso(s: &str) -> Option<i64> {
    let num = |from: usize, to: usize, low: i64, high: i64| -> Option<i64> {
        let t = s.get(from..to)?;
        let n: i64 = t
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| t.parse().ok())??;
        (low..=high).contains(&n).then_some(n)
    };
    let sep = |at: usize, allowed: &str| s.get(at..at + 1).is_some_and(|c| allowed.contains(c));
    let (y, m, d) = (num(0, 4, 0, 9999)?, num(5, 7, 1, 12)?, num(8, 10, 1, 31)?);
    if !sep(4, "-") || !sep(7, "-") {
        return None;
    }
    let days = days_from_civil(y, m, d) * 86_400;
    if s.len() == 10 {
        return Some(days);
    }
    if !sep(10, "T ") || !sep(13, ":") || !sep(16, ":") {
        return None;
    }
    let time = num(11, 13, 0, 23)? * 3600 + num(14, 16, 0, 59)? * 60 + num(17, 19, 0, 60)?;
    let mut zone = s.get(19..)?;
    if let Some(fraction) = zone.strip_prefix('.') {
        zone = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match zone {
        "" | "Z" | "z" => 0,
        _ => {
            let at = s.len() - zone.len();
            let sign = match zone.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let minutes = if zone.get(3..4) == Some(":") { 4 } else { 3 };
            if zone.len() != minutes + 2 {
                return None;
            }
            sign * (num(at + 1, at + 3, 0, 23)? * 3600
                + num(at + minutes, at + minutes + 2, 0, 59)? * 60)
        }
    };
    Some(days + time - offset)
}

/// A file's time in unix seconds. 0 for no number, a time before 1970 or one after the year 9999:
/// the web vault's numbers don't hold every `i64`, and one such item would stop the whole import.
pub fn unix_seconds(v: &serde_json::Value) -> i64 {
    v.as_i64()
        .filter(|t| (0..=253_402_300_799).contains(t))
        .unwrap_or(0)
}

/// `YYYY-MM-DD` (UTC) of a time in unix seconds; `None` outside the years 1 to 9999.
pub fn unix_to_date(seconds: i64) -> Option<String> {
    // 0001-01-01 to 9999-12-31.
    if !(-62_135_596_800..=253_402_300_799).contains(&seconds) {
        return None;
    }
    let z = seconds.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_dates() {
        for (s, want) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2023-11-14T22:13:20.000Z", 1_700_000_000),
            ("2023-11-14T22:13:20.1234567Z", 1_700_000_000),
            ("2023-11-14T22:13:20", 1_700_000_000),
            ("2023-11-15T02:13:20+04:00", 1_700_000_000),
            ("2023-11-14T17:43:20-0430", 1_700_000_000),
            ("2024-02-29", 1_709_164_800),
            // Not a date, or before 1970: none.
            ("1900-01-01T00:00:00Z", 0),
            ("2023-13-01T00:00:00Z", 0),
            ("2023-11-14T22:13", 0),
            ("2023-11-14T22:13:20+4", 0),
            ("2023-11-14T22:13:20+04:0é", 0),
            ("20é3-11-14T22:13:20Z", 0),
            ("+023-11-14T22:13:20Z", 0),
            ("yesterday", 0),
            ("", 0),
        ] {
            assert_eq!(iso_to_unix(s), want, "{s}");
        }
    }

    #[test]
    fn unix_seconds_in_range() {
        use serde_json::json;
        assert_eq!(unix_seconds(&json!(1_700_000_000)), 1_700_000_000);
        for bad in [
            json!(i64::MAX),
            json!(-1),
            json!("5"),
            json!(null),
            json!(1e30),
        ] {
            assert_eq!(unix_seconds(&bad), 0, "{bad}");
        }
    }

    #[test]
    fn dates_from_unix() {
        assert_eq!(unix_to_date(0).as_deref(), Some("1970-01-01"));
        assert_eq!(unix_to_date(1_893_456_000).as_deref(), Some("2030-01-01"));
        assert_eq!(unix_to_date(1_709_164_800).as_deref(), Some("2024-02-29"));
        assert_eq!(unix_to_date(-1).as_deref(), Some("1969-12-31"));
        assert_eq!(unix_to_date(i64::MAX), None);
        assert_eq!(unix_to_date(i64::MIN), None);
        for day in (-700_000..2_900_000).step_by(997) {
            let date = unix_to_date(day * 86_400).unwrap();
            let want = if day < 0 { 0 } else { day * 86_400 };
            assert_eq!(iso_to_unix(&date), want, "{date}");
        }
    }
}
