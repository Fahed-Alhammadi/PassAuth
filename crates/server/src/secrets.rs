//! Secrets from files (`<NAME>_FILE`, Docker and Compose secrets).
//!
//! Every setting can be read from a file instead of the environment by setting
//! `<NAME>_FILE` to its path, e.g. `PASSAUTH_ADMIN_PASSWORD_FILE=/run/secrets/admin`.
//! The files are read at startup, while still root, so a root-only secret works.
//! When root can't read one (the container has no `DAC_OVERRIDE`, so a file owned
//! by `PUID` with mode 0400 is closed to root), it is read again after the switch
//! to `PUID:PGID`. Each `_FILE` variable is removed from the environment once read.
//!
//! Refused, with a one-line error and exit code 64: a variable and its `_FILE`
//! form set together, a file that can't be read, and an empty file. A trailing
//! newline (also a Windows line ending) is stripped. Values are never printed.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::{Mutex, OnceLock};

/// The settings that may come from a `_FILE`: every name `config.rs` reads. Other
/// `*_FILE` variables (such as `SSL_CERT_FILE`) are left alone.
pub const SETTINGS: &[&str] = &[
    "ADMIN_TOKEN",
    "ATTACHMENTS_DIR",
    "BIND",
    "DATABASE_MAX_CONNECTIONS",
    "DATABASE_URL",
    "DOMAIN",
    "ICON_CACHE_DIR",
    "ICON_SERVICE",
    "IP_HEADER",
    "LOG_FORMAT",
    "PASSAUTH_ADMIN_ALLOWED_NETWORKS",
    "PASSAUTH_ADMIN_PASSWORD",
    "PASSAUTH_ADMIN_USERNAME",
    "PASSAUTH_PUSH",
    "PASSAUTH_PUSH_RELAY_URL",
    "SIGNUPS_ALLOWED",
    "SIGNUPS_DOMAINS_WHITELIST",
    "SIGNUPS_VERIFY",
    "SMTP_FROM",
    "SMTP_FROM_NAME",
    "SMTP_HOST",
    "SMTP_PASSWORD",
    "SMTP_PORT",
    "SMTP_SECURITY",
    "SMTP_USERNAME",
    "TRUSTED_PROXIES",
    "WEB_VAULT_DIR",
    "WEB_VAULT_ENABLED",
];

/// Exit code for a configuration error (`EX_USAGE`).
const EXIT_CONFIG: i32 = 64;

fn store() -> &'static Mutex<HashMap<String, String>> {
    static VALUES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    VALUES.get_or_init(Default::default)
}

/// The value read from `<name>_FILE`, if [`load`] read one.
pub fn get(name: &str) -> Option<String> {
    store().lock().ok()?.get(name).cloned()
}

/// When [`load`] runs: before or after the switch to `PUID:PGID`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    AsRoot,
    AfterSwitch,
}

/// Read every `<NAME>_FILE` of [`SETTINGS`] still in the environment. Must run before any
/// thread is started (it changes the environment). Exits the process on an
/// invalid secret.
pub fn load(stage: Stage) {
    let mut names: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let k = k.into_string().ok()?;
            let name = k.strip_suffix("_FILE")?;
            SETTINGS
                .contains(&name)
                .then(|| (name.to_owned(), v.to_string_lossy().into_owned()))
        })
        .collect();
    names.sort();
    for (name, path) in names {
        if std::env::var(&name).is_ok_and(|v| !v.trim().is_empty()) {
            fail(&format!(
                "{name} and {name}_FILE are both set: use only one of them"
            ));
        }
        match std::fs::read(&path) {
            Ok(bytes) => {
                let Some(value) = clean(&bytes) else {
                    fail(&format!("{name}_FILE ({path}) is empty"));
                };
                if let Ok(mut values) = store().lock() {
                    values.insert(name.clone(), value);
                }
                // SAFETY: called from `main` before any other thread exists.
                unsafe { std::env::remove_var(format!("{name}_FILE")) };
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied && stage == Stage::AsRoot => {
                // Root without DAC_OVERRIDE: try again as PUID:PGID.
            }
            Err(e) => fail(&format!("can't read {name}_FILE ({path}): {e}")),
        }
    }
}

/// A secret file's text without one trailing line ending; `None` when empty.
fn clean(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    (!text.trim().is_empty()).then(|| text.to_owned())
}

fn fail(message: &str) -> ! {
    eprintln!("passauth: {message}");
    std::process::exit(EXIT_CONFIG)
}

#[cfg(test)]
mod tests {
    use super::{SETTINGS, clean};

    /// Every setting `config.rs` reads must be listed, or its `_FILE` form would be
    /// ignored when root can read the file but would still work in tests.
    #[test]
    fn every_setting_is_listed() {
        let source = include_str!("config.rs");
        for call in ["var(\"", "flag(\"", "networks(\""] {
            for part in source.split(call).skip(1) {
                let name = part.split('"').next().unwrap();
                assert!(SETTINGS.contains(&name), "{name} missing from SETTINGS");
            }
        }
    }

    #[test]
    fn strips_one_line_ending() {
        assert_eq!(clean(b"secret\n").as_deref(), Some("secret"));
        assert_eq!(clean(b"secret\r\n").as_deref(), Some("secret"));
        assert_eq!(clean(b"secret").as_deref(), Some("secret"));
        assert_eq!(clean(b" two words \n").as_deref(), Some(" two words "));
    }

    #[test]
    fn refuses_empty_files() {
        assert_eq!(clean(b""), None);
        assert_eq!(clean(b"\n"), None);
        assert_eq!(clean(b"\r\n"), None);
        assert_eq!(clean(b"  \n"), None);
    }
}
