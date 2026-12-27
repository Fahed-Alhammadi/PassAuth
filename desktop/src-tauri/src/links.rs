//! Links that open in the browser or the mail program.

use tauri::Url;

/// What the page and the menus may open.
fn allowed(url: &str) -> Option<Url> {
    let url = Url::parse(url).ok()?;
    matches!(url.scheme(), "http" | "https" | "mailto" | "tel").then_some(url)
}

/// For the page: an error when nothing could open the link.
#[tauri::command]
pub(crate) async fn open_link(url: String) -> Result<(), String> {
    let url = allowed(&url).ok_or("This link can't be opened.")?;
    let (done, result) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(launch(url.as_str()));
    });
    // Some openers end only when the browser does: one that still runs has opened the link.
    match tokio::time::timeout(std::time::Duration::from_secs(2), result).await {
        Ok(Ok(result)) => result,
        _ => Ok(()),
    }
}

/// For the menus and links that ask for a new window. Never waits.
pub(crate) fn open(url: &str) {
    if let Some(url) = allowed(url) {
        std::thread::spawn(move || launch(url.as_str()));
    }
}

#[cfg(not(target_os = "linux"))]
fn launch(url: &str) -> Result<(), String> {
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|e| e.to_string())
}

/// Like the opener plugin, but without the AppImage's own paths in the environment. Waits for the opener to end.
#[cfg(target_os = "linux")]
fn launch(url: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let changes = outside(std::env::vars_os());
    for mut command in ::open::commands(url) {
        for (name, value) in &changes {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let started = Instant::now();
        match command.status() {
            Ok(status) if status.success() => return Ok(()),
            // It did open: the browser ran for a while and then ended with an error of its own.
            Ok(_) if started.elapsed() > Duration::from_secs(5) => return Ok(()),
            _ => {} // the next one
        }
    }
    Err("Nothing could open this link.".into())
}

/// An AppImage starts with paths into itself (its libraries, GTK's modules). A browser that gets them loads the wrong
/// libraries and often doesn't start. What to change for it: each variable with such a path, and its value without them
/// (`None`: not set at all). Nothing outside an AppImage.
#[cfg(target_os = "linux")]
fn outside(
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, Option<std::ffi::OsString>)> {
    use std::path::Path;

    // Set by the AppImage without a path in them.
    const OWN: [&str; 6] = [
        "APPDIR",
        "APPIMAGE",
        "ARGV0",
        "OWD",
        "GTK_THEME",
        "PYTHONDONTWRITEBYTECODE",
    ];
    let vars: Vec<_> = vars.collect();
    let Some(appdir) = vars.iter().find(|(k, _)| k == "APPDIR").map(|(_, v)| v) else {
        return vec![];
    };
    // After an update the variables also name the folder of the AppImage that started this one.
    let inside = |path: &Path| {
        path.starts_with(appdir)
            || path.components().any(|c| {
                let name = c.as_os_str().to_string_lossy();
                name.starts_with(".mount_") || name.starts_with("appimage_extracted_")
            })
    };
    vars.iter()
        .filter_map(|(name, value)| {
            if OWN.iter().any(|own| name == own) {
                return Some((name.clone(), None));
            }
            let paths: Vec<_> = std::env::split_paths(value).collect();
            if !paths.iter().any(|p| inside(p)) {
                return None;
            }
            let rest = paths
                .into_iter()
                .filter(|p| !inside(p) && !p.as_os_str().is_empty());
            let rest = std::env::join_paths(rest).ok().filter(|r| !r.is_empty());
            Some((name.clone(), rest))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_mail_and_phone_links_open() {
        for ok in [
            "https://example.org/a?b=c",
            "http://10.0.0.2:8080/",
            "mailto:a@example.org",
            "tel:+15550100",
        ] {
            assert!(allowed(ok).is_some(), "{ok}");
        }
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "/bin/sh",
            "--help",
            "smb://host/x",
            "",
        ] {
            assert!(allowed(bad).is_none(), "{bad}");
        }
    }

    #[cfg(target_os = "linux")]
    fn changes(vars: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
        outside(vars.iter().map(|(k, v)| (k.into(), v.into())))
            .into_iter()
            .map(|(k, v)| {
                (
                    k.into_string().unwrap(),
                    v.map(|v| v.into_string().unwrap()),
                )
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_browser_gets_no_path_into_the_appimage() {
        let dir = "/tmp/.mount_PassAuAbC";
        let vars = [
            ("APPDIR", dir),
            ("APPIMAGE", "/home/u/PassAuth.AppImage"),
            ("GTK_THEME", "Adwaita:light"),
            ("HOME", "/home/u"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("GTK_PATH", "/tmp/.mount_PassAuAbC//usr/lib/gtk-3.0"),
            (
                "LD_LIBRARY_PATH",
                "/tmp/.mount_PassAuAbC/usr/lib/:/tmp/.mount_PassAuOld/usr/lib:/opt/x/lib:",
            ),
            (
                "PATH",
                "/tmp/appimage_extracted_1f/usr/bin:/usr/local/bin:/usr/bin",
            ),
            ("XDG_DATA_DIRS", "/tmp/.mount_PassAuAbC/usr/share::"),
        ];
        let expected = [
            ("APPDIR", None),
            ("APPIMAGE", None),
            ("GTK_THEME", None),
            ("GTK_PATH", None),
            ("LD_LIBRARY_PATH", Some("/opt/x/lib")),
            ("PATH", Some("/usr/local/bin:/usr/bin")),
            ("XDG_DATA_DIRS", None),
        ];
        let expected: Vec<_> = expected
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
            .collect();
        assert_eq!(changes(&vars), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_installed_package_changes_nothing() {
        assert!(changes(&[("GTK_THEME", "Mine"), ("PATH", "/usr/bin")]).is_empty());
    }
}
