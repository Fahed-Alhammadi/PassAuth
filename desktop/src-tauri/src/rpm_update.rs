//! Installing an update of the `.rpm` where `rpm` takes only packages signed with a key it knows (Fedora since 45).
//!
//! Tauri's updater runs plain `rpm -U`, which such a system refuses: our packages carry no OpenPGP signature, and no
//! user has imported a key for one. The update itself is signed: Tauri's updater downloads it here too and checks that
//! signature against the key built into the app. After that `rpm` only has to see that the file is whole.

use tauri::AppHandle;

/// Installs version `version` if this copy is an `.rpm` on such a system. `false`: Tauri's own way fits here.
#[tauri::command]
pub(crate) async fn install_strict_rpm(app: AppHandle, version: String) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    return linux::install(app, version).await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (app, version);
        Ok(false)
    }
}

#[cfg(any(target_os = "linux", test))]
fn wants_signature(level: &str) -> bool {
    matches!(level.trim(), "all" | "signature")
}

#[cfg(target_os = "linux")]
mod linux {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::DirBuilderExt;
    use std::process::Command;
    use tauri::AppHandle;
    use tauri::utils::{config::BundleType, platform::bundle_type};
    use tauri_plugin_updater::UpdaterExt;

    pub(super) async fn install(app: AppHandle, version: String) -> Result<bool, String> {
        if bundle_type() != Some(BundleType::Rpm) {
            return Ok(false);
        }
        let level = Command::new("rpm")
            .args(["-E", "%_pkgverify_level"])
            .output();
        if !level.is_ok_and(|l| super::wants_signature(&String::from_utf8_lossy(&l.stdout))) {
            return Ok(false);
        }
        let text = |e: tauri_plugin_updater::Error| e.to_string();
        let update = app
            .updater()
            .map_err(text)?
            .check()
            .await
            .map_err(text)?
            .filter(|update| update.version == version)
            .ok_or("a newer version came out meanwhile")?;
        // Checked against the app's update key; anything else is an error.
        let package = update.download(|_, _| {}, || {}).await.map_err(text)?;
        crate::blocking(move || install_package(&package)).await?;
        Ok(true)
    }

    /// Run by root: it takes a copy of its own and installs that only if it is exactly the package checked before. Any
    /// program of the same user could replace the file while the password is asked for.
    const INSTALL: &str = r#"d=$(mktemp -d) || exit 1; trap 'rm -rf "$d"' EXIT
cp -- "$1" "$d/passauth.rpm" || exit 1
echo "$2  $d/passauth.rpm" | sha256sum --check --status || { echo "the package was changed" >&2; exit 1; }
rpm --define "_pkgverify_level digest" -U "$d/passauth.rpm""#;

    fn install_package(package: &[u8]) -> Result<(), String> {
        let sum: String = Sha256::digest(package)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        // A new folder that other users can't open.
        let folder = std::env::temp_dir().join(format!(
            "passauth-update-{}-{:x}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_nanos())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&folder)
            .map_err(|e| e.to_string())?;
        let file = folder.join("passauth.rpm");
        // Whole paths: names would be looked up in the user's own folders first.
        let done = std::fs::write(&file, package).and_then(|()| {
            Command::new("/usr/bin/pkexec")
                .args(["/bin/sh", "-c", INSTALL, "sh"])
                .arg(&file)
                .arg(&sum)
                .output()
        });
        let _ = std::fs::remove_dir_all(&folder);
        let done = done.map_err(|e| e.to_string())?;
        if done.status.success() {
            return Ok(());
        }
        Err(format!(
            "rpm: {} {}",
            done.status,
            String::from_utf8_lossy(&done.stderr).trim()
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The script with a stand-in for `rpm` that notes what it is given.
        fn run(content: &[u8], sum_of: &[u8]) -> (bool, bool) {
            let dir = std::env::temp_dir().join(format!("passauth rpm {}", sum_of.len()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            let rpm = dir.join("bin/rpm");
            std::fs::write(&rpm, "#!/bin/sh\ncp \"$4\" \"$OUT\"\n").unwrap();
            std::fs::set_permissions(&rpm, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
            std::fs::write(dir.join("it's a.rpm"), content).unwrap();
            let sum: String = Sha256::digest(sum_of)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let ok = Command::new("/bin/sh")
                .args(["-c", INSTALL, "sh"])
                .arg(dir.join("it's a.rpm"))
                .arg(sum)
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", dir.join("bin").display()),
                )
                .env("OUT", dir.join("installed"))
                .status()
                .unwrap()
                .success();
            let installed = std::fs::read(dir.join("installed")).is_ok_and(|b| b == content);
            std::fs::remove_dir_all(&dir).unwrap();
            (ok, installed)
        }

        #[test]
        fn root_installs_only_the_package_that_was_checked() {
            assert_eq!(run(b"package", b"package"), (true, true));
            assert_eq!(run(b"swapped", b"the package"), (false, false));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_system_that_asks_for_signatures_is_strict() {
        for level in ["all\n", "signature"] {
            assert!(super::wants_signature(level));
        }
        for level in ["digest\n", "none", "", "%_pkgverify_level"] {
            assert!(!super::wants_signature(level), "{level}");
        }
    }
}
