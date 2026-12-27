//! The restart that finishes an update.

use tauri::AppHandle;

/// Ends the app and starts the installed version. On a Mac the new one starts only once this one is gone: Tauri's own
/// restart opens a second copy first, and the Dock then gives it an icon of its own beside the one kept in the Dock.
/// (On Windows the installer ends this process before this is reached.)
#[tauri::command]
pub(crate) fn restart_after_update(app: AppHandle) {
    #[cfg(target_os = "macos")]
    if let Some(bundle) = mac::bundle_of(&std::env::current_exe().unwrap_or_default()) {
        let mut open = std::process::Command::new("/usr/bin/open");
        open.arg(bundle);
        match mac::start_after(std::process::id(), &open) {
            Ok(()) => return app.exit(0),
            Err(e) => eprintln!("the restart can't wait for this version to end: {e}"),
        }
    }
    app.restart()
}

#[cfg(target_os = "macos")]
mod mac {
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// The app bundle a program inside it belongs to (none in a development run).
    pub(super) fn bundle_of(program: &Path) -> Option<&Path> {
        let macos = program.parent()?;
        let bundle = macos.parent()?.parent()?;
        (macos.ends_with("Contents/MacOS") && bundle.extension().is_some_and(|e| e == "app"))
            .then_some(bundle)
    }

    /// Runs `command` once the process `id` has ended (after 30 seconds in any case). Returns at once: a small shell of
    /// its own waits, which outlives this process. The command is tried again when it fails: the system may need a
    /// moment to notice that the old one is gone, and without a new try the app would stay closed.
    pub(super) fn start_after(id: u32, command: &Command) -> std::io::Result<()> {
        use std::os::unix::process::CommandExt;
        // The program and its arguments are handed over as arguments, never put into the script.
        let wait = r#"id=$1; shift; n=0; while kill -0 "$id" 2>/dev/null && [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done; n=0; until "$@"; do n=$((n+1)); [ $n -ge 10 ] && exit 1; sleep 0.5; done"#;
        Command::new("/bin/sh")
            .args(["-c", wait, "sh", &id.to_string()])
            .arg(command.get_program())
            .args(command.get_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map(|_| ())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::{Duration, Instant};

        #[test]
        fn only_a_program_inside_a_bundle_has_one() {
            let of = |p: &'static str| bundle_of(Path::new(p)).and_then(Path::to_str);
            assert_eq!(
                of("/Applications/PassAuth.app/Contents/MacOS/passauth-desktop"),
                Some("/Applications/PassAuth.app")
            );
            assert_eq!(of("/src/target/debug/passauth-desktop"), None);
            assert_eq!(of("/x/Contents/MacOS/passauth-desktop"), None);
            assert_eq!(of(""), None);
        }

        #[test]
        fn the_new_version_starts_only_after_the_old_one_has_ended() {
            let dir = std::env::temp_dir().join(format!("passauth restart {}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            // A name with a space and a quote: handed over as it is.
            let started = dir.join("it's started");
            let mut old = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let mut new = Command::new("/usr/bin/touch");
            new.arg(&started);
            start_after(old.id(), &new).unwrap();
            std::thread::sleep(Duration::from_millis(600));
            assert!(!started.exists(), "the old one still runs");
            old.kill().unwrap();
            old.wait().unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while !started.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(started.exists());
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
