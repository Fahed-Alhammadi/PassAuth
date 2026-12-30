//! `PassAuth.exe --forget-sign-in`: the uninstaller (windows/hooks.nsh) deletes the app's entries from the Windows
//! Credential Manager. Their names hold the server's address, so the uninstaller itself can't know them.

#[cfg(windows)]
pub(crate) const ARG: &str = "--forget-sign-in";

/// Whether this Credential Manager entry is the app's: `<server>|pa.<name>.<identifier>` (`entry` in lib.rs and
/// desktop/src/secrets.ts). Not another build's, whose identifier starts the same way.
fn ours(target: &str, identifier: &str) -> bool {
    target
        .strip_suffix(identifier)
        .and_then(|t| t.strip_suffix('.'))
        .and_then(|t| t.split_once("|pa."))
        .is_some_and(|(server, name)| !server.is_empty() && !name.is_empty())
}

#[cfg(windows)]
pub(crate) fn sign_in(identifier: &str) {
    use windows_sys::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree,
    };

    let mut count = 0u32;
    let mut list: *mut *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: both pointers are live; without a filter and flags it lists this user's entries.
    if unsafe { CredEnumerateW(std::ptr::null(), 0, &mut count, &mut list) } == 0 {
        return; // nothing stored
    }
    for i in 0..count as usize {
        // SAFETY: Windows filled `count` valid pointers, freed only below; a target name ends with a zero.
        unsafe {
            let entry = &**list.add(i);
            if entry.Type != CRED_TYPE_GENERIC || entry.TargetName.is_null() {
                continue;
            }
            let len = (0..).take_while(|&n| *entry.TargetName.add(n) != 0).count();
            let name = std::slice::from_raw_parts(entry.TargetName, len);
            if ours(&String::from_utf16_lossy(name), identifier) {
                CredDeleteW(entry.TargetName, CRED_TYPE_GENERIC, 0);
            }
        }
    }
    // SAFETY: `list` came from CredEnumerateW and isn't used any more.
    unsafe { CredFree(list.cast()) };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One test at a time in the Credential Manager: it can lose changes made at the same moment (`in_turn` in lib.rs).
    #[cfg(windows)]
    pub(crate) fn alone() -> std::sync::MutexGuard<'static, ()> {
        static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ALONE.lock().unwrap_or_else(|e| e.into_inner())
    }

    const ID: &str = "io.passauth.desktop";

    #[test]
    fn only_this_apps_entries() {
        for target in [
            "vault.example.com|pa.session.io.passauth.desktop",
            "localhost:8080|pa.sk.sam@example.com.io.passauth.desktop",
        ] {
            assert!(ours(target, ID), "{target}");
        }
        for target in [
            "vault.example.com|pa.session.io.passauth.desktop.demo",
            "vault.example.com|pa.session.xio.passauth.desktop",
            "vault.example.com|pa.io.passauth.desktop",
            "|pa.session.io.passauth.desktop",
            "session.io.passauth.desktop",
            "io.passauth.desktop",
            "git:https://github.com",
            "",
        ] {
            assert!(!ours(target, ID), "{target}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn takes_every_entry_of_this_app_and_no_other() {
        let _alone = alone();
        let id = format!("io.passauth.desktop.test-forget-{}", std::process::id());
        let other = format!("{id}.demo");
        let entry = |service: &str, name: &str| keyring::Entry::new(service, name).unwrap();
        let mine = [
            entry(&id, "a.example|pa.session"),
            entry(&id, "a.example|pa.email"),
            entry(&id, "b.example|pa.sk.sam@example.com"),
        ];
        let kept = entry(&other, "a.example|pa.session");
        for e in mine.iter().chain([&kept]) {
            match e.set_password("made up") {
                Ok(()) => {}
                // A session without a Credential Manager (SSH).
                Err(keyring::Error::NoStorageAccess(_)) => return,
                Err(e) => panic!("{e}"),
            }
        }
        sign_in(&id);
        let left = kept.get_password();
        kept.delete_credential().unwrap();
        for e in &mine {
            assert!(matches!(e.get_password(), Err(keyring::Error::NoEntry)));
        }
        assert!(matches!(kept.get_password(), Err(keyring::Error::NoEntry)));
        assert_eq!(left.unwrap(), "made up");
    }
}
