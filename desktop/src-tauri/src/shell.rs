//! The shell's small decisions, apart from Tauri so they can be tested: text size, quitting with unsaved work, the
//! notice at the first close, and shortcuts that reach both the menu and the page.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Text sizes of the View menu, in percent. At 200% the smallest window (900×620) shows the narrow layout.
const ZOOMS: [u32; 10] = [50, 67, 80, 90, 100, 110, 125, 150, 175, 200];

pub(crate) fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A size from `shell.json`: one of `ZOOMS`, else 100.
pub(crate) fn saved_zoom(percent: u32) -> u32 {
    if ZOOMS.contains(&percent) {
        percent
    } else {
        100
    }
}

/// The next larger or smaller size; the same one at the end of the list.
pub(crate) fn zoom_step(now: u32, larger: bool) -> u32 {
    let next = if larger {
        ZOOMS.iter().find(|z| **z > now)
    } else {
        ZOOMS.iter().rev().find(|z| **z < now)
    };
    next.copied().unwrap_or(now)
}

/// What the webview says about the vault. `lockable`: the keys are open (also behind the two-step screen a server may
/// require); `open`: the vault itself shows.
#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub(crate) struct VaultState {
    pub lockable: bool,
    pub open: bool,
}

/// What a save command answers when the vault locked while its dialog was open (`desktop/src/hooks.ts` has the words).
const LOCKED_MEANWHILE: &str = "vault-locked";

/// Whether the vault's keys are open, as the webview last said (`VaultState::lockable`).
#[derive(Default)]
pub(crate) struct VaultOpen(AtomicBool);

impl VaultOpen {
    pub fn set(&self, open: bool) {
        self.0.store(open, Ordering::SeqCst);
    }

    pub fn is_open(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// After a save dialog: nothing from the vault is written once it locked meanwhile (`before`: `is_open` when the
    /// dialog opened), or whoever finds the dialog on a locked app could still save an export or a file.
    pub fn still_open(&self, before: bool) -> Result<(), String> {
        if before && !self.is_open() {
            return Err(LOCKED_MEANWHILE.into());
        }
        Ok(())
    }
}

/// How long the webview has to say that it asks the user (not how long the user has).
pub(crate) const QUIT_ANSWER: Duration = Duration::from_secs(5);

/// Quitting while something is unsaved.
#[derive(Default)]
pub(crate) struct Quit {
    unsaved: AtomicBool,
    requests: AtomicU64,
    answered: AtomicU64,
}

impl Quit {
    pub fn set_unsaved(&self, unsaved: bool) {
        self.unsaved.store(unsaved, Ordering::SeqCst);
    }

    pub fn unsaved(&self) -> bool {
        self.unsaved.load(Ordering::SeqCst)
    }

    /// `None`: nothing would be lost, quit now. Else the number of the question to put to the webview.
    pub fn ask(&self) -> Option<u64> {
        self.unsaved
            .load(Ordering::SeqCst)
            .then(|| self.requests.fetch_add(1, Ordering::SeqCst) + 1)
    }

    pub fn answered(&self) {
        self.answered
            .store(self.requests.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// Whether the webview reacted to question `request` (or a later one).
    pub fn heard(&self, request: u64) -> bool {
        self.answered.load(Ordering::SeqCst) >= request
    }
}

/// The one-time notice that closing the window keeps the app running.
pub(crate) struct CloseNotice {
    seen: AtomicBool,
    showing: AtomicBool,
}

impl CloseNotice {
    pub fn new(seen: bool) -> Self {
        Self {
            seen: AtomicBool::new(seen),
            showing: AtomicBool::new(false),
        }
    }

    /// The window is being closed: `true` = show the notice and keep the window. Closing again while it shows (or while
    /// the page doesn't react) hides the window as always.
    pub fn asks(&self) -> bool {
        !self.seen.load(Ordering::SeqCst) && !self.showing.fetch_xor(true, Ordering::SeqCst)
    }

    pub fn answered(&self) {
        self.seen.store(true, Ordering::SeqCst);
        self.showing.store(false, Ordering::SeqCst);
    }
}

/// Menu commands the page may pass on when their shortcut reached it.
pub(crate) const PAGE_KEYS: [&str; 7] = [
    crate::ZOOM_IN,
    crate::ZOOM_OUT,
    crate::ZOOM_ACTUAL,
    crate::FIND,
    crate::NEW_ITEM,
    crate::SETTINGS,
    crate::LOCK,
];

/// Whether a shortcut goes to the menu, the page or both depends on the system and its web view: the same command from
/// the other side right after counts once. Repeats from one side (a key held down) all count.
#[derive(Default)]
pub(crate) struct EchoGuard(Mutex<Option<(String, bool, Instant)>>);

const ECHO: Duration = Duration::from_millis(300);

impl EchoGuard {
    pub fn repeated(&self, id: &str, from_page: bool) -> bool {
        self.repeated_at(id, from_page, Instant::now())
    }

    fn repeated_at(&self, id: &str, from_page: bool, now: Instant) -> bool {
        let mut last = self.0.lock().unwrap();
        let echo = last.as_ref().is_some_and(|(last_id, page, at)| {
            last_id == id && *page != from_page && now.duration_since(*at) < ECHO
        });
        if !echo {
            *last = Some((id.to_owned(), from_page, now));
        }
        echo
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_goes_step_by_step_and_stops_at_the_ends() {
        assert_eq!(zoom_step(100, true), 110);
        assert_eq!(zoom_step(100, false), 90);
        assert_eq!(zoom_step(200, true), 200);
        assert_eq!(zoom_step(50, false), 50);
        assert_eq!(saved_zoom(0), 100, "never set");
        assert_eq!(saved_zoom(5000), 100, "an edited file");
        assert_eq!(saved_zoom(150), 150);
    }

    #[test]
    fn quitting_asks_only_with_unsaved_work_and_never_waits_for_a_dead_page() {
        let quit = Quit::default();
        assert_eq!(quit.ask(), None);
        quit.set_unsaved(true);
        let first = quit.ask().unwrap();
        assert!(
            !quit.heard(first),
            "no answer: the app quits after a moment"
        );
        quit.answered();
        assert!(quit.heard(first), "the user is being asked: the app waits");
        let second = quit.ask().unwrap();
        assert!(!quit.heard(second), "a later question needs its own answer");
        quit.set_unsaved(false);
        assert_eq!(quit.ask(), None);
    }

    #[test]
    fn the_close_notice_shows_once() {
        let notice = CloseNotice::new(false);
        assert!(notice.asks());
        assert!(!notice.asks(), "closing again hides the window");
        assert!(notice.asks(), "not answered yet: shown again next time");
        notice.answered();
        assert!(!notice.asks());
        assert!(!CloseNotice::new(true).asks());
    }

    #[test]
    fn a_shortcut_seen_by_menu_and_page_counts_once() {
        let guard = EchoGuard::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        assert!(!guard.repeated_at("zoom-in", false, at(0)));
        assert!(guard.repeated_at("zoom-in", true, at(5)), "the echo");
        assert!(!guard.repeated_at("zoom-in", false, at(40)), "held down");
        assert!(!guard.repeated_at("zoom-out", true, at(50)), "another one");
        assert!(!guard.repeated_at("zoom-out", false, at(400)), "later");
    }

    #[test]
    fn a_dialog_left_open_saves_nothing_once_the_vault_locked() {
        let vault = VaultOpen::default();
        // Before there is an open vault (nothing to protect yet).
        assert_eq!(vault.still_open(vault.is_open()), Ok(()));
        vault.set(true);
        let before = vault.is_open();
        assert_eq!(vault.still_open(before), Ok(()));
        vault.set(false);
        assert_eq!(vault.still_open(before), Err(LOCKED_MEANWHILE.into()));
    }

    #[test]
    fn the_vault_state_of_the_webview() {
        let state: VaultState = serde_json::from_str(r#"{"lockable":true,"open":false}"#).unwrap();
        assert!(state.lockable && !state.open);
        let odd: VaultState = serde_json::from_str("{}").unwrap();
        assert!(!odd.lockable && !odd.open);
    }
}
