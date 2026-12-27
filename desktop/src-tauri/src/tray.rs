//! The tray icon. A left or a right click opens the tray panel (panel.rs), a double click the window, the same on
//! macOS, Windows and KDE. Where the desktop draws the menu itself (GNOME and the other Linux desktops) there is a
//! short menu instead. It never holds an item's name.

use tauri::AppHandle;
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// The icon as it was made: Tauri's, or PassAuth's own on KDE and GNOME (linux_tray.rs).
pub(crate) enum Tray {
    /// Kept for its menu on Linux.
    Tauri(#[cfg_attr(not(target_os = "linux"), allow(dead_code))] TrayIcon),
    #[cfg(target_os = "linux")]
    Own(crate::linux_tray::Handle),
}

pub(crate) fn build(app: &AppHandle) -> tauri::Result<Tray> {
    #[cfg(target_os = "linux")]
    if let Some(own) = crate::linux_tray::create(app) {
        return Ok(Tray::Own(own));
    }
    let tray = TrayIconBuilder::with_id("main")
        .tooltip("PassAuth")
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
                && button != MouseButton::Middle
            {
                crate::panel::clicked(tray.app_handle(), button == MouseButton::Right, Some(&rect));
            }
        });
    #[cfg(target_os = "macos")]
    let tray = tray.icon_templated(tauri::image::Image::from_bytes(include_bytes!(
        "../icons/tray-template.png"
    ))?);
    #[cfg(not(target_os = "macos"))]
    let tray = tray.icon(app.default_window_icon().cloned().expect("bundle icon"));
    #[cfg(target_os = "linux")]
    let tray = tray.menu(&menu(app, &entries(&serde_json::Value::Null))?);
    Ok(Tray::Tauri(tray.build(app)?))
}

// ---------------------------------------------------------------- the short menu (Linux)

/// One line of the menu: `id` is a menu command (`handle_menu` in lib.rs), "" a line of text, "-" a separator.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Entry {
    pub id: String,
    pub text: String,
    pub enabled: bool,
}

/// Only the state, never a name.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn entries(model: &serde_json::Value) -> Vec<Entry> {
    let item = |id: &str, text: &str, enabled: bool| Entry {
        id: id.into(),
        text: text.into(),
        enabled,
    };
    let state = model["state"].as_str().unwrap_or_default();
    let open = state == "open";
    let status = match state {
        "open" => "Vault unlocked",
        "locked" => "Vault locked",
        "two-step" => "Two-step login needed",
        "out" => "Signed out",
        "unreachable" => "Can't reach your server",
        "opening" => "Opening your vault…",
        _ => "Starting…",
    };
    vec![
        item("", status, false),
        item("-", "", false),
        item(crate::SHOW, "Open PassAuth", true),
        item(crate::FIND, "Search", open),
        item(crate::NEW_ITEM, "New Item", open),
        item(crate::LOCK, "Lock Vault", model["lockable"] == true),
        item("-", "", false),
        item(crate::SETTINGS, "Settings", open),
        if model["update"] == true {
            item(crate::CHECK_UPDATES, "Restart to Update…", true)
        } else {
            item(crate::CHECK_UPDATES, "Check for Updates…", true)
        },
        item(crate::QUIT, "Quit PassAuth", true),
    ]
}

#[cfg(target_os = "linux")]
fn menu(app: &AppHandle, entries: &[Entry]) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder};
    let mut menu = MenuBuilder::new(app);
    for e in entries {
        menu = if e.id == "-" {
            menu.separator()
        } else {
            let id = if e.id.is_empty() { "status" } else { &e.id };
            menu.item(
                &MenuItemBuilder::with_id(id, &e.text)
                    .enabled(e.enabled)
                    .build(app)?,
            )
        };
    }
    menu.build()
}

/// A new menu, when it changed.
#[cfg(target_os = "linux")]
pub(crate) fn set_entries(app: &AppHandle, entries: Vec<Entry>) {
    use tauri::Manager;
    let on_main = app.clone();
    let _ = app.run_on_main_thread(move || match on_main.try_state::<Tray>().as_deref() {
        Some(Tray::Own(own)) => own.set(entries),
        Some(Tray::Tauri(tray)) => {
            static LAST: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());
            let mut last = LAST.lock().unwrap();
            if *last != entries
                && let Ok(menu) = menu(&on_main, &entries)
            {
                let _ = tray.set_menu(Some(menu));
                *last = entries;
            }
        }
        None => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn on(model: serde_json::Value) -> Vec<String> {
        let e = entries(&model).into_iter();
        e.filter(|e| e.enabled).map(|e| e.id).collect()
    }

    #[test]
    fn the_short_menu_offers_what_the_vault_allows() {
        let always = [crate::SHOW, crate::CHECK_UPDATES, crate::QUIT];
        assert_eq!(on(json!({ "state": "locked" })), always);
        assert_eq!(on(serde_json::Value::Null), always);
        let open = on(json!({ "state": "open", "lockable": true }));
        assert_eq!(open.len(), 7);
        let two_step = on(json!({ "state": "two-step", "lockable": true }));
        assert!(two_step.contains(&crate::LOCK.to_string()) && two_step.len() == 4);
    }

    #[test]
    fn the_short_menu_never_names_an_item() {
        let e = entries(
            &json!({ "state": "open", "lockable": true, "host": "vault.example.com",
            "items": [{ "id": "1", "name": "Harbor Bank", "sub": "alex" }] }),
        );
        let text: String = e.iter().map(|e| e.text.as_str()).collect();
        assert!(!text.contains("Harbor") && !text.contains("alex") && !text.contains("example"));
    }
}
