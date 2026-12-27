//! Windows and Linux: tell the webview when the screen locks, the computer goes to sleep or the user session is
//! switched (Lock after "On system lock"), and when it woke. macOS has its own observer in `lib.rs`.

use tauri::{AppHandle, Emitter};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Change {
    /// Locked, going to sleep or switched away.
    Lock,
    Wake,
}

fn tell(app: &AppHandle, change: Change) {
    let _ = app.emit(
        match change {
            Change::Lock => crate::SYSTEM_LOCK,
            Change::Wake => crate::SYSTEM_WAKE,
        },
        (),
    );
}

#[cfg(target_os = "linux")]
pub(crate) use linux::watch;
#[cfg(windows)]
pub(crate) use windows::watch;

/// D-Bus: logind says when the computer sleeps and when the session is to lock, the desktop's screen saver service when
/// the screen is locked.
#[cfg(target_os = "linux")]
mod linux {
    use super::{Change, tell};
    use futures_util::StreamExt;
    use tauri::AppHandle;
    use zbus::{Connection, MatchRule, MessageStream, fdo::DBusProxy, message::Type};

    const LOGIND: &str = "org.freedesktop.login1";
    /// (interface, member) of the signals listened to.
    const SYSTEM_SIGNALS: [(&str, &str); 2] = [
        ("org.freedesktop.login1.Manager", "PrepareForSleep"),
        ("org.freedesktop.login1.Session", "Lock"),
    ];
    /// The same signal under each desktop's name; the service has the interface's name.
    const SCREEN_SAVERS: [&str; 4] = [
        "org.freedesktop.ScreenSaver",
        "org.gnome.ScreenSaver",
        "org.cinnamon.ScreenSaver",
        "org.mate.ScreenSaver",
    ];

    /// Starts the observers without holding up the app. "On system lock" is offered only when both the sleep and the
    /// screen lock are really seen; sleep and wake count on their own too.
    pub(crate) fn watch(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            let sleep = watch_logind(&app).await;
            let screen = watch_screen(&app).await;
            if let Err(e) = &sleep {
                eprintln!("sleep isn't observed: {e}");
            }
            if let Err(e) = &screen {
                eprintln!("the screen lock isn't observed: {e}");
            }
            crate::set_system_lock_watched(&app, sleep.is_ok() && screen.is_ok());
        });
    }

    async fn watch_logind(app: &AppHandle) -> zbus::Result<()> {
        let bus = Connection::system().await?;
        if !DBusProxy::new(&bus)
            .await?
            .name_has_owner(LOGIND.try_into()?)
            .await?
        {
            return Err(zbus::Error::Failure("logind isn't running".into()));
        }
        listen(app, bus, &SYSTEM_SIGNALS).await
    }

    async fn watch_screen(app: &AppHandle) -> zbus::Result<()> {
        let bus = Connection::session().await?;
        let proxy = DBusProxy::new(&bus).await?;
        // Some are started only when they are needed.
        let mut names = proxy.list_names().await?;
        names.extend(proxy.list_activatable_names().await?);
        if !names.iter().any(|n| SCREEN_SAVERS.contains(&n.as_str())) {
            return Err(zbus::Error::Failure(
                "this desktop has no screen lock service".into(),
            ));
        }
        listen(app, bus, &SCREEN_SAVERS.map(|name| (name, "ActiveChanged"))).await
    }

    /// Returns once the bus sends the signals; a task passes them on. If the bus goes away, so does the option.
    async fn listen(
        app: &AppHandle,
        bus: Connection,
        signals: &[(&str, &str)],
    ) -> zbus::Result<()> {
        let mut messages = MessageStream::from(&bus);
        let proxy = DBusProxy::new(&bus).await?;
        for (interface, member) in signals {
            let rule = MatchRule::builder()
                .msg_type(Type::Signal)
                .interface(*interface)
                .member(*member)
                .build()?;
            proxy.add_match_rule(rule).await?;
        }
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(Ok(message)) = messages.next().await {
                let header = message.header();
                if header.message_type() != Type::Signal {
                    continue;
                }
                let (Some(interface), Some(member)) = (header.interface(), header.member()) else {
                    continue;
                };
                let on = message.body().deserialize::<bool>().ok();
                let Some(change) = meaning(interface, member, on) else {
                    continue;
                };
                // logind tells everyone about every session: another user's lock is not this one's.
                if member.as_str() == "Lock"
                    && let Some(path) = header.path()
                    && !mine(&bus, path).await
                {
                    continue;
                }
                tell(&app, change);
            }
            crate::set_system_lock_watched(&app, false);
        });
        Ok(())
    }

    /// `on`: the signal's yes or no, for those that have one.
    fn meaning(interface: &str, member: &str, on: Option<bool>) -> Option<Change> {
        match (interface, member, on) {
            ("org.freedesktop.login1.Manager", "PrepareForSleep", Some(true)) => Some(Change::Lock),
            ("org.freedesktop.login1.Manager", "PrepareForSleep", Some(false)) => {
                Some(Change::Wake)
            }
            ("org.freedesktop.login1.Session", "Lock", _) => Some(Change::Lock),
            (saver, "ActiveChanged", Some(true)) if SCREEN_SAVERS.contains(&saver) => {
                Some(Change::Lock)
            }
            _ => None,
        }
    }

    /// Whether the logind session at `path` is one of this user's; yes when logind doesn't say (locking is the safe side).
    async fn mine(bus: &Connection, path: &zbus::ObjectPath<'_>) -> bool {
        use std::os::unix::fs::MetadataExt;
        use zbus::{OwnedObjectPath, OwnedVariant};
        let owner = bus
            .call_method(
                Some(LOGIND),
                path,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &("org.freedesktop.login1.Session", "User"),
            )
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<OwnedVariant>().ok())
            .and_then(|value| <(u32, OwnedObjectPath)>::try_from(value).ok())
            .map(|(uid, _)| uid);
        let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
        owner.is_none() || me.is_none() || owner == me
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn signals_that_lock_and_wake() {
            let manager = "org.freedesktop.login1.Manager";
            for (interface, member, on, change) in [
                (manager, "PrepareForSleep", Some(true), Some(Change::Lock)),
                (manager, "PrepareForSleep", Some(false), Some(Change::Wake)),
                (manager, "PrepareForSleep", None, None),
                (manager, "PrepareForShutdown", Some(true), None),
                (
                    "org.freedesktop.login1.Session",
                    "Lock",
                    None,
                    Some(Change::Lock),
                ),
                ("org.freedesktop.login1.Session", "Unlock", None, None),
                (
                    "org.gnome.ScreenSaver",
                    "ActiveChanged",
                    Some(true),
                    Some(Change::Lock),
                ),
                ("org.gnome.ScreenSaver", "ActiveChanged", Some(false), None),
                ("com.example.Other", "ActiveChanged", Some(true), None),
            ] {
                assert_eq!(
                    meaning(interface, member, on),
                    change,
                    "{interface}.{member}"
                );
            }
        }
    }
}

/// A hidden window of its own that Windows tells about the session (`WM_WTSSESSION_CHANGE`) and the power state
/// (`WM_POWERBROADCAST`). Not a message-only window: those get no broadcasts.
#[cfg(windows)]
mod windows {
    use super::{Change, tell};
    use std::sync::OnceLock;
    use tauri::AppHandle;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG,
        PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, RegisterClassW, WM_POWERBROADCAST,
        WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT,
        WTS_SESSION_LOCK,
    };

    static APP: OnceLock<AppHandle> = OnceLock::new();

    pub(crate) fn watch(app: AppHandle) {
        let _ = APP.set(app.clone());
        std::thread::spawn(move || {
            let class: Vec<u16> = "PassAuthSystemLock\0".encode_utf16().collect();
            // SAFETY: plain Win32 calls; `class` outlives the window, which lives as long as this thread's loop.
            unsafe {
                let instance = GetModuleHandleW(std::ptr::null());
                let mut window_class: WNDCLASSW = std::mem::zeroed();
                window_class.lpfnWndProc = Some(on_message);
                window_class.hInstance = instance;
                window_class.lpszClassName = class.as_ptr();
                RegisterClassW(&window_class);
                let window = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null(),
                );
                let watched = !window.is_null()
                    && WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) != 0;
                crate::set_system_lock_watched(&app, watched);
                if window.is_null() {
                    return;
                }
                let mut message: MSG = std::mem::zeroed();
                while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&message);
                }
            }
        });
    }

    unsafe extern "system" fn on_message(
        window: HWND,
        message: u32,
        what: WPARAM,
        more: LPARAM,
    ) -> LRESULT {
        if let (Some(app), Some(change)) = (APP.get(), meaning(message, what as u32)) {
            tell(app, change);
        }
        // SAFETY: the arguments Windows gave this window.
        unsafe { DefWindowProcW(window, message, what, more) }
    }

    fn meaning(message: u32, what: u32) -> Option<Change> {
        match (message, what) {
            (
                WM_WTSSESSION_CHANGE,
                WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT,
            )
            | (WM_POWERBROADCAST, PBT_APMSUSPEND) => Some(Change::Lock),
            (WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC) => Some(Change::Wake),
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn messages_that_lock_and_wake() {
            for what in [
                WTS_SESSION_LOCK,
                WTS_CONSOLE_DISCONNECT,
                WTS_REMOTE_DISCONNECT,
            ] {
                assert_eq!(meaning(WM_WTSSESSION_CHANGE, what), Some(Change::Lock));
            }
            assert_eq!(
                meaning(WM_POWERBROADCAST, PBT_APMSUSPEND),
                Some(Change::Lock)
            );
            assert_eq!(
                meaning(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC),
                Some(Change::Wake)
            );
            assert_eq!(meaning(WM_POWERBROADCAST, WTS_SESSION_LOCK), None);
        }
    }
}
