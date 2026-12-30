//! The tray panel: a click on the tray icon opens a small window beside it (`desktop/panel.html`), a double click the
//! app's window. The page shows only what the vault window published last (`panel_publish`): the state and, while the
//! vault is open, the names and usernames of a few favorites. It never holds a key or a password: copying one is
//! done by the vault window, which is asked by the item's id. `PANEL_COMMANDS` is all the page may call.
//!
//! Every click first asks the vault window, which locks if its time is up (a hidden page's timers run late); without an
//! answer the panel forgets the names. It is shown only after its page has drawn the newest model (`panel_ready` with
//! that model's number), and a hidden panel is thrown away when the vault locks, so names never flash up afterwards.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use tauri::ipc::Channel;
use tauri::{
    AppHandle, Emitter, LogicalSize, Manager, PhysicalPosition, PhysicalSize, Position, Rect, Size,
    WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
};

pub(crate) const LABEL: &str = "panel";
/// The commands the panel's page may call; every other one is refused there (`run` in lib.rs).
pub(crate) const PANEL_COMMANDS: [&str; 4] =
    ["panel_watch", "panel_model", "panel_ready", "panel_do"];
const WIDTH: f64 = 360.0;
/// Its own title: on Wayland KDE's window manager finds it by that (src/kwin_place.js).
pub(crate) const TITLE: &str = "PassAuth panel";
/// Shell → vault window: something the panel asks it to do (`desktop/src/panel-host.ts`).
const ASK: &str = "panel-ask";
/// How long the vault window has to answer a click before its names are forgotten.
const VAULT_ANSWER: Duration = Duration::from_millis(700);
/// A panel page that hasn't drawn this long after that is made anew.
const PAGE_ANSWER: Duration = Duration::from_millis(1500);
/// How often the vault window is asked again while the panel is open.
const WHILE_OPEN: Duration = Duration::from_secs(5);

type Area = (f64, f64, f64, f64);

pub(crate) struct Panel(Mutex<St>);

struct St {
    model: Value,
    /// Counts the models.
    rev: u64,
    /// The tray icon's place on screen (physical pixels), from the last click.
    icon: Option<Area>,
    hidden_at: Option<Instant>,
    /// The page's height (CSS pixels).
    height: f64,
    /// The panel was asked for and waits for its page; counts the times it was asked for.
    wanted: Option<u64>,
    asked: u64,
    /// The last question the vault window answered.
    answered: u64,
    /// Tells the page that there is something new (it may hear nothing else).
    page: Option<Channel<()>>,
    clicks: Clicks,
}

/// What is shown until the vault window says more, and again when its page reloads.
fn nothing_known() -> Value {
    json!({ "state": "starting" })
}

impl St {
    /// Whether the panel may be shown now that its page has drawn model `rev`: it was asked for, the vault window has
    /// answered that click, and nothing newer has come since.
    fn take_ready(&mut self, rev: u64) -> bool {
        let ready = self.rev == rev && self.wanted.is_some_and(|asked| self.answered >= asked);
        ready && self.wanted.take().is_some()
    }
}

impl Default for Panel {
    fn default() -> Self {
        Self(Mutex::new(St {
            model: nothing_known(),
            rev: 1,
            icon: None,
            hidden_at: None,
            height: 420.0,
            wanted: None,
            asked: 0,
            answered: 0,
            page: None,
            clicks: Clicks::default(),
        }))
    }
}

fn with<T>(app: &AppHandle, f: impl FnOnce(&mut St) -> T) -> T {
    f(&mut app.state::<Panel>().0.lock().unwrap())
}

// ---------------------------------------------------------------- clicks on the icon

#[derive(Debug, PartialEq, Clone, Copy)]
enum Do {
    Panel,
    Window,
}

/// Tells a double click from two single ones. The first click acts at once (the panel opens without a wait); a second
/// one with the same button soon after means the window. (Only Windows reports double clicks by itself.)
#[derive(Default)]
struct Clicks {
    last: Option<(Instant, bool)>,
}

impl Clicks {
    fn click(&mut self, right: bool, now: Instant, limit: Duration) -> Do {
        if let Some((at, button)) = self.last.take()
            && button == right
            && now.duration_since(at) <= limit
        {
            return Do::Window;
        }
        self.last = Some((now, right));
        Do::Panel
    }

    /// The panel is up. Making it the first time takes a while, and clicks wait meanwhile: that time doesn't count.
    fn done(&mut self, now: Instant) {
        if let Some((at, _)) = &mut self.last {
            *at = now;
        }
    }

    /// A click that landed on the panel instead of the icon: whether it was the second one of a double click.
    fn second(&mut self, now: Instant, limit: Duration) -> bool {
        self.last
            .take()
            .is_some_and(|(at, _)| now.duration_since(at) <= limit)
    }
}

/// The system's own double-click time.
fn double_click_time() -> Duration {
    #[cfg(windows)]
    // SAFETY: takes nothing and only reads a system setting.
    return Duration::from_millis(u64::from(unsafe {
        windows_sys::Win32::UI::Input::KeyboardAndMouse::GetDoubleClickTime()
    }));
    #[cfg(target_os = "macos")]
    return mac::double_click_time();
    #[allow(unreachable_code)]
    Duration::from_millis(400)
}

/// A click on the icon (when the button was let go), at the icon's place on screen. On the main thread.
pub(crate) fn clicked(app: &AppHandle, right: bool, icon: Option<&Rect>) {
    let what = with(app, |st| {
        if let Some(r) = icon {
            st.icon = Some(physical(r));
        }
        st.clicks.click(right, Instant::now(), double_click_time())
    });
    match what {
        Do::Panel => {
            toggle(app);
            with(app, |st| st.clicks.done(Instant::now()));
        }
        Do::Window => open_app(app),
    }
}

fn open_app(app: &AppHandle) {
    hide(app);
    crate::show_window(app);
}

// ---------------------------------------------------------------- the window

fn physical(rect: &Rect) -> Area {
    let (x, y) = match rect.position {
        Position::Physical(p) => (f64::from(p.x), f64::from(p.y)),
        Position::Logical(l) => (l.x, l.y),
    };
    let (w, h) = match rect.size {
        Size::Physical(s) => (f64::from(s.width), f64::from(s.height)),
        Size::Logical(s) => (s.width, s.height),
    };
    (x, y, w, h)
}

fn toggle(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(LABEL)
        && w.is_visible().unwrap_or(false)
    {
        return close_by_hand(app);
    }
    // The click on the icon that took the focus away and so hid it: not a click to open it again.
    if with(app, |st| st.hidden_at).is_some_and(|t| t.elapsed() < Duration::from_millis(250)) {
        return;
    }
    show(app);
}

/// Ask the vault window whether what it said still holds (`panel_publish` with this number), then the page to draw;
/// the panel is shown once both are done (`panel_ready`).
fn show(app: &AppHandle) {
    let asked = with(app, |st| {
        st.asked += 1;
        st.wanted = Some(st.asked);
        st.asked
    });
    if app.get_webview_window(LABEL).is_none() {
        build(app);
    }
    ask_vault(app, asked);
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(VAULT_ANSWER);
        no_answer(&app, asked);
        std::thread::sleep(PAGE_ANSWER);
        // The panel's page hangs or its process is gone: made anew (see `Destroyed` in `build`).
        if with(&app, |st| st.wanted) == Some(asked)
            && let Some(w) = app.get_webview_window(LABEL)
        {
            let _ = w.destroy();
        }
        // While it is open: a vault that should have locked by now does, and one that is gone shows nothing.
        loop {
            std::thread::sleep(WHILE_OPEN);
            let open = app
                .get_webview_window(LABEL)
                .is_some_and(|w| w.is_visible().unwrap_or(false));
            if !open || with(&app, |st| st.asked) != asked {
                return;
            }
            with(&app, |st| st.answered = 0);
            ask_vault(&app, asked);
            std::thread::sleep(VAULT_ANSWER);
            no_answer(&app, asked);
        }
    });
}

fn ask_vault(app: &AppHandle, number: u64) {
    let _ = app.emit_to(
        crate::WINDOW,
        ASK,
        json!({ "what": "fresh", "id": number.to_string() }),
    );
}

/// The vault window hangs or its page is gone: nothing it said before counts any more.
fn no_answer(app: &AppHandle, asked: u64) {
    if with(app, |st| st.asked == asked && st.answered < asked) {
        let on_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            with(&on_main, |st| st.answered = st.answered.max(asked));
            set_model(&on_main, nothing_known());
        });
    }
}

fn build(app: &AppHandle) {
    let height = with(app, |st| st.height);
    let built = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("panel.html".into()))
        .title(TITLE)
        .inner_size(WIDTH, height)
        .decorations(false)
        // Linux: GTK never makes a window smaller again that the user may not resize (no frame, so nobody can).
        .resizable(cfg!(target_os = "linux"))
        .maximizable(false)
        .minimizable(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .shadow(true)
        .visible(false)
        .browser_accelerator_keys(cfg!(debug_assertions))
        .on_navigation(crate::allowed_navigation)
        .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
        .build();
    let w = match built {
        Ok(w) => w,
        Err(e) => {
            eprintln!("the tray panel can't be made: {e}");
            with(app, |st| st.wanted = None);
            return crate::show_window(app);
        }
    };
    // Windows and Linux give every window the app's menu bar.
    #[cfg(not(target_os = "macos"))]
    let _ = w.remove_menu();
    #[cfg(target_os = "macos")]
    mac::round(&w);
    let me = w.clone();
    w.on_window_event(move |event| match event {
        WindowEvent::Focused(false) if me.is_visible().unwrap_or(false) => {
            hide(me.app_handle());
        }
        WindowEvent::Destroyed => build_again(me.app_handle()),
        _ => {}
    });
}

/// The panel's window is gone. When one is waited for, make it as soon as its name is free.
fn build_again(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(20));
            if app.get_webview_window(LABEL).is_none() {
                break;
            }
        }
        let on_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            if with(&on_main, |st| st.wanted.is_some())
                && on_main.get_webview_window(LABEL).is_none()
            {
                build(&on_main);
            }
        });
    });
}

pub(crate) fn hide(app: &AppHandle) {
    // Also when it still waits for its page: a double click asked for the window instead.
    with(app, |st| {
        st.wanted = None;
        st.hidden_at = Some(Instant::now());
    });
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.hide();
    }
}

/// Closed with the icon or Escape: the app used before is in front again.
fn close_by_hand(app: &AppHandle) {
    hide(app);
    #[cfg(target_os = "macos")]
    if !app
        .get_webview_window(crate::WINDOW)
        .is_some_and(|w| w.is_visible().unwrap_or(false))
    {
        let _ = app.hide();
    }
}

/// Beside the tray icon, inside the screen's work area (the taskbar may be at any edge).
fn place(app: &AppHandle, w: &WebviewWindow) {
    let (icon, height) = with(app, |st| (st.icon, st.height));
    let monitor = icon
        .and_then(|(x, y, iw, ih)| {
            app.monitor_from_point(x + iw / 2.0, y + ih / 2.0)
                .ok()
                .flatten()
        })
        .or_else(|| app.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        let _ = w.set_size(LogicalSize::new(WIDTH, height));
        return;
    };
    let area = monitor.work_area();
    let area = (
        f64::from(area.position.x),
        f64::from(area.position.y),
        f64::from(area.size.width),
        f64::from(area.size.height),
    );
    let (at, size) = (monitor.position(), monitor.size());
    let screen = (
        f64::from(at.x),
        f64::from(at.y),
        f64::from(size.width),
        f64::from(size.height),
    );
    let (x, y, pw, ph) = position_on(screen, icon, area, monitor.scale_factor(), height);
    let _ = w.set_size(PhysicalSize::new(pw.round() as u32, ph.round() as u32));
    let _ = w.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
}

/// Where the panel goes (physical pixels): (x, y, width, height), like the whole `screen`, its work `area` and `icon`.
fn position_on(screen: Area, icon: Option<Area>, area: Area, scale: f64, height: f64) -> Area {
    let (ax, ay, aw, ah) = area;
    // Only something at the top takes room there: also right for an icon behind "hidden icons", outside the taskbar.
    let bar_on_top = ay > screen.1 + 1.0 && ay + ah >= screen.1 + screen.3 - 1.0;
    let m = |v: f64| v * scale;
    let width = m(WIDTH);
    let h = m(height).min(ah - m(16.0));
    let mut x = ax + aw - width - m(12.0);
    let mut y = ay + ah - h - m(12.0); // taskbar at the bottom (or unknown)
    if let Some((bx, by, bw, bh)) = icon.filter(|i| i.2 > 0.0 && i.3 > 0.0) {
        x = bx + bw / 2.0 - width / 2.0;
        if by + bh <= ay + 1.0 || bar_on_top {
            y = ay + m(if cfg!(target_os = "macos") { 6.0 } else { 12.0 }); // at the top
        } else if bx + bw <= ax + 1.0 {
            x = ax + m(12.0); // on the left
            y = by + bh - h;
        } else if bx >= ax + aw - 1.0 {
            x = ax + aw - width - m(12.0); // on the right
            y = by + bh - h;
        }
    }
    let clamp = |v: f64, lo: f64, hi: f64| v.max(lo).min(hi.max(lo));
    x = clamp(x, ax + m(8.0), ax + aw - width - m(8.0));
    y = clamp(y, ay + m(6.0), ay + ah - h - m(8.0));
    (x, y, width, h)
}

// ---------------------------------------------------------------- the model

/// On the main thread, like the check in `panel_ready`: neither gets in between the other.
fn set_model(app: &AppHandle, model: Value) {
    let closed = with(app, |st| {
        let was_open = st.model["state"] == "open";
        st.model = model.clone();
        st.rev += 1;
        if let Some(page) = &st.page {
            let _ = page.send(());
        }
        was_open && model["state"] != "open"
    });
    // A hidden page may show its last picture for a moment when it comes back: not one with names.
    if closed
        && let Some(w) = app.get_webview_window(LABEL)
        && !w.is_visible().unwrap_or(false)
    {
        let _ = w.destroy();
    }
    #[cfg(target_os = "linux")]
    crate::tray::set_entries(app, crate::tray::entries(&model));
}

/// The vault window's page starts anew: whatever it had said is over.
pub(crate) fn forget(app: &AppHandle) {
    set_model(app, nothing_known());
}

/// From the vault window: what the panel shows; `answer` is the question it answers (`ask_vault`).
#[tauri::command]
pub(crate) fn panel_publish(app: AppHandle, model: Value, answer: Option<String>) {
    if let Some(number) = answer.and_then(|a| a.parse().ok()) {
        with(&app, |st| st.answered = st.answered.max(number));
    }
    set_model(&app, model);
}

/// From the vault window: the answer to something the panel asked for needs the window. Not when the user has closed the
/// panel meanwhile: the window would come up over their other work.
#[tauri::command]
pub(crate) fn panel_open_app(app: AppHandle) {
    if app
        .get_webview_window(LABEL)
        .is_some_and(|w| w.is_visible().unwrap_or(false))
    {
        open_app(&app);
    }
}

#[tauri::command]
pub(crate) fn panel_watch(app: AppHandle, page: Channel<()>) {
    with(&app, |st| st.page = Some(page));
}

#[derive(Serialize)]
pub(crate) struct Shown {
    rev: u64,
    model: Value,
}

#[tauri::command]
pub(crate) fn panel_model(app: AppHandle) -> Shown {
    with(&app, |st| Shown {
        rev: st.rev,
        model: st.model.clone(),
    })
}

/// The page has drawn model `rev` and is this high. When that shows the panel, the answer is how long a click may still be
/// the second one of a double click (ms).
#[tauri::command]
pub(crate) async fn panel_ready(app: AppHandle, rev: u64, height: f64) -> Option<u64> {
    if !height.is_finite() {
        return None;
    }
    let (tell, shown) = tokio::sync::oneshot::channel();
    let on_main = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(w) = on_main.get_webview_window(LABEL) else {
            return;
        };
        let show = with(&on_main, |st| {
            st.height = height.ceil().clamp(120.0, 720.0);
            st.take_ready(rev)
        });
        place(&on_main, &w);
        if show {
            let _ = w.show();
            let _ = w.set_focus();
            with(&on_main, |st| st.clicks.done(Instant::now()));
        }
        let _ = tell.send(show.then(double_click_time));
        // GTK resizes a moment later, and the move that came with it may be lost: once more when that is over.
        #[cfg(target_os = "linux")]
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            let app = on_main.clone();
            let _ = on_main.run_on_main_thread(move || {
                if let Some(w) = app.get_webview_window(LABEL) {
                    place(&app, &w);
                }
            });
        });
    });
    shown.await.ok().flatten().map(|d| d.as_millis() as u64)
}

/// Items are named by their id, which the vault window looks up itself; anything else isn't passed on.
fn item_id(id: Option<String>) -> Option<String> {
    id.filter(|id| {
        !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// The panel's buttons.
#[tauri::command]
pub(crate) async fn panel_do(
    app: AppHandle,
    what: String,
    id: Option<String>,
) -> Result<(), String> {
    let ask = |id: Option<String>| {
        let _ = app.emit_to(crate::WINDOW, ASK, json!({ "what": what, "id": id }));
    };
    match what.as_str() {
        "hide" => {
            let on_main = app.clone();
            let _ = app.run_on_main_thread(move || close_by_hand(&on_main));
        }
        // Right after it opened, on top of the icon (Windows' hidden icons).
        "second" => {
            if with(&app, |st| {
                st.clicks.second(Instant::now(), double_click_time())
            }) {
                open_app(&app);
            }
        }
        "open" => open_app(&app),
        "quit" => {
            hide(&app);
            crate::request_quit(&app);
        }
        // The panel stays: it shows the result.
        "copy" => ask(Some(item_id(id).ok_or("bad item")?)),
        "check" => ask(None),
        "lock" => {
            // Unsaved work in a window the user can see: ask there first, as the window's own Lock does.
            let seen = app.get_webview_window(crate::WINDOW).is_some_and(|w| {
                w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(true)
            });
            if seen && app.state::<crate::shell::Quit>().unsaved() {
                open_app(&app);
                ask(None);
            } else {
                let _ = app.emit_to(crate::WINDOW, crate::LOCK, ());
            }
        }
        "item" => {
            let id = item_id(id).ok_or("bad item")?;
            open_app(&app);
            ask(Some(id));
        }
        "favorites" | "generator" | "account" | "restart" => {
            open_app(&app);
            ask(None);
        }
        crate::SETTINGS | crate::FIND | crate::NEW_ITEM => {
            hide(&app);
            crate::handle_menu(&app, &what);
        }
        _ => return Err("bad argument".into()),
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod mac {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use std::time::Duration;

    /// System Settings → Mouse.
    pub(super) fn double_click_time() -> Duration {
        // SAFETY: a class method without arguments that returns seconds.
        let s: f64 = unsafe { msg_send![class!(NSEvent), doubleClickInterval] };
        Duration::from_secs_f64(s.clamp(0.1, 5.0))
    }

    /// A window without a title bar has square corners on the Mac, so its content is rounded here. It opens on the
    /// desktop in front, also beside a full-screen app.
    pub(super) fn round(w: &tauri::WebviewWindow) {
        const MOVE_TO_ACTIVE_SPACE: usize = 1 << 1;
        const FULL_SCREEN_AUXILIARY: usize = 1 << 8;
        let on_main = w.clone();
        let _ = w.run_on_main_thread(move || {
            let Ok(window) = on_main.ns_window() else {
                return;
            };
            // SAFETY: on the main thread, where AppKit wants it; the pointer is this live window's NSWindow.
            unsafe {
                let window = &*(window as *const AnyObject);
                let clear: *mut AnyObject = msg_send![class!(NSColor), clearColor];
                let _: () = msg_send![window, setOpaque: false];
                let _: () = msg_send![window, setBackgroundColor: clear];
                let _: () = msg_send![window, setCollectionBehavior: MOVE_TO_ACTIVE_SPACE | FULL_SCREEN_AUXILIARY];
                let view: *mut AnyObject = msg_send![window, contentView];
                let _: () = msg_send![view, setWantsLayer: true];
                let layer: *mut AnyObject = msg_send![view, layer];
                let _: () = msg_send![layer, setCornerRadius: 14.0f64];
                let _: () = msg_send![layer, setMasksToBounds: true];
                let _: () = msg_send![window, invalidateShadow];
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(400);
    const AREA: Area = (0.0, 0.0, 1920.0, 1040.0); // taskbar 40 px at the bottom
    const SCREEN: Area = (0.0, 0.0, 1280.0, 800.0);

    /// On a screen without anything at its top.
    fn position(icon: Option<Area>, area: Area, scale: f64, height: f64) -> Area {
        position_on((area.0, area.1, area.2, 1080.0), icon, area, scale, height)
    }

    #[test]
    fn two_quick_clicks_open_the_window() {
        let mut c = Clicks::default();
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        assert_eq!(c.click(false, ms(0), LIMIT), Do::Panel);
        assert_eq!(c.click(false, ms(200), LIMIT), Do::Window);
        // a third quick click starts again
        assert_eq!(c.click(false, ms(300), LIMIT), Do::Panel);
        // too slow, or the other button: two single clicks
        assert_eq!(c.click(false, ms(800), LIMIT), Do::Panel);
        assert_eq!(c.click(true, ms(900), LIMIT), Do::Panel);
        assert_eq!(c.click(true, ms(1000), LIMIT), Do::Window);
    }

    #[test]
    fn making_the_panel_does_not_use_up_the_double_click_time() {
        let mut c = Clicks::default();
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        c.click(false, ms(0), LIMIT);
        c.done(ms(900));
        assert_eq!(c.click(false, ms(1000), LIMIT), Do::Window);
        // on the panel itself
        c.click(false, ms(2000), LIMIT);
        assert!(c.second(ms(2100), LIMIT));
        assert!(!c.second(ms(2200), LIMIT), "only once");
    }

    #[test]
    fn shown_only_with_what_the_vault_window_just_confirmed() {
        let mut st = Panel::default().0.into_inner().unwrap();
        (st.rev, st.answered) = (7, 1);
        assert!(!st.take_ready(7), "nobody asked");
        st.wanted = Some(2);
        assert!(!st.take_ready(7), "the vault window hasn't answered");
        st.answered = 2;
        assert!(!st.take_ready(6), "an older model is drawn");
        assert!(st.take_ready(7));
        assert!(!st.take_ready(7), "once a click");
    }

    #[test]
    fn beside_the_icon_and_inside_the_screen() {
        let (x, y, w, h) = position(Some((1700.0, 1048.0, 24.0, 24.0)), AREA, 1.0, 420.0);
        assert_eq!((x, y, w, h), (1532.0, 608.0, 360.0, 420.0));
        let (x, _, w, _) = position(Some((1900.0, 1048.0, 20.0, 20.0)), AREA, 1.5, 300.0);
        assert_eq!((x, w), (1920.0 - 540.0 - 12.0, 540.0));
        // a taskbar on the left, an unknown place, a panel higher than the screen
        let left = (60.0, 0.0, 1860.0, 1080.0);
        let (x, y, _, _) = position(Some((18.0, 900.0, 24.0, 24.0)), left, 1.0, 420.0);
        assert_eq!((x, y), (72.0, 504.0));
        let (x, y, _, _) = position(None, AREA, 1.0, 420.0);
        assert_eq!((x, y), (1548.0, 608.0));
        let (_, y, _, h) = position(None, (0.0, 0.0, 800.0, 400.0), 1.0, 700.0);
        assert_eq!((y, h), (6.0, 384.0));
    }

    /// Windows: behind "hidden icons" the icon lies in a little window beside the taskbar, not in the taskbar.
    #[test]
    fn at_the_top_when_the_taskbar_is_there_and_the_icon_is_hidden() {
        let edge = if cfg!(target_os = "macos") { 6.0 } else { 12.0 };
        let hidden = Some((1030.0, 65.0, 24.0, 24.0));
        let under_the_taskbar = (0.0, 48.0, 1280.0, 752.0);
        let (x, y, _, _) = position_on(SCREEN, hidden, under_the_taskbar, 1.0, 420.0);
        assert_eq!((x, y), (862.0, 48.0 + edge));
        // the same screen as the second one, and with the taskbar at the bottom
        let second = (1280.0, 0.0, 1280.0, 800.0);
        let icon = Some((2310.0, 65.0, 24.0, 24.0));
        let (_, y, _, _) = position_on(second, icon, (1280.0, 48.0, 1280.0, 752.0), 1.0, 420.0);
        assert_eq!(y, 48.0 + edge);
        let icon = Some((1030.0, 700.0, 24.0, 24.0));
        let (_, y, _, _) = position_on(SCREEN, icon, (0.0, 0.0, 1280.0, 752.0), 1.0, 420.0);
        assert_eq!(y, 752.0 - 420.0 - 12.0);
    }

    #[test]
    fn only_item_ids_are_passed_on() {
        let id = |s: &str| item_id(Some(s.into()));
        assert!(id("0192f0c1-7a5e-7c3b-9d1e-5b8f0a6c2d11").is_some());
        for bad in ["", "../settings", "a b", "a\"b", &"a".repeat(65)] {
            assert_eq!(id(bad), None, "{bad}");
        }
        assert_eq!(item_id(None), None);
    }
}
