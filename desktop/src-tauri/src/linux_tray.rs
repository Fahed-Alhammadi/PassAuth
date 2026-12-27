//! PassAuth's own tray icon on KDE and GNOME (the StatusNotifierItem protocol over D-Bus): Tauri's hears no clicks on
//! Linux.
//!   KDE    asks an icon that has no menu to show its own, so both clicks open the tray panel (panel.rs `clicked`)
//!   GNOME  (its AppIndicator extension) hides an icon without a menu and draws the menu itself: the short one is
//!          served here (com.canonical.dbusmenu); a double click is reported and opens the window
//! Other desktops keep Tauri's icon with the short menu.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tauri::{AppHandle, PhysicalPosition, PhysicalSize, Rect};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedValue, StructureBuilder, Value};
use zbus::{Connection, connection, fdo, interface};

use crate::tray::{Entry, entries};

const ITEM: &str = "/StatusNotifierItem";
const MENU: &str = "/MenuBar";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";

#[derive(Debug, PartialEq, Clone, Copy)]
enum Desktop {
    Kde,
    Gnome,
}

fn desktop(current: &str) -> Option<Desktop> {
    let is = |name: &str| current.split(':').any(|d| d.eq_ignore_ascii_case(name));
    if is("KDE") {
        Some(Desktop::Kde)
    } else if is("GNOME") || is("Unity") {
        Some(Desktop::Gnome)
    } else {
        None
    }
}

/// (width, height, ARGB32 in network byte order), as the protocol wants it.
type Pixmap = (i32, i32, Vec<u8>);

struct State {
    app: AppHandle,
    gnome: bool,
    icon: Vec<Pixmap>,
    entries: Mutex<Vec<Entry>>,
    revision: AtomicU32,
}

#[derive(Clone)]
pub struct Handle {
    state: Arc<State>,
    conn: Arc<tokio::sync::OnceCell<Connection>>,
}

/// None on other desktops, or without a session bus: Tauri's icon is used.
pub fn create(app: &AppHandle) -> Option<Handle> {
    let kind = desktop(&std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default())?;
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS")?;
    let image = app.default_window_icon()?;
    let argb = image
        .rgba()
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|[r, g, b, a]| [*a, *r, *g, *b])
        .collect();
    let handle = Handle {
        state: Arc::new(State {
            app: app.clone(),
            gnome: kind == Desktop::Gnome,
            icon: vec![(image.width() as i32, image.height() as i32, argb)],
            entries: Mutex::new(entries(&serde_json::Value::Null)),
            revision: AtomicU32::new(1),
        }),
        conn: Arc::default(),
    };
    let h = handle.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = h.serve().await {
            eprintln!("the tray icon failed: {e}");
        }
    });
    Some(handle)
}

impl Handle {
    async fn serve(&self) -> zbus::Result<()> {
        use futures_util::StreamExt as _;
        let conn = connection::Builder::session()?
            .serve_at(ITEM, Item(self.state.clone()))?
            .serve_at(MENU, Menu(self.state.clone()))?
            .build()
            .await?;
        let _ = self.conn.set(conn.clone());
        // Now, and again whenever the desktop's tray (re)starts: at login it may come later than PassAuth.
        let dbus = fdo::DBusProxy::new(&conn).await?;
        let mut changes = dbus
            .receive_name_owner_changed_with_args(&[(0, WATCHER)])
            .await?;
        self.ready(&conn).await;
        while let Some(change) = changes.next().await {
            if change.args().is_ok_and(|a| a.new_owner().is_some()) {
                self.ready(&conn).await;
            }
        }
        Ok(())
    }

    /// The desktop's tray is there: show the icon, and have KDE place the panel beside it.
    async fn ready(&self, conn: &Connection) {
        register(conn).await;
        if !self.state.gnome
            && std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Err(e) = place_panel(conn).await
        {
            // The panel opens where KDE puts new windows.
            eprintln!("the tray panel's place isn't set: {e}");
        }
    }

    /// A new menu, when it changed.
    pub fn set(&self, new: Vec<Entry>) {
        if std::mem::replace(&mut *self.state.entries.lock().unwrap(), new.clone()) == new {
            return;
        }
        let revision = self.state.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(conn) = self.conn.get().cloned() else {
            return;
        };
        tauri::async_runtime::spawn(async move {
            if let Ok(e) = SignalEmitter::new(&conn, MENU) {
                let _ = Menu::layout_updated(&e, revision, 0).await;
            }
        });
    }
}

async fn register(conn: &Connection) {
    let Some(name) = conn.unique_name() else {
        return;
    };
    let r = conn
        .call_method(
            Some(WATCHER),
            "/StatusNotifierWatcher",
            Some(WATCHER),
            "RegisterStatusNotifierItem",
            &name.as_str(),
        )
        .await;
    if let Err(e) = r {
        // No tray (yet): asked again when one appears.
        eprintln!("no tray yet: {e}");
    }
}

/// Gives KDE's window manager the script that puts the panel beside the icon (src/kwin_place.js).
async fn place_panel(conn: &Connection) -> zbus::Result<()> {
    const NAME: &str = "io.passauth.desktop.panel";
    const KWIN: &str = "org.kde.KWin";
    const SCRIPTING: Option<&str> = Some("org.kde.kwin.Scripting");
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .ok_or_else(|| zbus::Error::Failure("no runtime directory".into()))?;
    let file = std::path::Path::new(&dir).join(format!("{NAME}-{}.js", std::process::id()));
    std::fs::write(&file, place_script(std::process::id()))
        .map_err(|e| zbus::Error::Failure(e.to_string()))?;
    let path = file.to_string_lossy();
    // Names are unique in KWin: an earlier run's script goes first.
    let _ = conn
        .call_method(Some(KWIN), "/Scripting", SCRIPTING, "unloadScript", &NAME)
        .await;
    let loaded = conn
        .call_method(
            Some(KWIN),
            "/Scripting",
            SCRIPTING,
            "loadScript",
            &(&*path, NAME),
        )
        .await?;
    let id: i32 = loaded.body().deserialize()?;
    let script = format!("/Scripting/Script{id}");
    let run = conn
        .call_method(
            Some(KWIN),
            script.as_str(),
            Some("org.kde.kwin.Script"),
            "run",
            &(),
        )
        .await;
    let _ = std::fs::remove_file(&file);
    run.map(|_| ())
}

fn place_script(pid: u32) -> String {
    include_str!("kwin_place.js")
        .replace("w.pid !== PID", &format!("w.pid !== {pid}"))
        .replace("!== TITLE", &format!("!== {:?}", crate::panel::TITLE))
}

struct Item(Arc<State>);

impl Item {
    fn click(&self, right: bool, x: i32, y: i32) {
        let app = self.0.app.clone();
        if self.0.gnome {
            // The extension calls Activate for a double click only (a single one shows the menu).
            let _ = self
                .0
                .app
                .run_on_main_thread(move || crate::show_window(&app));
            return;
        }
        let _ = self.0.app.run_on_main_thread(move || {
            // The protocol says where the click was, not where the icon is; (0, 0) is "not known" (Wayland).
            let at = (x, y) != (0, 0);
            let rect = Rect {
                position: PhysicalPosition::new(x, y).into(),
                size: PhysicalSize::new(1u32, 1u32).into(),
            };
            crate::panel::clicked(&app, right, at.then_some(&rect));
        });
    }
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    fn activate(&self, x: i32, y: i32) {
        self.click(false, x, y);
    }

    fn context_menu(&self, x: i32, y: i32) {
        self.click(true, x, y);
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        "passauth"
    }

    #[zbus(property)]
    fn title(&self) -> &str {
        "PassAuth"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    /// KDE: no menu, so it calls ContextMenu.
    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(if self.0.gnome { MENU } else { "/NO_DBUSMENU" })
    }

    #[zbus(property)]
    fn icon_name(&self) -> &str {
        ""
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<Pixmap> {
        self.0.icon.clone()
    }

    /// (icon name, icon, title, text)
    #[zbus(property)]
    fn tool_tip(&self) -> (String, Vec<Pixmap>, String, String) {
        (String::new(), vec![], "PassAuth".into(), String::new())
    }
}

// ---------------------------------------------------------------- the menu GNOME draws

type Props = HashMap<String, OwnedValue>;
/// (number, properties, children)
type Node = (i32, Props, Vec<Value<'static>>);

/// The entries with their numbers: the root is 0, then counted from the top.
fn numbered(entries: &[Entry]) -> Vec<(i32, Entry)> {
    (1..).zip(entries.iter().cloned()).collect()
}

fn props(e: &Entry) -> Props {
    let mut p = Props::new();
    let mut set = |k: &str, v: Value<'_>| {
        if let Ok(v) = v.try_to_owned() {
            p.insert(k.into(), v);
        }
    };
    // Every property is always sent: GNOME keeps the old ones of the item that had this number before.
    let line = e.id == "-";
    set("type", if line { "separator" } else { "standard" }.into());
    // "_" marks a keyboard letter in this protocol; twice, it is the character itself.
    set("label", e.text.replace('_', "__").into());
    set("enabled", (e.enabled || line).into());
    p
}

fn nodes(entries: &[Entry]) -> Vec<Value<'static>> {
    numbered(entries)
        .iter()
        .filter_map(|(id, e)| {
            StructureBuilder::new()
                .add_field(*id)
                .add_field(props(e))
                .add_field(Vec::<Value<'static>>::new())
                .build()
                .ok()
                .map(Value::from)
        })
        .collect()
}

struct Menu(Arc<State>);

impl Menu {
    fn all(&self) -> Vec<(i32, Entry)> {
        numbered(&self.0.entries.lock().unwrap())
    }
}

#[interface(name = "com.canonical.dbusmenu")]
impl Menu {
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> fdo::Result<(u32, Node)> {
        let revision = self.0.revision.load(Ordering::SeqCst);
        if parent_id == 0 {
            let children = if recursion_depth == 0 {
                vec![]
            } else {
                nodes(&self.0.entries.lock().unwrap())
            };
            let mut p = Props::new();
            if let Ok(v) = Value::from("submenu").try_to_owned() {
                p.insert("children-display".into(), v);
            }
            return Ok((revision, (0, p, children)));
        }
        let (id, e) = self
            .all()
            .into_iter()
            .find(|(id, _)| *id == parent_id)
            .ok_or_else(|| fdo::Error::InvalidArgs("no such item".into()))?;
        Ok((revision, (id, props(&e), vec![])))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, Props)> {
        self.all()
            .iter()
            .filter(|(id, _)| ids.is_empty() || ids.contains(id))
            .map(|(id, e)| (*id, props(e)))
            .collect()
    }

    fn get_property(&self, id: i32, name: &str) -> fdo::Result<OwnedValue> {
        self.all()
            .iter()
            .find(|(i, _)| *i == id)
            .and_then(|(_, e)| props(e).remove(name))
            .ok_or_else(|| fdo::Error::InvalidArgs("no such property".into()))
    }

    fn event(&self, id: i32, event_id: &str, _data: Value<'_>, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        let entry = self.all().into_iter().find(|(i, _)| *i == id);
        if let Some((_, e)) = entry
            && e.enabled
        {
            let app = self.0.app.clone();
            let _ = self
                .0
                .app
                .run_on_main_thread(move || crate::handle_menu(&app, &e.id));
        }
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
        for (id, kind, data, time) in events {
            self.event(id, &kind, data.into(), time);
        }
        vec![]
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (vec![], vec![])
    }

    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        vec![]
    }

    #[zbus(signal)]
    async fn layout_updated(e: &SignalEmitter<'_>, revision: u32, parent: i32) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_desktop() {
        assert_eq!(desktop("KDE"), Some(Desktop::Kde));
        assert_eq!(desktop("ubuntu:GNOME"), Some(Desktop::Gnome));
        assert_eq!(desktop("XFCE"), None);
        assert_eq!(desktop(""), None);
    }

    #[test]
    fn a_line_never_keeps_the_text_of_an_item() {
        let p = props(&Entry {
            id: "-".into(),
            ..Entry::default()
        });
        assert!(p.contains_key("label"));
        assert_eq!(p.keys().filter(|k| *k == "type").count(), 1);
    }

    #[test]
    fn the_place_script_names_this_app_only() {
        let script = place_script(4711);
        assert!(script.contains("w.pid !== 4711 || w.caption !== \"PassAuth panel\""));
    }

    #[test]
    fn items_are_numbered_from_the_top() {
        let all = entries(&serde_json::Value::Null);
        let n = numbered(&all);
        assert_eq!((n[0].0, n[1].0), (1, 2));
        assert_eq!(nodes(&all).len(), all.len());
    }
}
