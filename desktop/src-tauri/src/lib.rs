//! Native shell around the web vault: window, menus, tray, and what a WebView can't do safely on its own:
//! requests to the user's server (text in `api_fetch`, attachment files in `transfer`), the OS keychain, a
//! self-clearing clipboard and file saving (`files`: safe names, the downloaded-from-the-internet mark).

mod autofill_settings;
mod files;
#[cfg(any(windows, test))]
mod forget;
mod links;
#[cfg(target_os = "linux")]
mod linux_tray;
mod offline;
mod panel;
mod restart;
mod rpm_update;
mod shell;
#[cfg(any(windows, target_os = "linux"))]
mod system_lock;
mod transfer;
mod tray;
#[cfg(all(test, target_os = "linux"))]
mod zbus5_tests;

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
#[cfg(target_os = "macos")]
use tauri::ActivationPolicy;
use tauri::menu::{
    AboutMetadataBuilder, Menu, MenuBuilder, MenuItem, MenuItemBuilder, PredefinedMenuItem,
    Submenu, SubmenuBuilder,
};
use tauri::webview::NewWindowResponse;
use tauri::webview::PageLoadEvent;
use tauri::{
    AppHandle, Emitter, Listener, Manager, RunEvent, State, Url, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_window_state::StateFlags;

const WINDOW: &str = "main";
const WEBSITE: &str = "https://fahed-alhammadi.github.io/PassAuth/";
const ISSUES: &str = "https://github.com/Fahed-Alhammadi/PassAuth/issues";
const API_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the server may take to accept a connection: one that drops packets (VPN off) is given up on early.
const API_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
/// Counts `copy_secret` calls: a clear timer acts only for the newest copy, so copying the same password twice keeps
/// the second copy for its full 30 s (comparing the text alone let the first timer clear it early).
static CLIPBOARD_COPY: AtomicU64 = AtomicU64::new(0);
/// The secret that waits to be cleared from the clipboard, with its copy number: quitting clears it at once.
static COPIED: Mutex<Option<(u64, String)>> = Mutex::new(None);
/// One clipboard write at a time, so an older copy never lands on top of a newer one.
static CLIPBOARD_WRITE: Mutex<()> = Mutex::new(());

/// Menu item ids (app menu and tray). The ones the webview acts on are emitted as events of the same name.
const SHOW: &str = "show";
const LOCK: &str = "lock";
const CHANGE_SERVER: &str = "change-server";
const SETTINGS: &str = "settings";
const FIND: &str = "find";
const NEW_ITEM: &str = "new-item";
const ZOOM_IN: &str = "zoom-in";
const ZOOM_OUT: &str = "zoom-out";
const ZOOM_ACTUAL: &str = "zoom-actual";
const CHECK_UPDATES: &str = "check-updates";
const HELP: &str = "help";
const REPORT: &str = "report";
const QUIT: &str = "quit";
/// macOS: the AutoFill extension's Keychain access group (its Info.plist `PAKeychainGroup`) and the
/// hand-off item the desktop app writes there (`desktop/macos/AutoFill/MacSignIn.swift` reads it).
#[cfg(target_os = "macos")]
const HANDOFF_GROUP: &str = "JEXQBK3SQ5.io.passauth.desktop.autofill";
#[cfg(target_os = "macos")]
const HANDOFF_SERVICE: &str = "io.passauth.desktop.handoff";
#[cfg(target_os = "macos")]
const HANDOFF_ACCOUNT: &str = "handoff";
/// Webview → shell: what the menus can offer now (`shell::VaultState`).
const VAULT_STATE: &str = "vault-state";
/// Webview → shell: a menu shortcut that reached the page instead of the menu (its item's id).
const MENU_KEY: &str = "menu-key";
/// Webview → shell: `true` while quitting would lose something (an unsaved edit, an import, an upload).
const UNSAVED_WORK: &str = "unsaved-work";
/// Shell → webview: the user wants to quit while something is unsaved, or closes the window for the first time.
const QUIT_REQUESTED: &str = "quit-requested";
const CLOSE_NOTICE: &str = "close-notice";
/// Shell → webview: the window was hidden; the screen was locked, the computer is going to sleep or the user session
/// was switched (vault timeout "On system lock").
const WINDOW_HIDDEN: &str = "window-hidden";
const SYSTEM_LOCK: &str = "system-lock";
/// Shell → webview: whether the shell learns about screen locks here changed (`system_lock_watched`).
const SYSTEM_LOCK_WATCHED: &str = "system-lock-watched";
/// Shell → webview: the computer woke from sleep (the webview re-checks the server and reconnects).
const SYSTEM_WAKE: &str = "system-wake";
/// Passed by the login item (autostart plugin): start in the tray without opening the window.
const HIDDEN_ARG: &str = "--hidden";
const SHELL_SETTINGS_FILE: &str = "shell.json";

/// The connected server and the client for it. Only `api_fetch` (and, for attachment files, the `transfer` commands)
/// send API requests. The webview itself opens the server's live-sync WebSocket, loads its site icons and makes the
/// breach check's requests; once a server is chosen, its CSP allows no other host (`desktop/src/csp.ts`).
struct Server {
    base: Mutex<Option<Url>>,
    client: reqwest::Client,
}

/// "Lock Vault" in the app menu: enabled only while the keys are open.
struct LockItem(MenuItem<tauri::Wry>);
/// Find, New Item and Settings: enabled only while the vault itself is open (nothing else can show them).
struct VaultItems(Vec<MenuItem<tauri::Wry>>);

/// What the shell must know before the webview loads, kept in `shell.json` in the app's config directory.
/// `keep_dock` (macOS): keep the Dock icon while the window is closed; off, the app is only in the menu bar then.
/// `zoom`: the text size in percent (View menu).
struct ShellSettings {
    keep_dock: AtomicBool,
    zoom: AtomicU32,
}

#[derive(Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct ShellSettingsDto {
    keep_dock: bool,
    /// Text size in percent; 0 (never changed, or a file from an older version) is 100.
    #[serde(skip_serializing_if = "shell::is_zero")]
    zoom: u32,
    /// The user was told that closing the window keeps the app running.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    close_notice_seen: bool,
    /// One-shot: the next launch shows the window even with `--hidden`. Set before an update restarts the app
    /// (the updater re-executes with the same arguments, so an app started by the login item would come back
    /// tray-only and look as if the update had failed). Cleared when consumed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    show_next_launch: bool,
}

fn shell_settings_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join(SHELL_SETTINGS_FILE))
}

fn load_shell_settings(app: &AppHandle) -> ShellSettingsDto {
    shell_settings_path(app)
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_shell_settings(app: &AppHandle, dto: &ShellSettingsDto) -> Result<(), String> {
    let path = shell_settings_path(app).ok_or("no config directory")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_vec(dto).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

/// Right before the updater installs and restarts the app (`show` = true), or to undo that when the install failed.
#[tauri::command]
async fn prepare_relaunch(app: AppHandle, show: bool) -> Result<(), String> {
    if show {
        // On Windows the installer ends the process without an exit event (`RunEvent::Exit` does the same).
        clear_copied_secret();
        let app = app.clone();
        blocking(move || {
            app.state::<transfer::Transfers>()
                .delete_unfinished_saves(transfer::LAST_WRITES);
            Ok(())
        })
        .await?;
    }
    let mut dto = load_shell_settings(&app);
    if dto.show_next_launch == show {
        return Ok(());
    }
    dto.show_next_launch = show;
    save_shell_settings(&app, &dto)
}

#[tauri::command]
fn shell_settings_get(settings: State<ShellSettings>) -> ShellSettingsDto {
    ShellSettingsDto {
        keep_dock: settings.keep_dock.load(Ordering::Relaxed),
        ..Default::default()
    }
}

#[tauri::command]
fn shell_settings_set(app: AppHandle, keep_dock: bool) -> Result<(), String> {
    app.state::<ShellSettings>()
        .keep_dock
        .store(keep_dock, Ordering::Relaxed);
    let mut dto = load_shell_settings(&app);
    dto.keep_dock = keep_dock;
    save_shell_settings(&app, &dto)?;
    // Applies at once if the window is closed right now.
    let visible = app
        .get_webview_window(WINDOW)
        .is_some_and(|w| w.is_visible().unwrap_or(true));
    apply_dock(&app, visible);
    Ok(())
}

/// macOS: with the window closed and "keep Dock icon" off, the app becomes a menu-bar-only (accessory) app;
/// showing the window makes it a regular app again (Dock icon, app menu, Cmd-Tab).
#[cfg(target_os = "macos")]
fn apply_dock(app: &AppHandle, window_visible: bool) {
    let keep = app
        .state::<ShellSettings>()
        .keep_dock
        .load(Ordering::Relaxed);
    let policy = if window_visible || keep {
        ActivationPolicy::Regular
    } else {
        ActivationPolicy::Accessory
    };
    let _ = app.set_activation_policy(policy);
}

#[cfg(not(target_os = "macos"))]
fn apply_dock(_app: &AppHandle, _window_visible: bool) {}

/// Response headers `api_fetch` hands to the webview: the body's type, `Retry-After` (how long a 429 waits) and the
/// server's `x-request-id` (names the request in the server log). Nothing else (no cookies, no proxy details).
const RESPONSE_HEADERS: [&str; 3] = ["content-type", "retry-after", "x-request-id"];

#[derive(Serialize)]
struct ApiResponse {
    status: u16,
    /// The headers of `RESPONSE_HEADERS` the response has, by lower-case name.
    headers: HashMap<String, String>,
    body: String,
}

/// The headers of `RESPONSE_HEADERS` that `headers` has with a readable (visible ASCII) value; the first of repeats.
fn kept_headers(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    RESPONSE_HEADERS
        .iter()
        .filter_map(|name| {
            let value = headers.get(*name)?.to_str().ok()?;
            Some(((*name).to_owned(), value.to_owned()))
        })
        .collect()
}

/// Remember the server the webview is connected to. Origin only: PassAuth is never served under a sub-path.
#[tauri::command]
fn set_server(
    server: State<Server>,
    transfers: State<transfer::Transfers>,
    base: String,
) -> Result<(), String> {
    let url = Url::parse(&base).map_err(|_| "invalid server address")?;
    let origin_only = url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty();
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || !origin_only {
        return Err("invalid server address".into());
    }
    // File transfers belong to the connection (and the page) they started with.
    transfers.clear();
    *server.base.lock().unwrap() = Some(url);
    Ok(())
}

/// Request headers the webview may set through `api_fetch`: the ones the web vault sends (`web/src/lib/api.ts` and its
/// callers: session, app name, body type, a sign-in request's access code, a re-authentication token) and `accept`.
/// Host, cookies, lengths, encodings, forwarding headers and the rest are the native client's business. A header the
/// web vault starts sending must be added here, or its requests fail.
const API_REQUEST_HEADERS: [&str; 6] = [
    "accept",
    "authorization",
    "content-type",
    "x-passauth-access-code",
    "x-passauth-client",
    "x-reauth-token",
];
/// Methods the web vault uses, compared upper-cased.
const API_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
/// Largest answer `api_fetch` reads. The full `/sync` is the largest legitimate one: everything the account can read,
/// unpaginated. A typical item is 1 to 2 KiB there, so this holds tens of thousands (but only 64 items of the default
/// 2 MiB maximum). The client's 30 s total timeout bounds the time.
const API_BODY_MAX: usize = 128 * 1024 * 1024;

/// `{base}api{path}`: on the connected server's origin and under `/api/`, also once the URL is normalised (`..` and
/// `%2e%2e` segments resolved).
fn api_url(base: &Url, path: &str) -> Result<Url, String> {
    if !path.starts_with('/') || path.contains("://") {
        return Err("invalid path".into());
    }
    let url = Url::parse(&format!("{base}api{path}")).map_err(|_| "invalid path")?;
    if url.origin() != base.origin() || !url.path().starts_with("/api/") {
        return Err("invalid path".into());
    }
    Ok(url)
}

fn api_method(method: &str) -> Result<reqwest::Method, String> {
    let method = method.to_ascii_uppercase();
    if !API_METHODS.contains(&method.as_str()) {
        return Err("invalid method".into());
    }
    reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| "invalid method".into())
}

/// The webview's request headers, refused when it names one that isn't in `allowed` (lower-case names) or a value with
/// a control character (no CR/LF to start another header).
fn request_headers(
    headers: &HashMap<String, String>,
    allowed: &[&str],
) -> Result<reqwest::header::HeaderMap, String> {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        // Normalised to lower case.
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid header")?;
        if !allowed.contains(&name.as_str()) {
            return Err(format!("the header {name} isn't allowed here"));
        }
        let value = HeaderValue::from_str(value).map_err(|_| "invalid header")?;
        map.insert(name, value);
    }
    Ok(map)
}

fn too_large_answer(host: &str, max: usize) -> String {
    format!(
        "The answer from {host} is larger than {} MB, more than PassAuth can read.",
        max / (1024 * 1024)
    )
}

/// The text of an `api_fetch` answer, refused once it runs past `max` bytes: before reading when the server announces
/// a larger `Content-Length`, else as soon as the bytes read pass it. Not UTF-8: replacement characters, as reqwest's
/// `text()` does.
async fn api_body(
    mut response: reqwest::Response,
    host: &str,
    max: usize,
) -> Result<String, String> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_large_answer(host, max));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| describe(&e, host))? {
        if body.len() + chunk.len() > max {
            return Err(too_large_answer(host, max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// `GET /api{path}` etc. on the connected server: only under `/api/`, only the web vault's methods and request headers
/// (`API_REQUEST_HEADERS`), an answer of at most `API_BODY_MAX`. No redirects: a token must never follow one elsewhere.
#[tauri::command]
async fn api_fetch(
    server: State<'_, Server>,
    path: String,
    method: String,
    headers: HashMap<String, String>,
    body: Option<String>,
) -> Result<ApiResponse, String> {
    let base = server.base.lock().unwrap().clone().ok_or("no server")?;
    let host = base.host_str().unwrap_or_default().to_string();
    let url = api_url(&base, &path)?;
    let method = api_method(&method)?;
    let headers = request_headers(&headers, &API_REQUEST_HEADERS)?;
    let mut request = server.client.request(method, url).headers(headers);
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = request.send().await.map_err(|e| describe(&e, &host))?;
    let status = response.status().as_u16();
    let headers = kept_headers(response.headers());
    let body = api_body(response, &host, API_BODY_MAX).await?;
    Ok(ApiResponse {
        status,
        headers,
        body,
    })
}

/// What the user can act on, instead of reqwest's wording.
fn describe(error: &reqwest::Error, host: &str) -> String {
    if error.is_timeout() {
        return format!("{host} took too long to answer. Check your connection, then try again.");
    }
    let chain = std::iter::successors(Some(error as &dyn std::error::Error), |e| e.source())
        .map(|e| e.to_string().to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if chain.contains("certificate") {
        return "The server's certificate isn't trusted by this computer.".into();
    }
    format!("Can't reach {host}. Check the address and your connection, then try again.")
}

/// Keychain errors the webview tells apart (`web/src/lib/desktop-keychain.ts`): `unavailable` = this computer has no
/// keychain, secrets stay in memory for the run; `no-access` = this call was refused (locked, restarting), try again.
fn keychain_error(error: keyring::Error) -> String {
    match error {
        keyring::Error::NoDefaultStore => "unavailable".into(),
        keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
            "no-access".into()
        }
        other => other.to_string(),
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

/// One keychain call at a time on Windows: its Credential Manager can lose one of several changes made at the same
/// moment, also to different entries, and still report success (a deleted Secret Key stayed there).
fn in_turn<T>(call: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    static TURN: Mutex<()> = Mutex::new(());
    #[cfg(windows)]
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    call()
}

/// Keychain entries are filed under the bundle identifier (`io.passauth.desktop`), so a build with another
/// identifier (a test build) never touches the real app's secrets.
fn entry(app: &AppHandle, name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(&app.config().identifier, name).map_err(keychain_error)
}

#[tauri::command]
async fn secret_get(app: AppHandle, name: String) -> Result<Option<String>, String> {
    blocking(
        move || match in_turn(|| entry(&app, &name).map(|e| e.get_password()))? {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(keychain_error(e)),
        },
    )
    .await
}

#[tauri::command]
async fn secret_set(app: AppHandle, name: String, value: String) -> Result<(), String> {
    blocking(move || {
        in_turn(|| entry(&app, &name).map(|e| e.set_password(&value)))?.map_err(keychain_error)
    })
    .await
}

#[tauri::command]
async fn secret_delete(app: AppHandle, name: String) -> Result<(), String> {
    blocking(
        move || match in_turn(|| entry(&app, &name).map(|e| e.delete_credential()))? {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keychain_error(e)),
        },
    )
    .await
}

/// What the desktop app hands the macOS AutoFill extension so it can sign in as its own device without
/// asking for the server, email and Secret Key again. Never tokens or vault keys: the extension gets its
/// own session (a shared refresh token would be flagged as reuse by the server and end both sessions).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Handoff {
    server: String,
    email: String,
    secret_key: Option<String>,
}

#[tauri::command]
async fn autofill_handoff(
    server: String,
    email: String,
    secret_key: Option<String>,
) -> Result<(), String> {
    let json = serde_json::to_vec(&Handoff {
        server,
        email,
        secret_key,
    })
    .map_err(|e| e.to_string())?;
    write_handoff(json).await
}

/// Change server, or the account was deleted: the extension keeps its own sign-in, but gets no hint. Signing out keeps
/// the item, as the app keeps the email and Secret Key for the next sign-in.
#[tauri::command]
async fn autofill_handoff_clear() -> Result<(), String> {
    write_handoff(b"{}".to_vec()).await
}

#[cfg(target_os = "macos")]
async fn write_handoff(json: Vec<u8>) -> Result<(), String> {
    write_group_item(HANDOFF_SERVICE, HANDOFF_ACCOUNT, json).await
}

#[cfg(not(target_os = "macos"))]
async fn write_handoff(_json: Vec<u8>) -> Result<(), String> {
    Ok(())
}

/// macOS: write (update, else add) a generic-password item in the AutoFill extension's access group.
#[cfg(target_os = "macos")]
async fn write_group_item(
    service: &'static str,
    account: &'static str,
    json: Vec<u8>,
) -> Result<(), String> {
    use core_foundation::data::CFData;
    use security_framework::item::{
        ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, ItemUpdateOptions,
        ItemUpdateValue, Location, update_item,
    };
    blocking(move || {
        let data = CFData::from_buffer(&json);
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .service(service)
            .account(account)
            .access_group(HANDOFF_GROUP)
            .ignore_legacy_keychains();
        let mut update = ItemUpdateOptions::new();
        update.set_value(ItemUpdateValue::Data(data.clone()));
        if update_item(&search, &update).is_ok() {
            return Ok(());
        }
        let mut add = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data,
        });
        add.set_service(service)
            .set_account_name(account)
            .set_access_group(HANDOFF_GROUP)
            .set_location(Location::DataProtectionKeychain)
            .set_label("PassAuth AutoFill");
        add.add().map_err(|e| e.to_string())
    })
    .await
}

/// macOS: the data of an item in the AutoFill extension's access group; None when it's missing or unreadable.
#[cfg(target_os = "macos")]
async fn read_group_item(
    service: &'static str,
    account: &'static str,
) -> Result<Option<Vec<u8>>, String> {
    use security_framework::item::{ItemClass, ItemSearchOptions, SearchResult};
    blocking(move || {
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .service(service)
            .account(account)
            .access_group(HANDOFF_GROUP)
            .ignore_legacy_keychains()
            .load_data(true);
        Ok(search.search().ok().and_then(|found| {
            found.into_iter().find_map(|r| match r {
                SearchResult::Data(bytes) => Some(bytes),
                _ => None,
            })
        }))
    })
    .await
}

/// macOS: tell the webview when the screen locks, the Mac goes to sleep or the user session is switched.
/// Observers live as long as the process (the tokens are never removed).
#[cfg(target_os = "macos")]
fn watch_system_lock(app: AppHandle) {
    use std::ptr::NonNull;

    use block2::RcBlock;
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{NSDistributedNotificationCenter, NSNotification, NSString};

    let woke = app.clone();
    let block = RcBlock::new(move |_: NonNull<NSNotification>| {
        let _ = app.emit(SYSTEM_LOCK, ());
    });
    let wake_block = RcBlock::new(move |_: NonNull<NSNotification>| {
        let _ = woke.emit(SYSTEM_WAKE, ());
    });
    // SAFETY: the blocks capture only an `AppHandle` (Send + Sync) and are kept alive by the leaked observers.
    unsafe {
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        std::mem::forget(workspace.addObserverForName_object_queue_usingBlock(
            Some(NSWorkspaceDidWakeNotification),
            None,
            None,
            &wake_block,
        ));
        for name in [
            NSWorkspaceWillSleepNotification,
            NSWorkspaceSessionDidResignActiveNotification,
        ] {
            std::mem::forget(workspace.addObserverForName_object_queue_usingBlock(
                Some(name),
                None,
                None,
                &block,
            ));
        }
        let screen_locked = NSString::from_str("com.apple.screenIsLocked");
        std::mem::forget(
            NSDistributedNotificationCenter::defaultCenter()
                .addObserverForName_object_queue_usingBlock(
                    Some(&screen_locked),
                    None,
                    None,
                    &block,
                ),
        );
    }
}

/// Copy a secret, kept out of clipboard history, and clear it after 30 s if it's still there and no later copy
/// replaced it. A clipboard that can't be opened or written is reported, so the app never says "Copied" for nothing.
/// Not on the main thread: on Linux every copy waits a moment for the clipboard's answer.
#[tauri::command]
async fn copy_secret(value: String) -> Result<(), String> {
    // Counted before the hand-over, so the newest copy is the last click.
    let copy = CLIPBOARD_COPY.fetch_add(1, Ordering::SeqCst) + 1;
    blocking(move || {
        {
            let _one = CLIPBOARD_WRITE.lock().unwrap();
            if !newest_copy(copy) {
                return Ok(());
            }
            write_clipboard(value.clone())?;
            *COPIED.lock().unwrap() = Some((copy, value));
        }
        std::thread::spawn(move || {
            std::thread::sleep(CLIPBOARD_CLEAR);
            // Not while a newer copy is being written: the same secret copied again keeps its own 30 s.
            let _one = CLIPBOARD_WRITE.lock().unwrap();
            if let Some(value) = take_copied(&COPIED, Some(copy)) {
                clear_clipboard(&value);
            }
        });
        Ok(())
    })
    .await
}

/// The secret that still has to be cleared: `copy`'s own (None when a later copy replaced it), or whatever waits.
fn take_copied(copied: &Mutex<Option<(u64, String)>>, copy: Option<u64>) -> Option<String> {
    let mut copied = copied.lock().unwrap();
    if copy.is_some_and(|copy| copied.as_ref().is_none_or(|(at, _)| *at != copy)) {
        return None;
    }
    copied.take().map(|(_, value)| value)
}

/// Empty the clipboard if it still holds `value`.
fn clear_clipboard(value: &str) {
    if let Ok(mut clipboard) = arboard::Clipboard::new()
        && clipboard.get().text().is_ok_and(|text| text == value)
    {
        let _ = clipboard.clear();
    }
}

/// The app ends before the 30 s are over: clear the last copied secret now. Waits only a moment, so a clipboard that
/// doesn't answer can't keep the app from quitting.
fn clear_copied_secret() {
    let Some(value) = take_copied(&COPIED, None) else {
        return;
    };
    let (done, cleared) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        clear_clipboard(&value);
        let _ = done.send(());
    });
    let _ = cleared.recv_timeout(Duration::from_secs(1));
}

/// Whether copy number `copy` is still the newest `copy_secret`.
fn newest_copy(copy: u64) -> bool {
    CLIPBOARD_COPY.load(Ordering::SeqCst) == copy
}

#[cfg(not(target_os = "linux"))]
fn write_clipboard(value: String) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    use arboard::SetExtApple;
    #[cfg(windows)]
    use arboard::SetExtWindows;
    arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.set().exclude_from_history().text(value))
        .map_err(|e| e.to_string())
}

/// Marked as a password (`x-kde-passwordManagerHint`), so history tools that honour the mark skip it. X11/Wayland hand
/// the data over on request, so a thread keeps offering it until something else is copied. The
/// caller learns whether the clipboard could be opened and written: an error comes back at once; a thread still
/// offering the text after a short wait means the copy worked.
#[cfg(target_os = "linux")]
fn write_clipboard(value: String) -> Result<(), String> {
    use arboard::SetExtLinux;
    use std::sync::mpsc;
    let (done, outcome) = mpsc::channel();
    std::thread::spawn(move || {
        let result = arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set().wait().exclude_from_history().text(value));
        let _ = done.send(result.map_err(|e| e.to_string()));
    });
    match outcome.recv_timeout(Duration::from_millis(300)) {
        // Offered and already replaced by another copy: it was on the clipboard.
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("The clipboard isn't available.".into()),
    }
}

/// Save text through the system save dialog, suggesting a cleaned `filename` (`files::safe_file_name`). `false` when
/// the user cancels; refused when the vault locked while the dialog was open.
#[tauri::command]
async fn save_file(
    app: AppHandle,
    vault: State<'_, shell::VaultOpen>,
    filename: String,
    content: String,
) -> Result<bool, String> {
    let open = vault.is_open();
    let dialog = app
        .dialog()
        .file()
        .set_file_name(files::safe_file_name(&filename));
    let picked = tauri::async_runtime::spawn_blocking(move || dialog.blocking_save_file())
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = picked else { return Ok(false) };
    vault.still_open(open)?;
    let path = path.into_path().map_err(|e| e.to_string())?;
    std::fs::write(path, content).map_err(|e| e.to_string())?;
    Ok(true)
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        apply_dock(app, true);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Only the app's own pages (and in-page frames) load in the window.
fn allowed_navigation(url: &Url) -> bool {
    match url.scheme() {
        "tauri" | "about" | "blob" => true,
        "http" | "https" => {
            let host = url.host_str().unwrap_or_default();
            host == "tauri.localhost" || (cfg!(debug_assertions) && host == "localhost")
        }
        _ => false,
    }
}

fn hidden_arg(args: &[String]) -> bool {
    args.iter().any(|a| a == HIDDEN_ARG)
}

/// Started by the login item (`--hidden`), unless an update restart asked for the window once (see
/// `ShellSettingsDto::show_next_launch`). Decided once per run, in `setup`.
fn launched_hidden(app: &AppHandle) -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dto = load_shell_settings(app);
    let (hidden, used) = starts_hidden(hidden_arg(&args), &mut dto);
    if used {
        let _ = save_shell_settings(app, &dto);
    }
    hidden
}

/// Whether this start stays in the tray, and whether it used up `show_next_launch` (then
/// `dto` has to be saved). Every start uses it up: one opened by hand restarts without
/// `--hidden` after an update, and the flag must not open the window at a later sign-in.
fn starts_hidden(hidden_arg: bool, dto: &mut ShellSettingsDto) -> (bool, bool) {
    let show = std::mem::take(&mut dto.show_next_launch);
    (hidden_arg && !show, show)
}

fn build_window(app: &AppHandle, hidden: bool) -> tauri::Result<()> {
    WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::default())
        .title("PassAuth")
        .inner_size(1100.0, 760.0)
        // The minimum wins over the screen's size, so it fits a small one too (1366×768 at 150%: 910×410 are free).
        .min_inner_size(840.0, 400.0)
        // On a small screen the taskbar would cover the bottom, where Save is. Later starts restore the window as the
        // user left it.
        .prevent_overflow()
        .center()
        // The login item starts the app in the tray.
        .visible(!hidden)
        .on_navigation(allowed_navigation)
        // Links that would open a new window go to the browser instead.
        .on_new_window(|url, _| {
            if matches!(url.scheme(), "http" | "https") {
                links::open(url.as_str());
            }
            NewWindowResponse::Deny
        })
        // The Import page handles HTML5 drag and drop itself.
        .disable_drag_drop_handler()
        // Windows: no F5, Ctrl+R or browser find bar; the menu has find and text size. Copy and paste stay.
        .browser_accelerator_keys(cfg!(debug_assertions))
        // Some web views start every page at 100%.
        .on_page_load(|window, page| {
            if page.event() == PageLoadEvent::Started {
                panel::forget(window.app_handle());
            }
            if page.event() == PageLoadEvent::Finished {
                let zoom = window.state::<ShellSettings>().zoom.load(Ordering::Relaxed);
                let _ = window.set_zoom(f64::from(zoom) / 100.0);
            }
        })
        .build()?;
    Ok(())
}

fn lock_item(app: &AppHandle) -> tauri::Result<MenuItem<tauri::Wry>> {
    MenuItemBuilder::with_id(LOCK, "Lock Vault")
        .accelerator("CmdOrCtrl+L")
        .enabled(false)
        .build(app)
}

fn about_item(app: &AppHandle) -> tauri::Result<PredefinedMenuItem<tauri::Wry>> {
    let about = AboutMetadataBuilder::new()
        .name(Some("PassAuth"))
        .version(Some(app.package_info().version.to_string()))
        .copyright(Some("© Fahed Alhammadi"))
        .build();
    PredefinedMenuItem::about(app, Some("About PassAuth"), Some(about))
}

/// Find, New Item and Settings…: off until the webview says the vault is open.
fn vault_items(app: &AppHandle) -> tauri::Result<[MenuItem<tauri::Wry>; 3]> {
    let item = |id: &str, text: &str, keys: &str| {
        MenuItemBuilder::with_id(id, text)
            .accelerator(keys)
            .enabled(false)
            .build(app)
    };
    Ok([
        item(FIND, "Find", "CmdOrCtrl+F")?,
        item(NEW_ITEM, "New Item", "CmdOrCtrl+N")?,
        item(SETTINGS, "Settings…", "CmdOrCtrl+,")?,
    ])
}

fn view_menu(app: &AppHandle) -> tauri::Result<Submenu<tauri::Wry>> {
    let item = |id: &str, text: &str, keys: &str| {
        MenuItemBuilder::with_id(id, text)
            .accelerator(keys)
            .build(app)
    };
    SubmenuBuilder::new(app, "View")
        .item(&item(ZOOM_IN, "Zoom In", "CmdOrCtrl+=")?)
        .item(&item(ZOOM_OUT, "Zoom Out", "CmdOrCtrl+-")?)
        .item(&item(ZOOM_ACTUAL, "Actual Size", "CmdOrCtrl+0")?)
        .build()
}

/// The View menu: the next text size, applied at once and kept for the next start.
fn change_zoom(app: &AppHandle, id: &str) {
    let settings = app.state::<ShellSettings>();
    let now = settings.zoom.load(Ordering::Relaxed);
    let next = match id {
        ZOOM_IN => shell::zoom_step(now, true),
        ZOOM_OUT => shell::zoom_step(now, false),
        _ => 100,
    };
    if next == now {
        return;
    }
    settings.zoom.store(next, Ordering::Relaxed);
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.set_zoom(f64::from(next) / 100.0);
    }
    let mut dto = load_shell_settings(app);
    dto.zoom = next;
    let _ = save_shell_settings(app, &dto);
}

fn build_menu(
    app: &AppHandle,
    lock: &MenuItem<tauri::Wry>,
    [find, new_item, settings]: &[MenuItem<tauri::Wry>; 3],
) -> tauri::Result<Menu<tauri::Wry>> {
    let check_updates = MenuItemBuilder::with_id(CHECK_UPDATES, "Check for Updates…").build(app)?;
    let change_server = MenuItemBuilder::with_id(CHANGE_SERVER, "Change Server…").build(app)?;
    let view = view_menu(app)?;
    let report = MenuItemBuilder::with_id(REPORT, "Report a Problem").build(app)?;
    let about = about_item(app)?;

    #[cfg(target_os = "macos")]
    {
        let app_menu = SubmenuBuilder::new(app, "PassAuth")
            .item(&about)
            .separator()
            .item(settings)
            .item(&check_updates)
            .separator()
            .hide()
            .hide_others()
            .show_all()
            .separator()
            // Not the predefined item: that one ends the app without a chance to ask about unsaved changes.
            .item(
                &MenuItemBuilder::with_id(QUIT, "Quit PassAuth")
                    .accelerator("Cmd+Q")
                    .build(app)?,
            )
            .build()?;
        let vault = SubmenuBuilder::new(app, "Vault")
            .item(new_item)
            .item(find)
            .separator()
            .item(lock)
            .item(&change_server)
            .build()?;
        let edit = SubmenuBuilder::new(app, "Edit")
            .undo()
            .redo()
            .separator()
            .cut()
            .copy()
            .paste()
            .select_all()
            .build()?;
        let window = SubmenuBuilder::new(app, "Window")
            .minimize()
            .maximize()
            .close_window()
            .build()?;
        let help = SubmenuBuilder::new(app, "Help")
            .item(&MenuItemBuilder::with_id(HELP, "PassAuth Help").build(app)?)
            .item(&report)
            .build()?;
        MenuBuilder::new(app)
            .items(&[&app_menu, &vault, &edit, &view, &window, &help])
            .build()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let file = SubmenuBuilder::new(app, "File")
            .item(new_item)
            .item(find)
            .separator()
            .item(lock)
            .item(&change_server)
            .separator()
            .item(settings)
            .separator()
            .item(&MenuItemBuilder::with_id(QUIT, "Exit").build(app)?)
            .build()?;
        let help = SubmenuBuilder::new(app, "Help")
            .item(&check_updates)
            .item(&report)
            .separator()
            .item(&about)
            .build()?;
        MenuBuilder::new(app).items(&[&file, &view, &help]).build()
    }
}

fn handle_menu(app: &AppHandle, id: &str) {
    match id {
        SHOW => show_window(app),
        LOCK => {
            let _ = app.emit(LOCK, ());
        }
        CHANGE_SERVER | SETTINGS | CHECK_UPDATES | FIND | NEW_ITEM => {
            show_window(app);
            let _ = app.emit(id, ());
        }
        HELP => links::open(WEBSITE),
        REPORT => links::open(ISSUES),
        ZOOM_IN | ZOOM_OUT | ZOOM_ACTUAL => change_zoom(app, id),
        QUIT => request_quit(app),
        _ => {}
    }
}

/// See `shell::EchoGuard`.
struct MenuKeys(shell::EchoGuard);

/// Quit from the menus, the tray and the close notice: at once, or after the webview asked about unsaved work. Quitting
/// from the Dock, signing out of the computer and shutting it down are never held back.
fn request_quit(app: &AppHandle) {
    let quit = app.state::<shell::Quit>();
    let Some(request) = quit.ask() else {
        return app.exit(0);
    };
    show_window(app);
    let _ = app.emit(QUIT_REQUESTED, ());
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(shell::QUIT_ANSWER);
        // A page that hangs must not keep the app open.
        if !app.state::<shell::Quit>().heard(request) {
            app.exit(0);
        }
    });
}

/// The webview's answer to `quit-requested`: `false` = it is asking the user, `true` = quit.
#[tauri::command]
fn quit_answer(app: AppHandle, quit: bool) {
    app.state::<shell::Quit>().answered();
    if quit {
        app.exit(0);
    }
}

/// The user's answer to the notice at the first close: keep running in the tray, or quit.
#[tauri::command]
fn close_notice_answer(app: AppHandle, quit: bool) {
    app.state::<shell::CloseNotice>().answered();
    let mut dto = load_shell_settings(&app);
    dto.close_notice_seen = true;
    let _ = save_shell_settings(&app, &dto);
    if quit {
        request_quit(&app);
    } else {
        hide_window(&app);
    }
}

/// Closing hides the window; the app stays in the tray (and, if the user keeps it, the macOS Dock).
fn hide_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.hide();
        apply_dock(app, false);
        let _ = window.emit(WINDOW_HIDDEN, ());
    }
}

/// Whether the shell is told when the screen locks here: `None` until the observer has started or failed to.
struct SystemLockWatched(tokio::sync::watch::Sender<Option<bool>>);

fn set_system_lock_watched(app: &AppHandle, watched: bool) {
    app.state::<SystemLockWatched>()
        .0
        .send_replace(Some(watched));
    let _ = app.emit(SYSTEM_LOCK_WATCHED, watched);
}

/// Whether "On system lock" works on this computer. Waits a moment for the observer; later changes come as an event.
#[tauri::command]
async fn system_lock_watched(app: AppHandle) -> bool {
    let mut watched = app.state::<SystemLockWatched>().0.subscribe();
    let answer = tokio::time::timeout(Duration::from_secs(2), watched.wait_for(Option::is_some));
    matches!(answer.await, Ok(Ok(v)) if *v == Some(true))
}

/// Which window may call `command`: the vault window all but the panel's, the tray panel only its own.
fn may_call(window: &str, command: &str) -> bool {
    match window {
        WINDOW => !panel::PANEL_COMMANDS.contains(&command),
        panel::LABEL => panel::PANEL_COMMANDS.contains(&command),
        _ => false,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let context = tauri::generate_context!();
    // The uninstaller asks for it (windows/hooks.nsh): nothing else starts.
    #[cfg(windows)]
    if std::env::args().any(|a| a == forget::ARG) {
        forget::sign_in(&context.config().identifier);
        return;
    }
    // reqwest is built without a TLS provider (like the updater); ring serves both.
    #[allow(deprecated)] // ring has no post-quantum support; see crates/server/src/icons.rs
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(API_TIMEOUT)
        .connect_timeout(API_CONNECT_TIMEOUT)
        .build()
        .expect("http client");
    // Attachment files: the same client without the total timeout a large file would outlast (see `transfer`).
    let transfer_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(API_TIMEOUT)
        .build()
        .expect("http client");

    let commands: fn(tauri::ipc::Invoke<tauri::Wry>) -> bool = tauri::generate_handler![
        set_server,
        api_fetch,
        secret_get,
        secret_set,
        secret_delete,
        copy_secret,
        save_file,
        links::open_link,
        shell_settings_get,
        shell_settings_set,
        prepare_relaunch,
        restart::restart_after_update,
        rpm_update::install_strict_rpm,
        quit_answer,
        close_notice_answer,
        system_lock_watched,
        autofill_handoff,
        autofill_handoff_clear,
        autofill_settings::autofill_settings_get,
        autofill_settings::autofill_settings_set,
        offline::offline_changes_get,
        offline::offline_changes_set,
        transfer::upload_start,
        transfer::upload_chunk,
        transfer::upload_finish,
        transfer::download_start,
        transfer::download_read,
        transfer::save_start,
        transfer::save_chunk,
        transfer::save_finish,
        transfer::transfer_cancel,
        panel::panel_publish,
        panel::panel_open_app,
        panel::panel_watch,
        panel::panel_model,
        panel::panel_ready,
        panel::panel_do
    ];

    tauri::Builder::default()
        .manage(panel::Panel::default())
        .manage(Server {
            base: Mutex::new(None),
            client,
        })
        .manage(transfer::Transfers::new(transfer_client))
        .manage(shell::VaultOpen::default())
        .manage(shell::Quit::default())
        .manage(MenuKeys(shell::EchoGuard::default()))
        .manage(SystemLockWatched(tokio::sync::watch::Sender::new(None)))
        // First, so a second launch is caught before anything else starts. Its `deep-link` feature hands a link
        // that launched the second instance (Windows, Linux) to the deep-link plugin before calling this.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // A second launch brings the window up, unless it is the login item starting the app while a
            // copy already runs (e.g. macOS "reopen windows at login" racing the login item).
            if !hidden_arg(&args[1.min(args.len())..]) {
                show_window(app)
            }
        }))
        // otpauth:// and apple-otpauth:// links (schemes in tauri.conf.json): the webview reads them with
        // `getCurrent` / `onOpenUrl` and offers to add the verification code to a login. passauth://two-step-key
        // links bring back the server's key page's answer for a two-step login with a security key (src/keylink.ts).
        .plugin(tauri_plugin_deep_link::init())
        // Size and position only: a window hidden at quit must still appear on the next launch.
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(StateFlags::all() - StateFlags::VISIBLE)
                .with_denylist(&[panel::LABEL])
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        // It opens a clicked link itself, except on Linux: there the click goes to `on_new_window` (see links.rs).
        .plugin(
            tauri_plugin_opener::Builder::new()
                .open_js_links_on_click(!cfg!(target_os = "linux"))
                .build(),
        )
        .plugin(tauri_plugin_updater::Builder::new().build())
        // "Start at login" (Settings → This app): a login item that launches the app hidden in the tray.
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .args([HIDDEN_ARG])
                .build(),
        )
        // The tray panel's page gets its own few commands and nothing else (no keychain, no server, no files).
        .invoke_handler(move |invoke| {
            if !may_call(
                invoke.message.webview_ref().label(),
                invoke.message.command(),
            ) {
                invoke.resolver.reject("not allowed here");
                return true;
            }
            commands(invoke)
        })
        // Every menu's events: the app menu, and the tray's own on Linux.
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            if !app.state::<MenuKeys>().0.repeated(id, false) {
                handle_menu(app, id);
            }
        })
        .setup(|app| {
            let handle = app.handle().clone();
            let hidden = launched_hidden(&handle);
            let saved = load_shell_settings(&handle);
            app.manage(ShellSettings {
                keep_dock: AtomicBool::new(saved.keep_dock),
                zoom: AtomicU32::new(shell::saved_zoom(saved.zoom)),
            });
            app.manage(shell::CloseNotice::new(saved.close_notice_seen));
            let menu_lock = lock_item(&handle)?;
            let vault_items = vault_items(&handle)?;
            app.set_menu(build_menu(&handle, &menu_lock, &vault_items)?)?;
            app.manage(tray::build(&handle)?);
            build_window(&handle, hidden)?;
            if hidden {
                apply_dock(&handle, false);
            }
            app.manage(LockItem(menu_lock));
            app.manage(VaultItems(vault_items.into()));
            #[cfg(target_os = "macos")]
            {
                watch_system_lock(handle.clone());
                set_system_lock_watched(&handle, true);
            }
            #[cfg(any(windows, target_os = "linux"))]
            system_lock::watch(handle.clone());
            let shown = handle.clone();
            app.deep_link().on_open_url(move |_| show_window(&shown));
            // deb/rpm and the Windows installer register the schemes; an AppImage has to do it itself (once:
            // `register_all` spawns update-desktop-database + xdg-mime, so skip it when already registered).
            #[cfg(target_os = "linux")]
            if handle.env().appimage.is_some()
                // passauth: the newest scheme, so an AppImage registered by an older version registers again.
                && !app.deep_link().is_registered("passauth").unwrap_or(false)
                && let Err(e) = app.deep_link().register_all()
            {
                eprintln!("couldn't register the link handlers: {e}");
            }
            let app_handle = handle.clone();
            app.listen(UNSAVED_WORK, move |event| {
                app_handle
                    .state::<shell::Quit>()
                    .set_unsaved(event.payload() == "true");
            });
            let app_handle = handle.clone();
            app.listen(MENU_KEY, move |event| {
                let id: String = serde_json::from_str(event.payload()).unwrap_or_default();
                if shell::PAGE_KEYS.contains(&id.as_str())
                    && !app_handle.state::<MenuKeys>().0.repeated(&id, true)
                {
                    handle_menu(&app_handle, &id);
                }
            });
            app.listen(VAULT_STATE, move |event| {
                let state: shell::VaultState =
                    serde_json::from_str(event.payload()).unwrap_or_default();
                handle.state::<shell::VaultOpen>().set(state.lockable);
                let _ = handle.state::<LockItem>().0.set_enabled(state.lockable);
                for item in &handle.state::<VaultItems>().0 {
                    let _ = item.set_enabled(state.open);
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let app = window.app_handle();
                if window.label() == panel::LABEL {
                    return panel::hide(app);
                }
                if app.state::<shell::CloseNotice>().asks() {
                    let _ = window.emit(CLOSE_NOTICE, ());
                } else {
                    hide_window(app);
                }
            }
        })
        .build(context)
        .expect("error while building PassAuth")
        .run(|app, event| match event {
            RunEvent::Exit => {
                clear_copied_secret();
                app.state::<transfer::Transfers>()
                    .delete_unfinished_saves(transfer::LAST_WRITES);
            }
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => show_window(app),
            _ => {}
        });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_tray_panel_may_call_only_its_own_commands() {
        for command in [
            "secret_get",
            "copy_secret",
            "api_fetch",
            "panel_publish",
            "save_file",
        ] {
            assert!(may_call(WINDOW, command));
            assert!(!may_call(panel::LABEL, command), "{command}");
        }
        for command in panel::PANEL_COMMANDS {
            assert!(may_call(panel::LABEL, command) && !may_call(WINDOW, command));
        }
        assert!(!may_call("other", "secret_get"));
    }

    #[test]
    fn only_the_newest_copy_clears_the_clipboard() {
        let first = CLIPBOARD_COPY.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(newest_copy(first));
        let second = CLIPBOARD_COPY.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(
            !newest_copy(first),
            "the first timer leaves the second copy alone"
        );
        assert!(newest_copy(second));
    }

    #[test]
    fn a_copied_secret_is_cleared_once_by_its_own_timer_or_at_exit() {
        let copied = Mutex::new(Some((2, "second".to_string())));
        assert_eq!(take_copied(&copied, Some(1)), None, "an older timer");
        assert_eq!(take_copied(&copied, Some(2)).as_deref(), Some("second"));
        assert_eq!(take_copied(&copied, None), None, "nothing left at exit");
        *copied.lock().unwrap() = Some((3, "third".to_string()));
        assert_eq!(take_copied(&copied, None).as_deref(), Some("third"));
        assert_eq!(take_copied(&copied, Some(3)), None, "its timer after that");
    }

    /// Change server and signing out delete several entries at once.
    #[cfg(windows)]
    #[test]
    fn deletes_at_the_same_moment_all_reach_the_credential_manager() {
        let _alone = forget::tests::alone();
        let service = format!("io.passauth.desktop.test-{}", std::process::id());
        let entries: Vec<_> = ["session", "email", "sk", "remember"]
            .iter()
            .map(|name| std::sync::Arc::new(keyring::Entry::new(&service, name).unwrap()))
            .collect();
        for _ in 0..200 {
            for entry in &entries {
                match entry.set_password("made up") {
                    Ok(()) => {}
                    // A session without a Credential Manager (SSH).
                    Err(keyring::Error::NoStorageAccess(_)) => return,
                    Err(e) => panic!("{e}"),
                }
            }
            let deletes: Vec<_> = entries
                .iter()
                .cloned()
                .map(|e| std::thread::spawn(move || in_turn(|| e.delete_credential())))
                .collect();
            for delete in deletes {
                delete.join().unwrap().unwrap();
            }
            for entry in &entries {
                let left = entry.get_password();
                if left.is_ok() {
                    let _ = entry.delete_credential();
                }
                assert!(matches!(left, Err(keyring::Error::NoEntry)), "{left:?}");
            }
        }
    }

    #[test]
    fn only_a_missing_keychain_is_unavailable() {
        let refused = || std::io::Error::other("locked").into();
        assert_eq!(
            keychain_error(keyring::Error::NoDefaultStore),
            "unavailable"
        );
        for error in [
            keyring::Error::NoStorageAccess(refused()),
            keyring::Error::PlatformFailure(refused()),
        ] {
            assert_eq!(keychain_error(error), "no-access");
        }
    }

    #[test]
    fn every_start_uses_up_the_window_an_update_asked_for() {
        for (hidden_arg, show, hidden) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
            // Opened by hand, then updated: used up here, so the next sign-in stays in the tray.
            (false, true, false),
        ] {
            let mut dto = ShellSettingsDto {
                show_next_launch: show,
                ..Default::default()
            };
            assert_eq!(starts_hidden(hidden_arg, &mut dto), (hidden, show));
            assert!(!dto.show_next_launch);
        }
    }

    #[test]
    fn shell_settings_of_older_versions_are_read_and_written_back() {
        for (saved, keep_dock) in [("{}", false), (r#"{"keepDock":true}"#, true)] {
            let dto: ShellSettingsDto = serde_json::from_str(saved).unwrap();
            assert_eq!(dto.keep_dock, keep_dock);
            assert_eq!(shell::saved_zoom(dto.zoom), 100);
            assert!(!dto.close_notice_seen && !dto.show_next_launch);
        }
        let json = serde_json::to_string(&ShellSettingsDto::default()).unwrap();
        assert_eq!(json, r#"{"keepDock":false}"#);
    }
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
    use std::io::{Read, Write};

    /// A one-request HTTP/1.1 server on loopback: returns the request's head and body (by its Content-Length) and
    /// answers with `reply`.
    pub(crate) fn one_request_server(
        reply: Vec<u8>,
    ) -> (Url, std::thread::JoinHandle<(String, Vec<u8>)>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 64 * 1024];
            let head_end = loop {
                let n = stream.read(&mut buf).unwrap();
                seen.extend_from_slice(&buf[..n]);
                if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.trim().parse().unwrap());
            while seen.len() < head_end + length {
                let n = stream.read(&mut buf).unwrap();
                seen.extend_from_slice(&buf[..n]);
            }
            // The client may hang up first (an answer it refused to read): that's fine.
            let _ = stream.write_all(&reply);
            (head, seen[head_end..].to_vec())
        });
        (base, server)
    }

    pub(crate) fn test_client() -> reqwest::Client {
        #[allow(deprecated)] // ring has no post-quantum support; see crates/server/src/icons.rs
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[test]
    fn api_fetch_sends_only_the_headers_the_web_vault_sets() {
        let sent = HashMap::from([
            ("Accept".to_string(), "application/json".to_string()),
            ("authorization".to_string(), "Bearer abc".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("x-passauth-access-code".to_string(), "c0de".to_string()),
            ("X-PassAuth-Client".to_string(), "desktop/0.7.0".to_string()),
            ("x-reauth-token".to_string(), "r1".to_string()),
        ]);
        let map = request_headers(&sent, &API_REQUEST_HEADERS).unwrap();
        assert_eq!(map.len(), 6);
        assert_eq!(map["x-passauth-client"], "desktop/0.7.0");
        assert_eq!(map["x-reauth-token"], "r1");
        for name in [
            "host",
            "Host",
            "cookie",
            "content-length",
            "transfer-encoding",
            "connection",
            "upgrade",
            "te",
            "expect",
            "origin",
            "referer",
            "user-agent",
            "proxy-authorization",
            "x-forwarded-for",
            "x-forwarded-host",
            "forwarded",
            "x-real-ip",
            "x-passauth-peer-ip",
            "x-http-method-override",
            "bad header",
        ] {
            let headers = HashMap::from([(name.to_string(), "1".to_string())]);
            assert!(
                request_headers(&headers, &API_REQUEST_HEADERS).is_err(),
                "{name}"
            );
        }
        for value in ["a\r\nhost: evil.example", "a\nb", "a\u{0}b", "a\u{7f}"] {
            let headers = HashMap::from([("authorization".to_string(), value.to_string())]);
            assert!(
                request_headers(&headers, &API_REQUEST_HEADERS).is_err(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn api_fetch_uses_the_web_vaults_methods() {
        for (sent, method) in [
            ("GET", "GET"),
            ("post", "POST"),
            ("PUT", "PUT"),
            ("patch", "PATCH"),
            ("DELETE", "DELETE"),
        ] {
            assert_eq!(api_method(sent).unwrap().as_str(), method);
        }
        for bad in [
            "CONNECT", "TRACE", "OPTIONS", "HEAD", "PROPFIND", "", "GET ",
        ] {
            assert!(api_method(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn api_fetch_stays_under_api_on_the_connected_server() {
        let base = Url::parse("https://vault.example.com/").unwrap();
        for (path, url) in [
            (
                "/sync?since=abc",
                "https://vault.example.com/api/sync?since=abc",
            ),
            (
                "/auth/requests/a%2Fb",
                "https://vault.example.com/api/auth/requests/a%2Fb",
            ),
            ("/", "https://vault.example.com/api/"),
        ] {
            assert_eq!(api_url(&base, path).unwrap().as_str(), url);
        }
        for bad in [
            "",
            "sync",
            "/../admin",
            "/..",
            "/%2e%2e/",
            "/x/../../index.html",
            r"/..\..\x",
            "/x?next=https://evil.example",
            "@evil.example/x",
        ] {
            assert!(api_url(&base, bad).is_err(), "{bad}");
        }
    }

    /// `api_body` with `max` on an answer sent as `reply`.
    fn body_of(reply: &[u8], max: usize) -> Result<String, String> {
        let (base, server) = one_request_server(reply.to_vec());
        let body = tauri::async_runtime::block_on(async {
            let response = test_client()
                .get(api_url(&base, "/sync").unwrap())
                .send()
                .await
                .unwrap();
            api_body(response, "vault.example.com", max).await
        });
        server.join().unwrap();
        body
    }

    #[test]
    fn an_api_answer_is_read_up_to_its_cap() {
        let fits = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: 10\r\nconnection: close\r\n\r\n{}",
            "a".repeat(10)
        );
        assert_eq!(body_of(fits.as_bytes(), 10).unwrap(), "a".repeat(10));
        // Announced as larger: refused before reading.
        let announced =
            b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\naaaaaaaaaaa";
        assert_eq!(
            body_of(announced, 10).unwrap_err(),
            too_large_answer("vault.example.com", 10)
        );
        // Not announced (chunked): refused once the bytes run past the cap.
        let chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n6\r\naaaaaa\r\n5\r\naaaaa\r\n0\r\n\r\n";
        assert!(body_of(chunked, 10).is_err());
        assert_eq!(body_of(chunked, 11).unwrap(), "a".repeat(11));
        // Not UTF-8: replacement characters, as `text()` gives.
        let latin1 = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\ncaf\xe9";
        assert_eq!(body_of(latin1, 10).unwrap(), "caf\u{FFFD}");
        assert_eq!(
            too_large_answer("vault.example.com", API_BODY_MAX),
            "The answer from vault.example.com is larger than 128 MB, more than PassAuth can read."
        );
    }

    #[test]
    fn api_fetch_hands_over_only_the_headers_the_webview_reads() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("content-type", "application/json"),
            ("Retry-After", "42"),
            ("x-request-id", "01JD2Q4V8M"),
            ("set-cookie", "a=b"),
            ("server", "proxy"),
        ] {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        // A repeated header: the first value counts.
        headers.append("retry-after", HeaderValue::from_static("7"));
        let kept = kept_headers(&headers);
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert_eq!(kept["content-type"], "application/json");
        assert_eq!(kept["retry-after"], "42");
        assert_eq!(kept["x-request-id"], "01JD2Q4V8M");

        // A value that isn't visible ASCII is left out rather than mangled.
        let mut odd = HeaderMap::new();
        odd.insert("x-request-id", HeaderValue::from_bytes(b"caf\xe9").unwrap());
        assert!(kept_headers(&odd).is_empty());
        assert!(kept_headers(&HeaderMap::new()).is_empty());
    }
}
