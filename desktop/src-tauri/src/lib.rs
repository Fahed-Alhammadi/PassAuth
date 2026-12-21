//! Native shell around the web vault: window, menus, tray, and what a WebView can't do safely on its own:
//! requests to the user's server (text in `api_fetch`, attachment files in `transfer`), the OS keychain, a
//! self-clearing clipboard and file saving (`files`: safe names, the downloaded-from-the-internet mark).

mod autofill_settings;
mod files;
mod offline;
mod transfer;

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use tauri::menu::{
    AboutMetadataBuilder, Menu, MenuBuilder, MenuItem, MenuItemBuilder, PredefinedMenuItem,
    SubmenuBuilder,
};
use tauri::tray::TrayIconBuilder;
use tauri::webview::NewWindowResponse;
#[cfg(target_os = "macos")]
use tauri::{ActivationPolicy, RunEvent};
use tauri::{
    AppHandle, Emitter, Listener, Manager, State, Url, WebviewUrl, WebviewWindowBuilder,
    WindowEvent,
};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_window_state::StateFlags;

const WINDOW: &str = "main";
const KEYCHAIN_SERVICE: &str = "io.passauth.desktop";
const WEBSITE: &str = "https://fahed-alhammadi.github.io/PassAuth/";
const ISSUES: &str = "https://github.com/Fahed-Alhammadi/PassAuth/issues";
const API_TIMEOUT: Duration = Duration::from_secs(30);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
/// Counts `copy_secret` calls: a clear timer acts only for the newest copy, so copying the same password twice keeps
/// the second copy for its full 30 s (comparing the text alone let the first timer clear it early).
static CLIPBOARD_COPY: AtomicU64 = AtomicU64::new(0);

/// Menu item ids (app menu and tray). The ones the webview acts on are emitted as events of the same name.
const SHOW: &str = "show";
const LOCK: &str = "lock";
const CHANGE_SERVER: &str = "change-server";
const SETTINGS: &str = "settings";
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
/// Webview → shell: `true` while the vault is unlocked. Shell → webview: the window was hidden; the screen was
/// locked, the computer is going to sleep or the user session was switched (vault timeout "On system lock").
const VAULT_STATE: &str = "vault-state";
const WINDOW_HIDDEN: &str = "window-hidden";
#[cfg(target_os = "macos")]
const SYSTEM_LOCK: &str = "system-lock";
/// Shell → webview: the computer woke from sleep (the webview re-checks the server and reconnects).
#[cfg(target_os = "macos")]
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

/// "Lock Vault" in the app menu and the tray: enabled only while the vault is unlocked.
struct LockItems(Vec<MenuItem<tauri::Wry>>);

/// What the shell must know before the webview loads, kept in `shell.json` in the app's config directory.
/// `keep_dock` (macOS): keep the Dock icon while the window is closed; off, the app is only in the menu bar then.
struct ShellSettings {
    keep_dock: AtomicBool,
}

#[derive(Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ShellSettingsDto {
    keep_dock: bool,
    /// One-shot: the next launch shows the window even with `--hidden`. Set before an update restarts the app
    /// (the updater re-executes with the same arguments, so an app started by the login item would come back
    /// tray-only and look as if the update had failed). Cleared when consumed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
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

/// Before the updater restarts the app (`show` = true), or to undo that when the install failed.
#[tauri::command]
fn prepare_relaunch(app: AppHandle, show: bool) -> Result<(), String> {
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
        show_next_launch: false,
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

/// Keychain errors the webview tells apart: `unavailable` means "use localStorage instead".
fn keychain_error(error: keyring::Error) -> String {
    match error {
        keyring::Error::NoStorageAccess(_)
        | keyring::Error::PlatformFailure(_)
        | keyring::Error::NoDefaultStore => "unavailable".into(),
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

/// Keychain entries are filed under the bundle identifier (`io.passauth.desktop`), so a build with another
/// identifier (a test build) never touches the real app's secrets.
fn entry(app: &AppHandle, name: &str) -> Result<keyring::Entry, String> {
    let service = app.config().identifier.as_str();
    let service = if service.is_empty() {
        KEYCHAIN_SERVICE
    } else {
        service
    };
    keyring::Entry::new(service, name).map_err(keychain_error)
}

#[tauri::command]
async fn secret_get(app: AppHandle, name: String) -> Result<Option<String>, String> {
    blocking(move || match entry(&app, &name)?.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(keychain_error(e)),
    })
    .await
}

#[tauri::command]
async fn secret_set(app: AppHandle, name: String, value: String) -> Result<(), String> {
    blocking(move || {
        entry(&app, &name)?
            .set_password(&value)
            .map_err(keychain_error)
    })
    .await
}

#[tauri::command]
async fn secret_delete(app: AppHandle, name: String) -> Result<(), String> {
    blocking(move || match entry(&app, &name)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(keychain_error(e)),
    })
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

/// Change server / sign out of the desktop app: the extension keeps its own sign-in, but gets no hint.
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
#[tauri::command]
fn copy_secret(value: String) -> Result<(), String> {
    let copy = CLIPBOARD_COPY.fetch_add(1, Ordering::SeqCst) + 1;
    write_clipboard(value.clone())?;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR);
        if !newest_copy(copy) {
            return;
        }
        if let Ok(mut clipboard) = arboard::Clipboard::new()
            && clipboard.get().text().is_ok_and(|text| text == value)
        {
            let _ = clipboard.clear();
        }
    });
    Ok(())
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

/// X11/Wayland hand the data over on request, so a thread keeps offering it until something else is copied. The
/// caller learns whether the clipboard could be opened and written: an error comes back at once; a thread still
/// offering the text after a short wait means the copy worked.
#[cfg(target_os = "linux")]
fn write_clipboard(value: String) -> Result<(), String> {
    use arboard::SetExtLinux;
    use std::sync::mpsc;
    let (done, outcome) = mpsc::channel();
    std::thread::spawn(move || {
        let result =
            arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set().wait().text(value));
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
/// the user cancels.
#[tauri::command]
async fn save_file(app: AppHandle, filename: String, content: String) -> Result<bool, String> {
    let dialog = app
        .dialog()
        .file()
        .set_file_name(files::safe_file_name(&filename));
    let picked = tauri::async_runtime::spawn_blocking(move || dialog.blocking_save_file())
        .await
        .map_err(|e| e.to_string())?;
    let Some(path) = picked else { return Ok(false) };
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

fn open_in_browser(url: &str) {
    let _ = tauri_plugin_opener::open_url(url, None::<&str>);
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
    if !hidden_arg(&args) {
        return false;
    }
    let mut dto = load_shell_settings(app);
    if dto.show_next_launch {
        dto.show_next_launch = false;
        let _ = save_shell_settings(app, &dto);
        return false;
    }
    true
}

fn build_window(app: &AppHandle, hidden: bool) -> tauri::Result<()> {
    WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::default())
        .title("PassAuth")
        .inner_size(1100.0, 760.0)
        .min_inner_size(900.0, 620.0)
        // The login item starts the app in the tray.
        .visible(!hidden)
        .on_navigation(allowed_navigation)
        // Links that would open a new window go to the browser instead.
        .on_new_window(|url, _| {
            if matches!(url.scheme(), "http" | "https") {
                open_in_browser(url.as_str());
            }
            NewWindowResponse::Deny
        })
        // The Import page handles HTML5 drag and drop itself.
        .disable_drag_drop_handler()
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

fn build_menu(app: &AppHandle, lock: &MenuItem<tauri::Wry>) -> tauri::Result<Menu<tauri::Wry>> {
    let check_updates = MenuItemBuilder::with_id(CHECK_UPDATES, "Check for Updates…").build(app)?;
    let change_server = MenuItemBuilder::with_id(CHANGE_SERVER, "Change Server…").build(app)?;
    let settings = MenuItemBuilder::with_id(SETTINGS, "Settings…");
    #[cfg(target_os = "macos")]
    let settings = settings.accelerator("Cmd+,");
    let settings = settings.build(app)?;
    let report = MenuItemBuilder::with_id(REPORT, "Report a Problem").build(app)?;
    let about = about_item(app)?;

    #[cfg(target_os = "macos")]
    {
        let app_menu = SubmenuBuilder::new(app, "PassAuth")
            .item(&about)
            .separator()
            .item(&settings)
            .item(&check_updates)
            .separator()
            .hide()
            .hide_others()
            .show_all()
            .separator()
            .quit()
            .build()?;
        let vault = SubmenuBuilder::new(app, "Vault")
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
            .items(&[&app_menu, &vault, &edit, &window, &help])
            .build()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let file = SubmenuBuilder::new(app, "File")
            .item(lock)
            .item(&change_server)
            .separator()
            .item(&settings)
            .separator()
            .item(&MenuItemBuilder::with_id(QUIT, "Exit").build(app)?)
            .build()?;
        let help = SubmenuBuilder::new(app, "Help")
            .item(&check_updates)
            .item(&report)
            .separator()
            .item(&about)
            .build()?;
        MenuBuilder::new(app).items(&[&file, &help]).build()
    }
}

fn build_tray(app: &AppHandle, lock: &MenuItem<tauri::Wry>) -> tauri::Result<()> {
    let menu = MenuBuilder::new(app)
        .item(&MenuItemBuilder::with_id(SHOW, "Open PassAuth").build(app)?)
        .item(lock)
        .separator()
        .item(&MenuItemBuilder::with_id(CHECK_UPDATES, "Check for Updates…").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id(QUIT, "Quit PassAuth").build(app)?)
        .build()?;
    let tray = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .tooltip("PassAuth")
        // Receives every menu event (app menu included), so this is the one menu handler.
        .on_menu_event(|app, event| handle_menu(app, event.id().as_ref()));
    #[cfg(target_os = "macos")]
    let tray = tray.icon_templated(tauri::image::Image::from_bytes(include_bytes!(
        "../icons/tray-template.png"
    ))?);
    #[cfg(not(target_os = "macos"))]
    let tray = tray.icon(app.default_window_icon().cloned().expect("bundle icon"));
    tray.build(app)?;
    Ok(())
}

fn handle_menu(app: &AppHandle, id: &str) {
    match id {
        SHOW => show_window(app),
        LOCK => {
            let _ = app.emit(LOCK, ());
        }
        CHANGE_SERVER | SETTINGS | CHECK_UPDATES => {
            show_window(app);
            let _ = app.emit(id, ());
        }
        HELP => open_in_browser(WEBSITE),
        REPORT => open_in_browser(ISSUES),
        QUIT => app.exit(0),
        _ => {}
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // reqwest is built without a TLS provider (like the updater); ring serves both.
    #[allow(deprecated)] // ring has no post-quantum support; see crates/server/src/icons.rs
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(API_TIMEOUT)
        .build()
        .expect("http client");
    // Attachment files: the same client without the total timeout a large file would outlast (see `transfer`).
    let transfer_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(API_TIMEOUT)
        .build()
        .expect("http client");

    tauri::Builder::default()
        .manage(Server {
            base: Mutex::new(None),
            client,
        })
        .manage(transfer::Transfers::new(transfer_client))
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
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        // "Start at login" (Settings → This app): a login item that launches the app hidden in the tray.
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .args([HIDDEN_ARG])
                .build(),
        )
        .invoke_handler(tauri::generate_handler![
            set_server,
            api_fetch,
            secret_get,
            secret_set,
            secret_delete,
            copy_secret,
            save_file,
            shell_settings_get,
            shell_settings_set,
            prepare_relaunch,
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
            transfer::transfer_cancel
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            let hidden = launched_hidden(&handle);
            app.manage(ShellSettings {
                keep_dock: AtomicBool::new(load_shell_settings(&handle).keep_dock),
            });
            let menu_lock = lock_item(&handle)?;
            let tray_lock = lock_item(&handle)?;
            app.set_menu(build_menu(&handle, &menu_lock)?)?;
            build_tray(&handle, &tray_lock)?;
            build_window(&handle, hidden)?;
            if hidden {
                apply_dock(&handle, false);
            }
            app.manage(LockItems(vec![menu_lock, tray_lock]));
            #[cfg(target_os = "macos")]
            watch_system_lock(handle.clone());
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
            app.listen(VAULT_STATE, move |event| {
                let unlocked = event.payload() == "true";
                for item in &handle.state::<LockItems>().0 {
                    let _ = item.set_enabled(unlocked);
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing hides the window; the app stays in the tray (and, if the user keeps it, the macOS Dock).
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                apply_dock(window.app_handle(), false);
                let _ = window.emit(WINDOW_HIDDEN, ());
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building PassAuth")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if let RunEvent::Reopen { .. } = event {
                show_window(app);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app, event);
        });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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
