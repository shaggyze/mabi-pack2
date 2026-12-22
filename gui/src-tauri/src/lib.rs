use mabi_pack2::{api, load_salts, extract, mod_file, pack_v1, common_ext, pack, patch, encryption, rgn as rgn_lib};

mod vfs_ops;
mod site;
mod userscripts;
mod world_preview;
mod window_state;

use encoding_rs::{WINDOWS_1252, SHIFT_JIS, EUC_KR, BIG5};

use serde::{Deserialize, Serialize};

use std::fs::{self, OpenOptions};

use std::path::{PathBuf, Path};

use tauri::{Manager, Emitter};

use log::{debug, info, warn};

use std::io::Write;

use std::sync::{Arc, Mutex};



struct LogFilePath(PathBuf);



// Buffer for log messages emitted before the JS listener is registered.

// Drained once when the frontend calls drain_log_buffer().

static FRONTEND_READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static PENDING_LOGS: std::sync::OnceLock<std::sync::Mutex<Vec<(String, String)>>> = std::sync::OnceLock::new();

fn pending_logs() -> &'static std::sync::Mutex<Vec<(String, String)>> {

    PENDING_LOGS.get_or_init(|| std::sync::Mutex::new(Vec::new()))

}



struct TauriEventWriter {

    app_handle: tauri::AppHandle,

    buffer: Arc<Mutex<String>>,

}



impl Write for TauriEventWriter {

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {

        let mut buffer = self.buffer.lock().unwrap();

        buffer.push_str(&String::from_utf8_lossy(buf));

        

        if buffer.contains('\n') {

            let parts: Vec<&str> = buffer.split('\n').collect();

            let last = parts.last().unwrap_or(&"").to_string();

            let remainder = last;

            

            for part in parts.iter().rev().skip(1).rev() {

                let trimmed = part.trim().to_string();

                if !trimmed.is_empty() {

                    let level = if trimmed.contains("ERROR") { "error" }

                                else if trimmed.contains("WARN") { "warn" }

                                else if trimmed.contains("DEBUG") { "debug" }

                                else if trimmed.contains("TRACE") { "trace" }

                                else { "info" };



                    if !FRONTEND_READY.load(std::sync::atomic::Ordering::Relaxed) {

                        if let Ok(mut buf) = pending_logs().lock() {

                            buf.push((trimmed.clone(), level.to_string()));

                        }

                    }



                    let handle = self.app_handle.clone();

                    let level_s = level.to_string();

                    tauri::async_runtime::spawn(async move {

                        let _ = handle.emit("log-message", serde_json::json!({

                            "message": trimmed,

                            "level": level_s

                        }));

                    });

                }

            }

            *buffer = remainder;

        }

        Ok(buf.len())

    }



    fn flush(&mut self) -> std::io::Result<()> {

        let mut buffer = self.buffer.lock().unwrap();

        if !buffer.is_empty() {

            let trimmed = buffer.trim().to_string();

            if !trimmed.is_empty() {

                let handle = self.app_handle.clone();

                tauri::async_runtime::spawn(async move {

                    let _ = handle.emit("log-message", serde_json::json!({

                        "message": trimmed,

                        "level": "info"

                    }));

                });

            }

            buffer.clear();

        }

        Ok(())

    }

}



fn default_true() -> bool { true }

fn default_select_mode() -> String { "none".to_string() }

fn default_write_salt() -> String { "})wWb4?-sVGHNoPKpc".to_string() }

fn default_wrap_mode() -> String { "ask".to_string() }

fn default_pack_v1_version() -> u32 { 999 }



fn default_hyddwn_url() -> String { "http://127.0.0.1:11000".to_string() }

fn default_max_workers() -> u32 { 10 }

fn default_api_port() -> u16 { api::DEFAULT_PORT }

fn default_product_id() -> u32 { mabi_pack2::launcher::auth::DEFAULT_PRODUCT_ID }



#[derive(Serialize, Deserialize, Clone)]

// Tolerate older configs that are missing fields added later: each missing field
// takes its value from Config::default() (field-level serde defaults still win).
#[serde(default)]

struct Config {

    theme: String,

    locale: String,

    log_level: String,

    associate_it: bool,

    associate_pack: bool,

    associate_it_full: bool,

    startup_auto_extract: bool,

    startup_auto_switch: bool,

    salt_history: Vec<String>,

    last_key: String,

    region_key: String,

    suppress_admin_warning: bool,

    auto_convert_png: bool,

    auto_convert_dds: bool,

    #[serde(default = "default_true")]

    fetch_remote_salts: bool,

    #[serde(default = "default_true")]
    app_update_check: bool,

    #[serde(default)]
    app_auto_update: bool,
    /// Startup: reinstall website mods whose catalog version changed.
    #[serde(default)]
    mods_auto_update: bool,
    /// Startup: launch the game once the update steps finish.
    #[serde(default)]
    launcher_auto_launch: bool,

    /// Startup: launch all logged-in profiles when auto-launch is enabled.
    #[serde(default)]
    launcher_auto_launch_all: bool,

    /// Hide the window to the tray once the game has launched.
    #[serde(default)]
    launcher_minimize_on_launch: bool,

    list_full_sequence: bool,

    pack_wrap_data: bool,

    #[serde(default = "default_true")]

    list_auto_expand: bool,

    #[serde(default = "default_select_mode")]

    list_auto_select: String,

    #[serde(default)]

    startup_path: String,

    #[serde(default = "default_write_salt")]

    write_salt: String,

    #[serde(default)]

    audio_autoplay: bool,

    #[serde(default)]

    audio_loop: bool,

    #[serde(default = "default_wrap_mode")]

    pack_wrap_mode: String,

    #[serde(default)]

    associate_dds: bool,

    #[serde(default)]

    associate_pmg: bool,

    #[serde(default)]

    associate_xmlcompiled: bool,

    #[serde(default = "default_pack_v1_version")]

    pack_v1_version: u32,

    #[serde(default)]

    sequence_ignore_list: Vec<String>,

    #[serde(default)]

    auto_convert_features: bool,

    #[serde(default)]

    auto_convert_pmg: bool,

    #[serde(default)]

    theme_overrides: serde_json::Value,

    #[serde(default)]

    custom_themes: serde_json::Value,

    /// Window layout: sidebar collapsed, list width, console and 3D view heights.
    #[serde(default)]
    ui_layout: serde_json::Value,

    #[serde(default)]

    patcher_game_path: String,

    #[serde(default)]

    patcher_hyddwn_enabled: bool,

    #[serde(default = "default_hyddwn_url")]

    patcher_hyddwn_url: String,
    #[serde(default)]

    patcher_auto_update: bool,
    #[serde(default = "default_true")]
    patcher_check_on_start: bool,
    #[serde(default = "default_true")]
    patcher_focus_while_patching: bool,
    /// Profile list shows time signed in (true) or session time left (false).
    #[serde(default = "default_true")]
    launcher_show_time_logged_in: bool,
    /// Assume 8 h (browser) / 24 h (other) when Nexon gives no session expiry.
    #[serde(default)]
    launcher_session_fallback: bool,

    #[serde(default)]

    patcher_focus_on_start: bool,

    #[serde(default = "default_max_workers")]

    patcher_max_workers: u32,

    #[serde(default)]

    patcher_run_elevated: bool,

    /// Launcher servers the Server dropdown offers besides the official one:
    /// [{ id, name, login_ip, login_port, chat_ip, chat_port }].
    #[serde(default)]

    launcher_servers: Vec<serde_json::Value>,

    /// Selected launcher server id; empty = official Nexon servers.
    #[serde(default)]

    launcher_server_id: String,

    #[serde(default)]

    launch_use_nexon_launcher: bool,

    #[serde(default)]

    launch_cmd_override: String,

    #[serde(default)]

    pre_patch_cmd: String,

    #[serde(default)]
    post_patch_cmd: String,

    /// Set once the legacy hook/ignore fields above were moved into the shared
    /// config (and blanked here), so clearing them there doesn't bring them back.
    #[serde(default)]
    shared_config_migrated: bool,

    /// Run the REST API (same as `mabi-patcher serve`, loopback only) while the app is open.
    #[serde(default)]
    api_enabled: bool,

    #[serde(default = "default_api_port")]
    api_port: u16,

    /// Nexon product id used by every patch/launch/auth call (advanced; default 10200).
    #[serde(default = "default_product_id")]
    product_id: u32,

    /// Hide to the system tray instead of exiting when the window is closed.
    #[serde(default)]
    minimize_to_tray: bool,

    /// Mirror the uotiara installer's mod checkboxes (registry) with the
    /// website mods in `mods/web/`, both ways.
    #[serde(default = "default_true")]
    uotiara_sync: bool,

    #[serde(default)]
    mod_install_data: bool,

    #[serde(default = "default_true")]
    mod_install_it: bool,

    #[serde(default)]
    mod_install_pack: bool,

    #[serde(default = "default_true")]
    mod_install_mod_files: bool,

    #[serde(default = "default_true")]

    parallel_ops: bool,

    /// Last main-window position/size, stored with the other settings in config.json
    /// (previously a separate window_state.json file). Written by the window-state
    /// writer and preserved across settings saves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    window_state: Option<window_state::WindowState>,

}



impl Default for Config {

    fn default() -> Self {

        Self {

            theme: "sky-dark".to_string(),

            locale: "en".to_string(),

            log_level: "info".to_string(),

            associate_it: true,

            associate_pack: false,

            associate_it_full: false,

            startup_auto_extract: true,

            startup_auto_switch: true,

            salt_history: vec!["@6QeTuOaDgJlZcBm#9".to_string()],

            last_key: "@6QeTuOaDgJlZcBm#9".to_string(),

            region_key: "data.it".to_string(),

            suppress_admin_warning: false,

            auto_convert_png: false,

            auto_convert_dds: false,

            fetch_remote_salts: true,
            app_update_check: true,
            app_auto_update: false,
            mods_auto_update: false,
            launcher_auto_launch: false,
            launcher_auto_launch_all: false,
            launcher_minimize_on_launch: false,

            list_full_sequence: false,

            pack_wrap_data: true,

            list_auto_expand: true,

            list_auto_select: "none".to_string(),

            startup_path: String::new(),

            write_salt: "})wWb4?-sVGHNoPKpc".to_string(),

            audio_autoplay: false,

            audio_loop: false,

            pack_wrap_mode: "ask".to_string(),

            associate_dds: false,

            associate_pmg: false,

            associate_xmlcompiled: false,

            pack_v1_version: 999,

            sequence_ignore_list: Vec::new(),

            auto_convert_features: false,

            auto_convert_pmg: false,

            theme_overrides: serde_json::Value::Object(serde_json::Map::new()),

            custom_themes: serde_json::Value::Object(serde_json::Map::new()),
            ui_layout: serde_json::Value::Object(serde_json::Map::new()),

            patcher_game_path: String::new(),

            patcher_hyddwn_enabled: false,

            patcher_hyddwn_url: default_hyddwn_url(),
            patcher_auto_update: false,
            patcher_check_on_start: true,
            patcher_focus_while_patching: true,
            launcher_show_time_logged_in: true,
            launcher_session_fallback: false,

            patcher_focus_on_start: false,

            patcher_max_workers: 10,

            patcher_run_elevated: false,

            launcher_servers: Vec::new(),

            launcher_server_id: String::new(),

            launch_use_nexon_launcher: false,

            launch_cmd_override: String::new(),

            pre_patch_cmd: String::new(),
            post_patch_cmd: String::new(),
            shared_config_migrated: false,
            api_enabled: false,
            api_port: api::DEFAULT_PORT,
            product_id: default_product_id(),
            minimize_to_tray: false,
            uotiara_sync: true,
            mod_install_data: false,
            mod_install_it: true,
            mod_install_pack: false,
            mod_install_mod_files: true,

            parallel_ops: true,

            window_state: None,

        }

    }

}



#[derive(Serialize, Deserialize, Clone)]

pub struct AggregateEntry {

    pub name: String,

    pub source_archive: String,

    pub salt_used: String,

    pub entries_salt_used: String,

    pub size: u64,

    pub raw_size: u32,

    pub offset: u32,

    pub checksum: u32,

    pub flags: u32,

    pub iv0: u32,

    pub h_off: u64,

    pub mode: String, // "Sub" or "Xor"

}



struct FlushOnWrite<W: Write>(W);

impl<W: Write> Write for FlushOnWrite<W> {

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {

        let n = self.0.write(buf)?;

        let _ = self.0.flush();

        Ok(n)

    }

    fn flush(&mut self) -> std::io::Result<()> { self.0.flush() }

}



fn init_logging(app: &tauri::AppHandle, level: &str) {

    let filter = match level.to_lowercase().as_str() {

        "error" => log::LevelFilter::Error,

        "warn" => log::LevelFilter::Warn,

        "debug" => log::LevelFilter::Debug,

        "trace" => log::LevelFilter::Trace,

        _ => log::LevelFilter::Info,

    };



    let mut loggers: Vec<Box<dyn simplelog::SharedLogger>> = Vec::new();

    let config = simplelog::ConfigBuilder::new()

        .set_thread_level(log::LevelFilter::Off)

        .set_target_level(log::LevelFilter::Off)

        .set_location_level(log::LevelFilter::Off)

        .build();

    

    // Console

    loggers.push(simplelog::TermLogger::new(filter, config.clone(), simplelog::TerminalMode::Mixed, simplelog::ColorChoice::Auto));

    

    // UI Terminal

    let buffer = Arc::new(Mutex::new(String::new()));

    loggers.push(simplelog::WriteLogger::new(filter, config.clone(), TauriEventWriter { app_handle: app.clone(), buffer }));

    

    // Persistent log.txt next to the executable â€” always at Info so all activity is captured

    // Daily persistent log: <exe dir>\Logs\mabi-patcher\mp_<YYYY-MM-DD>.txt (always at Info
    // so all activity is captured; one file per local day, appended across runs).
    let log_path_result = Some(mabi_pack2::launcher::default_log_path());
    if let Some(ref log_path) = log_path_result {
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    if let Some(ref log_path) = log_path_result {

        match OpenOptions::new().append(true).create(true).open(log_path) {

            Ok(mut f) => {

                let now = chrono::Local::now();

                let date_str = now.format("%Y-%m-%d %H:%M:%S %z");

                let secs = std::time::SystemTime::now()

                    .duration_since(std::time::UNIX_EPOCH)

                    .map(|d| d.as_secs()).unwrap_or(0);

                let _ = writeln!(f, "\n========== mabi-pack2 started ({}, unix={}) log={} ==========", date_str, secs, log_path.display());

                loggers.push(simplelog::WriteLogger::new(log::LevelFilter::Info, config, FlushOnWrite(f)));

            }

            Err(e) => eprintln!("[mabi-pack2] Cannot open log at {:?}: {}", log_path, e),

        }

    }



    let _ = simplelog::CombinedLogger::init(loggers);



    // Store log path in app state so log_to_file command can append JS-side messages directly

    if let Some(log_path) = log_path_result {

        app.manage(LogFilePath(log_path));

    }

}



fn get_config_path(app: &tauri::AppHandle) -> PathBuf {

    // Portable mode: if config.json exists next to the exe, use it.

    if let Ok(exe) = std::env::current_exe() {

        let portable = exe.with_file_name("config.json");

        if portable.exists() {

            return portable;

        }

    }

    // AppData default

    let mut path = app.path().app_config_dir().unwrap_or_else(|_| {

        #[cfg(target_os = "windows")]

        { PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("mabi-pack2") }

        #[cfg(not(target_os = "windows"))]

        { PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".mabi-pack2") }

    });

    let _ = fs::create_dir_all(&path);

    path.push("config.json");

    path

}

/// Decode config.json bytes into text, tolerating the BOMs Windows editors add:
/// UTF-8 with BOM (Notepad / PowerShell) and UTF-16 LE/BE (older editors). Plain
/// UTF-8 passes through unchanged. Returns None for undecodable bytes.
fn decode_config_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(rest.to_vec()).ok();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 { return None; }
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16(&units).ok();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if rest.len() % 2 != 0 { return None; }
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16(&units).ok();
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// Read config.json as text with BOM tolerance (see decode_config_bytes).
fn read_config_text(path: &std::path::Path) -> std::io::Result<String> {
    let bytes = fs::read(path)?;
    decode_config_bytes(&bytes).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "config.json is not valid UTF-8/UTF-16 text")
    })
}

/// Parse config.json text: strip any leftover BOM/whitespace, treat an empty file as
/// defaults (there are no settings to lose), and return None when JSON is invalid.
fn parse_config_text(text: &str) -> Option<Config> {
    let cleaned = text.trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Some(Config::default());
    }
    serde_json::from_str::<Config>(cleaned).ok()
}

#[tauri::command]

fn get_config_path_str(app: tauri::AppHandle) -> String {

    get_config_path(&app).to_string_lossy().to_string()

}



#[tauri::command]

fn get_appdata_config_path(app: tauri::AppHandle) -> String {

    let mut path = app.path().app_config_dir().unwrap_or_else(|_| {

        PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("mabi-pack2")

    });

    let _ = fs::create_dir_all(&path);

    path.push("config.json");

    path.to_string_lossy().to_string()

}



#[tauri::command]

fn get_portable_config_path() -> String {

    std::env::current_exe()

        .map(|p| p.with_file_name("config.json").to_string_lossy().to_string())

        .unwrap_or_default()

}



#[tauri::command]

fn is_portable_mode() -> bool {

    std::env::current_exe()

        .map(|p| p.with_file_name("config.json").exists())

        .unwrap_or(false)

}



#[tauri::command]

fn set_portable_mode(app: tauri::AppHandle, enable: bool) -> Result<(), String> {

    let appdata_path = {

        let mut p = app.path().app_config_dir().unwrap_or_else(|_| {

            PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("mabi-pack2")

        });

        let _ = fs::create_dir_all(&p);

        p.push("config.json");

        p

    };

    let portable_path = std::env::current_exe()

        .map(|p| p.with_file_name("config.json"))

        .map_err(|e| e.to_string())?;



    if enable {

        // Move config to exe dir (portable)

        if appdata_path.exists() && !portable_path.exists() {

            fs::copy(&appdata_path, &portable_path).map_err(|e| e.to_string())?;

        } else if !portable_path.exists() {

            // Write defaults to portable path

            let content = serde_json::to_string_pretty(&Config::default()).map_err(|e| e.to_string())?;

            fs::write(&portable_path, content).map_err(|e| e.to_string())?;

        }

    } else {

        // Move config back to AppData

        if portable_path.exists() {

            fs::copy(&portable_path, &appdata_path).map_err(|e| e.to_string())?;

            fs::remove_file(&portable_path).map_err(|e| e.to_string())?;

        }

    }

    Ok(())

}

#[tauri::command]
/// Restart the application.
fn app_restart(app: tauri::AppHandle) -> Result<(), String> {
    app.restart();
    Ok(())
}

#[tauri::command]
fn reset_config(app: tauri::AppHandle) {

    let path = get_config_path(&app);
    let _guard = config_write_guard();
    let _ = fs::remove_file(legacy_window_state_path(&path));

    if let Err(e) = write_config_file(&path, &Config::default()) {
        warn!("[GUI] Could not reset config at {}: {}", path.display(), e);
    }

}



#[tauri::command]

fn get_config(app: tauri::AppHandle) -> Config {

    let path = get_config_path(&app);

    match read_config_text(&path) {

        Ok(text) => parse_config_text(&text).unwrap_or_else(|| Config::default()),

        Err(_) => Config::default(),

    }

}



#[tauri::command]

fn save_config(app: tauri::AppHandle, mut config: Config) {

    let path = get_config_path(&app);

    // The frontend may still hold a copy loaded before the shared-config migration:
    // never undo the migration marker or write the moved legacy values back.
    let migrated_on_disk = read_config_text(&path).ok()
        .and_then(|t| {
            let cleaned = t.trim_start_matches('\u{feff}').trim();
            if cleaned.is_empty() { None } else { serde_json::from_str::<serde_json::Value>(cleaned).ok() }
        })
        .and_then(|v| v["shared_config_migrated"].as_bool())
        .unwrap_or(false);
    if migrated_on_disk || config.shared_config_migrated {
        config.shared_config_migrated = true;
        config.pre_patch_cmd.clear();
        config.post_patch_cmd.clear();
    }

    let _guard = config_write_guard();

    // The window-state writer owns window_state; keep the newest geometry from disk so
    // a settings save from a stale frontend copy cannot roll it back.
    if let Some(old) = read_config_file(&path) {
        if old.window_state.is_some() {
            config.window_state = old.window_state;
        }
    }

    if let Err(e) = write_config_file(&path, &config) {
        warn!("[GUI] Could not save config to {}: {}", path.display(), e);
    }

}



#[tauri::command]

fn set_config(app: tauri::AppHandle, config: Config) {

    // Keep max_level at Info so the file logger (always at Info) continues to receive messages

    // regardless of the UI log level the user selected.

    log::set_max_level(log::LevelFilter::Info);

    apply_runtime_settings(&app, &config);

    save_config(app, config);

}

/// Whether a "Start with Windows" (HKCU Run) entry exists for mabi-patcher.
#[tauri::command]
fn get_start_with_windows() -> bool {
    mabi_pack2::launcher::autostart::is_enabled()
}

/// Add/remove the Run entry: the quoted exe path plus `--minimized` (starts in the tray).
#[tauri::command]
fn set_start_with_windows(enabled: bool) -> Result<(), String> {
    mabi_pack2::launcher::autostart::set_enabled(enabled).map_err(|e| e.to_string())
}

/// Push settings that live outside the config file into the running process:
/// the Nexon product id and the minimize-to-tray behaviour (+ tray icon visibility).
fn apply_runtime_settings(app: &tauri::AppHandle, config: &Config) {
    mabi_pack2::launcher::auth::set_product_id(config.product_id);
    // Minimize-to-tray relies on a visible tray icon; on Linux (GNOME without an
    // AppIndicator extension) the icon never appears, so the window would be lost.
    MINIMIZE_TO_TRAY.store(cfg!(windows) && config.minimize_to_tray, std::sync::atomic::Ordering::Relaxed);
    #[cfg(windows)]
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        // A --minimized start lives in the tray until the window shows; hiding the
        // icon then would leave no way to open it.
        let args: Vec<String> = std::env::args().skip(1).collect();
        let in_tray = mabi_pack2::launcher::autostart::wants_minimized(&args)
            && app.get_window("main").map(|w| !w.is_visible().unwrap_or(true)).unwrap_or(false);
        // After hide_to_tray the icon is the only way back to the window.
        let hidden = HIDDEN_TO_TRAY.load(std::sync::atomic::Ordering::Relaxed);
        let _ = tray.set_visible(config.minimize_to_tray || in_tray || hidden);
    }
}



#[tauri::command]

fn drain_log_buffer() -> Vec<(String, String)> {

    FRONTEND_READY.store(true, std::sync::atomic::Ordering::Relaxed);

    let mut buf = pending_logs().lock().unwrap();

    std::mem::take(&mut *buf)

}



#[tauri::command]

fn log_to_file(app: tauri::AppHandle, level: String, message: String) {

    if let Some(state) = app.try_state::<LogFilePath>() {

        if let Ok(mut f) = OpenOptions::new().append(true).create(true).open(&state.0) {

            let ts = chrono::Utc::now().format("%H:%M:%S").to_string();
                let line = format!("{} [{}] [UI] {}", ts, level.to_uppercase(), message);
                let _ = writeln!(f, "{}", line);
                println!("{}", line);

            let _ = f.flush();

        }

    }

}



#[tauri::command]

fn is_ran_as_admin() -> bool {

    #[cfg(target_os = "windows")]

    {

        use std::ptr;

        use winapi::um::processthreadsapi::OpenProcessToken;

        use winapi::um::processthreadsapi::GetCurrentProcess;

        use winapi::um::securitybaseapi::GetTokenInformation;

        use winapi::um::winnt::{TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};



        let mut token = ptr::null_mut();

        unsafe {

            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 {

                let mut elevation: winapi::um::winnt::TOKEN_ELEVATION = std::mem::zeroed();

                let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;

                if GetTokenInformation(token, TokenElevation, &mut elevation as *mut _ as *mut _, size, &mut size) != 0 {

                    return elevation.TokenIsElevated != 0;

                }

            }

        }

    }

    false

}



#[tauri::command]

fn wipe_registry_associations() -> Result<(), String> {

    #[cfg(target_os = "windows")]

    {

        use winreg::RegKey;

        use winreg::enums::*;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        let base = "Software\\Classes";

        for key in [".it", ".pack", ".dds", ".pmg", ".compiled",

                    "mabi-pack2.archive", "mabi-pack2.archive.v1",

                    "mabi-pack2.dds", "mabi-pack2.pmg", "mabi-pack2.compiled"] {

            let _ = hkcu.delete_subkey_all(format!("{}\\{}", base, key));

        }

        #[link(name = "shell32")]

        extern "system" { fn SHChangeNotify(wEventId: i32, uFlags: u32, dwItem1: *const std::ffi::c_void, dwItem2: *const std::ffi::c_void); }

        unsafe { SHChangeNotify(0x08000000i32, 0x0000u32, std::ptr::null(), std::ptr::null()); }

    }

    Ok(())

}



#[tauri::command]

async fn register_associations(it: bool, pack: bool, it_full: bool, it_desc: String, pack_desc: String, it_full_desc: String, dds: bool, pmg: bool, xmlcompiled: bool) -> Result<(), String> {

    #[cfg(target_os = "windows")]

    {

        use winreg::RegKey;

        use winreg::enums::*;



        let is_admin = is_ran_as_admin();

        let root = if is_admin {

            RegKey::predef(HKEY_LOCAL_MACHINE)

        } else {

            RegKey::predef(HKEY_CURRENT_USER)

        };



        let base_path = "Software\\Classes";



        let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;

        let exe_str = exe_path.to_string_lossy();



        let icon_val = format!("\"{}\",0", exe_str);

        let open_cmd_val = format!("\"{}\" \"%1\"", exe_str);



        if it {

            let (key, _) = root.create_subkey(format!("{}\\.it", base_path)).map_err(|e| e.to_string())?;

            key.set_value("", &"mabi-pack2.archive").map_err(|e| e.to_string())?;

            let (prog_key, _) = root.create_subkey(format!("{}\\mabi-pack2.archive", base_path)).map_err(|e| e.to_string())?;

            prog_key.set_value("", &it_desc).map_err(|e| e.to_string())?;

            prog_key.set_value("DefaultIcon", &icon_val).map_err(|e| e.to_string())?;

            let (open_verb, _) = prog_key.create_subkey("shell\\open").map_err(|e| e.to_string())?;

            open_verb.set_value("", &it_desc).map_err(|e| e.to_string())?;

            open_verb.set_value("Icon", &icon_val).map_err(|e| e.to_string())?;

            let (open_cmd, _) = open_verb.create_subkey("command").map_err(|e| e.to_string())?;

            open_cmd.set_value("", &open_cmd_val).map_err(|e| e.to_string())?;



            if it_full {

                let (full_key, _) = prog_key.create_subkey("shell\\open_full").map_err(|e| e.to_string())?;

                full_key.set_value("", &it_full_desc).map_err(|e| e.to_string())?;

                full_key.set_value("Icon", &icon_val).map_err(|e| e.to_string())?;

                let (full_cmd_key, _) = full_key.create_subkey("command").map_err(|e| e.to_string())?;

                full_cmd_key.set_value("", &format!("\"{}\" \"%1\" --full", exe_str)).map_err(|e| e.to_string())?;

            } else {

                let _ = prog_key.delete_subkey_all("shell\\open_full");

            }

        }

        if pack {

            let (key, _) = root.create_subkey(format!("{}\\.pack", base_path)).map_err(|e| e.to_string())?;

            key.set_value("", &"mabi-pack2.archive.v1").map_err(|e| e.to_string())?;

            let (prog_key, _) = root.create_subkey(format!("{}\\mabi-pack2.archive.v1", base_path)).map_err(|e| e.to_string())?;

            prog_key.set_value("", &pack_desc).map_err(|e| e.to_string())?;

            prog_key.set_value("DefaultIcon", &icon_val).map_err(|e| e.to_string())?;

            let (open_verb, _) = prog_key.create_subkey("shell\\open").map_err(|e| e.to_string())?;

            open_verb.set_value("", &pack_desc).map_err(|e| e.to_string())?;

            open_verb.set_value("Icon", &icon_val).map_err(|e| e.to_string())?;

            let (open_cmd, _) = open_verb.create_subkey("command").map_err(|e| e.to_string())?;

            open_cmd.set_value("", &open_cmd_val).map_err(|e| e.to_string())?;

        }



        for (enabled, ext, progid, desc) in [

            (dds, ".dds", "mabi-pack2.dds", "Mabinogi DDS Texture"),

            (pmg, ".pmg", "mabi-pack2.pmg", "Mabinogi PMG Model"),

            (xmlcompiled, ".compiled", "mabi-pack2.compiled", "Mabinogi Compiled XML"),

        ] {

            if enabled {

                let (key, _) = root.create_subkey(format!("{}\\{}", base_path, ext)).map_err(|e| e.to_string())?;

                key.set_value("", &progid).map_err(|e| e.to_string())?;

                let (prog_key, _) = root.create_subkey(format!("{}\\{}", base_path, progid)).map_err(|e| e.to_string())?;

                prog_key.set_value("", &desc).map_err(|e| e.to_string())?;

                prog_key.set_value("DefaultIcon", &icon_val).map_err(|e| e.to_string())?;

                let (open_verb, _) = prog_key.create_subkey("shell\\open").map_err(|e| e.to_string())?;

                open_verb.set_value("", &desc).map_err(|e| e.to_string())?;

                open_verb.set_value("Icon", &icon_val).map_err(|e| e.to_string())?;

                let (open_cmd, _) = open_verb.create_subkey("command").map_err(|e| e.to_string())?;

                open_cmd.set_value("", &open_cmd_val).map_err(|e| e.to_string())?;

            }

        }



        #[link(name = "shell32")]

        extern "system" {

            fn SHChangeNotify(wEventId: i32, uFlags: u32, dwItem1: *const std::ffi::c_void, dwItem2: *const std::ffi::c_void);

        }

        const SHCNE_ASSOCCHANGED: i32 = 0x08000000;

        const SHCNF_IDLIST: u32 = 0x0000;



        unsafe {

            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, std::ptr::null(), std::ptr::null());

        }

    }

    Ok(())

}



#[tauri::command]

fn request_elevation() {

    #[cfg(target_os = "windows")]

    {

        use std::os::windows::ffi::OsStrExt;

        use winapi::um::shellapi::ShellExecuteW;

        use winapi::um::winuser::SW_SHOWNORMAL;



        if let Ok(exe) = std::env::current_exe() {

            let args: Vec<String> = std::env::args().skip(1).collect();

            let args_str = args.join(" ");

            

            let operation: Vec<u16> = std::ffi::OsStr::new("runas").encode_wide().chain(Some(0)).collect();

            let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();

            let parameters: Vec<u16> = std::ffi::OsStr::new(&args_str).encode_wide().chain(Some(0)).collect();



            unsafe {

                ShellExecuteW(

                    std::ptr::null_mut(),

                    operation.as_ptr(),

                    file.as_ptr(),

                    parameters.as_ptr(),

                    std::ptr::null(),

                    SW_SHOWNORMAL,

                );

            }

            std::process::exit(0);

        }

    }

}



#[derive(Serialize, Deserialize, Clone)]

pub struct ArchiveDetails {

    pub file_count: u32,

    pub salt: String,

    pub iv0: u32,

    pub header_offset: u64,

}



#[derive(Serialize, Deserialize, Clone)]

pub struct PackListResponse {

    pub entries: Vec<AggregateEntry>,

    pub details: ArchiveDetails,

}



#[tauri::command]

async fn list_sequence_contents(app: tauri::AppHandle, folder: String, key: Option<String>) -> Result<PackListResponse, String> {

    let f_path = if folder.is_empty() { ".".to_string() } else { folder };

    info!("[GUI] Listing sequence set in: {}", f_path);

    let config = get_config(app.clone());

    let salts = load_salts();

    let mut all_entries = Vec::new();



    let ignore_set: std::collections::HashSet<String> = config.sequence_ignore_list.iter()

        .map(|s| s.trim().to_lowercase())

        .filter(|s| !s.is_empty())

        .collect();



    if let Ok(paths) = fs::read_dir(&f_path) {

        let mut files: Vec<_> = paths.filter_map(|e| e.ok())

            .filter(|e| {

                let n = e.file_name().to_string_lossy().to_lowercase();

                (n.ends_with(".it") || n.ends_with(".pack")) && !ignore_set.contains(&n)

            })

            .collect();

        files.sort_by_key(|e| e.file_name());

        let total = files.len();



        use tauri::Emitter;

        for (i, entry) in files.iter().enumerate() {

            let path = entry.path();

            let path_str = path.to_string_lossy().into_owned();

            let fname = entry.file_name().to_string_lossy().into_owned();

            let is_it = path_str.to_lowercase().ends_with(".it");



            let _ = app.emit("progress", ProgressPayload {

                current: i + 1,

                total,

                msg: format!("Scanning {} ({}/{})", fname, i + 1, total),

            });



            if is_it {

                let cli_key = if key.as_ref().map_or(true, |k| k.is_empty()) { None } else { key.clone() };

                let listed = common_ext::run_list_with_key_search_data(&path_str, cli_key, &salts, Some(config.region_key.clone()));
                if let Err(e) = &listed {
                    match mabi_pack2::placeholder_archive_size(&path_str) {
                        Some(n) => log::info!("[GUI_LIST] {}", mabi_pack2::placeholder_archive_note(&path_str, n)),
                        None => log::warn!("[GUI_LIST] {} ({})", mabi_pack2::header_search_failed_message(&path_str, salts.len()), e),
                    }
                }
                if let Ok((entries, salt, entries_salt, iv0, h_off, mode, _c_off)) = listed {

                    let mode_str = match mode {

                        encryption::Snow2Mode::Sub => "Sub",

                        encryption::Snow2Mode::Xor => "Xor",

                        encryption::Snow2Mode::ModernBE => "ModernBE",

                        encryption::Snow2Mode::ModernLE => "ModernLE",

                        encryption::Snow2Mode::LegacyBE => "LegacyBE",

                        encryption::Snow2Mode::LegacyLE => "LegacyLE",

                    };

                    for e in entries {

                        all_entries.push(AggregateEntry {

                            name: e.name, source_archive: path_str.clone(), salt_used: salt.clone(), entries_salt_used: entries_salt.clone(),

                            size: e.original_size as u64, raw_size: e.raw_size,

                            offset: e.offset, checksum: e.checksum, flags: e.flags,

                            iv0, h_off, mode: mode_str.to_string(),

                        });

                    }

                }

            } else {

                if let Ok(entries) = pack_v1::run_list_v1_data(&path_str) {

                    for e in entries {

                        all_entries.push(AggregateEntry {

                            name: e.name, source_archive: path_str.clone(), salt_used: "N/A".into(), entries_salt_used: "N/A".into(),

                            size: e.original_size as u64, raw_size: e.raw_size,

                            offset: e.offset, checksum: e.checksum, flags: e.flags,

                            iv0: 0, h_off: 0, mode: "Sub".to_string(),

                        });

                    }

                }

            }

        }

    }



    // Deduplicate: archives were processed in ascending name order (data.it â†’ data_001.it â†’ data_002.itâ€¦)

    // so later entries overwrite earlier ones, meaning the highest-numbered archive's copy wins.

    // Normalize backslashes â†’ forward slashes so duplicate entries with mixed separators collapse.

    let mut deduped: std::collections::HashMap<String, AggregateEntry> = std::collections::HashMap::new();

    for mut entry in all_entries {

        if entry.name.contains('\\') { entry.name = entry.name.replace('\\', "/"); }

        let key = entry.name.clone();

        deduped.insert(key, entry);

    }

    let mut all_entries: Vec<AggregateEntry> = deduped.into_values().collect();

    all_entries.sort_by(|a, b| a.name.cmp(&b.name));



    let count = all_entries.len() as u32;

    Ok(PackListResponse {

        entries: all_entries,

        details: ArchiveDetails { file_count: count, salt: "SEQUENCE".into(), iv0: 0, header_offset: 0 }

    })

}



#[tauri::command]

async fn list_pack_contents(app: tauri::AppHandle, input: String, key: Option<String>) -> Result<PackListResponse, String> {

    info!("[GUI] Listing archive: {}", input);

    let config = get_config(app);

    let salts = load_salts();

    

    if input.to_lowercase().ends_with(".pack") { 

        match pack_v1::run_list_v1_data(&input) {

            Ok(data_entries) => {

                let entries = data_entries.into_iter().map(|e| AggregateEntry {

                    name: e.name, source_archive: input.clone(), salt_used: "N/A".into(), entries_salt_used: "N/A".into(),

                    size: e.original_size as u64, raw_size: e.raw_size, offset: e.offset, checksum: e.checksum, flags: e.flags,

                    iv0: 0, h_off: 0, mode: "Sub".to_string()

                }).collect::<Vec<_>>();

                let count = entries.len() as u32;

                return Ok(PackListResponse {

                    entries,

                    details: ArchiveDetails { file_count: count, salt: "UNENCRYPTED".into(), iv0: 0, header_offset: 0 }

                });

            },

            Err(e) => return Err(format!("Failed to list legacy .pack: {}", e))

        }

    }

    

    let cli_key = if key.as_ref().map_or(true, |k| k.is_empty()) { None } else { key };

    

    match common_ext::run_list_with_key_search_data(&input, cli_key, &salts, Some(config.region_key)) {

        Ok((entries, salt, entries_salt, iv0, h_off, mode, _c_off)) => {

            let mode_str = match mode {

                encryption::Snow2Mode::Sub => "Sub",

                encryption::Snow2Mode::Xor => "Xor",

                encryption::Snow2Mode::ModernBE => "ModernBE",

                encryption::Snow2Mode::ModernLE => "ModernLE",

                encryption::Snow2Mode::LegacyBE => "LegacyBE",

                encryption::Snow2Mode::LegacyLE => "LegacyLE",

            };

            let agg_entries: Vec<AggregateEntry> = entries.into_iter().map(|e| {

                let name = if e.name.contains('\\') { e.name.replace('\\', "/") } else { e.name };

                AggregateEntry {

                    name, source_archive: input.clone(), salt_used: salt.clone(), entries_salt_used: entries_salt.clone(),

                    size: e.original_size as u64, raw_size: e.raw_size,

                    offset: e.offset, checksum: e.checksum, flags: e.flags,

                    iv0, h_off, mode: mode_str.to_string(),

                }

            }).collect();

            let count = agg_entries.len() as u32;

            Ok(PackListResponse {

                entries: agg_entries,

                details: ArchiveDetails { file_count: count, salt, iv0, header_offset: h_off }

            })

        },

        Err(e) => match mabi_pack2::placeholder_archive_size(&input) {
            // Nexon's 1 KiB placeholder slots: an empty archive, not an error.
            Some(n) => {
                log::info!("[GUI_LIST] {}", mabi_pack2::placeholder_archive_note(&input, n));
                Ok(PackListResponse {
                    entries: Vec::new(),
                    details: ArchiveDetails { file_count: 0, salt: String::new(), iv0: 0, header_offset: 0 },
                })
            }
            None => Err(format!("{} ({})", mabi_pack2::header_search_failed_message(&input, salts.len()), e)),
        },

    }

}



#[derive(serde::Serialize, Clone)]

struct ProgressPayload {

    current: usize,

    total: usize,

    msg: String,

}



#[tauri::command]

fn check_data_folder(path: String) -> bool {

    let p = Path::new(&path);

    if p.file_name().map(|n| n.to_string_lossy().to_lowercase() == "data").unwrap_or(false) {

        return true;

    }

    if let Ok(entries) = fs::read_dir(p) {

        for entry in entries.filter_map(|e| e.ok()) {

            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {

                if entry.file_name().to_string_lossy().to_lowercase() == "data" {

                    return true;

                }

            }

        }

    }

    false

}



#[tauri::command]

fn detect_data_prefix(path: String) -> Option<String> {

    let normalized = path.replace('/', "\\");

    let lower = normalized.to_lowercase();

    // Match \data\ segment anywhere in the path

    if let Some(idx) = lower.find("\\data\\") {

        let from_data = &normalized[idx + 1..]; // "data\gfx\gui\..."

        return Some(from_data.trim_end_matches('\\').to_string());

    }

    // Path ends with \data (the selected folder itself is named "data")

    if lower.ends_with("\\data") || lower == "data" {

        return Some("data".to_string());

    }

    None

}



#[tauri::command]

async fn create_archive(app: tauri::AppHandle, input: String, output: String, key: String, formats: Vec<String>, iv: Option<u32>, path_prefix: Option<String>, options: Option<pack::PackOptions>) -> Result<(), String> {

    let config = get_config(app.clone());
    let options = options.unwrap_or_default();
    let (input, path_prefix) = if output.to_lowercase().ends_with(".pack") {
        (input, path_prefix)
    } else {
        pack::resolve_gui_pack_source(&input, path_prefix)
    };
    if !output.to_lowercase().ends_with(".pack") {
        pack::validate_pack_request(&input, &output, path_prefix.as_deref(), options.confirm_native_name)
            .map_err(|e| { log::error!("[GUI] Packing validation failed: {}", e); e.to_string() })?;
    }

    let prefix = path_prefix.as_deref();

    info!("[GUI] Creating archive: {} -> {} (IV={:?}, Prefix={:?})", input, output, iv, prefix);

    let fmts: Vec<&str> = formats.iter().map(|s| s.as_str()).collect();

    let actual_iv = iv.unwrap_or(0);



    use tauri::Emitter;

    let app_clone = app.clone();

    let cb = move |current: usize, total: usize, msg: &str| {

        let _ = app_clone.emit("progress", ProgressPayload { current, total, msg: msg.to_string() });        

    };



    if let Some(parent) = Path::new(&output).parent() {

        let _ = fs::create_dir_all(parent);

    }



    if output.to_lowercase().ends_with(".pack") {

        pack_v1::run_pack_v1(&input, &output, config.pack_v1_version).map_err(|e: anyhow::Error| {

            log::error!("[GUI] .pack creation failed: {}", e);

            e.to_string()

        })

    } else {

        pack::run_pack_with_options(&input, &output, &key, fmts, config.auto_convert_dds, actual_iv, prefix, &options, Some(&cb)).map_err(|e: anyhow::Error| {

            log::error!("[GUI] .it creation failed: {}", e);

            e.to_string()

        })

    }

}



#[tauri::command]

async fn extract_file_to(archive: String, entry: String, dest: String, key: Option<String>) -> Result<(), String> {

    if let Some(parent) = Path::new(&dest).parent() {

        let _ = fs::create_dir_all(parent);

    }

    let (data, _iv0, _mode, _) = common_ext::get_entry_data(&archive, &entry, key).map_err(|e| e.to_string())?;

    std::fs::write(&dest, data).map_err(|e| e.to_string())

}



#[tauri::command]

async fn extract_pack_to(app: tauri::AppHandle, input: String, output: String, key: Option<String>, filters: Vec<String>) -> Result<(), String> {

    let config = get_config(app.clone());

    let salts = load_salts();

    use tauri::Emitter;

    let app_clone = app.clone();

    let cb = move |current: usize, total: usize, msg: &str| {

        let _ = app_clone.emit("progress", ProgressPayload { current, total, msg: msg.to_string() });        

    };



    let _ = fs::create_dir_all(&output);



    if input.to_lowercase().ends_with(".pack") {

        pack_v1::run_extract_v1(&input, &output).map_err(|e| format!("Legacy .pack extraction failed: {}", e))

    } else {

        extract::run_extract_with_key_search(&input, &output, key, &salts, filters, Some(config.region_key), config.auto_convert_png, config.auto_convert_features, config.auto_convert_pmg, Some(&cb)).map(|_| ()).map_err(|e| format!("Extraction failed: {}", e))

    }

}



fn try_decode_xml_compiled(data: &[u8]) -> Option<String> {

    fn r16(d: &[u8], p: usize) -> Option<u16> {

        if p + 2 > d.len() { return None; }

        Some(u16::from_le_bytes([d[p], d[p + 1]]))

    }

    fn r32(d: &[u8], p: usize) -> Option<u32> {

        if p + 4 > d.len() { return None; }

        Some(u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]))

    }

    fn xdec(d: &[u8], pos: usize, len: usize) -> Option<String> {

        if pos + len > d.len() { return None; }

        let ok = d[pos..pos + len].iter().all(|&b| {

            let c = b ^ 0x80;

            c >= 0x20 && c <= 0x7E

        });

        if len > 0 && !ok { return None; }

        Some(d[pos..pos + len].iter().map(|&b| (b ^ 0x80) as char).collect())

    }

    fn esc(s: &str) -> String {

        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")

    }



    let mut pos = 0usize;

    let server_count = r16(data, pos)? as usize;

    pos += 2;

    if server_count == 0 || server_count > 200 { return None; }



    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<features_compiled>\n");

    xml.push_str(&format!("  <servers count=\"{}\">\n", server_count));



    for _ in 0..server_count {

        let nl = r16(data, pos)? as usize; pos += 2;

        let name = xdec(data, pos, nl)?; pos += nl;

        let rl = r16(data, pos)? as usize; pos += 2;

        let region = xdec(data, pos, rl)?; pos += rl;

        let sid = r16(data, pos)?; pos += 2;

        if pos >= data.len() { return None; }

        let ch = data[pos]; pos += 1;

        xml.push_str(&format!(

            "    <server name=\"{}\" region=\"{}\" server_id=\"{}\" channel=\"{}\"/>\n",

            esc(&name), esc(&region), sid, ch

        ));

    }

    xml.push_str("  </servers>\n");



    let feature_count = r16(data, pos)? as usize;

    pos += 2;

    if feature_count > 100_000 { return None; }



    xml.push_str(&format!("  <features count=\"{}\">\n", feature_count));



    const LEN_THRESHOLD: usize = 500;

    for _ in 0..feature_count {

        let hash = r32(data, pos)?;

        pos += 4;

        let mut conds: Vec<String> = Vec::new();

        loop {

            if pos + 2 > data.len() { break; }

            let clen = r16(data, pos)? as usize;

            if clen > LEN_THRESHOLD { break; }

            // Check printability BEFORE advancing pos (mirrors Python: break, not error)

            if clen > 0 {

                if pos + 2 + clen > data.len() { break; }

                let printable = data[pos + 2..pos + 2 + clen].iter().all(|&b| {

                    let c = b ^ 0x80;

                    c >= 0x20 && c <= 0x7E

                });

                if !printable { break; }

            }

            pos += 2;

            let s: String = data[pos..pos + clen].iter().map(|&b| (b ^ 0x80) as char).collect();

            pos += clen;

            conds.push(s);

        }

        xml.push_str(&format!("    <feature hash=\"{:#010x}\">\n", hash));

        for (i, c) in conds.iter().enumerate() {

            if !c.is_empty() {

                xml.push_str(&format!("      <cond index=\"{}\">{}</cond>\n", i, esc(c)));

            }

        }

        xml.push_str("    </feature>\n");

    }

    xml.push_str("  </features>\n</features_compiled>\n");

    Some(xml)

}



fn decode_text_bytes(bytes: &[u8]) -> String {

    // Try UTF-8 first (no replacement chars = clean decode)

    if let Ok(s) = std::str::from_utf8(bytes) {

        return s.to_owned();

    }

    // Detect BOM / try common game encodings in order

    let encodings: &[&encoding_rs::Encoding] = &[SHIFT_JIS, EUC_KR, BIG5, WINDOWS_1252];

    for enc in encodings {

        let (cow, _, had_errors) = enc.decode(bytes);

        if !had_errors {

            return cow.into_owned();

        }

    }

    // Last resort: Latin-1 (every byte is a valid codepoint)

    bytes.iter().map(|&b| b as char).collect()

}



#[derive(Serialize, Deserialize, Clone)]

pub struct PreviewData {

    pub name: String,

    pub size: u64,

    pub raw_size: u32,

    pub offset: u32,

    pub checksum: u32,

    pub flags: u32,

    pub file_key: Vec<u8>,

    pub file_type: String,

    pub content_text: Option<String>,

    pub content_image: Option<String>,

    pub raw_bytes: Vec<u8>,

    pub source: String,

    pub salt: String,

    pub full_preview_size: u64,

    pub truncated: bool,

    pub pmg_geometry: Option<PmgGeometry>,

    pub rgn_data: Option<rgn_lib::RgnData>,

}



#[tauri::command]

async fn get_preview_ext(

    archive_path: String,

    entry_name: String,

    key: Option<String>,

    entries_key: Option<String>,

    iv0: Option<u32>,

    h_off: Option<u64>,

    mode: Option<String>

) -> Result<PreviewData, String> {

    let actual_key = match key {

        Some(k) if k.is_empty() || k == "Search/Default" || k == "N/A" || k == "UNENCRYPTED" => None,

        Some(k) => Some(k),

        None => None,

    };

    let actual_entries_key = match entries_key {

        Some(k) if k.is_empty() || k == "Search/Default" || k == "N/A" || k == "UNENCRYPTED" => None,

        Some(k) => Some(k),

        None => None,

    };



    // Use provided metadata if available to bypass search

    let (mut raw_bytes, _discovered_iv0, _actual_mode, ent) = if let (Some(iv), Some(off), Some(m_str)) = (iv0, h_off, mode) {

        let m = match m_str.as_str() {

            "Xor"      => encryption::Snow2Mode::Xor,

            "ModernBE" => encryption::Snow2Mode::ModernBE,

            "ModernLE" => encryption::Snow2Mode::ModernLE,

            "LegacyBE" => encryption::Snow2Mode::LegacyBE,

            "LegacyLE" => encryption::Snow2Mode::LegacyLE,

            _          => encryption::Snow2Mode::Sub,

        };

        common_ext::get_entry_data_exact(&archive_path, &entry_name, actual_key.clone(), actual_entries_key.clone(), iv, off, m).map_err(|e| e.to_string())?

    } else {

        common_ext::get_entry_data(&archive_path, &entry_name, actual_key.clone()).map_err(|e| e.to_string())?

    };



    const MAX_HEX_BYTES: usize = 32 * 1024;         // 32 KB for hex view

    const MAX_AUDIO_BYTES: usize = 8 * 1024 * 1024; // 8 MB for audio playback

    const MAX_ADPCM_INPUT: usize = 2 * 1024 * 1024; // 2 MB ADPCM input â†’ ~8 MB PCM



    let full_preview_size = raw_bytes.len() as u64;

    let file_type_str = common_ext::get_preview_ext(&entry_name).unwrap_or("unknown").to_string();



    let mut preview = PreviewData {

        name: entry_name.clone(),

        size: ent.original_size as u64,

        raw_size: ent.raw_size,

        offset: ent.offset,

        checksum: ent.checksum,

        flags: ent.flags,

        file_key: ent.key.to_vec(),

        file_type: file_type_str,

        content_text: None,

        content_image: None,

        raw_bytes: Vec::new(), // filled after processing below

        source: Path::new(&archive_path).file_name().unwrap_or_default().to_string_lossy().into(),

        salt: actual_key.as_deref().unwrap_or("Search/Default").into(),

        full_preview_size,

        truncated: false,

        pmg_geometry: None,

        rgn_data: None,

    };



    if preview.file_type == "image" {

        match common_ext::get_preview_base64_from_data(&entry_name, &raw_bytes) {

            Ok(b64) => { preview.content_image = Some(b64); },

            Err(e) => {

                warn!("[GUI] Image conversion failed for {}: {}", entry_name, e);

                preview.file_type = "error".to_string();

                preview.content_text = Some(format!("Image decode failed: {}", e));

            }

        }

    } else if preview.file_type == "text" || preview.file_type == "mml" {

        let text_slice = if raw_bytes.len() > MAX_HEX_BYTES {

            preview.truncated = true;

            &raw_bytes[..MAX_HEX_BYTES]

        } else {

            &raw_bytes[..]

        };

        preview.content_text = Some(decode_text_bytes(text_slice));

        if preview.file_type == "mml" { raw_bytes = Vec::new(); }

    } else if preview.file_type == "set" {

        preview.content_text = Some(match parse_set_header_inner(&raw_bytes) {

            Ok(h) if h.is_xml => "XML-format .set file".to_string(),

            Ok(h) => format!(

                "Animation: {} frames, {} bones, {}ms duration\nMagic: {}  Version: {}",

                h.frame_count, h.bone_count, h.duration_ms, h.magic, h.version

            ),

            Err(e) => format!("Unknown .set format: {}", e),

        });

    } else if preview.file_type == "pmg" {

        match parse_pmg_bytes(&raw_bytes) {

            Ok(geo) => {

                info!("[PMG] {}  Â·  {} verts  {} faces", if geo.mesh_name.is_empty() { &entry_name } else { &geo.mesh_name }, geo.vertex_count, geo.face_count);

                preview.pmg_geometry = Some(geo);

            },

            Err(e)  => {

                warn!("[GUI] PMG parse failed for {}: {}", entry_name, e);

                preview.content_text = Some(format!("PMG parse failed: {}", e));

            }

        }

        raw_bytes = Vec::new(); // geometry is in pmg_geometry; no need to ship raw bytes over IPC

    } else if preview.file_type == "rgn" {

        match rgn_lib::parse_rgn(&raw_bytes) {

            Some(rgn) => {

                info!("[RGN] {} v{}  .  {}x{} px  ({} areas)", entry_name, rgn.version, rgn.width, rgn.height, rgn.area_count);

                preview.rgn_data = Some(rgn);

            }

            None => {

                warn!("[GUI] RGN parse failed for {}", entry_name);

                preview.content_text = Some("RGN parse failed - unknown format (see Hex View)".to_string());

            }

        }

        raw_bytes = Vec::new(); // heights are in rgn_data; no need to ship raw bytes over IPC

    } else if preview.file_type == "audio" {

        if entry_name.to_lowercase().ends_with(".wav") {

            if raw_bytes.len() <= MAX_ADPCM_INPUT {

                if let Some(pcm_wav) = decode_ima_adpcm_wav(&raw_bytes) {

                    debug!("[GUI] ADPCM decoded {} â†’ {} bytes for {}", raw_bytes.len(), pcm_wav.len(), entry_name);

                    raw_bytes = pcm_wav;

                }

                // else: PCM format, pass through unchanged

            } else if is_adpcm_wav(&raw_bytes) {

                // Large ADPCM: browser can't play ADPCM natively, don't send unplayable bytes

                let mb = raw_bytes.len() as f64 / 1_048_576.0;

                let msg = format!(

                    "ADPCM audio ({:.1} MB compressed) â€” too large for in-app preview. Extract and open externally.",

                    mb

                );

                warn!("[GUI] Audio {}: {}", entry_name, msg);

                preview.content_text = Some(msg);

                raw_bytes = Vec::new();

            }

            // else: large PCM WAV â€” send first 8 MB, browser handles it natively

        }

    } else if preview.file_type == "binary" && entry_name.to_lowercase().ends_with(".compiled") {

        if let Some(xml_text) = try_decode_xml_compiled(&raw_bytes) {

            preview.file_type = "text".to_string();

            preview.content_text = Some(xml_text);

            // keep raw_bytes so Hex View still shows the binary data

        }

    }



    // Cap raw_bytes transferred over IPC to avoid saturating the JSON bridge

    let limit = match preview.file_type.as_str() {

        "audio" => MAX_AUDIO_BYTES,

        "pmg" | "rgn" => 0, // raw bytes cleared above; parsed data in pmg_geometry / rgn_data

        _       => MAX_HEX_BYTES,

    };

    if raw_bytes.len() > limit {

        preview.truncated = true;

        preview.raw_bytes = raw_bytes[..limit].to_vec();

    } else {

        preview.raw_bytes = raw_bytes;

    }



    debug!("[GUI] Preview for {} â€” {} bytes (truncated={})", entry_name, preview.full_preview_size, preview.truncated);

    Ok(preview)

}



fn usable_key(k: Option<String>) -> Option<String> {
    match k {
        Some(k) if k.is_empty() || k == "Search/Default" || k == "N/A" || k == "UNENCRYPTED" => None,
        other => other,
    }
}

/// Full decrypted bytes of one archive entry, sent as a binary IPC response so the
/// 3D preview can parse PMG/DDS/GM data in the frontend (as the website preview does).
#[tauri::command]
async fn get_entry_bytes(
    archive_path: String,
    entry_name: String,
    key: Option<String>,
    entries_key: Option<String>,
    iv0: Option<u32>,
    h_off: Option<u64>,
    mode: Option<String>,
) -> Result<tauri::ipc::Response, String> {
    let key = usable_key(key);
    let entries_key = usable_key(entries_key);
    let bytes = if let (Some(iv), Some(off), Some(m_str)) = (iv0, h_off, mode) {
        let m = match m_str.as_str() {
            "Xor"      => encryption::Snow2Mode::Xor,
            "ModernBE" => encryption::Snow2Mode::ModernBE,
            "ModernLE" => encryption::Snow2Mode::ModernLE,
            "LegacyBE" => encryption::Snow2Mode::LegacyBE,
            "LegacyLE" => encryption::Snow2Mode::LegacyLE,
            _          => encryption::Snow2Mode::Sub,
        };
        common_ext::get_entry_data_exact(&archive_path, &entry_name, key, entries_key, iv, off, m).map_err(|e| e.to_string())?.0
    } else {
        common_ext::get_entry_data(&archive_path, &entry_name, key).map_err(|e| e.to_string())?.0
    };
    Ok(tauri::ipc::Response::new(bytes))
}

/// Raw bytes of a loose file on disk (binary IPC response).
#[tauri::command]
async fn read_loose_bytes(path: String) -> Result<tauri::ipc::Response, String> {
    std::fs::read(&path).map(tauri::ipc::Response::new).map_err(|e| e.to_string())
}

/// Finds `<texture>.dds` for a loose model: the model's folder first, then up to three
/// parent folders searched recursively (stopping at a folder named `data`, the user's
/// home folder or a drive root).
#[tauri::command]
async fn find_loose_texture(model_path: String, texture: String) -> Option<String> {
    // The name comes from the model file, so it must be a bare file name.
    if texture.is_empty() || texture.contains(['/', '\\', ':']) || texture.contains("..") {
        return None;
    }
    tauri::async_runtime::spawn_blocking(move || find_loose_texture_blocking(&model_path, &texture))
        .await
        .ok()
        .flatten()
}

fn find_loose_texture_blocking(model_path: &str, texture: &str) -> Option<String> {
    let wanted = format!("{}.dds", texture.to_lowercase());
    let matches = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase() == wanted).unwrap_or(false);
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches(['/', '\\']).to_lowercase();
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(|h| norm(Path::new(&h)));
    let mut dir = Path::new(model_path).parent()?.to_path_buf();
    let direct = dir.join(&wanted);
    if direct.is_file() {
        return Some(direct.to_string_lossy().into_owned());
    }
    let mut searched: Option<PathBuf> = None;
    for _ in 0..4 {
        let skip = searched.clone();
        let found = walkdir::WalkDir::new(&dir)
            .max_depth(8)
            .into_iter()
            // Don't walk the subtree the previous level already covered.
            .filter_entry(|e| skip.as_deref() != Some(e.path()))
            .filter_map(|e| e.ok())
            .take(50_000)
            .find(|e| e.file_type().is_file() && matches(e.path()));
        if let Some(e) = found {
            return Some(e.path().to_string_lossy().into_owned());
        }
        let is_data = dir.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("data")).unwrap_or(false);
        let parent = dir.parent()?.to_path_buf();
        if is_data || home.as_deref() == Some(norm(&dir).as_str()) || parent.parent().is_none() {
            break;
        }
        searched = Some(dir);
        dir = parent;
    }
    None
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]

pub struct PmgGeometry {

    positions: Vec<f32>,

    normals: Vec<f32>,

    uvs: Vec<f32>,

    indices: Vec<u32>,

    mesh_name: String,

    texture_name: String,

    vertex_count: usize,

    face_count: usize,

    /// Per-vertex RGB colors (r0,g0,b0, r1,g1,b1, …), normalized 0-1.

    /// Empty when all vertices carry the default all-white (255,255,255) colour,

    /// which means "no meaningful per-vertex tint" in most Mabinogi meshes.

    vertex_colors: Vec<f32>,

    /// Average of all per-vertex RGB colours, normalized 0-1.

    /// Always present; gives a single representative diffuse tint even when

    /// vertex_colors is empty.

    avg_color: [f32; 3],

}



/// Converts a triangle strip index list to a triangle list.

/// Degenerate triangles (repeated indices) are skipped.

fn strip_to_triangles(strip: &[u16]) -> Vec<u16> {

    let mut tris = Vec::new();

    for i in 0..strip.len().saturating_sub(2) {

        let (a, b, c) = (strip[i], strip[i + 1], strip[i + 2]);

        if a == b || b == c || a == c { continue; }

        if i % 2 == 0 {

            tris.extend_from_slice(&[a, b, c]);

        } else {

            tris.extend_from_slice(&[b, a, c]); // swap to preserve winding

        }

    }

    tris

}



fn parse_pmg_bytes(data: &[u8]) -> Result<PmgGeometry, String> {

    use mabi_pack2::pmg::PmgFile;

    if data.is_empty() {

        return Err("Empty file (0 bytes â€” stub entry)".to_string());

    }

    let pmg = PmgFile::parse(data).map_err(|e| e.to_string())?;

    // Accept LODs with face_indices OR strip_indices; pick highest vertex count

    let lod = pmg.groups.iter()

        .flat_map(|g| g.lods.iter())

        .filter(|l| !l.vertices.is_empty() && (!l.face_indices.is_empty() || !l.strip_indices.is_empty()))

        .max_by_key(|l| l.vertices.len())

        .ok_or_else(|| {

            let total: usize = pmg.groups.iter().flat_map(|g| g.lods.iter()).map(|l| l.vertices.len()).sum();

            format!("No renderable LOD ({} groups, {} total verts, {} submeshes)",

                pmg.groups.len(),

                total,

                pmg.groups.iter().map(|g| g.lods.len()).sum::<usize>())

        })?;

    // Pass raw local-space positions â€” Three.js geometry.center() will normalize placement

    let mut positions = Vec::with_capacity(lod.vertices.len() * 3);

    let mut uvs       = Vec::with_capacity(lod.vertices.len() * 2);

    for v in &lod.vertices {

        positions.extend_from_slice(&[v.x, v.y, v.z]);

        uvs.extend_from_slice(&[v.u, 1.0 - v.v]);

    }

    // Prefer face_indices (triangle list); fall back to strip_indices converted to triangles

    let indices: Vec<u32> = if !lod.face_indices.is_empty() {

        lod.face_indices.iter().map(|&i| i as u32).collect()

    } else {

        strip_to_triangles(&lod.strip_indices).iter().map(|&i| i as u32).collect()

    };

    let face_count = indices.len() / 3;



    // Extract per-vertex BGRA colours and compute the average.

    // "All white" (255,255,255) is the Mabinogi default meaning "no tint" —

    // omit the per-vertex array in that case so the viewer uses the accent colour.

    let all_white = lod.vertices.iter().all(|v| v.r == 255 && v.g == 255 && v.b == 255);

    let (mut r_sum, mut g_sum, mut b_sum) = (0f32, 0f32, 0f32);

    let mut vertex_colors: Vec<f32> = if all_white { Vec::new() } else { Vec::with_capacity(lod.vertices.len() * 3) };

    for v in &lod.vertices {

        let (r, g, b) = (v.r as f32 / 255.0, v.g as f32 / 255.0, v.b as f32 / 255.0);

        r_sum += r; g_sum += g; b_sum += b;

        if !all_white { vertex_colors.extend_from_slice(&[r, g, b]); }

    }

    let n = lod.vertices.len().max(1) as f32;

    let avg_color = [r_sum / n, g_sum / n, b_sum / n];



    Ok(PmgGeometry {

        positions,

        normals: Vec::new(), // computed by Three.js computeVertexNormals()

        uvs,

        indices,

        mesh_name: lod.mesh_name.clone(),

        texture_name: lod.texture_name.clone(),

        vertex_count: lod.vertices.len(),

        face_count,

        vertex_colors,

        avg_color,

    })

}



#[tauri::command]

fn parse_pmg_geometry(bytes: Vec<u8>) -> Result<PmgGeometry, String> {

    parse_pmg_bytes(&bytes)

}



#[tauri::command]

fn parse_rgn(bytes: Vec<u8>) -> Result<rgn_lib::RgnData, String> {

    rgn_lib::parse_rgn(&bytes).ok_or_else(|| "RGN parse failed — unrecognised format or version".to_string())

}



#[derive(Serialize)]

struct SetHeaderInfo {

    magic: String,

    version: u32,

    bone_count: u32,

    frame_count: u32,

    duration_ms: u32,

    is_xml: bool,

}



fn parse_set_header_inner(bytes: &[u8]) -> Result<SetHeaderInfo, String> {

    if bytes.len() < 4 {

        return Err(format!("File too small ({} bytes)", bytes.len()));

    }

    if bytes.starts_with(b"<?") || bytes.starts_with(b"<") {

        return Ok(SetHeaderInfo {

            magic: String::from_utf8_lossy(&bytes[..4.min(bytes.len())]).into_owned(),

            version: 0, bone_count: 0, frame_count: 0, duration_ms: 0,

            is_xml: true,

        });

    }

    let magic = format!("{:02X}{:02X}{:02X}{:02X}", bytes[0], bytes[1], bytes[2], bytes[3]);

    if bytes.len() < 20 {

        return Err(format!("Header too small ({} bytes, need 20)", bytes.len()));

    }

    let r32 = |off: usize| -> u32 {

        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])

    };

    Ok(SetHeaderInfo {

        magic,

        version: r32(4),

        bone_count: r32(8),

        frame_count: r32(12),

        duration_ms: r32(16),

        is_xml: false,

    })

}



#[tauri::command]

fn parse_set_header(bytes: Vec<u8>) -> Result<SetHeaderInfo, String> {

    parse_set_header_inner(&bytes)

}



#[tauri::command]

fn parse_area(bytes: Vec<u8>) -> Result<mabi_pack2::area::AreaData, String> {

    mabi_pack2::area::parse_area(&bytes)

        .ok_or_else(|| "No recognizable prop data found in .area file".to_string())

}



#[derive(Serialize)]

struct AniEventEntry {

    frame: u32,

    event_type: String,

    anim_name: String,

    params: String,

}



#[derive(Serialize)]

struct AnieventData {

    set_name: String,

    animation_count: usize,

    event_count: usize,

    events: Vec<AniEventEntry>,

}



#[tauri::command]

fn parse_anievent(bytes: Vec<u8>) -> Result<AnieventData, String> {

    let text = std::str::from_utf8(&bytes)

        .map(|s| s.to_string())

        .unwrap_or_else(|_| {

            let (decoded, _, _) = EUC_KR.decode(&bytes);

            decoded.into_owned()

        });



    let mut set_name = String::new();

    let mut current_anim = String::new();

    let mut seen_anims: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut events: Vec<AniEventEntry> = Vec::new();



    for line in text.lines() {

        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with("//") {

            continue;

        }

        if let Some(rest) = trimmed.strip_prefix("set(") {

            if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.split('"').next()) {

                set_name = inner.to_string();

            }

            continue;

        }

        if trimmed.starts_with("folder(") {

            continue;

        }

        if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() > 2 {

            current_anim = trimmed[1..trimmed.len() - 1].to_string();

            seen_anims.insert(current_anim.clone());

            continue;

        }

        if let Some(colon) = trimmed.find(':') {

            let frame_str = trimmed[..colon].trim();

            if let Ok(frame) = frame_str.parse::<u32>() {

                let rest = trimmed[colon + 1..].trim();

                let (event_type, params) = if let Some(paren) = rest.find('(') {

                    (rest[..paren].trim().to_string(), rest[paren..].trim().to_string())

                } else {

                    (rest.to_string(), String::new())

                };

                if !event_type.is_empty() {

                    events.push(AniEventEntry {

                        frame,

                        event_type,

                        anim_name: current_anim.clone(),

                        params,

                    });

                }

            }

        }

    }



    if events.is_empty() && set_name.is_empty() {

        return Err("No recognisable anievent data found".to_string());

    }



    let animation_count = seen_anims.len();

    let event_count = events.len();

    Ok(AnieventData { set_name, animation_count, event_count, events })

}



/// Checks if a WAV buffer uses IMA ADPCM (format 0x0011) without fully decoding it.

fn is_adpcm_wav(data: &[u8]) -> bool {

    if data.len() < 12 { return false; }

    if &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" { return false; }

    let mut pos = 12usize;

    while pos + 8 <= data.len() {

        let csz = u32::from_le_bytes([data[pos+4], data[pos+5], data[pos+6], data[pos+7]]) as usize;

        if &data[pos..pos+4] == b"fmt " && pos + 10 <= data.len() {

            return u16::from_le_bytes([data[pos+8], data[pos+9]]) == 0x0011;

        }

        pos = pos.saturating_add(8 + ((csz + 1) & !1));

    }

    false

}



fn decode_adpcm_nibble(nibble: u8, predictor: &mut i32, step_index: &mut i32) -> i16 {

    const STEP_TABLE: [i32; 89] = [7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767];

    const INDEX_TABLE: [i32; 16] = [-1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8];

    let step = STEP_TABLE[(*step_index).clamp(0, 88) as usize];

    let mut diff = step >> 3;

    if nibble & 4 != 0 { diff += step; }

    if nibble & 2 != 0 { diff += step >> 1; }

    if nibble & 1 != 0 { diff += step >> 2; }

    if nibble & 8 != 0 { diff = -diff; }

    *predictor = (*predictor + diff).clamp(-32768, 32767);

    *step_index = (*step_index + INDEX_TABLE[(nibble & 0xF) as usize]).clamp(0, 88);

    *predictor as i16

}



/// Decodes a Microsoft IMA ADPCM WAV (fmt format 0x0011) to 16-bit PCM WAV.

/// Scans RIFF chunks so it handles files with JUNK/INFO/fact chunks before data.

/// Returns None if the input is not IMA ADPCM or is malformed.

fn decode_ima_adpcm_wav(data: &[u8]) -> Option<Vec<u8>> {

    if data.len() < 20 { return None; }

    if &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" { return None; }



    // Scan all RIFF sub-chunks for "fmt " and "data"

    let mut pos = 12usize;

    let mut fmt_off: Option<usize> = None;

    let mut data_offset: usize = 0;

    let mut data_size:   usize = 0;

    while pos + 8 <= data.len() {

        let tag = &data[pos..pos+4];

        let csz = u32::from_le_bytes([data[pos+4], data[pos+5], data[pos+6], data[pos+7]]) as usize;

        let body = pos + 8;

        if tag == b"fmt " && fmt_off.is_none() { fmt_off = Some(body); }

        if tag == b"data" && data_size == 0    {

            data_offset = body;

            data_size   = csz.min(data.len().saturating_sub(body));

        }

        // RIFF chunks are word-aligned (odd sizes get a pad byte)

        pos = pos.checked_add(8 + ((csz + 1) & !1))?;

    }



    let fmt = fmt_off?;

    if fmt + 14 > data.len() || data_size == 0 { return None; }

    if u16::from_le_bytes([data[fmt],   data[fmt+1]])  != 0x0011 { return None; }

    let channels    = u16::from_le_bytes([data[fmt+2],  data[fmt+3]])  as usize;

    let sample_rate = u32::from_le_bytes([data[fmt+4],  data[fmt+5],  data[fmt+6],  data[fmt+7]]);

    let block_align = u16::from_le_bytes([data[fmt+12], data[fmt+13]]) as usize;

    if channels == 0 || block_align < 4 * channels { return None; }



    let data_offset = data_offset;

    let data_size   = data_size;



    let compressed = &data[data_offset .. data_offset + data_size];

    let mut pcm: Vec<i16> = Vec::new();



    for block in compressed.chunks(block_align) {

        if block.len() < 4 * channels { break; }

        let mut predictors = vec![0i32; channels];

        let mut step_idx   = vec![0i32; channels];

        for c in 0..channels {

            let b = c * 4;

            predictors[c] = i16::from_le_bytes([block[b], block[b+1]]) as i32;

            step_idx[c]   = (block[b+2] as i32).clamp(0, 88);

            // block[b+3] reserved

        }

        // Emit the header sample for each channel (interleaved)

        for c in 0..channels { pcm.push(predictors[c] as i16); }



        let payload = &block[4 * channels..];

        if channels == 1 {

            for &byte in payload {

                pcm.push(decode_adpcm_nibble(byte & 0xF, &mut predictors[0], &mut step_idx[0]));

                pcm.push(decode_adpcm_nibble(byte >> 4,  &mut predictors[0], &mut step_idx[0]));

            }

        } else {

            // Stereo: alternating 4-byte (8-sample) groups per channel

            let group = 4;

            let mut i = 0;

            while i + group * channels <= payload.len() {

                let mut bufs: Vec<Vec<i16>> = vec![Vec::with_capacity(8); channels];

                for c in 0..channels {

                    for &byte in &payload[i + c*group .. i + c*group + group] {

                        bufs[c].push(decode_adpcm_nibble(byte & 0xF, &mut predictors[c], &mut step_idx[c]));

                        bufs[c].push(decode_adpcm_nibble(byte >> 4,  &mut predictors[c], &mut step_idx[c]));

                    }

                }

                let n = bufs[0].len();

                for s in 0..n { for c in 0..channels { pcm.push(bufs[c][s]); } }

                i += group * channels;

            }

        }

    }



    if pcm.is_empty() { return None; }



    // Rebuild as standard 16-bit PCM WAV

    let pcm_bytes: Vec<u8> = pcm.iter().flat_map(|&s| s.to_le_bytes()).collect();

    let data_len  = pcm_bytes.len() as u32;

    let byte_rate = (sample_rate * channels as u32 * 2) as u32;

    let blk_out   = (channels * 2) as u16;

    let mut wav = Vec::with_capacity(44 + pcm_bytes.len());

    wav.extend_from_slice(b"RIFF");

    wav.extend_from_slice(&(36 + data_len).to_le_bytes());

    wav.extend_from_slice(b"WAVE");

    wav.extend_from_slice(b"fmt ");

    wav.extend_from_slice(&16u32.to_le_bytes());

    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM

    wav.extend_from_slice(&(channels as u16).to_le_bytes());

    wav.extend_from_slice(&sample_rate.to_le_bytes());

    wav.extend_from_slice(&byte_rate.to_le_bytes());

    wav.extend_from_slice(&blk_out.to_le_bytes());

    wav.extend_from_slice(&16u16.to_le_bytes());

    wav.extend_from_slice(b"data");

    wav.extend_from_slice(&data_len.to_le_bytes());

    wav.extend_from_slice(&pcm_bytes);

    Some(wav)

}



#[tauri::command]

async fn create_patch(_app: tauri::AppHandle, base: String, modified: String, output: String, key: String) -> Result<(), String> {

    patch::create_patch(&base, &modified, &output, &key, 1).map_err(|e| e.to_string())

}



#[tauri::command]

async fn run_convert(input: String, output: String, key: Option<String>, wrap_data: Option<bool>) -> Result<(), String> {

    common_ext::convert(&input, &output, key, wrap_data.unwrap_or(false)).map_err(|e| e.to_string())

}



#[derive(Serialize, Deserialize, Clone)]

pub struct SystemStats {

    pub cpu_usage: f32,

    pub memory_used_mb: u64,

    pub memory_total_mb: u64,

    pub net_down_kbps: u64,

    pub net_up_kbps: u64,

    pub net_link_max_kbps: u64,

    pub disk_used_gb: f64,

    pub disk_total_gb: f64,

}



use once_cell::sync::Lazy;

use sysinfo::{System, Networks, Disks};

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};



static CPU_UTIL_CENTS: AtomicU32 = AtomicU32::new(0); // % * 100, written by PDH background thread

static NET_LINK_MAX_KBPS: AtomicU64 = AtomicU64::new(125_000); // KB/s, written once at startup



struct StatsState {

    sys: System,

    nets: Networks,

    net_down_kbps: u64,

    net_up_kbps: u64,

    disk_used_gb: f64,

    disk_total_gb: f64,

    disk_tick: u8,

}



static STATS: Lazy<Mutex<StatsState>> = Lazy::new(|| {

    let mut sys = System::new();

    sys.refresh_memory();

    let nets = Networks::new_with_refreshed_list();

    let (used, total) = disk_space_gb();

    Mutex::new(StatsState {

        sys, nets,

        net_down_kbps: 0, net_up_kbps: 0,

        disk_used_gb: used, disk_total_gb: total, disk_tick: 0,

    })

});



/// Read CPU % Processor Utility via typeperf -sc 1 (matches Task Manager, frequency-adjusted).

/// Blocks ~1 s while typeperf collects one sample.

fn read_cpu_pct() -> Option<f32> {

    #[cfg(windows)]

    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let mut cmd = std::process::Command::new("typeperf");

    cmd.args([r"\Processor Information(_Total)\% Processor Utility", "-sc", "1"]);

    cmd.current_dir(std::env::temp_dir()); // output.csv goes to %TEMP%, not cwd

    cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());

    #[cfg(windows)]

    cmd.creation_flags(CREATE_NO_WINDOW);

    let out = cmd.output().ok()?;

    let text = String::from_utf8_lossy(&out.stdout);

    // Output has a leading blank line before the CSV header, so find the data line explicitly:

    // it starts with a quoted timestamp and is not the header "(PDH-CSV..." line.

    let data = text.lines()

        .find(|l| l.starts_with('"') && l.contains(',') && !l.starts_with("\"(PDH"))?;

    let mut fields = data.split(',');

    fields.next()?; // skip timestamp

    let val: f64 = fields.next()?.trim().trim_matches('"').parse().ok()?;

    Some(val.max(0.0).min(100.0) as f32)

}



/// Runs once in a background thread â€” detects adapter link speed via PowerShell.

/// Stored in NET_LINK_MAX_KBPS atomic; JS reads it from get_system_info response.

fn start_net_link_detect_thread() {

    std::thread::spawn(|| {

        #[cfg(windows)]

        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let mut cmd = std::process::Command::new("powershell");

        cmd.args(["-NoProfile", "-NonInteractive", "-Command",

                  "(Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Measure-Object -Property Speed -Sum).Sum"]);

        cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());

        #[cfg(windows)] cmd.creation_flags(CREATE_NO_WINDOW);

        if let Ok(out) = cmd.output() {

            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();

            if let Ok(bits) = s.parse::<u64>() {

                if bits > 0 { NET_LINK_MAX_KBPS.store(bits / 8 / 1024, Ordering::Relaxed); }

            }

        }

    });

}



fn disk_space_gb() -> (f64, f64) {

    let disks = Disks::new_with_refreshed_list();

    disks.iter().filter(|d| !d.is_removable() && d.total_space() > 0)

        .fold((0.0, 0.0), |(u, t), d| (

            u + (d.total_space().saturating_sub(d.available_space())) as f64 / 1_073_741_824.0,

            t + d.total_space() as f64 / 1_073_741_824.0,

        ))

}



pub fn start_stats_refresher() {

    drop(STATS.lock()); // Force Lazy init

    start_net_link_detect_thread();

    std::thread::spawn(|| {

        const INTERVAL_MS: u64 = 2000;



        std::thread::sleep(std::time::Duration::from_millis(INTERVAL_MS));

        loop {

            if let Some(pct) = read_cpu_pct() {

                CPU_UTIL_CENTS.store((pct * 100.0) as u32, Ordering::Relaxed);

            }



            if let Ok(mut s) = STATS.lock() {

                s.sys.refresh_memory();

                s.nets.refresh(false);

                let down: u64 = s.nets.iter().map(|(_, d)| d.received()).sum();

                let up:   u64 = s.nets.iter().map(|(_, d)| d.transmitted()).sum();

                s.net_down_kbps = down * 1000 / (INTERVAL_MS * 1024);

                s.net_up_kbps   = up   * 1000 / (INTERVAL_MS * 1024);

                s.disk_tick = s.disk_tick.wrapping_add(1);

                if s.disk_tick % 5 == 0 {

                    let (u, t) = disk_space_gb();

                    s.disk_used_gb = u; s.disk_total_gb = t;

                }

            }

            std::thread::sleep(std::time::Duration::from_millis(INTERVAL_MS));

        }

    });

}



#[tauri::command]

async fn get_system_info() -> SystemStats {

    let s = STATS.lock().unwrap();

    SystemStats {

        cpu_usage: CPU_UTIL_CENTS.load(Ordering::Relaxed) as f32 / 100.0,

        memory_used_mb: s.sys.used_memory() / 1024 / 1024,

        memory_total_mb: s.sys.total_memory() / 1024 / 1024,

        net_down_kbps: s.net_down_kbps,

        net_up_kbps: s.net_up_kbps,

        net_link_max_kbps: NET_LINK_MAX_KBPS.load(Ordering::Relaxed),

        disk_used_gb: s.disk_used_gb,

        disk_total_gb: s.disk_total_gb,

    }

}



#[tauri::command]

fn get_app_exe_dir() -> String {

    std::env::current_exe().ok() 

        .and_then(|p| p.parent().map(|par| par.to_string_lossy().into_owned()))

        .unwrap_or_else(|| ".".into())

}



// -- Main window geometry persistence -----------------------------------------

/// Serializes writes to config.json (settings saves and window-geometry saves).
static CONFIG_WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn config_write_guard() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Path of the old standalone window-state file, kept only for one-time migration.
fn legacy_window_state_path(config_path: &std::path::Path) -> std::path::PathBuf {
    config_path.with_file_name("window_state.json")
}

/// Read config.json without falling back to defaults; used by the window-state helpers
/// and by save_config so a settings save keeps the latest on-disk geometry.
fn read_config_file(path: &std::path::Path) -> Option<Config> {
    read_config_text(path).ok().and_then(|text| parse_config_text(&text))
}

/// Write config.json atomically (pretty JSON, same format as the settings save).
fn write_config_file(path: &std::path::Path, config: &Config) -> std::io::Result<()> {
    let content = serde_json::to_string_pretty(config)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    window_state::write_text_atomic(path, &content)
}

/// Save the main-window geometry into config.json under window_state, keeping all
/// other settings intact. If config.json exists but cannot be parsed, leave it alone.
fn persist_window_state(config_path: &std::path::Path, state: &window_state::WindowState) -> std::io::Result<()> {
    let _guard = config_write_guard();
    let mut config = match read_config_text(config_path) {
        Ok(text) => {
            let cleaned = text.trim_start_matches('\u{feff}').trim();
            if cleaned.is_empty() {
                Config::default()
            } else {
                serde_json::from_str::<Config>(cleaned).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("config.json is not valid: {}", e))
                })?
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e),
    };
    config.window_state = Some(*state);
    write_config_file(config_path, &config)
}

/// Load the saved window geometry from config.json. A pre-migration standalone
/// window_state.json beside it is imported once and removed.
fn load_window_state(config_path: &std::path::Path) -> Option<window_state::WindowState> {
    let legacy = legacy_window_state_path(config_path);
    if let Some(config) = read_config_file(config_path) {
        if let Some(state) = config.window_state {
            if legacy.is_file() {
                let _ = fs::remove_file(&legacy);
            }
            return Some(state);
        }
    }
    let state = window_state::load(&legacy)?;
    // Migrate into config.json. Never overwrite a config that exists but cannot be
    // parsed (a corrupt file may still be recoverable by hand).
    let parsed = read_config_file(config_path);
    let mut config = match parsed {
        Some(c) => c,
        None if !config_path.exists() => Config::default(),
        None => return Some(state),
    };
    config.window_state = Some(state);
    if write_config_file(config_path, &config).is_ok() {
        let _ = fs::remove_file(&legacy);
    }
    Some(state)
}

const WINDOW_STATE_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(400);

/// Last known normal (non-maximized) window rectangle plus the maximized flag.
/// Moves/resizes while minimized or maximized never overwrite the normal rect,
/// so a restored maximized window still un-maximizes to its previous size.
struct WindowGeometryCache {
    normal: Option<window_state::WindowState>,
    maximized: bool,
}

struct WindowStateWriterInner {
    next_seq: u64,
    last_written_seq: u64,
    /// Sequence number of the debounced capture waiting to run, if any.
    pending: Option<u64>,
    stop: bool,
}

/// Debounced writer for the main-window geometry stored in config.json. One
/// background thread waits for move/resize events to settle, then captures and
/// writes the geometry; close, hide and exit flush synchronously and supersede
/// any older queued write.
struct WindowStateWriter {
    path: PathBuf,
    app: tauri::AppHandle,
    inner: Mutex<WindowStateWriterInner>,
    cv: std::sync::Condvar,
}

impl WindowStateWriter {
    fn new(path: PathBuf, app: tauri::AppHandle) -> Arc<Self> {
        Arc::new(Self {
            path,
            app,
            inner: Mutex::new(WindowStateWriterInner {
                next_seq: 0,
                last_written_seq: 0,
                pending: None,
                stop: false,
            }),
            cv: std::sync::Condvar::new(),
        })
    }

    fn spawn(self: &Arc<Self>) {
        let this = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("window-state".into())
            .spawn(move || this.run());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WindowStateWriterInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn schedule(&self) {
        let mut guard = self.lock();
        guard.next_seq += 1;
        guard.pending = Some(guard.next_seq);
        self.cv.notify_all();
    }

    fn flush_now(&self, state: window_state::WindowState) {
        let seq = {
            let mut guard = self.lock();
            guard.next_seq += 1;
            guard.pending = None;
            guard.next_seq
        };
        self.write_if_newer(seq, &state);
    }

    fn stop(&self) {
        let mut guard = self.lock();
        guard.stop = true;
        self.cv.notify_all();
    }

    fn write_if_newer(&self, seq: u64, state: &window_state::WindowState) {
        let mut guard = self.lock();
        if seq < guard.last_written_seq {
            return;
        }
        guard.last_written_seq = seq;
        if let Err(e) = persist_window_state(&self.path, state) {
            warn!("[GUI] Could not save window state to {}: {}", self.path.display(), e);
        }
    }

    fn run(self: Arc<Self>) {
        loop {
            let seq = {
                let mut guard = self.lock();
                while guard.pending.is_none() && !guard.stop {
                    guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                if guard.stop {
                    return;
                }
                // A burst of move/resize events: every schedule() wakes the wait,
                // so the debounce only expires once the events settle down.
                while guard.pending.is_some() && !guard.stop {
                    let (next, result) = self
                        .cv
                        .wait_timeout(guard, WINDOW_STATE_DEBOUNCE)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next;
                    if result.timed_out() {
                        break;
                    }
                }
                if guard.stop {
                    return;
                }
                match guard.pending.take() {
                    Some(seq) => seq,
                    None => continue,
                }
            };
            // Capture only once the events have settled: on X11 the maximize
            // transition can report the maximized frame a moment before
            // is_maximized() flips, and capturing inside the event handler would
            // then store the maximized frame as the normal rectangle.
            let state = current_window_state(&self.app);
            if let Some(state) = state {
                self.write_if_newer(seq, &state);
            }
        }
    }
}

struct WindowStateManager {
    cache: Mutex<WindowGeometryCache>,
    writer: Arc<WindowStateWriter>,
}

/// Monitors in physical pixels, primary first (so an unknown position centres
/// there). The work area is preferred over the raw monitor rectangle so the
/// window stays clear of taskbars and docks.
fn window_monitor_areas(window: &tauri::Window) -> Vec<window_state::MonitorArea> {
    let mut monitors: Vec<tauri::Monitor> = Vec::new();
    if let Ok(Some(primary)) = window.primary_monitor() {
        monitors.push(primary);
    }
    match window.available_monitors() {
        Ok(all) => {
            for monitor in all {
                let known = monitors.iter().any(|p| {
                    p.position().x == monitor.position().x
                        && p.position().y == monitor.position().y
                        && p.size().width == monitor.size().width
                        && p.size().height == monitor.size().height
                });
                if !known {
                    monitors.push(monitor);
                }
            }
        }
        Err(e) => debug!("[GUI] Could not list monitors: {}", e),
    }
    monitors
        .into_iter()
        .map(|monitor| {
            let area = monitor.work_area();
            let (x, y, width, height) = if area.size.width > 0 && area.size.height > 0 {
                (area.position.x, area.position.y, area.size.width, area.size.height)
            } else {
                (
                    monitor.position().x,
                    monitor.position().y,
                    monitor.size().width,
                    monitor.size().height,
                )
            };
            window_state::MonitorArea {
                x,
                y,
                width,
                height,
                scale_factor: monitor.scale_factor(),
            }
        })
        .collect()
}

/// Current normal (non-maximized) rectangle of a window. A Wayland position
/// error just drops x/y; the size is still usable.
fn capture_normal_geometry(window: &tauri::Window) -> Option<window_state::WindowState> {
    let outer = window
        .outer_size()
        .unwrap_or_else(|_| tauri::PhysicalSize::new(0, 0));
    let inner = window.inner_size().unwrap_or(outer);
    let width = if inner.width > 0 { inner.width } else { outer.width };
    let height = if inner.height > 0 { inner.height } else { outer.height };
    if width == 0 || height == 0 {
        return None;
    }
    let outer_width = outer.width.max(width);
    let outer_height = outer.height.max(height);
    let position = window.outer_position().ok();
    Some(window_state::WindowState {
        version: window_state::SCHEMA_VERSION,
        x: position.map(|p| p.x),
        y: position.map(|p| p.y),
        width,
        height,
        outer_width: Some(outer_width),
        outer_height: Some(outer_height),
        maximized: false,
    })
}

/// Geometry to persist for the main window, updating the cache. While
/// maximized or minimized the last normal rectangle is kept instead of the
/// current frame (Windows reports odd coordinates for minimized windows).
fn current_window_state(app: &tauri::AppHandle) -> Option<window_state::WindowState> {
    let window = app.get_window("main")?;
    let manager = app.try_state::<WindowStateManager>()?;
    // Window getters can block on the main thread, so run them before taking the
    // cache lock: the debounced writer thread calls this while the main thread
    // may itself be flushing the state on close.
    let minimized = window.is_minimized().unwrap_or(false);
    // While minimized some platforms report not-maximized; the cached flag wins.
    let maximized = if minimized {
        false
    } else {
        window.is_maximized().unwrap_or(false)
    };
    let captured = if minimized || maximized {
        None
    } else {
        capture_normal_geometry(&window)
    };
    let mut cache = manager.cache.lock().unwrap_or_else(|e| e.into_inner());
    if minimized {
        let normal = cache.normal?;
        return Some(window_state::WindowState {
            maximized: cache.maximized,
            ..normal
        });
    }
    if maximized {
        cache.maximized = true;
        let normal = cache.normal?;
        return Some(window_state::WindowState {
            maximized: true,
            ..normal
        });
    }
    let normal = captured?;
    cache.normal = Some(normal);
    cache.maximized = false;
    Some(normal)
}

/// Queue a debounced save after a main-window move/resize. The geometry is
/// captured when the debounce expires, not here, so the window manager has
/// settled the window state before the normal rectangle is recorded.
fn schedule_window_state_save(app: &tauri::AppHandle) {
    if let Some(manager) = app.try_state::<WindowStateManager>() {
        manager.writer.schedule();
    }
}

/// Write the current (or last known) geometry immediately. `allow_capture` is
/// false for the Destroyed event, where the window can no longer be queried.
fn flush_window_state(app: &tauri::AppHandle, allow_capture: bool) {
    let Some(manager) = app.try_state::<WindowStateManager>() else { return };
    let state = if allow_capture {
        current_window_state(app)
    } else {
        None
    }
    .or_else(|| {
        let cache = manager.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.normal.map(|normal| window_state::WindowState {
            maximized: cache.maximized,
            ..normal
        })
    });
    if let Some(state) = state {
        manager.writer.flush_now(state);
    }
}

/// Restore the saved main-window geometry before the page reveals the window.
/// The saved rectangle is clamped to the monitors connected now; a missing,
/// corrupt or partial state file simply keeps the first-run defaults from
/// tauri.conf.json. Also starts the debounced writer.
fn restore_main_window_state(app: &tauri::AppHandle) {
    let Some(window) = app.get_window("main") else { return };
    let config_path = get_config_path(app);
    let monitors = window_monitor_areas(&window);
    let saved = load_window_state(&config_path);
    let mut cache = WindowGeometryCache {
        normal: None,
        maximized: false,
    };
    if let Some(saved) = saved {
        let clamped = saved.clamp_to_monitors(&monitors);
        if let (Some(x), Some(y)) = (clamped.x, clamped.y) {
            if let Err(e) = window.set_position(tauri::PhysicalPosition::new(x, y)) {
                debug!("[GUI] Could not restore window position: {}", e);
            }
        }
        if let Err(e) = window.set_size(tauri::PhysicalSize::new(clamped.width, clamped.height)) {
            debug!("[GUI] Could not restore window size: {}", e);
        }
        cache.normal = Some(window_state::WindowState {
            maximized: false,
            ..clamped
        });
        cache.maximized = clamped.maximized;
        if clamped.maximized {
            if let Err(e) = window.maximize() {
                debug!("[GUI] Could not restore maximized window state: {}", e);
                cache.maximized = false;
            }
        }
        info!(
            "[GUI] Restored window geometry: {}x{} at ({}, {}){}",
            clamped.width,
            clamped.height,
            clamped.x.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            clamped.y.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            if clamped.maximized { " maximized" } else { "" }
        );
    } else {
        // First run (or unreadable state): remember the configured default
        // rectangle so maximizing before any move/resize still has a normal
        // rectangle to return to on the next start.
        cache.normal = capture_normal_geometry(&window);
    }
    let writer = WindowStateWriter::new(config_path, app.clone());
    writer.spawn();
    app.manage(WindowStateManager {
        cache: Mutex::new(cache),
        writer,
    });
}

static MAIN_WINDOW_REVEALED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Shows the main window, which starts hidden (tauri.conf.json) so it first
/// appears in the saved theme. A `--minimized` start stays in the tray, or shows
/// minimized when there is no tray icon. Only the first call acts.
/// Background (#rrggbb, the theme's page color) fills the window until the
/// page paints, so no default color shows first.
#[tauri::command]
fn reveal_main_window(app: tauri::AppHandle, background: Option<String>) {
    if MAIN_WINDOW_REVEALED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    if let (Some(rgb), Some(view)) = (background.as_deref().and_then(parse_hex_rgb), app.get_webview_window("main")) {
        let _ = view.set_background_color(Some(tauri::window::Color(rgb.0, rgb.1, rgb.2, 255)));
    }
    let Some(win) = app.get_window("main") else { return };
    let args: Vec<String> = std::env::args().skip(1).collect();
    if mabi_pack2::launcher::autostart::wants_minimized(&args) {
        if app.tray_by_id(TRAY_ID).is_none() {
            let _ = win.show();
            let _ = win.minimize();
        }
        return;
    }
    let _ = win.show();
    let _ = win.set_focus();
}

/// #rrggbb as its red, green and blue bytes.
fn parse_hex_rgb(s: &str) -> Option<(u8, u8, u8)> {
    let h = s.trim().strip_prefix('#')?;
    if h.len() != 6 || !h.is_ascii() { return None; }
    let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
    Some((byte(0)?, byte(2)?, byte(4)?))
}

/// The app version (from gui/src-tauri/Cargo.toml, kept in step with tauri.conf.json
/// by scripts/set-version). The GUI shows it in the title and sidebar tag.
#[tauri::command]
fn get_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[tauri::command]

fn get_all_salts() -> Vec<String> {

    load_salts()

}



#[tauri::command]

async fn open_log_file() -> Result<(), String> {
    // Today's daily log; if it has not been written yet (or the day just rolled over), open
    // the newest mp_*.txt in the logs folder instead.
    let today = mabi_pack2::launcher::default_log_path();
    let log_path = if today.exists() {
        today.clone()
    } else {
        today
            .parent()
            .and_then(|dir| std::fs::read_dir(dir).ok())
            .and_then(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("mp_"))
                    .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
                    .map(|e| e.path())
            })
            .unwrap_or(today)
    };
    if log_path.exists() {
        #[cfg(target_os = "windows")]
        let _ = std::process::Command::new("notepad.exe").arg(&log_path).spawn();
    }
    Ok(())
}



#[tauri::command]

fn open_folder(path: String) -> Result<(), String> {

    let p = PathBuf::from(&path);

    if !p.exists() {

        let _ = std::fs::create_dir_all(&p);

    }

    #[cfg(target_os = "windows")]

    {

        use std::os::windows::process::CommandExt;

        std::process::Command::new("explorer")

            .arg(&p)

            .creation_flags(0x08000000)

            .spawn()

            .map_err(|e| e.to_string())?;

    }

    #[cfg(not(target_os = "windows"))]

    {

        std::process::Command::new("xdg-open")

            .arg(&p)

            .spawn()

            .map_err(|e| e.to_string())?;

    }

    Ok(())

}



#[tauri::command]

async fn execute_terminal_command(command: String) -> Result<String, String> {

    info!("[CONSOLE] Executing: {}", command);

    let output = if cfg!(target_os = "windows") {

        #[cfg(target_os = "windows")]

        {

            use std::os::windows::process::CommandExt;

            std::process::Command::new("cmd")

                .args(&["/C", &command])

                .creation_flags(0x08000000)

                .output()

        }

        #[cfg(not(target_os = "windows"))]

        {

            std::process::Command::new("cmd")

                .args(&["/C", &command])

                .output()

        }

    } else {

        std::process::Command::new("sh")

            .args(&["-c", &command])

            .output()

    };

    

    match output {

        Ok(out) => {

            let s = String::from_utf8_lossy(&out.stdout).into_owned();

            let e = String::from_utf8_lossy(&out.stderr).into_owned();

            Ok(format!("{}{}", s, e))

        },

        Err(err) => Err(format!("Spawn error: {}", err))

    }

}



#[derive(Serialize, Deserialize, Clone)]

pub struct InitialFile {

    pub path: String,

    pub full_sequence: bool,

}



#[tauri::command]

fn get_initial_file() -> Option<InitialFile> {

    let args: Vec<String> = std::env::args().collect();

    let mut path = None;

    let mut full_sequence = false;

    

    for arg in args.iter().skip(1) {

        if arg == "--full" {

            full_sequence = true;

        } else if Path::new(arg).exists() {

            path = Some(arg.clone());

        }

    }

    

    path.map(|p| InitialFile { path: p, full_sequence })

}



fn version_to_u64(v: &str) -> u64 {

    let parts: Vec<u64> = v.split('.').filter_map(|p| p.parse().ok()).collect();

    parts.get(0).copied().unwrap_or(0) * 1_000_000

        + parts.get(1).copied().unwrap_or(0) * 1_000

        + parts.get(2).copied().unwrap_or(0)

}



fn auto_register_associations_silent(config: &Config) {

    if !config.associate_it && !config.associate_pack && !config.associate_dds && !config.associate_pmg && !config.associate_xmlcompiled { return; }

    #[cfg(target_os = "windows")]

    {

        use winreg::RegKey;

        use winreg::enums::*;



        let current_ver = env!("CARGO_PKG_VERSION");

        let current_ver_num = version_to_u64(current_ver);



        let exe_path = match std::env::current_exe() { Ok(p) => p, Err(_) => return };

        let exe_str = exe_path.to_string_lossy();



        // Skip if same-or-newer version is already registered at this exact exe path.

        // Re-register only when the exe moved or a new version is being applied.

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);

        if let Ok(key) = hkcu.open_subkey("Software\\Classes\\mabi-pack2.archive") {

            let reg_ver = key.get_value::<String, _>("AppVersion").unwrap_or_default();

            let reg_exe = key.get_value::<String, _>("RegisteredExe").unwrap_or_default();

            if version_to_u64(&reg_ver) >= current_ver_num && reg_exe == exe_str.as_ref() {

                return;

            }

        }

        let icon_val = format!("\"{}\",0", exe_str);

        let base = "Software\\Classes";



        if config.associate_it {

            if let Ok((k, _)) = hkcu.create_subkey(format!("{}\\.it", base)) {

                let _ = k.set_value("", &"mabi-pack2.archive");

            }

            if let Ok((pk, _)) = hkcu.create_subkey(format!("{}\\mabi-pack2.archive", base)) {

                let _ = pk.set_value("", &"Mabinogi Archive (.it)");

                let _ = pk.set_value("DefaultIcon", &icon_val);

                let _ = pk.set_value("AppVersion", &current_ver.to_string());

                let _ = pk.set_value("RegisteredExe", &exe_str.as_ref());

                if let Ok((ov, _)) = pk.create_subkey("shell\\open") {

                    let _ = ov.set_value("", &"Open with mabi-pack2");

                    let _ = ov.set_value("Icon", &icon_val);

                    if let Ok((oc, _)) = ov.create_subkey("command") {

                        let _ = oc.set_value("", &format!("\"{}\" \"%1\"", exe_str));

                    }

                }

                if config.associate_it_full {

                    if let Ok((fk, _)) = pk.create_subkey("shell\\open_full") {

                        let _ = fk.set_value("", &"Open as Full .it Sequence Set");

                        let _ = fk.set_value("Icon", &icon_val);

                        if let Ok((fc, _)) = fk.create_subkey("command") {

                            let _ = fc.set_value("", &format!("\"{}\" \"%1\" --full", exe_str));

                        }

                    }

                } else {

                    let _ = pk.delete_subkey_all("shell\\open_full");

                }

            }

        }

        if config.associate_pack {

            if let Ok((k, _)) = hkcu.create_subkey(format!("{}\\.pack", base)) {

                let _ = k.set_value("", &"mabi-pack2.archive.v1");

            }

            if let Ok((pk, _)) = hkcu.create_subkey(format!("{}\\mabi-pack2.archive.v1", base)) {

                let _ = pk.set_value("", &"Mabinogi Archive (.pack)");

                let _ = pk.set_value("DefaultIcon", &icon_val);

                if let Ok((ov, _)) = pk.create_subkey("shell\\open") {

                    let _ = ov.set_value("", &"Open with mabi-pack2");

                    let _ = ov.set_value("Icon", &icon_val);

                    if let Ok((oc, _)) = ov.create_subkey("command") {

                        let _ = oc.set_value("", &format!("\"{}\" \"%1\"", exe_str));

                    }

                }

            }

        }



        for (enabled, ext, progid, desc) in [

            (config.associate_dds, ".dds", "mabi-pack2.dds", "Mabinogi DDS Texture"),

            (config.associate_pmg, ".pmg", "mabi-pack2.pmg", "Mabinogi PMG Model"),

            (config.associate_xmlcompiled, ".compiled", "mabi-pack2.compiled", "Mabinogi Compiled XML"),

        ] {

            if enabled {

                if let Ok((k, _)) = hkcu.create_subkey(format!("{}\\{}", base, ext)) {

                    let _ = k.set_value("", &progid);

                }

                if let Ok((pk, _)) = hkcu.create_subkey(format!("{}\\{}", base, progid)) {

                    let _ = pk.set_value("", &desc);

                    let _ = pk.set_value("DefaultIcon", &icon_val);

                    if let Ok((ov, _)) = pk.create_subkey("shell\\open") {

                        let _ = ov.set_value("", &"Open with mabi-pack2");

                        let _ = ov.set_value("Icon", &icon_val);

                        if let Ok((oc, _)) = ov.create_subkey("command") {

                            let _ = oc.set_value("", &format!("\"{}\" \"%1\"", exe_str));

                        }

                    }

                }

            }

        }



        #[link(name = "shell32")]

        extern "system" {

            fn SHChangeNotify(wEventId: i32, uFlags: u32, dwItem1: *const std::ffi::c_void, dwItem2: *const std::ffi::c_void);

        }

        unsafe { SHChangeNotify(0x08000000, 0x0000, std::ptr::null(), std::ptr::null()); }

    }

}



#[tauri::command]

async fn preview_loose_file(path: String) -> Result<PreviewData, String> {

    let file_path = Path::new(&path);

    let entry_name = file_path.file_name()

        .map(|n| n.to_string_lossy().to_string())

        .unwrap_or_else(|| path.clone());



    let mut raw_bytes = std::fs::read(&path).map_err(|e| e.to_string())?;

    let file_size = raw_bytes.len() as u64;

    let file_type_str = common_ext::get_preview_ext(&entry_name).unwrap_or("unknown").to_string();



    const MAX_HEX_BYTES: usize = 32 * 1024;

    const MAX_AUDIO_BYTES: usize = 8 * 1024 * 1024;

    const MAX_ADPCM_INPUT: usize = 2 * 1024 * 1024;



    let mut preview = PreviewData {

        name: entry_name.clone(),

        size: file_size,

        raw_size: 0,

        offset: 0,

        checksum: 0,

        flags: 0,

        file_key: Vec::new(),

        file_type: file_type_str,

        content_text: None,

        content_image: None,

        raw_bytes: Vec::new(),

        source: "Loose File".to_string(),

        salt: "N/A".to_string(),

        full_preview_size: file_size,

        truncated: false,

        pmg_geometry: None,

        rgn_data: None,

    };



    if preview.file_type == "image" {

        match common_ext::get_preview_base64_from_data(&entry_name, &raw_bytes) {

            Ok(b64) => { preview.content_image = Some(b64); },

            Err(e) => {

                warn!("[GUI] Loose image conversion failed for {}: {}", entry_name, e);

                preview.file_type = "error".to_string();

                preview.content_text = Some(format!("Image decode failed: {}", e));

            }

        }

    } else if preview.file_type == "text" || preview.file_type == "mml" {

        let text_slice = if raw_bytes.len() > MAX_HEX_BYTES {

            preview.truncated = true;

            &raw_bytes[..MAX_HEX_BYTES]

        } else {

            &raw_bytes[..]

        };

        preview.content_text = Some(decode_text_bytes(text_slice));

        if preview.file_type == "mml" { raw_bytes = Vec::new(); }

    } else if preview.file_type == "set" {

        preview.content_text = Some(match parse_set_header_inner(&raw_bytes) {

            Ok(h) if h.is_xml => "XML-format .set file".to_string(),

            Ok(h) => format!(

                "Animation: {} frames, {} bones, {}ms duration\nMagic: {}  Version: {}",

                h.frame_count, h.bone_count, h.duration_ms, h.magic, h.version

            ),

            Err(e) => format!("Unknown .set format: {}", e),

        });

    } else if preview.file_type == "pmg" {

        match parse_pmg_bytes(&raw_bytes) {

            Ok(geo) => { preview.pmg_geometry = Some(geo); },

            Err(e) => { preview.content_text = Some(format!("PMG parse failed: {}", e)); }

        }

        raw_bytes = Vec::new();

    } else if preview.file_type == "rgn" {

        match rgn_lib::parse_rgn(&raw_bytes) {

            Some(rgn) => {

                info!("[RGN] {} v{}  .  {}x{} px  ({} areas)", entry_name, rgn.version, rgn.width, rgn.height, rgn.area_count);

                preview.rgn_data = Some(rgn);

            }

            None => {

                warn!("[GUI] RGN parse failed for {}", entry_name);

                preview.content_text = Some("RGN parse failed - unknown format (see Hex View)".to_string());

            }

        }

        raw_bytes = Vec::new();

    } else if preview.file_type == "audio" {

        if entry_name.to_lowercase().ends_with(".wav") {

            if raw_bytes.len() <= MAX_ADPCM_INPUT {

                if let Some(pcm_wav) = decode_ima_adpcm_wav(&raw_bytes) {

                    raw_bytes = pcm_wav;

                }

            } else if is_adpcm_wav(&raw_bytes) {

                let mb = raw_bytes.len() as f64 / 1_048_576.0;

                preview.content_text = Some(format!(

                    "ADPCM audio ({:.1} MB compressed) â€” too large for in-app preview. Extract and open externally.", mb

                ));

                raw_bytes = Vec::new();

            }

        }

    } else if preview.file_type == "binary" && entry_name.to_lowercase().ends_with(".compiled") {

        if let Some(xml_text) = try_decode_xml_compiled(&raw_bytes) {

            preview.file_type = "text".to_string();

            preview.content_text = Some(xml_text);

            // keep raw_bytes so Hex View still shows the binary data

        }

    }



    let limit = match preview.file_type.as_str() {

        "audio" => MAX_AUDIO_BYTES,

        "pmg" | "rgn" => 0,

        _       => MAX_HEX_BYTES,

    };

    if raw_bytes.len() > limit {

        preview.truncated = true;

        preview.raw_bytes = raw_bytes[..limit].to_vec();

    } else {

        preview.raw_bytes = raw_bytes;

    }



    Ok(preview)

}



// ---- Mod file commands -------------------------------------------------------



#[derive(Serialize, Deserialize)]
pub struct ModItem {
    pub kind: String,
    pub name: String,
    pub enabled: bool,
    pub category: Option<String>,
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize)]

pub struct ModInfo {

    pub file: String,

    pub name: String,

    pub version: Option<String>,

    pub author: Option<String>,

    pub description: Option<String>,

    pub tags: Option<Vec<String>>,

    pub file_count: usize,

    pub is_public: bool,

    pub mod_type: String,

    pub memory_patch_count: usize,

    pub enabled: bool,

    pub items: Vec<ModItem>,

    pub error: Option<String>,

}
/// Resolve the mods/ directory: `./mods` in the current working directory, else next to the exe.
fn resolve_mods_dir() -> std::path::PathBuf {
    let in_target = |p: &std::path::Path| -> bool {
        let s = p.to_string_lossy().to_ascii_lowercase();
        s.contains("\\target\\") || s.contains("/target/") || s.ends_with("\\target") || s.ends_with("/target")
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if !in_target(parent) {
                let p = parent.join("mods");
                if p.is_dir() {
                    return p;
                }
            } else {
                let mut cur = parent;
                while let Some(up) = cur.parent() {
                    if !in_target(up) {
                        let candidate = up.join("mods");
                        if candidate.is_dir() {
                            return candidate;
                        }
                    }
                    cur = up;
                }
            }
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        if !in_target(&cwd) {
            let p = cwd.join("mods");
            if p.is_dir() {
                return p;
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if !in_target(parent) {
                return parent.join("mods");
            }
        }
    }

    std::env::current_dir()
        .map(|cwd| cwd.join("mods"))
        .unwrap_or_else(|_| std::path::Path::new("mods").to_path_buf())
}


/// Return the path to the mods/ directory.
#[tauri::command]
fn get_mods_dir() -> String {
    resolve_mods_dir().to_string_lossy().to_string()
}

#[derive(Serialize)]
struct ModCapabilities {
    nps64_present: bool,
    nps64_dat_present: bool,
    nps64_active: bool,
    nps64_version: Option<String>,
    has_mod_files: bool,
    data_folder_mod_enabled: bool,
}

/// Path of the stashed custom nps64.dll backup.
fn nps64_custom_backup_path(appdata: &std::path::Path) -> std::path::PathBuf {
    appdata.join("nps64.dll.custom")
}

fn read_nps64_version(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    // Proxy builds embed a version marker ending in NPS64_VER=; match the suffix so
    // current and older naming schemes are both read without hardcoding a producer name.
    const MARKER: &[u8] = b"NPS64_VER=";
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let _ = f.take(2 * 1024 * 1024).read_to_end(&mut buf);
    let pos = buf.windows(MARKER.len()).position(|w| w == MARKER)?;
    let rest = &buf[pos + MARKER.len()..];
    let end = rest.iter().position(|&b| b == 0 || b == b'\r' || b == b'\n' || b == b'"' || b == b' ').unwrap_or(rest.len().min(32));
    let ver = std::str::from_utf8(&rest[..end]).ok()?.trim();
    if ver.is_empty() { None } else { Some(ver.to_string()) }
}

fn mod_enables_data_folder(text: &str) -> bool {
    // Check an engine's builtin table (enable_usedatafolder = true) or a use_data_folder memory patch
    let mut in_use_data = false;
    for raw in text.lines() {
        let s = raw.trim();
        if s.is_empty() || s.starts_with('#') { continue; }
        if s == "[[memory_patches]]" || s.starts_with('[') {
            in_use_data = false;
            continue;
        }
        if let Some((k, v)) = s.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if key == "enable_usedatafolder" && (val.eq_ignore_ascii_case("true") || val == "1") {
                return true;
            }
            if key == "name" && val.eq_ignore_ascii_case("use_data_folder") {
                in_use_data = true;
            } else if in_use_data && key == "enabled" && (val.eq_ignore_ascii_case("true") || val == "1") {
                return true;
            }
        }
    }
    false
}

/// True when the current nps64.dll differs from the stock backup in nps64.dat, i.e. the
/// custom LibLoader/nps64 proxy is installed.
fn nps64_is_custom(dll: &std::path::Path, dat: &std::path::Path) -> bool {
    match (std::fs::read(dll), std::fs::read(dat)) {
        (Ok(cur), Ok(stock)) => cur != stock,
        _ => false,
    }
}

#[tauri::command]
fn detect_mod_capabilities() -> ModCapabilities {
    let mods_dir = resolve_mods_dir();
    let appdata = mods_dir.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| mods_dir.clone());
    let nps_dll = appdata.join("nps64.dll");
    let nps_dat = appdata.join("nps64.dat");
    let nps_custom_bak = nps64_custom_backup_path(&appdata);

    let nps_dat_present = nps_dat.is_file();
    // With a stock backup present the honest test is "does the DLL differ from it": asking
    // is_protected_nps64() alone says yes whenever nps64.dat exists, so the toggle showed
    // checked right after it had been switched off.
    let nps_active = nps_dll.is_file()
        && if nps_dat_present {
            nps64_is_custom(&nps_dll, &nps_dat)
        } else {
            mabi_pack2::launcher::patch::is_protected_nps64(&nps_dll)
        };
    let nps_present = nps_active || (nps_dat_present && nps_custom_bak.is_file());
    let nps_version = if nps_active {
        read_nps64_version(&nps_dll)
    } else if nps_custom_bak.is_file() {
        read_nps64_version(&nps_custom_bak)
    } else {
        None
    };

    let mut has_mod_files = false;
    let mut data_folder_mod_enabled = false;
    if let Ok(rd) = std::fs::read_dir(&mods_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("mod")) {
                has_mod_files = true;
                if let Ok(txt) = std::fs::read_to_string(&p) {
                    if mod_enables_data_folder(&txt) {
                        data_folder_mod_enabled = true;
                        break;
                    }
                }
            }
        }
    }

    ModCapabilities {
        nps64_present: nps_present,
        nps64_dat_present: nps_dat_present,
        nps64_active: nps_active,
        nps64_version: nps_version,
        has_mod_files,
        data_folder_mod_enabled,
    }
}

#[tauri::command]
fn toggle_nps64_proxy(enable: bool) -> Result<ModCapabilities, String> {
    let mods_dir = resolve_mods_dir();
    let appdata = mods_dir.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| mods_dir.clone());
    let nps_dll = appdata.join("nps64.dll");
    let nps_dat = appdata.join("nps64.dat");
    let nps_custom_bak = nps64_custom_backup_path(&appdata);

    if enable {
        if nps_custom_bak.is_file() {
            if nps_dll.is_file() && !mabi_pack2::launcher::patch::is_protected_nps64(&nps_dll) && !nps_dat.is_file() {
                std::fs::copy(&nps_dll, &nps_dat).map_err(|e| format!("Failed to backup stock nps64.dll: {}", e))?;
            }
            std::fs::copy(&nps_custom_bak, &nps_dll).map_err(|e| format!("Failed to enable nps64 proxy: {}", e))?;
        }
    } else if nps_dll.is_file() {
        if !nps_dat.is_file() {
            return Err("Stock nps64.dat not found; refusing to disable nps64.dll proxy without backup.".to_string());
        }
        // Only stash the current DLL when it really is the custom one. After a previous
        // disable the DLL is the stock file again, and copying that over the custom backup
        // would destroy the only copy of the custom loader.
        if nps64_is_custom(&nps_dll, &nps_dat) {
            std::fs::copy(&nps_dll, &nps_custom_bak).map_err(|e| format!("Failed to stash nps64.dll: {}", e))?;
        }
        std::fs::copy(&nps_dat, &nps_dll).map_err(|e| format!("Failed to restore stock nps64.dll: {}", e))?;
    }
    Ok(detect_mod_capabilities())
}



/// Scan a mods directory and log each unreadable/unparseable .mod once to the GUI
/// log console (and log file). A malformed .mod (for example invalid TOML) is the
/// reason Launch All can be hidden and why the Mods tab shows an error row; logging
/// it here makes the cause visible even if the Mods tab is never opened.
static MOD_SCAN_WARNED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();

fn scan_mods_logged(dir: &std::path::Path) -> Vec<(std::path::PathBuf, anyhow::Result<mod_file::ModPackage>)> {
    let results = mod_file::scan_mods(dir);
    for (path, result) in &results {
        if let Err(error) = result {
            let key = format!("{}|{}", path.display(), error);
            let fresh = MOD_SCAN_WARNED
                .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
                .lock()
                .map(|mut seen| seen.insert(key))
                .unwrap_or(true);
            if fresh {
                log::warn!("[Mods] {}: {}", path.display(), error);
            }
        }
    }
    results
}

/// Scan the mods/ directory for .mod files and return metadata.

#[tauri::command]

fn list_mod_files() -> Vec<ModInfo> {
    let dir = resolve_mods_dir();
    scan_mods_logged(&dir)

        .into_iter()

        .map(|(path, result)| {

            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();

            match result {

                Ok(pkg) => ModInfo {

                    file: fname,

                    name: pkg.meta.name.clone(),

                    version: pkg.meta.version.clone(),

                    author: pkg.meta.author.clone(),

                    description: pkg.meta.description.clone(),

                    tags: pkg.meta.tags.clone(),

                    file_count: pkg.file_count(),

                    is_public: pkg.is_api_public(),

                    mod_type: pkg.mod_type().to_string(),

                    memory_patch_count: pkg.memory_patch_count(),

                    enabled: pkg.meta.enabled,

                    items: pkg.files.iter().map(|f| ModItem { kind: "file".to_string(), name: f.archive_path.clone(), enabled: f.enabled, category: None, description: Some(format!("{:?}", f.action)) }).chain(pkg.memory_patches.iter().map(|p| ModItem { kind: "patch".to_string(), name: p.name.clone(), enabled: p.enabled, category: p.category.clone(), description: p.description.clone() })).chain(pkg.engine_flags().into_iter().map(|(name, enabled)| ModItem { kind: "engine".to_string(), name, enabled, category: Some("Engine".to_string()), description: None })).collect(),

                    error: None,

                },

                Err(e) => ModInfo {

                    file: fname,

                    name: String::new(),

                    version: None,

                    author: None,

                    description: None,

                    tags: None,

                    file_count: 0,

                    is_public: false,

                    mod_type: "error".to_string(),

                    memory_patch_count: 0,

                    enabled: false,

                    items: Vec::new(),

                    error: Some(e.to_string()),

                },

            }

        })

        .collect()

}



/// True when an enabled .mod in mods/ declares a GUI capability in its `[ui]` table (for
/// example `launch_all = true`). The GUI shows "Launch All" only while a mod asks for it;
/// with mod files disabled the runtime patches are not applied, so the answer is false.
#[tauri::command]
fn mods_ui_feature(app: tauri::AppHandle, feature: String, mod_files_enabled: Option<bool>, game_path: Option<String>) -> bool {
    if mod_files_enabled == Some(false) {
        return false;
    }
    // On Windows the exe lives in the game folder, so resolve_mods_dir() is the
    // game's mods/ dir. On Linux the GUI exe lives under target/, where
    // resolve_mods_dir() finds the repo's mods/ library instead — also check the
    // configured game folder's mods/ (where an installed community .mod may
    // declare [ui] launch_all) so capabilities like Launch All are detected there
    // too. Read the
    // path from the config here as well, so the answer does not depend on whether
    // the frontend had loaded its config copy yet when it asked.
    let cfg_game = get_config(app).patcher_game_path;
    let mut dirs = vec![resolve_mods_dir()];
    for g in [game_path, Some(cfg_game)].into_iter().flatten() {
        let g = g.trim().to_string();
        if g.is_empty() { continue; }
        let gd = std::path::PathBuf::from(g).join("mods");
        if gd.is_dir() && !dirs.contains(&gd) {
            dirs.push(gd);
        }
    }
    dirs.into_iter().any(|dir| {
        scan_mods_logged(&dir).into_iter().any(|(_path, res)| match res {
            Ok(pkg) => pkg.meta.enabled && pkg.ui_feature(&feature),
            Err(_) => false,
        })
    })
}

/// Flip the `enabled` flag of one item (a memory patch or a file op) inside a
/// `.mod` file in the mods/ directory and write the file back. The loader and
/// the apply step read the flags from the .mod, so this is where the selection
/// lives.
#[tauri::command]
fn set_mod_item_enabled(file: String, kind: String, name: String, enabled: bool) -> Result<(), String> {
    if file.contains('/') || file.contains('\\') || file.contains("..") {
        return Err("invalid mod file name".to_string());
    }
    let dir = resolve_mods_dir();
    let path = dir.join(&file);
    let mut pkg = mabi_pack2::mod_file::ModPackage::load(&path).map_err(|e| e.to_string())?;
    let found = match kind.as_str() {
        "patch" => pkg.memory_patches.iter_mut().find(|p| p.name == name).map(|p| p.enabled = enabled).is_some(),
        "file" => pkg.files.iter_mut().find(|f| f.archive_path == name).map(|f| f.enabled = enabled).is_some(),
        "engine" => pkg.set_engine_flag(&name, enabled),
        _ => false,
    };
    if !found { return Err(format!("no {} item named {:?}", kind, name)); }
    let toml = pkg.to_toml().map_err(|e| e.to_string())?;
    std::fs::write(&path, toml).map_err(|e| e.to_string())?;
    Ok(())
}

/// Enable or disable a whole `.mod` file in `mods/` (`[meta].enabled`).
#[tauri::command]
fn set_mod_enabled(file: String, enabled: bool) -> Result<(), String> {
    if file.contains('/') || file.contains('\\') || file.contains("..") {
        return Err("invalid mod file name".to_string());
    }
    let dir = resolve_mods_dir();
    let path = dir.join(&file);
    let mut pkg = mabi_pack2::mod_file::ModPackage::load(&path).map_err(|e| e.to_string())?;
    pkg.meta.enabled = enabled;
    let toml = pkg.to_toml().map_err(|e| e.to_string())?;
    std::fs::write(&path, toml).map_err(|e| e.to_string())?;
    Ok(())
}

/// Rebuild `runtime_patches.json` from enabled `.mod` files (or clear it when `/mods/*.mod` is off).
/// Enable or disable many .mod files in one call (Mods tab group switches).
/// Only files whose enabled flag actually changes are rewritten; returns the count.
#[tauri::command]
fn set_mods_enabled(files: Vec<String>, enabled: bool) -> Result<usize, String> {
    let dir = resolve_mods_dir();
    let mut changed = 0usize;
    for file in files {
        if file.contains('/') || file.contains('\\') || file.contains("..") {
            return Err("invalid mod file name".to_string());
        }
        let path = dir.join(&file);
        let mut pkg = mabi_pack2::mod_file::ModPackage::load(&path).map_err(|e| format!("{}: {}", file, e))?;
        if pkg.meta.enabled != enabled {
            pkg.meta.enabled = enabled;
            let toml = pkg.to_toml().map_err(|e| e.to_string())?;
            std::fs::write(&path, toml).map_err(|e| e.to_string())?;
            changed += 1;
        }
    }
    Ok(changed)
}

#[tauri::command]
fn sync_runtime_mod_patches(mod_files_enabled: bool) -> Result<usize, String> {
    let data_dir = mabi_pack2::launcher::profile::data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let runtime_cfg = data_dir.join("runtime_patches.json");
    if !mod_files_enabled {
        std::fs::write(&runtime_cfg, "[]").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let dir = resolve_mods_dir();
    let mut patches = Vec::new();
    for (_path, res) in scan_mods_logged(&dir) {
        if let Ok(pkg) = res {
            if pkg.meta.enabled {
                patches.extend(pkg.memory_patches);
            }
        }
    }
    let enabled_count = patches.iter().filter(|p| p.enabled).count();
    std::fs::write(&runtime_cfg, serde_json::to_string_pretty(&patches).unwrap_or_else(|_| "[]".into()))
        .map_err(|e| e.to_string())?;
    Ok(enabled_count)
}

/// Read a .mod file's raw TOML text (both apply_mod call sites pass this

/// straight through to apply_mod's mod_toml param, which parses TOML — this

/// must return the raw file content, not a JSON re-serialization of it).

#[tauri::command]

fn load_mod_file(path: String) -> Result<String, String> {

    std::fs::read_to_string(&path).map_err(|e| e.to_string())

}



/// Return the blank .mod template string.

#[tauri::command]

fn get_mod_template() -> String {

    mod_file::template().to_string()

}

// ── Website mod catalog (https://shaggyze.website/mabipatcher/mods) ─────────
//
// The website's Mods page is a Vite SPA: its catalog is an array literal baked
// into the page's `assets/index-*.js` bundle (no JSON list endpoint), and a
// package is built server-side by `POST <origin>/api/pack` with
// `{"selected":[ids],"format":"it"|"pack"}`, which returns the archive bytes.
// These commands run in Rust so the webview's CORS policy doesn't apply.
/// `mods/web/` next to the exe or in ./mods — where website packages are installed.
fn web_mods_dir() -> std::path::PathBuf {
    resolve_mods_dir().join("web")
}

/// Website account sync for the owner's own approved (also private) uploads
/// (src/community_mods.rs). Files go straight into the mods folder next to the exe.
#[tauri::command]
async fn community_mod_connect(token: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || mabi_pack2::community_mods::connect(&token))
        .await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn community_mod_disconnect() { mabi_pack2::community_mods::disconnect(); }

#[tauri::command]
async fn community_mod_sync(subscribe: Option<String>, unsubscribe: Option<String>) -> Result<mabi_pack2::community_mods::SyncResult, String> {
    let root = web_mods_dir().parent().map(|p| p.join("community")).unwrap_or_else(|| std::path::PathBuf::from("mods").join("community"));
    tauri::async_runtime::spawn_blocking(move || mabi_pack2::community_mods::sync(&root, subscribe.as_deref(), unsubscribe.as_deref()))
        .await.map_err(|e| e.to_string())?
}
/// `https://host/path` → `https://host`.
fn url_origin(url: &str) -> String {
    match url.find("://") {
        Some(i) => match url[i + 3..].find('/') {
            Some(j) => url[..i + 3 + j].to_string(),
            None => url.to_string(),
        },
        None => url.to_string(),
    }
}

fn http_get_text(url: &str) -> Result<String, String> {
    match ureq::get(url).timeout(std::time::Duration::from_secs(30)).call() {
        Ok(r) => r.into_string().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {} from {}", code, url)),
        Err(e) => Err(e.to_string()),
    }
}

/// Convert a minified JS array/object literal (unquoted keys, backtick or
/// quoted strings, `!0`/`!1` booleans) into JSON text.
fn js_literal_to_json(src: &str) -> Result<String, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len() + src.len() / 4);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '`' || c == '"' || c == '\'' {
            let mut s = String::new();
            i += 1;
            while i < chars.len() && chars[i] != c {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    s.push(match chars[i] { 'n' => '\n', 't' => '\t', 'r' => '\r', o => o });
                } else if c == '`' && chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
                    return Err("template expression in catalog string".into());
                } else {
                    s.push(chars[i]);
                }
                i += 1;
            }
            i += 1; // closing quote
            out.push_str(&serde_json::to_string(&s).map_err(|e| e.to_string())?);
        } else if c == '!' && matches!(chars.get(i + 1), Some('0') | Some('1')) {
            out.push_str(if chars[i + 1] == '0' { "true" } else { "false" });
            i += 2;
        } else if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '$') { i += 1; }
            let ident: String = chars[start..i].iter().collect();
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() { j += 1; }
            if chars.get(j) == Some(&':') {
                out.push_str(&serde_json::to_string(&ident).map_err(|e| e.to_string())?);
            } else if matches!(ident.as_str(), "true" | "false" | "null") {
                out.push_str(&ident);
            } else {
                return Err(format!("unsupported identifier `{}` in catalog", ident));
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

/// Find the mod catalog array (`[{id:1,name:…,category:…},…]`) in a bundle.
fn extract_catalog_literal(js: &str) -> Option<&str> {
    let bytes = js.as_bytes();
    let mut from = 0;
    while let Some(off) = js[from..].find("[{id:") {
        let start = from + off;
        // Walk to the matching `]`, skipping string contents.
        let (mut depth, mut i, mut quote): (i32, usize, u8) = (0, start, 0);
        while i < bytes.len() {
            let b = bytes[i];
            if quote != 0 {
                if b == b'\\' { i += 1; } else if b == quote { quote = 0; }
            } else {
                match b {
                    b'`' | b'"' | b'\'' => quote = b,
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => { depth -= 1; if depth == 0 { break; } }
                    _ => {}
                }
            }
            i += 1;
        }
        if depth == 0 && i < bytes.len() {
            let lit = &js[start..=i];
            let head = &lit[..lit.len().min(400)];
            if head.contains("name:") && head.contains("category:") { return Some(lit); }
        }
        from = start + 5;
    }
    None
}

/// Fetch the website's mod catalog. `url` may be a JSON endpoint (returned
/// as-is) or the Mods page itself, whose JS bundle is scanned for the catalog.
#[tauri::command]
fn fetch_web_mods_catalog(url: String) -> Result<serde_json::Value, String> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err("catalog URL must be http(s)".into());
    }
    let body = http_get_text(&url)?;
    let trimmed = body.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).map_err(|e| e.to_string());
    }
    // HTML page: locate the module bundle `…/assets/index-<hash>.js`.
    let pos = body.find("assets/index-").ok_or("no app bundle referenced by the mods page")?;
    let s = body[..pos].rfind(|c| c == '"' || c == '\'').map(|p| p + 1).unwrap_or(pos);
    let e = body[pos..].find(|c| c == '"' || c == '\'').map(|p| pos + p).ok_or("malformed bundle URL")?;
    let src = &body[s..e];
    let bundle_url = if src.starts_with("http") {
        src.to_string()
    } else if src.starts_with('/') {
        format!("{}{}", url_origin(&url), src)
    } else {
        format!("{}/{}", url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url), src)
    };
    let js = http_get_text(&bundle_url)?;
    let lit = extract_catalog_literal(&js).ok_or("mod catalog not found in the site bundle")?;
    let json = js_literal_to_json(lit)?;
    serde_json::from_str(&json).map_err(|e| format!("catalog parse error: {}", e))
}

/// `mods/web/versions.json`: catalog version of each installed website mod, by id.
fn web_mod_versions_path() -> std::path::PathBuf {
    web_mods_dir().join("versions.json")
}

fn read_web_mod_versions() -> std::collections::BTreeMap<u32, String> {
    std::fs::read_to_string(web_mod_versions_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_web_mod_versions(v: &std::collections::BTreeMap<u32, String>) -> Result<(), String> {
    let json = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(web_mod_versions_path(), json).map_err(|e| e.to_string())
}

/// Install one website mod into `mods/web/` and record `version`.
/// Signed in: the website builds it (`POST pack_url`, any revision). Signed out,
/// or the website refuses: `source` (`{commit, files}` of the chosen revision
/// from `/api/mods/catalog`) is downloaded from GitHub and packed here.
/// Replaces this mod's earlier file of the same format. Returns the saved path.
#[tauri::command]
async fn install_web_mod(app: tauri::AppHandle, pack_url: String, id: u32, name: String, format: String, version: Option<String>, revision: Option<String>, source: Option<serde_json::Value>) -> Result<String, String> {
    let token = site::session_token(&app).await;
    tauri::async_runtime::spawn_blocking(move || install_web_mod_blocking(pack_url, id, name, format, version, revision, token, source))
        .await
        .map_err(|e| e.to_string())?
}

/// The website's package for one mod at `revision` (none = latest).
/// `Ok(None)` = the website wants a signed-in account (HTTP 401/403).
fn site_build_web_mod(pack_url: &str, id: u32, format: &str, revision: Option<&str>, token: &str) -> Result<Option<Vec<u8>>, String> {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    let agent = AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(180))
            .max_idle_connections(16)
            .max_idle_connections_per_host(16)
            .build()
    });
    let mut body = serde_json::json!({ "selected": [id], "format": format });
    if let Some(rev) = revision.filter(|r| !r.is_empty()) {
        body["versions"] = serde_json::json!({ id.to_string(): rev });
    }
    let resp = match agent.post(pack_url)
        .set("Content-Type", "application/json")
        .set("Cookie", &format!("mabipatcher_session={}", token))
        .send_string(&body.to_string())
    {
        Ok(r) => r,
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(403, _)) => return Ok(None),
        Err(ureq::Error::Status(code, r)) => {
            let msg: String = r.into_string().unwrap_or_default().chars().take(200).collect();
            return Err(format!("HTTP {}: {}", code, msg.trim()));
        }
        Err(e) => return Err(e.to_string()),
    };
    if resp.content_type().starts_with("text/html") {
        return Err("the website returned a web page instead of a package".into());
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(resp.into_reader(), 1 << 30), &mut bytes).map_err(|e| e.to_string())?;
    if bytes.is_empty() { return Err("the website returned an empty package".into()); }
    Ok(Some(bytes))
}

fn install_web_mod_blocking(pack_url: String, id: u32, name: String, format: String, version: Option<String>, revision: Option<String>, token: Option<String>, source: Option<serde_json::Value>) -> Result<String, String> {
    if format != "it" && format != "pack" { return Err("format must be 'it' or 'pack'".into()); }

    if !pack_url.starts_with("https://") && !pack_url.starts_with("http://") {
        return Err("pack URL must be http(s)".into());
    }
    let dir = web_mods_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let safe: String = name.chars()
        .map(|c| if c.is_alphanumeric() || " -_.()".contains(c) { c } else { '_' })
        .collect::<String>().trim().chars().take(80).collect();
    let dest = dir.join(format!("MOD{:04} - {}.{}", id, safe, format));

    let site_bytes = match &token {
        Some(t) => site_build_web_mod(&pack_url, id, &format, revision.as_deref(), t)?,
        None => None,
    };
    // Serialize build+swap (the download above stays outside the lock): the frontend runs
    // up to 12 installs at once, and two installs of the same id would delete each other's
    // .building-<id> staging folder mid-build.
    let _files = mabi_pack2::game_mods::lock();
    let staging = dir.join(format!(".building-{}", id));
    // Build the GitHub copy before touching the old file, so a failure keeps it.
    let built = if site_bytes.is_none() {
        let src = source.ok_or_else(|| "sign in to the website to install this mod version (no GitHub source)".to_string())?;
        let commit = src.get("commit").and_then(|c| c.as_str()).unwrap_or_default().to_string();
        let files: Vec<mabi_pack2::uotiara::CatalogFile> = serde_json::from_value(src.get("files").cloned().unwrap_or_default())
            .map_err(|e| format!("catalog files: {}", e))?;
        let _ = std::fs::remove_dir_all(&staging);
        let out = staging.join(dest.file_name().unwrap());
        mabi_pack2::uotiara::build_from_github(&commit, &files, &out, "})wWb4?-sVGHNoPKpc", 999)
            .map_err(|e| { let _ = std::fs::remove_dir_all(&staging); e.to_string() })?;
        log::info!("[Mods] Built MOD{:04} from GitHub (uotiara {})", id, &commit[..commit.len().min(7)]);
        Some(out)
    } else { None };

    // A renamed mod would otherwise leave its old file beside the new one.
    let prefix = format!("MOD{:04}", id);
    let ext = format!(".{}", format);
    for e in std::fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with(&prefix) && n.ends_with(&ext) && e.path() != dest {
            std::fs::remove_file(e.path()).map_err(|e| e.to_string())?;
        }
    }
    match (site_bytes, built) {
        (Some(bytes), _) => std::fs::write(&dest, &bytes).map_err(|e| e.to_string())?,
        (None, Some(out)) => {
            std::fs::rename(&out, &dest).or_else(|_| std::fs::copy(&out, &dest).map(|_| ())).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_dir_all(&staging);
        }
        (None, None) => unreachable!(),
    }
    let mut versions = read_web_mod_versions();
    match version.as_deref().filter(|v| !v.is_empty()) {
        Some(v) => { versions.insert(id, v.to_string()); }
        None => { versions.remove(&id); }
    }
    write_web_mod_versions(&versions)?;

    let mods_dir = resolve_mods_dir();
    let mod_file_dest = mods_dir.join(format!("MOD{:04} - {}.mod", id, safe));
    let mut mod_enabled = true;
    if let Ok(existing) = mabi_pack2::mod_file::ModPackage::load(&mod_file_dest) {
        mod_enabled = existing.meta.enabled;
    }
    let toml_content = format!(
r#"[meta]
name = "{mod_name}"
version = "{ver}"
author = "Website"
description = "Synced from mabipatcher catalog (MOD{id:04})"
enabled = {mod_enabled}
tags = ["website", "online"]

[pack]
output = "uotiara_00001.{format}"

[[files]]
archive_path = "package/uotiara_00001.{format}"
source = "web/MOD{id:04} - {safe_file}.{format}"
action = "replace"
enabled = true
"#,
        mod_name = name.replace('\\', "\\\\").replace('"', "\\\""),
        safe_file = safe.replace('\\', "\\\\").replace('"', "\\\""),
        ver = version.as_deref().filter(|v| !v.is_empty()).unwrap_or("1.0").replace('\\', "\\\\").replace('"', "\\\""),
        mod_enabled = mod_enabled,
        id = id,
        format = format,
    );
    let _ = std::fs::write(&mod_file_dest, toml_content);

    Ok(dest.to_string_lossy().to_string())
}
/// Build `package\uotiara_00001.it`, `uotiara_00001.pack`, and/or `data\` files
/// in the game folder from uotiara files plus every installed mod (src/game_mods.rs).
#[tauri::command]
async fn apply_mods_to_game(
    game_path: String,
    methods: Option<mabi_pack2::game_mods::InstallMethods>,
) -> Result<mabi_pack2::game_mods::ApplyReport, String> {
    if game_path.trim().is_empty() { return Err("set the game folder in Settings first".into()); }
    let mods = web_mods_dir().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| std::path::PathBuf::from("mods"));
    let salts = load_salts();
    let methods = methods.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        mabi_pack2::game_mods::apply_with_methods(std::path::Path::new(&game_path), &mods, &salts, methods)
            .map_err(|e| format!("{:#}", e))
    }).await.map_err(|e| e.to_string())?
}
/// Pack the loose uotiara files into the mods cache in the background at startup,
/// and report whether the game's uotiara_00001.it matches the files and mods.
#[tauri::command]
async fn prepare_mods_cache(game_path: String) -> Result<Option<mabi_pack2::game_mods::PrepareReport>, String> {
    if game_path.trim().is_empty() { return Ok(None); }
    let mods = web_mods_dir().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| std::path::PathBuf::from("mods"));
    tauri::async_runtime::spawn_blocking(move || {
        mabi_pack2::game_mods::prepare(std::path::Path::new(&game_path), &mods).map(Some).map_err(|e| format!("{:#}", e))
    }).await.map_err(|e| e.to_string())?
}/// Installed website mods: id, file format and the catalog version recorded at
/// install (null for mods installed before versions were recorded).
#[tauri::command]
fn installed_web_mods_info() -> Vec<serde_json::Value> {
    let versions = read_web_mod_versions();
    let mut out: Vec<(u32, String)> = std::fs::read_dir(web_mods_dir())
        .map(|rd| rd.filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if n.len() < 7 || !n.starts_with("MOD") { return None; }
                let id = n[3..7].parse::<u32>().ok()?;
                let format = std::path::Path::new(&n).extension()?.to_string_lossy().to_lowercase();
                (format == "it" || format == "pack").then_some((id, format))
            })
            .collect())
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out.into_iter()
        .map(|(id, format)| serde_json::json!({ "id": id, "format": format, "version": versions.get(&id) }))
        .collect()
}

/// Ids of website mods present in `mods/web/` (files named `MOD0001 - ….it`).
#[tauri::command]
fn list_installed_web_mods() -> Vec<u32> {
    let mut ids: Vec<u32> = std::fs::read_dir(web_mods_dir())
        .map(|rd| rd.filter_map(|e| e.ok())
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if n.len() >= 7 && n.starts_with("MOD") { n[3..7].parse::<u32>().ok() } else { None }
            })
            .collect())
        .unwrap_or_default();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The uotiara installer's registry record (`install`: version and each mod's
/// checkbox, null when uotiara was never installed) plus the latest uotiara
/// release on GitHub (`latest`, `latestUrl`; null when GitHub is unreachable).
#[tauri::command]
async fn read_uotiara_install() -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let install = mabi_pack2::uotiara::read_install().map_err(|e| e.to_string())?;
        let latest = mabi_pack2::uotiara::latest_release().ok();
        Ok(serde_json::json!({
            "install": install,
            "latest": latest.as_ref().map(|l| l.0.clone()),
            "latestUrl": latest.as_ref().map(|l| l.1.clone()),
        }))
    }).await.map_err(|e| e.to_string())?
}

/// Tick (`installed`) or untick mods in the uotiara installer's registry so
/// its next run keeps or removes them. Needs administrator rights.
#[tauri::command]
fn set_uotiara_mods_installed(ids: Vec<u32>, installed: bool) -> Result<usize, String> {
    mabi_pack2::uotiara::set_installed(&ids, installed).map_err(|e| e.to_string())
}

/// Delete an installed website mod's files from `mods/web/`.
#[tauri::command]
async fn remove_web_mod(id: u32) -> Result<u32, String> {
    // Off the main thread: the lock below can wait for a running merge.
    tauri::async_runtime::spawn_blocking(move || remove_web_mod_blocking(id)).await.map_err(|e| e.to_string())?
}
fn remove_web_mod_blocking(id: u32) -> Result<u32, String> {
    // The game-archive merge reads these files: wait for it.
    let _files = mabi_pack2::game_mods::lock();
    let prefix = format!("MOD{:04}", id);
    let mut removed = 0;
    for e in std::fs::read_dir(web_mods_dir()).map_err(|e| e.to_string())?.flatten() {
        if e.file_name().to_string_lossy().starts_with(&prefix) {
            std::fs::remove_file(e.path()).map_err(|e| e.to_string())?;
            removed += 1;
        }
    }
    let mut versions = read_web_mod_versions();
    if versions.remove(&id).is_some() { write_web_mod_versions(&versions)?; }

    let mods_dir = resolve_mods_dir();
    if let Ok(rd) = std::fs::read_dir(mods_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(&prefix) && n.ends_with(".mod") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    Ok(removed)
}



/// The in-app REST API server: (bound port, stop flag) while running.
static API_SERVER: std::sync::Mutex<Option<(u16, std::sync::Arc<std::sync::atomic::AtomicBool>)>> = std::sync::Mutex::new(None);

/// Return the port the in-app API is running on, or 0 when it is off.
#[tauri::command]
fn get_api_port() -> u16 {
    API_SERVER.lock().unwrap().as_ref().map(|(p, _)| *p).unwrap_or(0)
}

/// Start the in-app REST API on 127.0.0.1:`port` (restarting it if the port changed).
#[tauri::command]
fn api_start(port: u16) -> Result<u16, String> {
    let mut guard = API_SERVER.lock().unwrap();
    if let Some((p, stop)) = guard.as_ref() {
        if *p == port { return Ok(port); }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    *guard = None;
    let (bound, stop) = api::spawn_bound("127.0.0.1", port).map_err(|e| e.to_string())?;
    log::info!("[API] Running on http://127.0.0.1:{}", bound);
    *guard = Some((bound, stop));
    Ok(bound)
}

/// Stop the in-app REST API if it is running.
#[tauri::command]
fn api_stop() {
    if let Some((_, stop)) = API_SERVER.lock().unwrap().take() {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        log::info!("[API] Stopped");
    }
}



// â”€â”€ Nexon NA Launcher commands â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€



/// Serializable session snapshot passed between frontend and commands.
/// Same shape as the core NexonSession (extra cookies default when absent).
pub type SessionInfo = mabi_pack2::launcher::auth::NexonSession;

/// Map launcher errors to a frontend-friendly value: MFA/CAPTCHA come back as data.
fn login_response(r: anyhow::Result<mabi_pack2::launcher::auth::LoginResult>) -> Result<serde_json::Value, String> {
    use mabi_pack2::launcher::auth::AuthError;
    match r {
        Ok(result) => Ok(serde_json::json!({ "session": result.session, "expiresIn": result.session_expires_in })),
        Err(e) => match e.downcast_ref::<AuthError>() {
            Some(AuthError::MfaRequired { mfa_key, mfa_type }) => Ok(serde_json::json!({
                "mfa_required": true, "mfa_key": mfa_key, "mfa_type": mfa_type,
            })),
            Some(AuthError::CaptchaRequired(code)) => Ok(serde_json::json!({
                "captcha_required": true, "code": code, "message": e.to_string(),
            })),
            _ => Err(e.to_string()),
        },
    }
}

/// Clear Nexon's "stay logged in" cookies from the shared WebView2 store so the
/// next login window starts signed out. The Cookies file is locked while the app
/// runs, so deleting the file fails; this removes the cookies through WebView2.
/// A profile keeps its own saved session, so switching back still logs in.
async fn clear_nexon_cookies(app: &tauri::AppHandle) {
    use tauri::Manager;
    let Some(win) = app.get_webview("main") else { return };
    let _ = tauri::async_runtime::spawn_blocking(move || {
        for u in ["https://www.nexon.com/", "https://nexon.com/", "https://nxl.nxfs.nexon.com/"] {
            if let Ok(url) = u.parse::<tauri::Url>() {
                if let Ok(cookies) = win.cookies_for_url(url) {
                    for c in cookies { let _ = win.delete_cookie(c); }
                }
            }
        }
    }).await;
}

/// Force the in-app Nexon login to sign out, used when a new profile is created.
#[tauri::command]
async fn clear_nexon_login(app: tauri::AppHandle) -> Result<(), String> {
    clear_nexon_cookies(&app).await;
    Ok(())
}

/// Settings > Launcher > Reset Cache: clears the app's whole WebView2 profile
/// (cookies, site storage, cache), which holds Nexon's and Google's "stay logged in"
/// state. The page saves and restores its own local storage around this call.
/// Returns the number of cookies there were. Goes through WebView2 because its
/// files are locked while the app runs.
#[tauri::command]
async fn reset_login_cache(app: tauri::AppHandle) -> Result<usize, String> {
    use tauri::Manager;
    if let Some(login_win) = app.get_webview_window("nexon_login") {
        let _ = login_win.destroy();
    }
    // get_webview, not get_webview_window: the Browser tab's child webview makes
    // "main" a multi-webview window, which get_webview_window no longer returns.
    let win = app.get_webview("main").ok_or("no main window")?;
    tauri::async_runtime::spawn_blocking(move || {
        let cookies = win.cookies().map(|c| c.len()).unwrap_or(0);
        win.clear_all_browsing_data().map_err(|e| e.to_string())?;
        // Linux/macOS have no LOCALAPPDATA: use an ABSOLUTE per-user dir, never `./mabi-patcher`.
        // Relative to the cwd it collided with the `mabi-patcher` binary when the app was
        // started from its own folder (Not a directory (os error 20)) and logins failed.
        let profiles_dir = webview_profiles_base();
        if profiles_dir.exists() {
            let _ = std::fs::remove_dir_all(&profiles_dir);
        }
        log::info!("[Launcher] Reset login cache: cleared browsing data ({} cookie(s)) and webview_profiles", cookies);
        Ok(cookies)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Nexon login page as the NXL launcher opens it: the return_url makes Nexon
/// issue a launcher session (NxLSession) rather than a web-only one.
const NEXON_LOGIN_URL: &str = "https://www.nexon.com/account/en/login?autologin=false&return_url=https%3A%2F%2Fnxl.nxfs.nexon.com%2F";

/// Runs before every page script in the login window (same behaviour as Rua):
/// 1. sets an arenaSid cookie when missing (the launcher's redirector normally does;
///    without it the login API answers with a web-only session);
/// 2. watches fetch/XHR replies from the login, regional-auth and passport APIs and
///    copies NxLSession / AToken / NxGUN from their JSON into cookies, so the cookie
///    poll sees them even when Nexon returns them only in the body.
/// Only runs on https nexon.com pages, never on SSO or captcha providers.
const NEXON_LOGIN_INIT_JS: &str = r#"(function () {
  if (location.protocol !== "https:" || !/(^|\.)nexon\.com$/i.test(location.hostname)) return;
  function setCookie(n, v) { document.cookie = n + "=" + v + "; path=/; domain=.nexon.com; secure"; }
  if (!/(^|;\s*)arenaSid=/.test(document.cookie)) {
    var id = (crypto.randomUUID && crypto.randomUUID()) ||
      "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
        var r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 3 | 8)).toString(16);
      });
    setCookie("arenaSid", id);
  }
  // Social (Google, etc.) login in launcher mode calls window.openExternal(url) and then
  // polls Nexon until the system browser finishes. window.open goes to on_new_window.
  if (typeof window.openExternal !== "function") {
    window.openExternal = function (u) { window.open(String(u), "_blank"); };
  }
  function wanted(u) {
    u = String(u || "");
    return u.indexOf("no-auth/login") >= 0 || u.indexOf("regional-auth") >= 0 || u.indexOf("passport") >= 0;
  }
  function capture(text) {
    try {
      var d = JSON.parse(text) || {};
      var nxl = d.nxLSession || d.NxLSession || "";
      var at = d.aToken || d.AToken || "";
      var gun = d.nxGUN || d.NxGUN || "";
      if (nxl) setCookie("NxLSession", nxl);
      if (at) setCookie("AToken", at);
      if (nxl && gun) setCookie("NxGUN", gun);
      var exp = d.loginSessionExpiresIn || d.LoginSessionExpiresIn || 0;
      if (exp > 0) setCookie("mp_expires_in", String(exp));
    } catch (e) {}
  }
  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      var u = typeof input === "string" ? input : (input && (input.url || input.href)) || "";
      var p = origFetch.apply(this, arguments);
      if (wanted(u)) p.then(function (r) { r.clone().text().then(capture, function () {}); }, function () {});
      return p;
    };
  }
  var origOpen = XMLHttpRequest.prototype.open, origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m, u) { this.__nxUrl = u; return origOpen.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function () {
    var x = this;
    if (wanted(x.__nxUrl)) x.addEventListener("loadend", function () { capture(x.responseText); });
    return origSend.apply(this, arguments);
  };
})();"#;

/// Appended to the login init script when the caller knows which account is being
/// signed in: it fills Nexon's email field (only while it is still empty) so the
/// user only has to type the password. `__MABI_EMAIL__` is replaced by a JSON
/// string literal, so the address is escaped properly for JS.
const NEXON_LOGIN_PREFILL_JS: &str = r#"(function () {
  var email = __MABI_EMAIL__;
  if (!email) return;
  var tries = 0;
  var emailDone = false;
  var autoDone = false;
  function fillEmail() {
    try {
      var el = document.querySelector(
        'input[type="email"], input#email, input[name="email"], input[name="Email"], input[autocomplete="username"], input#userId, input[name="userId"], input[type="text"]'
      );
      if (!el) return false;
      if (el.value === email) return true;
      if (el.value && el.value.trim() !== '' && el.value.trim().toLowerCase() !== email.toLowerCase() && emailDone) return true;
      if (el.focus) el.focus();
      el.value = email;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
      return true;
    } catch (e) {
      return false;
    }
  }
  function tickAutoLogin() {
    try {
      var boxes = document.querySelectorAll('input[type="checkbox"]');
      for (var i = 0; i < boxes.length; i++) {
        var b = boxes[i];
        var txt = ((b.parentElement && b.parentElement.textContent) || '') + ' ' + (b.getAttribute('aria-label') || '') + ' ' + (b.id || '') + ' ' + (b.name || '');
        if (/automatically|auto.?login|remember/i.test(txt)) {
          if (!b.checked) {
            try { b.click(); } catch (e) {}
            if (!b.checked) {
              b.checked = true;
              b.dispatchEvent(new Event('input', { bubbles: true }));
              b.dispatchEvent(new Event('change', { bubbles: true }));
            }
          }
          return b.checked;
        }
      }
      // Custom checkbox: click the label carrying the text.
      var all = document.querySelectorAll('label, span, div, p');
      for (var j = 0; j < all.length; j++) {
        var t = (all[j].textContent || '').trim();
        if (t && t.length < 80 && /login automatically|automatically in the future/i.test(t)) {
          if (all[j].click) all[j].click();
          return true;
        }
      }
      return false;
    } catch (e) {
      return false;
    }
  }
  function step() {
    if (!emailDone) emailDone = fillEmail();
    if (!autoDone) autoDone = tickAutoLogin();
    return emailDone && autoDone;
  }
  function start() {
    if (step()) return;
    var id = setInterval(function () {
      tries += 1;
      if (step() || tries > 80) clearInterval(id);
    }, 250);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();"#;

/// Nexon's device-confirmation / emailed-code pages. The cookies can already look
/// complete there, but closing the window would abort the verification.
fn is_nexon_verification_page(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("nexon.com")
        && ["/verify", "verification", "/otp", "/mfa", "/2fa", "two-step", "/device"].iter().any(|k| u.contains(k))
}

/// Browser (SSO / Google / email) login in an embedded WebView, set up like the NXL
/// launcher (and Rua): launcher User-Agent, launcher return_url and the startup
/// script above. Cookies are read live from WebView2 every 2 s; NxLSession is used
/// directly, TpaSession is exchanged, an arenaSid-only login is upgraded.
fn ensure_not_launcher_imported(profile_id: Option<&str>) -> Result<(), String> {
    // Doc-only guard. This used to hard-block signing in to an imported profile through
    // the in-app browser, which left a profile whose foreign launcher is logged out (or
    // whose session can't be refreshed) with no way to sign in at all.
    // `launcher_save_profile_session` is the real protection: it refuses to write a
    // session onto a profile that belongs to a different Nexon account
    // (Profile::account_id / session_belongs_to_other_account) and relocates it instead,
    // so a webview login here can never overwrite another account's session.
    let _ = profile_id;
    Ok(())
}

/// Validate a before/after patch or launch hook: does it name a program that can
/// actually start? The verdict is serialized verbatim
/// (`{ code, level, program, resolved, detail }`, see paths::HookVerdict); the GUI
/// localizes `code` and only logs `detail`.
#[tauri::command]
fn validate_hook(cmd: String) -> mabi_pack2::launcher::paths::HookVerdict {
    let verdict = mabi_pack2::launcher::paths::validate_hook_command(&cmd);
    if !verdict.is_ok() && verdict.code != "empty" {
        log::info!("[Hooks] {} (program '{}'): {}", verdict.code, verdict.program, verdict.detail);
    }
    verdict
}

/// Likely locations of the official Nexon Launcher, most specific first.
#[cfg(target_os = "windows")]
fn nexon_launcher_candidates() -> Vec<std::path::PathBuf> {
    let env_path = |key: &str| {
        std::env::var(key).ok().filter(|v| !v.trim().is_empty()).map(std::path::PathBuf::from)
    };
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for key in ["PROGRAMFILES", "ProgramW6432", "PROGRAMFILES(X86)", "LOCALAPPDATA", "APPDATA"] {
        if let Some(p) = env_path(key) {
            roots.push(p.join("Nexon"));
        }
    }
    for drive in ["C:", "D:", "E:"] {
        roots.push(std::path::PathBuf::from(format!("{}\\Nexon", drive)));
    }
    let dirs = [
        "Nexon Launcher",
        "NexonLauncher",
        "Nexon Launcher\\Nexon Launcher",
        "Nexon\\Nexon Launcher",
        "Nexon\\NexonLauncher",
        "Nexon",
    ];
    // The launcher also ships as `nexon_launcher.exe` (underscore) in some builds; on
    // Windows the filesystem is case-insensitive, so the underscore spelling covers both.
    let names = [
        "Nexon Launcher.exe",
        "NexonLauncher.exe",
        "nexon_launcher.exe",
        "nexonlauncher.exe",
        "Nexon Launcher64.exe",
    ];
    let mut dirs_on_disk: Vec<std::path::PathBuf> = Vec::new();
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    for root in &roots {
        for dir in dirs {
            let base = root.join(dir);
            for name in names {
                let candidate = base.join(name);
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
            }
            if base.is_dir() && !dirs_on_disk.contains(&base) {
                dirs_on_disk.push(base);
            }
        }
        if root.is_dir() && !dirs_on_disk.contains(root) {
            dirs_on_disk.push(root.clone());
        }
    }
    // Last resort: any *launcher*.exe name in those folders (the file may be named for a
    // channel or a language we do not list).
    for base in dirs_on_disk {
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let path = entry.path();
                let matches = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        let n = n.to_ascii_lowercase();
                        n.ends_with(".exe") && n.contains("launcher")
                    })
                    .unwrap_or(false);
                if matches && !out.contains(&path) {
                    out.push(path);
                }
            }
        }
    }
    out
}

/// Start the official Nexon Launcher so the user can sign in there (or look at
/// which account is signed in); the normal import path then refreshes this
/// profile's session from the launcher's cookie store.
#[tauri::command]
fn nexon_launcher_open() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        // The launcher logs in through the same fixed Nexon SDK pipe name this app may still
        // be serving for a game session; release it first so the launcher's own login works
        // (closing mabi-patcher used to be the only way).
        mabi_pack2::launcher::launch::stop_pipe_servers();
        for exe in nexon_launcher_candidates() {
            if !exe.is_file() {
                continue;
            }
            let mut command = std::process::Command::new(&exe);
            if let Some(dir) = exe.parent() {
                command.current_dir(dir);
            }
            match command.spawn() {
                Ok(_) => {
                    log::info!("[Launcher] Started the Nexon Launcher: {}", exe.display());
                    return Ok(());
                }
                Err(e) => log::warn!("[Launcher] Could not start {}: {}", exe.display(), e),
            }
        }
        log::warn!("[Launcher] The Nexon Launcher was not found in its usual install folders");
        Err("The Nexon Launcher was not found. Start it manually, sign in there, then use Import.".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        log::warn!("[Launcher] nexon_launcher_open is only available on Windows");
        Err("The Nexon Launcher is only available on Windows.".to_string())
    }
}

/// Close every Nexon SDK pipe this mabi-patcher is serving, so the official Nexon Launcher
/// (or another program that wants the same fixed pipe name) can take it. A game that is
/// already running keeps running; its later SDK reads fail until the next launch.
#[tauri::command]
fn nexon_pipe_release() -> Result<serde_json::Value, String> {
    mabi_pack2::launcher::launch::stop_pipe_servers();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let pipe = mabi_pack2::launcher::launch::describe_pipe();
    log::info!("[Launcher] SDK pipes released: {}", pipe);
    Ok(serde_json::json!({ "released": true, "pipe": pipe }))
}

// ── Leftover cleanup ────────────────────────────────────────────────────────

/// Processes this app is allowed to force-close during cleanup: only our own binaries.
fn is_our_launcher_image(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    n == "mabi-patcher.exe" || n == "mabi-patcher" || n == "nexon_client.exe" || n == "nexon_client"
}

/// File name of a sysinfo process (works whether name() keeps the extension or not).
/// Available on every platform: the hook check that uses it is not Windows-only.
fn process_image_name(p: &sysinfo::Process) -> String {
    p.exe()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| p.name().to_string_lossy().to_string())
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> bool {
    use winapi::um::handleapi::CloseHandle;
    use winapi::um::processthreadsapi::{OpenProcess, TerminateProcess};
    use winapi::um::winnt::PROCESS_TERMINATE;
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

/// Terminate an older mabi-patcher window / leftover stub that still owns the fixed Nexon SDK
/// pipe. Only our own image names are touched; a foreign owner is left alone (and reported).
#[cfg(windows)]
fn kill_stale_pipe_holders() -> Vec<String> {
    let me = std::process::id();
    let mut killed = Vec::new();
    for _ in 0..4 {
        let Some((pid, name)) = mabi_pack2::launcher::launch::pipe_holder() else { break };
        if pid == me {
            break;
        }
        let Some(name) = name else { break };
        if !is_our_launcher_image(&name) {
            log::warn!("[Launcher] The Nexon SDK pipe is held by {} (pid {}); not ours, leaving it", name, pid);
            break;
        }
        if !terminate_pid(pid) {
            break;
        }
        log::info!("[Launcher] Closed leftover {} (pid {}) holding the Nexon SDK pipe", name, pid);
        killed.push(format!("{} (pid {})", name, pid));
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    killed
}

/// Close leftover nexon_client.exe monitor stubs whose mabi-patcher parent is gone.
#[cfg(windows)]
#[allow(dead_code)] // kept for the standalone startup sweep; cleanup uses the _with variant
fn kill_orphan_stubs() -> Vec<String> {
    use sysinfo::ProcessesToUpdate;
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    kill_orphan_stubs_with(&sys)
}

/// Same as [kill_orphan_stubs], using an already-refreshed process table (one scan for the
/// whole cleanup: refreshing sysinfo on Windows takes seconds and used to freeze the window).
#[cfg(windows)]
fn kill_orphan_stubs_with(sys: &sysinfo::System) -> Vec<String> {
    use sysinfo::Pid;
    let me = std::process::id();
    let mut kill: Vec<u32> = Vec::new();
    for (pid, p) in sys.processes() {
        let name = process_image_name(p).to_ascii_lowercase();
        if name != "nexon_client.exe" && name != "nexon_client" {
            continue;
        }
        let mut cur = *pid;
        let mut owned = false;
        for _ in 0..8 {
            if cur.as_u32() == me {
                owned = true;
                break;
            }
            let Some(proc_) = sys.process(cur) else { break };
            let Some(parent) = proc_.parent() else { break };
            if let Some(parent_proc) = sys.process(parent) {
                let pname = process_image_name(parent_proc).to_ascii_lowercase();
                if pname == "mabi-patcher.exe" || pname == "mabi-patcher" {
                    owned = true;
                    break;
                }
            }
            cur = Pid::from_u32(parent.as_u32());
        }
        if !owned {
            kill.push(pid.as_u32());
        }
    }
    let mut out = Vec::new();
    for pid in kill {
        if terminate_pid(pid) {
            out.push(format!("nexon_client (pid {})", pid));
        }
    }
    out
}

/// Close orphaned WebView2 processes that belong to mabi-patcher (leftover login pages still
/// waiting for a sign-in, or tabs from a crashed window). A tree whose ancestor is this or any
/// other live mabi-patcher is kept.
#[cfg(windows)]
fn cleanup_stale_webviews() -> usize {
    use sysinfo::ProcessesToUpdate;
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    cleanup_stale_webviews_with(&sys)
}

/// Same as [cleanup_stale_webviews], using an already-refreshed process table.
#[cfg(windows)]
fn cleanup_stale_webviews_with(sys: &sysinfo::System) -> usize {
    use sysinfo::Pid;
    let me = std::process::id();
    let mut kill_list: Vec<u32> = Vec::new();
    for (pid, p) in sys.processes() {
        let name = process_image_name(p).to_ascii_lowercase();
        if name != "msedgewebview2.exe" && name != "msedgewebview2" {
            continue;
        }
        let cmd = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if !(cmd.contains("mabi-patcher") || cmd.contains("mabi_patcher") || cmd.contains("com.shaggyze.mabi-patcher")) {
            continue;
        }
        let mut cur = *pid;
        let mut live_owner = false;
        for _ in 0..16 {
            if cur.as_u32() == me {
                live_owner = true;
                break;
            }
            let Some(proc_) = sys.process(cur) else { break };
            let Some(parent) = proc_.parent() else { break };
            if let Some(parent_proc) = sys.process(parent) {
                let pname = process_image_name(parent_proc).to_ascii_lowercase();
                if pname == "mabi-patcher.exe" || pname == "mabi-patcher" {
                    live_owner = true;
                    break;
                }
            }
            cur = Pid::from_u32(parent.as_u32());
        }
        if !live_owner {
            kill_list.push(pid.as_u32());
        }
    }
    let mut killed = 0;
    for pid in kill_list {
        if terminate_pid(pid) {
            killed += 1;
        }
    }
    killed
}

/// Base directory for per-profile login webview data (cookies/state of the Nexon login window).
/// Windows: %LOCALAPPDATA%\mabi-patcher\webview_profiles. Elsewhere: an absolute per-user
/// folder ($HOME/.local/share/mabi-patcher/webview_profiles) - never cwd-relative, because
/// `./mabi-patcher` is the executable when the app is launched from its own directory.
fn webview_profiles_base() -> std::path::PathBuf {
    match std::env::var("LOCALAPPDATA") {
        Ok(v) if !v.is_empty() => std::path::PathBuf::from(v).join("mabi-patcher").join("webview_profiles"),
        _ => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            std::path::PathBuf::from(home).join(".local/share/mabi-patcher/webview_profiles")
        }
    }
}

/// Delete login profile folders an abandoned login window left behind (older than a day: no
/// live login window can be that old).
#[cfg(windows)]
fn sweep_stale_login_profiles() -> usize {
    let Ok(local) = std::env::var("LOCALAPPDATA") else { return 0 };
    let base = std::path::PathBuf::from(local).join("mabi-patcher").join("webview_profiles");
    let Ok(entries) = std::fs::read_dir(&base) else { return 0 };
    let now = std::time::SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(24 * 60 * 60));
        if old && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// How many visible Mabinogi client windows are open (one per client that reached its window).
#[cfg(windows)]
fn client_window_count() -> usize {
    use winapi::shared::minwindef::{BOOL, LPARAM, TRUE};
    use winapi::shared::windef::HWND;
    use winapi::um::winuser::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible};
    struct Ctx {
        pids: *const std::collections::HashSet<u32>,
        count: usize,
    }
    extern "system" fn visit(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            let ctx = &mut *(lparam as *mut Ctx);
            if IsWindowVisible(hwnd) == 0 {
                return TRUE;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if !(*ctx.pids).contains(&pid) {
                return TRUE;
            }
            let mut title = [0u16; 256];
            if GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32) > 0 {
                ctx.count += 1;
            }
            TRUE
        }
    }
    use sysinfo::ProcessesToUpdate;
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let pids: std::collections::HashSet<u32> = sys
        .processes()
        .iter()
        .filter(|(_, p)| process_image_name(p).eq_ignore_ascii_case("client.exe"))
        .map(|(pid, _)| pid.as_u32())
        .collect();
    if pids.is_empty() {
        return 0;
    }
    let mut ctx = Ctx { pids: &pids, count: 0 };
    unsafe { EnumWindows(Some(visit), &mut ctx as *mut _ as LPARAM) };
    ctx.count
}

/// Force cleanup of everything a previous run can leave behind: our SDK pipes (and the old
/// mabi-patcher/stub processes still owning them), orphaned WebView2 login pages, and stale
/// login profile folders. Runs inside the app, so it has the elevation that needs.
/// Blocking; the command below runs it off the UI thread.
fn cleanup_leftovers_blocking(client_dir: Option<String>) -> serde_json::Value {
    // A live game session keeps its pipe: releasing it would break the client's SDK reads.
    // Only idle leftovers are released here; "Open Nexon Launcher" releases unconditionally.
    let kept = mabi_pack2::launcher::launch::own_serving();
    let stopped = if kept {
        0
    } else {
        mabi_pack2::launcher::launch::stop_pipe_servers()
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    #[cfg(windows)]
    let (killed, webviews, profiles, companion_temp) = {
        let mut killed = kill_stale_pipe_holders();
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        killed.extend(kill_orphan_stubs_with(&sys));
        let webviews = cleanup_stale_webviews_with(&sys);
        let profiles = sweep_stale_login_profiles();
        let companion_temp = sweep_companion_temp(client_dir.as_deref());
        (killed, webviews, profiles, companion_temp)
    };
    #[cfg(not(windows))]
    let (killed, webviews, profiles, companion_temp): (Vec<String>, usize, usize, usize) = {
        let mut killed = Vec::new();
        if let Some(d) = client_dir.as_deref() {
            let exe = std::path::Path::new(d).join("Client.exe");
            let n = mabi_pack2::launcher::launch::cleanup_stale_wine_state(&exe);
            if n > 0 {
                killed.push(format!("{} stale Wine process(es)", n));
            }
        }
        let companion_temp = sweep_companion_temp(client_dir.as_deref());
        (killed, 0, 0, companion_temp)
    };
    let pipe = mabi_pack2::launcher::launch::describe_pipe();
    log::info!(
        "[Launcher] Cleanup: activeSessionKept={} serversStopped={} leftoverPipeHoldersClosed={} leftoverBrowserProcesses={} staleLoginFolders={} companionTempFiles={}; {}",
        kept,
        stopped,
        killed.len(),
        webviews,
        profiles,
        companion_temp,
        pipe
    );
    serde_json::json!({ "pipe": pipe, "kept": kept, "stopped": stopped, "killed": killed, "webviews": webviews, "profiles": profiles, "companionTemp": companion_temp })
}

/// UI entry point for the cleanup button: runs on a worker thread so the window never freezes.
#[tauri::command]
async fn cleanup_leftovers(client_dir: Option<String>) -> serde_json::Value {
    tauri::async_runtime::spawn_blocking(move || cleanup_leftovers_blocking(client_dir))
        .await
        .unwrap_or_else(|_| {
            serde_json::json!({ "pipe": "cleanup failed", "kept": false, "stopped": 0, "killed": [], "webviews": 0, "profiles": 0, "companionTemp": 0 })
        })
}

/// Resolve a client folder (Client.exe's folder, the install root or its appdata) to the
/// folder that holds Client.exe and mods/.
fn resolve_game_dir(client_dir: &str) -> Option<std::path::PathBuf> {
    let raw = std::path::Path::new(client_dir.trim());
    // Client.exe's folder, the install root, or a patchdata/ folder beside appdata.
    let candidates = [
        raw.to_path_buf(),
        raw.join("appdata"),
        raw.join("..").join("appdata"),
        raw.join(".."),
    ];
    candidates.into_iter().find(|c| c.join("Client.exe").exists())
}

/// Basename of the program a hook command launches (first token, quotes stripped).
fn hook_program_name(cmd: &str) -> Option<String> {
    // Hooks are often wrapped: "nohup $MABI_WINE /path/Companion.exe </dev/null ...".
    // The wrapper is not the companion; pick the first token that looks like the
    // program (a .exe, or the first plain token when none does) so the running check
    // sees the real companion process.
    let mut fallback: Option<String> = None;
    for tok in cmd.trim().split_whitespace() {
        let t = tok.trim_matches('"').trim_matches('\'');
        if t.is_empty() || t.starts_with('-') || t.starts_with('<') || t.starts_with('>') || t.contains('=') || t.contains('$') {
            continue;
        }
        if matches!(t, "nohup" | "env" | "setsid" | "sh" | "bash" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe") {
            continue;
        }
        let name = t.rsplit(['\\', '/']).next().unwrap_or(t);
        if name.is_empty() { continue; }
        if name.to_ascii_lowercase().ends_with(".exe") {
            return Some(name.to_string());
        }
        if fallback.is_none() {
            fallback = Some(name.to_string());
        }
    }
    fallback
}

/// True when the program a hook command launches is already running. Shells are ignored (a
/// command run through one must run every launch); for a direct executable this means a
/// resident monitor is up, so starting the hook again would only make a second copy exit with
/// "already running" and look like a failure in the log.
fn hook_program_running(cmd: &str) -> bool {
    let Some(name) = hook_program_name(cmd) else { return false };
    let lower = name.to_ascii_lowercase();
    if matches!(lower.as_str(), "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" | "sh" | "bash" | "wine" | "wine64") {
        return false;
    }
    let want = if lower.ends_with(".exe") { lower.clone() } else { format!("{}.exe", lower) };
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes().values().any(|p| process_image_name(p).eq_ignore_ascii_case(&want))
}

/// `name_{pid}.ext` pattern with `{pid}` replaced (or the pattern itself when it has none).
fn expand_pid_pattern(pattern: &str, pid: u32) -> String {
    pattern.replace("{pid}", &pid.to_string())
}

/// Text before / after `{pid}` in a `name_{pid}.ext` pattern.
fn pid_pattern_parts(pattern: &str) -> (String, String) {
    match pattern.split_once("{pid}") {
        Some((pre, post)) => (pre.to_string(), post.to_string()),
        None => (pattern.to_string(), String::new()),
    }
}

/// Delete `%TEMP%` entries matching a mod-declared `name_{pid}.ext` pattern (every PID).
fn clear_temp_pattern(dirs: &[std::path::PathBuf], pattern: &str) -> usize {
    let (pre, post) = pid_pattern_parts(pattern);
    if pre.is_empty() && post.is_empty() { return 0; }
    let mut removed = 0;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.len() >= pre.len() + post.len() && name.starts_with(&pre) && name.ends_with(&post) && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// Delete `%TEMP%` entries matching a mod-declared pattern that are older than a day.
fn clear_old_temp_pattern(dirs: &[std::path::PathBuf], pattern: &str) -> usize {
    let (pre, post) = pid_pattern_parts(pattern);
    if pre.is_empty() && post.is_empty() { return 0; }
    let now = std::time::SystemTime::now();
    let mut removed = 0;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.len() < pre.len() + post.len() || !name.starts_with(&pre) || !name.ends_with(&post) { continue; }
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > std::time::Duration::from_secs(24 * 60 * 60));
            if old && std::fs::remove_file(e.path()).is_ok() { removed += 1; }
        }
    }
    removed
}

/// Cleanup-button sweep for the companion's temp state: the ready flags the mod declares and
/// its context files older than a day. Nothing is touched when no mod declares the integration.
/// Off Windows the companion runs under Wine, so its temp dirs live in the game's prefix.
fn sweep_companion_temp(client_dir: Option<&str>) -> usize {
    let Some(dir) = client_dir.and_then(resolve_game_dir) else { return 0 };
    let (int, _) = read_mod_integration(&dir);
    let dirs = mabi_pack2::launcher::launch::companion_temp_dirs(Some(dir.as_path()));
    let mut n = 0;
    if let Some(p) = int.ready_flag.as_deref().filter(|s| !s.trim().is_empty()) { n += clear_temp_pattern(&dirs, p); }
    if let Some(p) = int.ctx_file.as_deref().filter(|s| !s.trim().is_empty()) { n += clear_old_temp_pattern(&dirs, p); }
    n
}

/// Keep only env names that can be passed to SetEnvironmentVariable.
fn usable_env_name(name: &str) -> Option<String> {
    let n = name.trim();
    if n.is_empty() || n.contains('=') || n.contains('\0') || n.chars().any(|c| c.is_whitespace()) { None } else { Some(n.to_string()) }
}

/// Read the launcher-integration settings a runtime mod declares (first non-empty value wins)
/// plus whether any mod asks for its log to be mirrored into the launcher log. The variable and
/// file names come from the .mod; this launcher never hardcodes a companion's names.
fn read_mod_integration(game_dir: &Path) -> (mabi_pack2::mod_file::IntegrationSettings, bool) {
    let mut out = mabi_pack2::mod_file::IntegrationSettings::default();
    let mut logs_to_patcher = false;
    let mods = game_dir.join("mods");
    let Ok(rd) = std::fs::read_dir(&mods) else { return (out, false) };
    for e in rd.flatten() {
        let p = e.path();
        if !p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("mod")).unwrap_or(false) { continue; }
        let Ok(pkg) = mabi_pack2::mod_file::ModPackage::load(&p) else { continue };
        if pkg.engine_logs_to_patcher() { logs_to_patcher = true; }
        if let Some(int) = pkg.integration {
            out.profile_env = out.profile_env.or(int.profile_env);
            out.index_env = out.index_env.or(int.index_env);
            out.pid_env = out.pid_env.or(int.pid_env);
            out.launch_all_env = out.launch_all_env.or(int.launch_all_env);
            out.ready_flag = out.ready_flag.or(int.ready_flag);
            out.ctx_file = out.ctx_file.or(int.ctx_file);
        }
    }
    (out, logs_to_patcher)
}

/// Wait for the companion monitor's ready flag (the mod's `ready_flag` pattern under %TEMP%).
/// Only waits when a mod declares the integration AND the configured hook program is actually
/// running, so installs without a companion never wait or log anything. Launch All calls this
/// after a client's window appears. Returns { ready, monitor }.
#[tauri::command]
fn monitor_wait_ready(pid: Option<u32>, timeout_secs: u64, hook_cmd: Option<String>, client_dir: Option<String>) -> serde_json::Value {
    let Some(dir) = client_dir.as_deref().and_then(resolve_game_dir) else {
        return serde_json::json!({ "ready": false, "monitor": false });
    };
    let (int, _) = read_mod_integration(&dir);
    let Some(pattern) = int.ready_flag.as_deref().filter(|s| !s.trim().is_empty()) else {
        return serde_json::json!({ "ready": false, "monitor": false });
    };
    let hook_cmd = hook_cmd.unwrap_or_default();
    // An empty hook_cmd means "just wait for the ready flag" (Launch All uses this
    // so it does not depend on how the hook process is named/detected).
    if !hook_cmd.trim().is_empty() && !hook_program_running(&hook_cmd) {
        return serde_json::json!({ "ready": false, "monitor": false });
    }
    let Some(pid) = pid.filter(|p| *p != 0) else {
        return serde_json::json!({ "ready": false, "monitor": true });
    };
    // Off Windows the companion runs under Wine and writes into the prefix's Windows
    // temp dir, not the native temp dir. Check every game-prefix temp dir.
    let dirs = mabi_pack2::launcher::launch::companion_temp_dirs(Some(dir.as_path()));
    let flag = expand_pid_pattern(pattern, pid);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.clamp(1, 600));
    loop {
        if dirs.iter().any(|d| d.join(&flag).is_file()) {
            return serde_json::json!({ "ready": true, "monitor": true });
        }
        if std::time::Instant::now() >= deadline {
            return serde_json::json!({ "ready": false, "monitor": true });
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

/// Number of visible Mabinogi client windows (Launch All waits for this to grow).
#[tauri::command]
fn launcher_client_windows() -> usize {
    #[cfg(windows)]
    {
        client_window_count()
    }
    #[cfg(not(windows))]
    {
        // Launch All uses this to sequence clients one at a time. There is no Win32
        // EnumWindows here: count visible game windows through xdotool when X11 is
        // reachable, and fall back to counting live Client.exe guests under Wine.
        if let Ok(out) = std::process::Command::new("xdotool")
            .args(["search", "--onlyvisible", "--name", "^Mabinogi"])
            .output()
        {
            if out.status.success() {
                let n = String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.trim().is_empty()).count();
                if n > 0 { return n; }
            }
        }
        let mut n = 0usize;
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if let Ok(cmd) = std::fs::read(e.path().join("cmdline")) {
                    let c = String::from_utf8_lossy(&cmd);
                    if c.contains("Client.exe") && c.contains("appdata") && !c.contains("mabi-patcher") {
                        n += 1;
                    }
                }
            }
        }
        n
    }
}

/// Wait until at least `count` client windows exist, so Launch All starts one profile at a time
/// instead of racing every client at once.
#[tauri::command]
fn launcher_wait_client_windows(count: usize, timeout_secs: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.clamp(1, 600));
    loop {
        #[cfg(windows)]
        let now = client_window_count();
        #[cfg(not(windows))]
        let now = launcher_client_windows();
        if now >= count {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
/// Whether the Nexon SDK pipe is usable before a launch: "free" (nobody owns it),
/// "stale" (an abandoned instance; a launch now creates its own) or "locked" (a
/// live server owns it, so a launch is refused with an error naming the holder).
#[tauri::command]
fn nexon_pipe_status() -> Result<serde_json::Value, String> {
    use mabi_pack2::launcher::launch::{describe_pipe, probe_pipe, PipeState};
    let state = match probe_pipe() {
        PipeState::Free => "free",
        PipeState::Stale => "stale",
        PipeState::Locked => "locked",
    };
    Ok(serde_json::json!({ "state": state, "detail": describe_pipe() }))
}

#[tauri::command]
async fn nexon_login_webview(
    app: tauri::AppHandle,
    profile_id: Option<String>,
    title: Option<String>,
    verify_title: Option<String>,
    email: Option<String>,
) -> Result<serde_json::Value, String> {
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
    use mabi_pack2::launcher::auth;

    ensure_not_launcher_imported(profile_id.as_deref())?;
    let dev = login_device_id(profile_id.as_deref(), "");
    if let Some(old) = app.get_webview_window("nexon_login") {
        let _ = old.destroy();
    }
    let pid_safe = profile_id.as_deref().unwrap_or("default")
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect::<String>();
    // Windows: %LOCALAPPDATA%\mabi-patcher\webview_profiles. Linux/macOS: an ABSOLUTE
    // per-user dir ($HOME/.local/share/mabi-patcher/webview_profiles). The old fallback
    // was `.` (cwd), which turned into `./mabi-patcher/webview_profiles` and hit the
    // `mabi-patcher` binary itself when the app was started from its own folder ->
    // "Not a directory (os error 20)" and the Nexon login window never opened.
    let webview_base = webview_profiles_base();
    if let Ok(entries) = std::fs::read_dir(&webview_base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name == pid_safe || name.starts_with(&format!("{}_", pid_safe)) {
                        let _ = std::fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let profile_data_dir = webview_base.join(format!("{}_{}", pid_safe, ts_ms));
    let _ = std::fs::create_dir_all(&profile_data_dir);
    log::info!("[Launcher] Login window using fresh profile data directory: {}", profile_data_dir.display());

    // Prefill Nexon's email field when the caller knows the account.
    let init_js = match email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(mail) => {
            let literal = serde_json::to_string(mail).unwrap_or_else(|_| "\"\"".to_string());
            format!("{}\n{}", NEXON_LOGIN_INIT_JS, NEXON_LOGIN_PREFILL_JS.replace("__MABI_EMAIL__", &literal))
        }
        None => NEXON_LOGIN_INIT_JS.to_string(),
    };

    // The per-login WebView2 data directory holds a copy of the login cookies, so
    // it must not outlive the command, whichever way we return.
    struct LoginDataDir {
        dir: std::path::PathBuf,
    }
    impl Drop for LoginDataDir {
        fn drop(&mut self) {
            let dir = self.dir.clone();
            // Removing the directory can need a few retries while WebView2 lets
            // go of its files; never block the async runtime for that.
            std::thread::spawn(move || {
                for attempt in 0..10 {
                    match std::fs::remove_dir_all(&dir) {
                        Ok(()) => return,
                        Err(e) => {
                            if attempt == 9 {
                                log::warn!(
                                    "[Launcher] Could not remove the login data directory {}: {}",
                                    dir.display(),
                                    e
                                );
                                return;
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            });
        }
    }
    let _login_data_dir = LoginDataDir {
        dir: profile_data_dir.clone(),
    };

    fn open_in_external_browser(app: &tauri::AppHandle, url: &str) {
        #[cfg(target_os = "linux")]
        {
            match std::process::Command::new("xdg-open").arg(url).spawn() {
                Ok(_) => return,
                Err(e) => log::warn!("[Launcher] xdg-open failed ({}), trying opener", e),
            }
        }
        use tauri_plugin_opener::OpenerExt;
        if let Err(e) = app.opener().open_url(url, None::<&str>) {
            log::warn!("[Launcher] Could not open the browser: {}", e);
        }
    }

    let window = WebviewWindowBuilder::new(&app, "nexon_login", WebviewUrl::External("https://www.nexon.com/robots.txt".parse().unwrap()))
        .title(title.as_deref().unwrap_or("Nexon Login"))
        .data_directory(profile_data_dir)
        .inner_size(500.0, 800.0)
        // The sign-in window must never hide behind the launcher (that is exactly how it
        // looked "not opened"): keep it above other windows, centred, and focused.
        .always_on_top(true)
        .center()
        .resizable(true)
        .user_agent(auth::USER_AGENT)
        .initialization_script(&init_js)
        // Social login and support links open in the default browser; the login
        // page keeps polling Nexon and finishes in this window.
        .on_new_window({
            let app = app.clone();
            move |url, _| {
                if matches!(url.scheme(), "http" | "https") {
                    log::info!("[Launcher] Opening {} in the default browser (new window)", url.host_str().unwrap_or(""));
                    open_in_external_browser(&app, url.as_str());
                }
                tauri::webview::NewWindowResponse::Deny
            }
        })
        // Same-window navigations are deliberately NOT redirected: Nexon's SSO may run
        // as an in-window redirect chain, and an external browser cannot hand the
        // resulting cookies back to this webview (the login would then never finish).
        // Only real popups (on_new_window) go to the default browser.
        .build()
        .map_err(|e| e.to_string())?;

    // A separate window can open behind the launcher: raise and focus it.
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
    log::info!(
        "[Launcher] Nexon login window opened{}",
        if email.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_some() { " (email prefilled)" } else { "" }
    );

    // Wait for WebView2/WebKitGTK to initialize on nexon.com/robots.txt, then clear
    // all browsing data (cookies, storage, tokens) for this profile webview before
    // loading NEXON_LOGIN_URL so stale sessions/SSO cannot auto-sign-in or loop.
    for _ in 0..60 {
        if window.url().map(|u| u.as_str().contains("nexon.com")).unwrap_or(false) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    {
        let w = window.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = w.clear_all_browsing_data();
            std::thread::sleep(std::time::Duration::from_millis(300));
            for _ in 0..10 {
                let mut found_session_cookie = false;
                for u in [
                    "https://www.nexon.com/",
                    "https://nexon.com/",
                    "https://nxl.nxfs.nexon.com/",
                    "https://api.nexon.io/",
                ] {
                    if let Ok(url) = u.parse::<tauri::Url>() {
                        if let Ok(cookies) = w.cookies_for_url(url) {
                            for c in cookies {
                                let name = c.name().to_string();
                                if matches!(name.as_str(), "NxLSession" | "TpaSession" | "AToken" | "g_AToken" | "arenaSid") {
                                    found_session_cookie = true;
                                }
                                let _ = w.delete_cookie(c);
                            }
                        }
                    }
                }
                if let Ok(all) = w.cookies() {
                    for c in all {
                        if c.domain().map(|d| d.to_ascii_lowercase().contains("nexon")).unwrap_or(false) {
                            let name = c.name().to_string();
                            if matches!(name.as_str(), "NxLSession" | "TpaSession" | "AToken" | "g_AToken" | "arenaSid") {
                                found_session_cookie = true;
                            }
                            let _ = w.delete_cookie(c);
                        }
                    }
                }
                if !found_session_cookie {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }).await;
    }
    if let Err(e) = window.navigate(NEXON_LOGIN_URL.parse().unwrap()) {
        // Do not leave the login window (and its cookie-bearing data dir) behind.
        let _ = window.destroy();
        return Err(e.to_string());
    }

    // A web login can end with only arenaSid; it is upgraded via access + account
    // once the window has left the login page, at most 3 times.
    let mut upgrade_tries = 0u32;
    // NxLSession can arrive a moment before the rest of the launcher cookies, so a
    // found session is confirmed on the next poll before the window closes.
    let mut pending = false;
    let mut last_cookies: std::collections::HashMap<String, String> = Default::default();
    // Seconds until Nexon's session expires; 0 when Nexon gives no number (the
    // GUI then applies its optional fallback).
    let mut session_secs: i64 = 0;
    let mut session_src = "no expiry from Nexon";
    // A stuck window (captcha loop, a page that never returns) must not poll
    // forever: give up after 10 minutes and let the user try again.
    const LOGIN_TIMEOUT_SECS: u64 = 10 * 60;
    let login_started = std::time::Instant::now();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if login_started.elapsed().as_secs() >= LOGIN_TIMEOUT_SECS {
            let _ = window.destroy();
            return Err(
                "Timed out waiting for the Nexon login after 10 minutes. Try again, or sign in to the Nexon Launcher and use Import.".to_string(),
            );
        }
        if app.get_webview_window("nexon_login").is_none() {
            // Window closed by the user: use the last cookies read, if they hold a session.
            let d = dev.clone();
            let c = last_cookies.clone();
            if let Ok(Ok(Some(session))) =
                tauri::async_runtime::spawn_blocking(move || auth::session_from_login_cookies(&c, &d, false)).await
            {
                return Ok(serde_json::json!({ "session": session, "expiresIn": session_secs }));
            }
            return Err("Login window closed without logging in".to_string());
        }
        let url = window.url().map(|u| u.to_string()).unwrap_or_default();
        // The window title tells the user what Nexon wants on the emailed-code step.
        let verifying = is_nexon_verification_page(&url);
        let want_title = if verifying { verify_title.as_deref() } else { title.as_deref() };
        if let Some(t) = want_title {
            if window.title().map(|cur| cur != t).unwrap_or(false) {
                let _ = window.set_title(t);
            }
        }
        // SSO / captcha providers: keep waiting (no nexon.com cookies to read).
        if !url.contains("nexon.com") {
            pending = false;
            continue;
        }
        // Emailed-code page: it submits over AJAX without changing the URL, and the
        // init script copies NxLSession into cookies on success. Catch that here so
        // the login finishes without the user having to close the window.
        if verifying {
            let w = window.clone();
            if let Ok(Ok(cookies)) = tauri::async_runtime::spawn_blocking(move || w.cookies()).await {
                let vmap: std::collections::HashMap<String, String> = cookies.iter()
                    .filter(|c| c.domain().map(|d| d.to_ascii_lowercase().contains("nexon")).unwrap_or(false))
                    .filter(|c| !c.value().is_empty())
                    .map(|c| (c.name().to_string(), c.value().to_string()))
                    .collect();
                if vmap.contains_key("NxLSession") || vmap.contains_key("TpaSession") {
                    last_cookies = vmap.clone();
                    let d = dev.clone();
                    if let Ok(Ok(Some(session))) = tauri::async_runtime::spawn_blocking(
                        move || auth::session_from_login_cookies(&vmap, &d, false)).await
                    {
                        let _ = window.destroy();
                        return Ok(serde_json::json!({ "session": session, "expiresIn": session_secs }));
                    }
                }
            }
            pending = false;
            continue;
        }
        // Read the live cookie store off the async runtime (WebView2 deadlock note in tauri docs).
        let w = window.clone();
        let cookies = match tauri::async_runtime::spawn_blocking(move || w.cookies()).await {
            Ok(Ok(c)) => c,
            _ => continue,
        };
        let map: std::collections::HashMap<String, String> = cookies
            .iter()
            .filter(|c| c.domain().map(|d| d.to_ascii_lowercase().contains("nexon")).unwrap_or(false))
            .filter(|c| !c.value().is_empty())
            .map(|c| (c.name().to_string(), c.value().to_string()))
            .collect();
        last_cookies = map.clone();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        if let Some(exp) = cookies.iter()
            .filter(|c| c.name() == "NxLSession" || c.name() == "TpaSession")
            .filter_map(|c| c.expires_datetime().map(|t| t.unix_timestamp()))
            .max()
        {
            if exp > now + 60 {
                session_secs = exp - now;
                session_src = "NxLSession cookie";
            }
        }
        // Nexon's own number from the login reply (copied by the init script).
        if let Some(n) = map.get("mp_expires_in").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0) {
            session_secs = n;
            session_src = "Nexon login reply";
        }
        let on_login_page = url.contains("/account/en/login") || url.contains("/nxl/login");
        if on_login_page && !map.contains_key("mp_expires_in") {
            pending = false;
            continue;
        }
        let after_login = !on_login_page && upgrade_tries < 3 && !map.contains_key("NxLSession") && !map.contains_key("TpaSession");
        if after_login {
            upgrade_tries += 1;
        }
        if !pending && map.contains_key("NxLSession") && !map.contains_key("TpaSession") {
            pending = true;
            continue;
        }
        let d = dev.clone();
        let polled = match tauri::async_runtime::spawn_blocking(move || {
            auth::session_from_login_cookies(&map, &d, after_login)
        })
        .await
        {
            Ok(v) => v,
            Err(e) => {
                let _ = window.destroy();
                return Err(e.to_string());
            }
        };
        match polled {
            Ok(Some(session)) => {
                if let Some(n) = session.refreshed_expires_in.filter(|n| *n > 0) {
                    session_secs = n as i64;
                    session_src = "Nexon TPA exchange";
                }
                if session_secs > 0 {
                    log::info!("[Launcher] Browser login complete (tpa={}, Nexon session valid for {} h {} min, from {})", session.tpa, session_secs / 3600, session_secs % 3600 / 60, session_src);
                } else {
                    log::info!("[Launcher] Browser login complete (tpa={}, {})", session.tpa, session_src);
                }
                let _ = window.destroy();
                return Ok(serde_json::json!({ "session": session, "expiresIn": session_secs }));
            }
            Ok(None) => {}
            // A rejected TpaSession exchange is final (single-use cookie): stop and report.
            Err(e) => {
                let _ = window.destroy();
                return Err(e.to_string());
            }
        }
    }
}

/// The profile's stored session, checked with Nexon first (as Rua does on start):
/// GET /account (200 = use as is); a 401 is refreshed through autologin where
/// Nexon allows it (email logins; browser/SSO sessions can't be). Imported
/// Nexon Launcher profiles also fall back to refreshing from the Nexon Launcher
/// cookie store. Returns `{ session, expiresIn?, refreshedFrom? }`; an error
/// means "log in again".
#[tauri::command]
async fn launcher_restore_session(id: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use mabi_pack2::launcher::{auth, profile};
        let p = profile::load_profile(&id).map_err(|e| e.to_string())?;
        let imported_nexon = p.imported_source() == Some("nexon_launcher");
        let mut restore_err: Option<String> = None;

        // A locally expired session is still worth one try: Nexon answers 401 and
        // autologin renews it, as the official launcher does after a long break.
        if !p.session_token.is_empty() {
            if let Some(mut session) = p.session.clone() {
                match auth::fetch_account(&mut session) {
                    Ok(200) => {
                        // Account may hand back refreshed cookies: keep them on the profile.
                        let _ = profile::save_session(&id, &session, 0);
                        return Ok(serde_json::json!({ "session": session }));
                    }
                    Ok(401) => match auth::refresh_with_expiry(&mut session) {
                        Ok(expires) => {
                            let _ = profile::save_session(&id, &session, expires);
                            return Ok(serde_json::json!({ "session": session, "expiresIn": expires }));
                        }
                        // Nexon refuses sessions during maintenance: keep this one.
                        Err(e) if auth::is_maintenance_error(&e) => {
                            return Ok(maintenance_restore(session, &e));
                        }
                        Err(e) => {
                            if !imported_nexon {
                                return Err(e.to_string());
                            }
                            log::warn!("[Launcher] Imported profile token refresh failed ({}); trying Nexon Launcher", e);
                            restore_err = Some(e.to_string());
                        }
                    },
                    Ok(code) => {
                        let e = auth::or_maintenance(
                            auth::AuthError::Http { status: code, code: 0, body: String::new() }.into(),
                            code,
                        );
                        if auth::is_maintenance_error(&e) {
                            return Ok(maintenance_restore(session, &e));
                        }
                        if !imported_nexon {
                            return Err(format!("Session check failed (HTTP {})", code));
                        }
                        log::warn!("[Launcher] Imported profile session check returned HTTP {}; trying Nexon Launcher", code);
                        restore_err = Some(format!("Session check failed (HTTP {})", code));
                    }
                    // Network trouble: keep the stored session; the launch retries and refreshes.
                    Err(e) => {
                        log::warn!("[Launcher] Session check failed: {}", e);
                        return Ok(serde_json::json!({ "session": session }));
                    }
                }
            }
        }

        if imported_nexon {
            match import_or_refresh_nexon_launcher_session(Some(&id)) {
                Ok((imported, expires_in)) => {
                    let _ = profile::save_login(&id, &imported, expires_in);
                    return Ok(serde_json::json!({
                        "session": imported,
                        "expiresIn": expires_in,
                        "refreshedFrom": "nexon_launcher"
                    }));
                }
                Err(e) => {
                    let msg = match restore_err {
                        Some(prev) => format!("{} ({})", prev, e),
                        None => e,
                    };
                    return Err(format!("[RELOGIN] {}", msg));
                }
            }
        }

        Err("No stored session".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `launcher_restore_session`'s answer during maintenance: the stored session,
/// kept, plus the maintenance notice for the status line.
fn maintenance_restore(session: mabi_pack2::launcher::auth::NexonSession, e: &anyhow::Error) -> serde_json::Value {
    let (end, title) = match e.downcast_ref::<mabi_pack2::launcher::auth::AuthError>() {
        Some(mabi_pack2::launcher::auth::AuthError::Maintenance { end, title, .. }) => (*end, title.clone()),
        _ => (0, String::new()),
    };
    log::warn!("[Launcher] {}", e);
    serde_json::json!({ "session": session, "maintenance": { "end": end, "title": title } })
}

fn import_or_refresh_nexon_launcher_session(
    profile_id: Option<&str>,
) -> Result<(mabi_pack2::launcher::auth::NexonSession, i32), String> {
    use mabi_pack2::launcher::{auth, import_guard, profile};
    const SOURCE: &str = "nexon_launcher";
    let dev = login_device_id(profile_id, "");
    let source_mtime = auth::nexon_launcher_cookie_db()
        .map(|p| import_guard::file_mtime(&p))
        .unwrap_or(0);
    let profile_expires_at = profile_id
        .filter(|s| !s.is_empty())
        .and_then(|id| profile::ProfileStore::load().ok().and_then(|st| st.get(id).map(|p| p.session_expires_at)))
        .unwrap_or(0);
    // A guard flag used to fail the import outright, which made the launcher look
    // broken and stayed stuck until the cookie file changed. Asking for an import
    // means "try now": log the history and attempt it anyway. The flag expires on
    // its own after a couple of hours, and a good import clears it below.
    if let Some(flag) = import_guard::blocked(SOURCE, source_mtime, profile_expires_at) {
        log::info!(
            "[Launcher] Importing from the Nexon Launcher again (an earlier attempt was found expired {} min ago)",
            import_guard::now_secs().saturating_sub(flag.flagged_at) / 60
        );
    }
    let mut session = auth::import_from_nexon_launcher(&dev).map_err(|e| e.to_string())?;
    // Check the session before handing it over; a dead one is flagged, not saved.
    let expires_in = match auth::check_session(&mut session) {
        Ok(200) => auth::nexon_launcher_session_expires_in().unwrap_or(0) as i32,
        Ok(_) => match auth::refresh_with_expiry(&mut session) {
            Ok(exp) => {
                if exp > 0 {
                    exp
                } else {
                    auth::nexon_launcher_session_expires_in().unwrap_or(0) as i32
                }
            }
            Err(ref e) if auth::is_session_expired(e) => {
                import_guard::flag(SOURCE, source_mtime, profile_expires_at);
                log::warn!("[Launcher] Nexon Launcher session is expired; flagged until it changes");
                return Err("The Nexon Launcher's saved session is expired. Log in to the Nexon Launcher, then import again.".to_string());
            }
            Err(_) => auth::nexon_launcher_session_expires_in().unwrap_or(0) as i32,
        },
        Err(_) => auth::nexon_launcher_session_expires_in().unwrap_or(0) as i32,
    };
    import_guard::clear(SOURCE);
    log::info!(
        "[Launcher] Imported the Nexon Launcher session ({})",
        if expires_in > 0 {
            format!("valid for {} d {} h", expires_in / 86400, expires_in % 86400 / 3600)
        } else {
            "no expiry in its cookie".to_string()
        }
    );
    Ok((session, expires_in))
}

/// Import session from the official Nexon Launcher's cookie store.
#[tauri::command]
fn launcher_import_session(profile_id: Option<String>) -> Result<serde_json::Value, String> {
    let (session, expires_in) = import_or_refresh_nexon_launcher_session(profile_id.as_deref())?;
    Ok(serde_json::json!({ "session": session, "expiresIn": expires_in }))
}

/// Device id for a login, matching the CLI (`login_device_id`): the selected
/// profile's own id (its device tag hashed with the machine id; legacy profiles
/// with an empty tag keep the machine-only id). With no profile the tag is the
/// email, like `login --email` without `--profile`.
fn login_device_id(profile_id: Option<&str>, email: &str) -> String {
    if let Some(id) = profile_id.filter(|s| !s.is_empty()) {
        if let Ok(store) = mabi_pack2::launcher::profile::ProfileStore::load() {
            if let Some(p) = store.get(id) {
                return p.device_id();
            }
        }
    }
    mabi_pack2::launcher::auth::device_id(email)
}

/// Store a full session (cookies + NxLSession) on a profile, like the CLI does.
/// Returns `{ profileId, switched, name }`: `profileId` is the profile that
/// actually holds the session now. It differs from `id` when the session belongs
/// to a different Nexon account -- then the session goes to that account's own
/// profile (an existing one, or a newly created one) instead of overwriting the
/// profile the user was looking at. Writing one account's session into another
/// profile is exactly how profiles got swapped by accident.
#[tauri::command]
fn launcher_save_profile_session(
    id: String,
    session: SessionInfo,
    expires_in: Option<i32>,
    fresh: Option<bool>,
    source: Option<String>,
) -> Result<serde_json::Value, String> {
    use mabi_pack2::launcher::profile::{Profile, ProfileStore};
    if source.as_deref() == Some("webview") {
        ensure_not_launcher_imported(Some(&id))?;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fresh = fresh.unwrap_or(false);
    // 0 = Nexon gave no expiry: the profile keeps it unknown.
    let expires = expires_in.unwrap_or(0);
    let mut store = ProfileStore::load().map_err(|e| e.to_string())?;
    let existing = store
        .get(&id)
        .cloned()
        .ok_or_else(|| format!("Profile not found: {}", id))?;

    if existing.session_belongs_to_other_account(&session) {
        let fingerprint = session.hashed_user_id.clone();
        // Another profile already holds this account: put the session there.
        let reuse = store
            .profiles
            .iter()
            .find(|p| p.id != id && !fingerprint.is_empty() && p.account_fingerprint() == fingerprint)
            .map(|p| p.id.clone());
        let target = match reuse {
            Some(target_id) => {
                let name = match store.get_mut(&target_id) {
                    Some(p) => {
                        if fresh {
                            p.apply_login(now);
                        }
                        p.apply_session(&session, expires, now);
                        p.name.clone()
                    }
                    None => String::new(),
                };
                log::warn!(
                    "[Launcher] Session belongs to a different Nexon account; stored on '{}' instead of '{}'",
                    name,
                    existing.name
                );
                (target_id, name)
            }
            None => {
                // No profile for this account yet: create one and leave the old
                // profile (and its own session) untouched.
                let mut created = Profile::new(&existing.name, &existing.email);
                created.client_dir = existing.client_dir.clone();
                created.auto_login = existing.auto_login;
                created.profile_type = existing.profile_type.clone();
                created.imported_from = existing.imported_from.clone();
                created.login_ip = existing.login_ip.clone();
                created.login_port = existing.login_port;
                created.chat_ip = existing.chat_ip.clone();
                created.chat_port = existing.chat_port;
                created.is_official = existing.is_official;
                let base = {
                    let trimmed = existing.name.trim();
                    if trimmed.is_empty() {
                        "Nexon".to_string()
                    } else {
                        trimmed.to_string()
                    }
                };
                let mut suffix: u32 = 2;
                let name = loop {
                    let candidate = format!("{} ({})", base, suffix);
                    if !store.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&candidate)) {
                        break candidate;
                    }
                    suffix += 1;
                    if suffix > 99 {
                        break format!("{} ({})", base, now);
                    }
                };
                created.name = name.clone();
                created.device_tag = name.clone();
                if fresh {
                    created.apply_login(now);
                }
                created.apply_session(&session, expires, now);
                let created_id = created.id.clone();
                log::warn!(
                    "[Launcher] Session belongs to a different Nexon account; created profile '{}' so '{}' keeps its own session",
                    name,
                    existing.name
                );
                store.upsert(created);
                (created_id, name)
            }
        };
        // The account that was just signed into is the one the user wants to see.
        store.active_id = target.0.clone();
        store.save().map_err(|e| e.to_string())?;
        return Ok(serde_json::json!({
            "profileId": target.0,
            "switched": true,
            "name": target.1,
        }));
    }

    {
        let p = store.get_mut(&id).ok_or_else(|| format!("Profile not found: {}", id))?;
        if fresh {
            p.apply_login(now);
        }
        p.apply_session(&session, expires, now);
    }
    let name = store.get(&id).map(|p| p.name.clone()).unwrap_or_default();
    store.save().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "profileId": id, "switched": false, "name": name }))
}

/// Email/password login. Returns {session} or {mfa_required, mfa_key} or {captcha_required}.
#[tauri::command]
async fn launcher_login(username: String, password: String, _remember: Option<bool>, profile_id: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dev = login_device_id(profile_id.as_deref(), &username);
        login_response(mabi_pack2::launcher::auth::login(&username, &password, &dev))
    }).await.map_err(|e| e.to_string())?
}

/// Submit the emailed / authenticator code after an MFA challenge.
/// `profile_id` / `email` must match the `launcher_login` call so the device id does.
#[tauri::command]
async fn launcher_login_otp(mfa_key: String, otp: String, profile_id: Option<String>, email: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dev = login_device_id(profile_id.as_deref(), email.as_deref().unwrap_or(""));
        login_response(mabi_pack2::launcher::auth::login_otp(&mfa_key, &otp, &dev))
    }).await.map_err(|e| e.to_string())?
}

/// Refresh using a stored NxLSession (email/password accounts only), with the
/// profile's own device id.
#[tauri::command]
async fn launcher_autologin(session_token: String, profile_id: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let dev = match profile_id.as_deref().filter(|s| !s.is_empty()) {
            Some(id) => login_device_id(Some(id), ""),
            None => mabi_pack2::launcher::auth::device_id(""),
        };
        login_response(mabi_pack2::launcher::auth::autologin_with(&session_token, &dev))
    }).await.map_err(|e| e.to_string())?
}

// ── Shared launcher config (hooks + update ignore list, shared with CLI/REST) ──

/// Hooks + ignore list from the shared `config.json` next to profiles.json.
/// Once (on the first load, if the shared config is empty) the GUI's older
/// per-app values are migrated into it and blanked in the GUI config, so CLI
/// and GUI agree from then on.
#[tauri::command]
fn shared_config_load(app: tauri::AppHandle) -> Result<mabi_pack2::launcher::config::Config, String> {
    use mabi_pack2::launcher::config::Config as SharedConfig;
    let mut cfg = SharedConfig::load().map_err(|e| e.to_string())?;
    let gui_path = get_config_path(&app);
    let mut old: serde_json::Value = read_config_text(&gui_path).ok()
        .and_then(|t| {
            let cleaned = t.trim_start_matches('\u{feff}').trim();
            if cleaned.is_empty() { None } else { serde_json::from_str(cleaned).ok() }
        })
        .unwrap_or(serde_json::Value::Null);
    // Migrate at most once: afterwards the shared config is the only source, so
    // hooks / ignore entries the user clears there stay cleared.
    if !old.is_object() || old["shared_config_migrated"].as_bool().unwrap_or(false) {
        return Ok(cfg);
    }
    let h = &cfg.hooks;
    let empty = cfg.ignore.is_empty() && h.before_patch.is_empty() && h.after_patch.is_empty()
        && h.before_launch.is_empty() && h.after_launch.is_empty();
    if empty {
        let text = |k: &str| old[k].as_str().unwrap_or("").trim().to_string();
        cfg.hooks.before_patch = text("pre_patch_cmd");
        cfg.hooks.after_patch = text("post_patch_cmd");
        cfg.hooks.before_launch = text("pre_launch_cmd");
        cfg.hooks.after_launch = text("post_launch_cmd");
        cfg.ignore = old["patcher_ignore_list"].as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let h = &cfg.hooks;
        let migrated = !cfg.ignore.is_empty() || !h.before_patch.is_empty() || !h.after_patch.is_empty()
            || !h.before_launch.is_empty() || !h.after_launch.is_empty();
        if migrated {
            cfg.save().map_err(|e| e.to_string())?;
            log::info!("[Config] Migrated GUI hooks/ignore list into {}", SharedConfig::path().display());
        }
    }
    // Blank the legacy fields and mark the GUI config as migrated.
    if let Some(obj) = old.as_object_mut() {
        for k in ["pre_patch_cmd", "post_patch_cmd", "pre_launch_cmd", "post_launch_cmd"] {
            if obj.contains_key(k) { obj.insert(k.into(), serde_json::Value::String(String::new())); }
        }
        if obj.contains_key("patcher_ignore_list") {
            obj.insert("patcher_ignore_list".into(), serde_json::Value::Array(Vec::new()));
        }
        obj.insert("shared_config_migrated".into(), serde_json::Value::Bool(true));
    }
    match serde_json::to_string_pretty(&old) {
        Ok(text) => if let Err(e) = fs::write(&gui_path, text) {
            log::warn!("[Config] Could not mark GUI config as migrated: {}", e);
        },
        Err(e) => log::warn!("[Config] Could not mark GUI config as migrated: {}", e),
    }
    Ok(cfg)
}

/// Save hooks + ignore list to the shared config.
#[tauri::command]
fn shared_config_save(config: mabi_pack2::launcher::config::Config) -> Result<(), String> {
    config.save().map_err(|e| e.to_string())
}

// ── News feed ─────────────────────────────────────────────────────────────────

/// Nexon news for the active product (Dashboard card).
#[tauri::command]
async fn fetch_news() -> Result<Vec<mabi_pack2::launcher::news::NewsItem>, String> {
    tauri::async_runtime::spawn_blocking(|| mabi_pack2::launcher::news::fetch_news().map_err(|e| e.to_string()))
        .await.map_err(|e| e.to_string())?
}

/// Open an http(s) link in the default browser (news items).
#[tauri::command]
fn open_external_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("Only http(s) links can be opened".to_string());
    }
    app.opener().open_url(url, None::<&str>).map_err(|e| e.to_string())
}

// ── System tray (minimize to tray on close) ──────────────────────────────────

const TRAY_ID: &str = "main";
static MINIMIZE_TO_TRAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set while hide_to_tray has the window hidden, so a settings save keeps the icon.
static HIDDEN_TO_TRAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Tray menu items, kept so the frontend can set their translated labels.
struct TrayItems {
    show: tauri::menu::MenuItem<tauri::Wry>,
    quit: tauri::menu::MenuItem<tauri::Wry>,
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
    // hide_to_tray shows the icon without minimize_to_tray; the open window hides it again.
    HIDDEN_TO_TRAY.store(false, std::sync::atomic::Ordering::Relaxed);
    if !MINIMIZE_TO_TRAY.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(tray) = app.tray_by_id(TRAY_ID) { let _ = tray.set_visible(false); }
    }
}

/// Hide the window to the tray (after a launch). Without a tray icon the
/// window minimizes, so it can always be opened again.
#[tauri::command]
fn hide_to_tray(app: tauri::AppHandle) {
    let Some(w) = app.get_window("main") else { return };
    // Remember where the window was before hiding it to the tray.
    flush_window_state(&app, true);
    // On Linux the tray icon needs an AppIndicator host (GNOME does not ship one by
    // default), so hiding would leave the window unreachable. Leave the launcher
    // window visible behind the game instead; the user can alt-tab back to it.
    #[cfg(not(windows))]
    {
        let _ = w;
        return;
    }
    #[cfg(windows)]
    match app.tray_by_id(TRAY_ID) {
        Some(tray) if tray.set_visible(true).is_ok() => {
            HIDDEN_TO_TRAY.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = w.hide();
        }
        _ => { let _ = w.minimize(); }
    }
}

/// Create the (initially hidden) tray icon: left click restores the window,
/// the menu has Show / Quit.
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let show = MenuItem::with_id(app, "tray_show", "Show", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray_quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("mabi-patcher")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_show" => show_main_window(app),
            "tray_quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let tray = builder.build(app)?;
    let _ = tray.set_visible(MINIMIZE_TO_TRAY.load(std::sync::atomic::Ordering::Relaxed));
    app.manage(TrayItems { show, quit });
    Ok(())
}

/// Set the tray menu's translated labels (called by the frontend after translating).
#[tauri::command]
fn set_tray_labels(app: tauri::AppHandle, show: String, quit: String) {
    if let Some(items) = app.try_state::<TrayItems>() {
        let _ = items.show.set_text(show);
        let _ = items.quit.set_text(quit);
    }
}

/// Fetch a passport (runs the full account → access → playable → passport chain).
#[tauri::command]
async fn launcher_get_passport(session: SessionInfo) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        mabi_pack2::launcher::auth::get_passport(&session).map_err(|e| e.to_string())
    }).await.map_err(|e| e.to_string())?
}

/// Check if the game is in maintenance: `{ active, start, end, title, url }`
/// (times are unix seconds from Nexon's notice; 0 = not given).
#[tauri::command]
async fn launcher_check_maintenance(session: SessionInfo) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (active, notice) = mabi_pack2::launcher::patch::maintenance_state(&session).map_err(|e| e.to_string())?;
        let n = notice.unwrap_or(mabi_pack2::launcher::news::MaintenanceWindow {
            title: String::new(),
            url: String::new(),
            start: 0,
            end: 0,
        });
        Ok(serde_json::json!({ "active": active, "start": n.start, "end": n.end, "title": n.title, "url": n.url }))
    }).await.map_err(|e| e.to_string())?
}

/// Prefix on command errors meaning "the Nexon session expired and could not be
/// refreshed". The GUI looks for it and asks the user to log in again.
const RELOGIN_MARKER: &str = "[RELOGIN] ";

/// Prefix on command errors meaning "Nexon refused the session during
/// maintenance": the GUI keeps the session and does not ask for a new login.
const MAINTENANCE_MARKER: &str = "[MAINTENANCE] ";

/// Error text for the GUI; session-expired errors carry [`RELOGIN_MARKER`],
/// maintenance refusals [`MAINTENANCE_MARKER`].
fn auth_err(e: anyhow::Error) -> String {
    if mabi_pack2::launcher::auth::is_maintenance_error(&e) {
        format!("{}{}", MAINTENANCE_MARKER, e)
    } else if mabi_pack2::launcher::auth::is_session_expired(&e) {
        format!("{}{}", RELOGIN_MARKER, e)
    } else {
        e.to_string()
    }
}

/// Error for a step that failed after the session may have been refreshed in
/// place (401 → autologin). A refreshed session is saved to the profile and
/// returned as `{ message, session }` so the UI replaces its copy; otherwise the
/// error stays a plain string.
fn session_err(msg: String, token_before: &str, session: Option<&SessionInfo>, profile_id: Option<&str>) -> serde_json::Value {
    match session.filter(|s| s.access_token != token_before || s.refreshed_expires_in.is_some()) {
        Some(s) => {
            if let Some(id) = profile_id.filter(|i| !i.is_empty()) {
                if let Err(e) = mabi_pack2::launcher::profile::save_session(id, s, 0) {
                    log::warn!("[Launcher] Could not save the refreshed session: {}", e);
                }
            }
            serde_json::json!({ "message": msg, "session": s })
        }
        None => serde_json::Value::String(msg),
    }
}

/// Latest game version: current manifest (branch API) → buildtime → managed version number.
#[tauri::command]
/// Returns `{ version, session }`; `session` is refreshed in place if a 401 forced an autologin.
async fn launcher_get_version(session: SessionInfo) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use mabi_pack2::launcher::patch;
        let mut session = session;
        let hash = patch::remote_manifest_hash(Some(&mut session)).map_err(auth_err)?;
        let mut bytes = Vec::new();
        use std::io::Read;
        ureq::get(&format!("{}{}", patch::CDN_BASE, hash))
            .timeout(std::time::Duration::from_secs(30))
            .call().map_err(|e| e.to_string())?
            .into_reader().read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let m = patch::Manifest::parse(&hash, &bytes).map_err(|e| e.to_string())?;
        let version = patch::lookup_managed_version(m.buildtime.round() as i64, None, true)
            .map(|v| v as i32)
            .ok_or_else(|| "version lookup failed".to_string())?;
        Ok(serde_json::json!({ "version": version, "session": session }))
    }).await.map_err(|e| e.to_string())?
}



// ── Profile commands ──────────────────────────────────────────────────────────



#[tauri::command]

fn launcher_list_profiles() -> Result<serde_json::Value, String> {
    let store = mabi_pack2::launcher::profile::ProfileStore::load().map_err(|e| e.to_string())?;
    let active_id = store.active_id.clone();
    let summaries: Vec<mabi_pack2::launcher::profile::ProfileSummary> = store.profiles.iter()
        .map(mabi_pack2::launcher::profile::ProfileSummary::from)
        .collect();
    serde_json::to_value(serde_json::json!({
        "profiles": summaries,
        "active_id": active_id
    })).map_err(|e| e.to_string())
}

#[tauri::command]
fn launcher_save_profile(
    id: Option<String>,
    name: String,
    email: String,
    client_dir: String,
    auto_login: bool,
    profile_type: Option<String>,
    imported_from: Option<String>,
    login_ip: Option<String>,
    login_port: Option<u16>,
    chat_ip: Option<String>,
    chat_port: Option<u16>,
    is_official: Option<bool>,
) -> Result<String, String> {
    use mabi_pack2::launcher::profile::{Profile, ProfileStore};
    let effective_client_dir = if client_dir.trim().is_empty() {
        get_default_client_dir()
    } else {
        client_dir
    };
    // Store the canonical form (C:\Nexon\Library\mabinogi\appdata), never a
    // mixed-separator path from a hand-edited or legacy JSON file.
    let effective_client_dir = mabi_pack2::launcher::paths::normalize_path(&effective_client_dir);
    let mut store = ProfileStore::load().map_err(|e| e.to_string())?;
    // Deduplicate: if creating new and same email exists, update that profile
    let resolved_id = if id.is_none() && !email.is_empty() {
        store.profiles.iter().find(|p| !p.is_launcher_imported() && p.email.eq_ignore_ascii_case(&email)).map(|p| p.id.clone())
    } else {
        id.clone()
    };
    let mut profile = if let Some(ref existing_id) = resolved_id {
        store.get(existing_id).cloned().unwrap_or_else(|| Profile::new(&name, &email))
    } else {
        Profile::new(&name, &email)
    };
    profile.name = name;
    profile.email = email;
    profile.client_dir = effective_client_dir;
    profile.auto_login = auto_login;
    if let Some(v) = profile_type { profile.profile_type = v; }
    if let Some(v) = imported_from.filter(|s| !s.is_empty()) { profile.imported_from = v; }
    if let Some(v) = login_ip { profile.login_ip = v; }
    if let Some(v) = login_port { profile.login_port = v; }
    if let Some(v) = chat_ip { profile.chat_ip = v; }
    if let Some(v) = chat_port { profile.chat_port = v; }
    if let Some(v) = is_official { profile.is_official = v; }
    let profile_id = profile.id.clone();
    store.upsert(profile);
    store.save().map_err(|e| e.to_string())?;
    Ok(profile_id)
}

#[tauri::command]
fn launcher_delete_profile(id: String) -> Result<bool, String> {
    mabi_pack2::launcher::profile::delete_profile(&id).map_err(|e| e.to_string())
}

/// Reset (repair) a profile in place: clears its stored session / account
/// binding / launcher-import state / custom server fields while keeping the
/// profile's name, email, folder, auto-login and device tag. Returns the
/// refreshed summary so the GUI can re-render without a second call.
#[tauri::command]
fn launcher_reset_profile(id: String) -> Result<serde_json::Value, String> {
    mabi_pack2::launcher::profile::reset_profile(&id).map_err(|e| e.to_string())?;
    let profile = mabi_pack2::launcher::profile::load_profile(&id).map_err(|e| e.to_string())?;
    let summary = mabi_pack2::launcher::profile::ProfileSummary::from(&profile);
    serde_json::to_value(summary).map_err(|e| e.to_string())
}

#[tauri::command]
fn launcher_set_active_profile(id: String) -> Result<(), String> {
    mabi_pack2::launcher::profile::set_active_profile(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn launcher_load_profile(id: String) -> Result<serde_json::Value, String> {
    let profile = mabi_pack2::launcher::profile::load_profile(&id).map_err(|e| e.to_string())?;
    // Return summary (no session token) + whether session is valid
    let summary = mabi_pack2::launcher::profile::ProfileSummary::from(&profile);
    let mut val = serde_json::to_value(summary).map_err(|e| e.to_string())?;
    // Include session_token only for autologin use — strip from normal display
    if profile.auto_login && profile.is_session_valid() {
        val["session_token_for_autologin"] = serde_json::Value::String(profile.session_token.clone());
    }
    Ok(val)
}

#[tauri::command]
fn launcher_update_profile_session(
    id: String,
    session_token: String,
    expires_in: i32,
) -> Result<(), String> {
    mabi_pack2::launcher::profile::update_session(&id, &session_token, expires_in)
        .map_err(|e| e.to_string())
}



/// Run the user's custom launch command. Placeholders: {client_dir}, {exe},
/// {passport}, {args}. The template is split first (quote-aware), then each
/// token is expanded, so a path with spaces stays one argument; a bare `{args}`
/// token expands to the separate launch arguments.
fn launch_custom_command(template: &str, client_dir: &Path, passport: &str, args: &[String]) -> Result<usize, String> {
    let exe = client_dir.join("Client.exe");
    let expand = |t: &str| t
        .replace("{client_dir}", &client_dir.to_string_lossy())
        .replace("{exe}", &exe.to_string_lossy())
        .replace("{passport}", passport)
        .replace("{args}", &args.join(" "));
    let mut parts: Vec<String> = Vec::new();
    for tok in mabi_pack2::launcher::launch::split_command_line(template) {
        if tok == "{args}" { parts.extend(args.iter().cloned()); } else { parts.push(expand(&tok)); }
    }
    let (prog, rest) = parts.split_first().ok_or_else(|| "Empty launch command".to_string())?;
    let mut cmd = std::process::Command::new(prog);
    cmd.args(rest).current_dir(client_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0008); // DETACHED_PROCESS
    }
    log::info!("[Launcher] Direct launch (custom): {} ({} args)", prog, rest.len());
    cmd.spawn().map_err(|e| format!("Launch failed: {}", e))?;
    Ok(rest.len())
}

/// Fetch launch config and spawn Client.exe. Returns launch argument info.

/// When login_ip is provided (custom/hyddwn server): skips Nexon auth API entirely.
/// Supports pre/post hook commands, custom launch command override, and Nexon Launcher passthrough.

#[tauri::command]

async fn launcher_launch(

    session: Option<SessionInfo>,

    client_dir: String,

    login_ip: Option<String>,

    login_port: Option<u16>,

    pre_launch_cmd: Option<String>,

    post_launch_cmd: Option<String>,

    launch_cmd_override: Option<String>,

    use_nexon_launcher: Option<bool>,

    profile_id: Option<String>,

    profile_name: Option<String>,

    // 1-based Launch All slot for the companion's window/overlay context (1..16).
    slot_index: Option<u32>,

    // True for a Launch All batch launch, false/absent for a single launch.
    launch_all: Option<bool>,

) -> Result<serde_json::Value, serde_json::Value> {
    // launch_official does blocking HTTP and waits up to ~63 s on the SDK pipe,
    // and the hooks run synchronously: keep all of it off the async runtime.
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, serde_json::Value> {

        use std::path::Path;

        use mabi_pack2::launcher::launch as launcher_mod;

        let raw_dir = Path::new(&client_dir);
        let appdata_dir = raw_dir.join("appdata");
        let dir = if raw_dir.join("Client.exe").exists() {
            raw_dir
        } else if appdata_dir.join("Client.exe").exists() {
            &appdata_dir
        } else {
            return Err(format!("Client.exe not found in: {}", client_dir).into());
        };

        let (integration, mirror_helper_log) = read_mod_integration(dir);
        static LOG_TAILER_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if mirror_helper_log
            && LOG_TAILER_RUNNING
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok()
        {
            // Mirror the companion's newest dated log under <game dir>\Logs\<folder>\*.txt (our
            // own daily logs live in Logs\mabi-patcher and are skipped). No folder → nothing to tail.
            let newest = |candidates: Vec<PathBuf>| -> Option<PathBuf> {
                candidates
                    .into_iter()
                    .filter_map(|p| {
                        let m = p.metadata().ok()?.modified().ok()?;
                        Some((m, p))
                    })
                    .max_by_key(|(m, _)| *m)
                    .map(|(_, p)| p)
            };
            // Preferred: a dated *.txt in a sibling folder under <game dir>\Logs\<folder>\ (our
            // own daily logs live in Logs\mabi-patcher and are skipped). Older helpers write a
            // plain <name>.log next to the client; fall back to the newest such *.log that is
            // not this app's own log.txt.
            let log_path = {
                let lroot = dir.join("Logs");
                let mut in_logs: Vec<PathBuf> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&lroot) {
                    for d in rd.flatten() {
                        if !d.path().is_dir() || d.file_name().to_string_lossy().eq_ignore_ascii_case("mabi-patcher") {
                            continue;
                        }
                        if let Ok(files) = std::fs::read_dir(d.path()) {
                            for f in files.flatten() {
                                let p = f.path();
                                if p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("txt")).unwrap_or(false) {
                                    in_logs.push(p);
                                }
                            }
                        }
                    }
                }
                if let Some(p) = newest(in_logs) {
                    Some(p)
                } else {
                    let mut plain: Vec<PathBuf> = Vec::new();
                    if let Ok(files) = std::fs::read_dir(dir) {
                        for f in files.flatten() {
                            let p = f.path();
                            let name = f.file_name().to_string_lossy().to_ascii_lowercase();
                            if name == "log.txt" || name.starts_with("mabi-patcher") || name.starts_with("nxl3p") {
                                continue;
                            }
                            if p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("log")).unwrap_or(false) {
                                plain.push(p);
                            }
                        }
                    }
                    newest(plain)
                }
            };
            if let Some(log_path) = log_path {
                let mut offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
                std::thread::spawn(move || {
                    use std::io::{Read, Seek, SeekFrom};
                    let mut idle_ticks = 0u32;
                    let mut pending = String::new();
                    loop {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        if let Ok(mut f) = std::fs::File::open(&log_path) {
                            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                            if len < offset { offset = 0; }
                            if len > offset && f.seek(SeekFrom::Start(offset)).is_ok() {
                                let mut buf = Vec::new();
                                if f.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                                    offset += buf.len() as u64;
                                    idle_ticks = 0;
                                    pending.push_str(&String::from_utf8_lossy(&buf));
                                    while let Some(nl) = pending.find('\n') {
                                        let raw_line = pending[..nl].trim();
                                        let line = if raw_line.starts_with('[') && raw_line.len() > 22 && raw_line.as_bytes()[20] == b']' && raw_line.as_bytes()[21] == b' ' {
                                            raw_line[22..].trim_start()
                                        } else {
                                            raw_line
                                        }.to_string();
                                        pending.drain(..=nl);
                                        if !line.is_empty() && !line.contains("No BlackCipher found yet") {
                                            log::info!("[monitor] {}", line);
                                            if line.contains("[exit]") {
                                                LOG_TAILER_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
                                                return;
                                            }
                                        }
                                    }
                                    continue;
                                }
                            }
                        }
                        idle_ticks += 1;
                        if idle_ticks >= 360 { break; }
                    }
                    LOG_TAILER_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
                });
            } else {
                LOG_TAILER_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }

        // Launch context for the companion's hook/monitor: the names come from the .mod's
        // [integration] block (none → nothing is set). The game's own environment is filtered in
        // launch.rs. The guard clears the names when this launch returns, so a failed or
        // cancelled launch cannot leave a stale slot behind.
        struct IntegrationEnvGuard {
            names: Vec<String>,
        }
        impl Drop for IntegrationEnvGuard {
            fn drop(&mut self) {
                for n in &self.names {
                    std::env::remove_var(n);
                }
            }
        }
        let launch_all_mode = launch_all.unwrap_or(false);
        // A Launch All-aware mod (one that declares launch_all_env) runs one
        // companion/hook worker per client, each told its slot and launch-all
        // context by the environment. For those, a Launch All batch must start
        // the pre-launch hook even when the hook program is already running; a
        // single launch, or a mod without launch_all_env, keeps the old skip.
        let per_client_hook = launch_all_mode && integration.launch_all_env.is_some();
        let client_index = slot_index.unwrap_or(1).clamp(1, 16);
        let mut ctx_names: Vec<String> = Vec::new();
        let mut ctx_pid_env: Option<String> = None;
        if let Some(k) = integration.profile_env.as_deref().and_then(usable_env_name) {
            if let Some(pname) = profile_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                std::env::set_var(&k, pname);
                ctx_names.push(k);
            }
        }
        if let Some(k) = integration.index_env.as_deref().and_then(usable_env_name) {
            std::env::set_var(&k, client_index.to_string());
            ctx_names.push(k);
        }
        if let Some(k) = integration.pid_env.as_deref().and_then(usable_env_name) {
            std::env::remove_var(&k);
            ctx_names.push(k.clone());
            ctx_pid_env = Some(k);
        }
        // Launch All context: set to 1 during a Launch All batch, cleared for a single
        // launch so a previous batch's value can never leak into it. The name is always
        // registered with the guard so it is removed again when this launch returns.
        if let Some(k) = integration.launch_all_env.as_deref().and_then(usable_env_name) {
            if launch_all_mode {
                std::env::set_var(&k, "1");
            } else {
                std::env::remove_var(&k);
            }
            ctx_names.push(k);
        }
        // Ready flags the companion never deletes: clear stale ones before spawning so the ready
        // wait can only be satisfied by this launch (a reused PID cannot fake it).
        let temp_dirs = mabi_pack2::launcher::launch::companion_temp_dirs(Some(dir));
        let stale_flags = integration.ready_flag.as_deref().map(|p| clear_temp_pattern(&temp_dirs, p)).unwrap_or(0);
        if stale_flags > 0 {
            log::info!("[Launcher] Cleared {} stale ready flag(s) before the launch", stale_flags);
        }
        let _integration_env = IntegrationEnvGuard { names: ctx_names };

        // One resident monitor serves every client and discovers new clients itself; starting
        // the hook again for a second profile only makes the new copy exit with "already
        // running" (which looked like a hook failure). Skip it while that program is running,
        // except for a Launch All-aware mod, whose per-client worker is needed for every slot.
        let hook_already_running = |cmd: &str| hook_program_running(cmd);

        // Clear stale companion processes from an earlier session (only when no live
        // Client.exe owns the game dir) before the pre-launch hook starts a fresh monitor.
        let cleared = launcher_mod::cleanup_stale_wine_state(&dir.join("Client.exe"));
        if cleared > 0 {
            log::info!("[Launcher] Cleared {} stale process(es) before the launch", cleared);
        }

        // Run pre-launch hook
        if let Some(ref cmd) = pre_launch_cmd.as_ref().filter(|s| !s.trim().is_empty()) {
            let already_running = hook_already_running(cmd);
            if already_running && !per_client_hook {
                log::info!("[Launcher] Hook program already running; not starting the pre-launch hook again");
            } else {
                if already_running {
                    log::info!(
                        "[Launcher] Launch All: starting a per-profile hook for slot {} even though the hook program is already running",
                        client_index
                    );
                }
                log::info!("[UI] [Launcher] Pre-launch: {}", cmd);
                // Run in background (don't wait)
                launcher_mod::spawn_hook(cmd, profile_name.as_deref().unwrap_or(""), dir);
            }
        }

        // Session after the official flow (possibly refreshed), kept if a later step fails.
        let token_before = session.as_ref().map(|s| s.access_token.clone()).unwrap_or_default();
        let mut launched_session: Option<SessionInfo> = None;

        let result = if let Some(ip) = login_ip.as_ref().filter(|s| !s.is_empty()) {

            let port = login_port.unwrap_or(11000);

            let args = vec![
                format!("/login {}:{}", ip, port),
                "/P:0".to_string(),
            ];

            match launch_cmd_override.as_deref().filter(|s| !s.trim().is_empty()) {
                // Custom command: parsed here with quote-aware splitting so paths with spaces work.
                Some(over) => { launch_custom_command(over, dir, "0", &args)?; }
                None => {
                    launcher_mod::launch_direct(dir, "0", &args, None).map_err(|e| e.to_string())?;
                }
            }

            serde_json::json!({
                "executable": "Client.exe",
                "argumentCount": 2,
                "patchAvailable": false,
            })

        } else if use_nexon_launcher.unwrap_or(false) {

            let launcher_paths = [
                std::env::var("LOCALAPPDATA").unwrap_or_default() + r"\Programs\Nexon\Nexon Launcher\NexonLauncher.exe",
                r"C:\Program Files (x86)\Nexon\Nexon Launcher\NexonLauncher.exe".to_string(),
            ];

            let launcher_exe = launcher_paths.iter()
                .find(|p| std::path::Path::new(p.as_str()).exists())
                .ok_or_else(|| "Nexon Launcher not found. Install it or use Direct mode.".to_string())?;

            std::process::Command::new(launcher_exe)
                .arg(format!("--game={}", mabi_pack2::launcher::auth::product_id()))
                .spawn()
                .map_err(|e| format!("Failed to start Nexon Launcher: {}", e))?;

            serde_json::json!({
                "executable": "NexonLauncher.exe",
                "argumentCount": 1,
                "patchAvailable": false,
            })

        } else {

            let mut session = session;
            fill_session_device_id(&mut session, profile_id.as_deref());
            let mut nexon_session = session.ok_or_else(|| "Login required for official Nexon server".to_string())?;
            // Official flow: account → access → playable → passport (401 → autologin + retry),
            // then the nexon_client.exe stub + nexon_x64.dll shim + SDK pipe so Client.exe
            // can fetch its ticket the way it does from the official launcher.
            let exe = dir.join("Client.exe");
            let info = match launcher_mod::launch_official(&mut nexon_session, &exe, false) {
                Ok(info) => info,
                // The session could not be refreshed on its own: for imported Nexon Launcher
                // profiles, fall back to refreshing from the Nexon Launcher cookie store before
                // asking the user to log in again.
                Err(e) if mabi_pack2::launcher::auth::is_session_expired(&e) => {
                    let imported_nexon = profile_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .and_then(|id| {
                            mabi_pack2::launcher::profile::ProfileStore::load()
                                .ok()
                                .and_then(|st| st.get(id).map(|p| p.imported_source() == Some("nexon_launcher")))
                        })
                        .unwrap_or(false);
                    if imported_nexon {
                        if let Some(pid) = profile_id.as_deref().filter(|s| !s.is_empty()) {
                            match import_or_refresh_nexon_launcher_session(Some(pid)) {
                                Ok((mut fresh, expires_in)) => {
                                    let _ = mabi_pack2::launcher::profile::save_login(pid, &fresh, expires_in);
                                    if expires_in > 0 && fresh.refreshed_expires_in.is_none() {
                                        fresh.refreshed_expires_in = Some(expires_in);
                                    }
                                    match launcher_mod::launch_official(&mut fresh, &exe, false) {
                                        Ok(info) => {
                                            nexon_session = fresh;
                                            info
                                        }
                                        Err(e2) if mabi_pack2::launcher::auth::is_session_expired(&e2) => {
                                            log::warn!("[Launcher] Session refresh failed after Nexon Launcher import: {}", e2);
                                            return Ok(serde_json::json!({ "relogin_required": true, "error": e2.to_string() }));
                                        }
                                        Err(e2) => {
                                            return Err(session_err(auth_err(e2), &token_before, Some(&fresh), profile_id.as_deref()));
                                        }
                                    }
                                }
                                Err(imp_err) => {
                                    log::warn!("[Launcher] Session refresh failed ({}); Nexon Launcher refresh failed ({})", e, imp_err);
                                    return Ok(serde_json::json!({ "relogin_required": true, "error": format!("{} ({})", e, imp_err) }));
                                }
                            }
                        } else {
                            log::warn!("[Launcher] Session refresh failed: {}", e);
                            return Ok(serde_json::json!({ "relogin_required": true, "error": e.to_string() }));
                        }
                    } else {
                        log::warn!("[Launcher] Session refresh failed: {}", e);
                        return Ok(serde_json::json!({ "relogin_required": true, "error": e.to_string() }));
                    }
                }
                Err(e) => return Err(session_err(auth_err(e), &token_before, Some(&nexon_session), profile_id.as_deref())),
            };
            launched_session = Some(nexon_session.clone());
            serde_json::json!({
                "executable": info.executable,
                "argumentCount": info.argument_count,
                "patchAvailable": info.patch_available,
                "pid": info.pid,
                "sessionExpiresIn": info.session_expires_in,
                "session": nexon_session,
            })

        };

        // The launched PID is only known now: hand it to the post-launch hook both
        // through the mod-declared env name and explicitly, so %PID% works for any
        // pid_env name (spawn_hook_pid fallback only knows two hard-coded names).
        let post_pid = result.get("pid").and_then(|v| v.as_u64()).map(|p| p as u32);
        if let (Some(pid), Some(env_name)) = (
            result.get("pid").and_then(|v| v.as_u64()),
            ctx_pid_env.as_deref(),
        ) {
            std::env::set_var(env_name, pid.to_string());
        }

        // Run post-launch hook. When both slots hold the same command (installing a runtime
        // mod can set before_launch while the saved settings keep after_launch) run
        // it once: a second resident instance only reports "already running" and looks like
        // a failure in the log.
        let hook_is_duplicate = match (pre_launch_cmd.as_deref(), post_launch_cmd.as_deref()) {
            (Some(pre), Some(post)) => pre.trim().eq_ignore_ascii_case(post.trim()),
            _ => false,
        };
        if hook_is_duplicate {
            log::info!("[Launcher] Post-launch hook is the same command as the pre-launch hook; not running it twice");
        } else if let Some(ref cmd) = post_launch_cmd.as_ref().filter(|s| !s.trim().is_empty()) {
            if hook_already_running(cmd) {
                log::info!("[Launcher] Hook program already running; not starting the post-launch hook again");
            } else {
                log::info!("[UI] [Launcher] Post-launch: {}", cmd);
                // Run in background (don't wait)
                launcher_mod::spawn_hook_pid(cmd, profile_name.as_deref().unwrap_or(""), dir, post_pid);
            }
        }

        Ok(result)
    }).await.map_err(|e| e.to_string())?
}



// ── Launcher detection ────────────────────────────────────────────────────────



#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]

struct HyddwnServerProfile {

    #[serde(rename = "Name", default)]

    name: String,

    #[serde(rename = "LoginIp", default)]

    login_ip: String,

    #[serde(rename = "LoginPort", default)]

    login_port: u16,

    #[serde(rename = "ChatIp", default)]

    chat_ip: String,

    #[serde(rename = "ChatPort", default)]

    chat_port: u16,

    #[serde(rename = "IsOfficial", default)]

    is_official: bool,

}



#[derive(serde::Serialize, serde::Deserialize, Default)]

struct HyddwnClientProfile {

    #[serde(rename = "Name", default)]

    name: String,

    #[serde(rename = "Location", default)]

    location: String,

}



#[derive(serde::Serialize)]

struct DetectedProfile {

    source: String,

    name: String,

    client_dir: String,

    login_ip: String,

    login_port: u16,

    chat_ip: String,

    chat_port: u16,

    is_official: bool,

    /// Kanan: the profiles.dat this entry was found from (empty for other sources).

    profiles_path: String,

}



#[tauri::command]

fn detect_launcher_profiles() -> Result<Vec<DetectedProfile>, String> {

    let mut detected: Vec<DetectedProfile> = Vec::new();



    // 1. Nexon Launcher

    let nexon_exe = r"C:\Program Files (x86)\Nexon\Nexon Launcher\nexon_launcher.exe";
    let has_nexon_cookies = mabi_pack2::launcher::auth::nexon_launcher_cookie_db()
        .is_some_and(|p| p.exists());

    if std::path::Path::new(nexon_exe).exists() || has_nexon_cookies {

        let client_dir = mabi_pack2::launcher::detect::find_game_exe()
            .and_then(|exe| exe.parent().map(|d| d.to_string_lossy().to_string()))
            .unwrap_or_default();

        detected.push(DetectedProfile {

            source: "nexon_launcher".to_string(),

            name: "Nexon NA (Official)".to_string(),

            client_dir,

            login_ip: "208.85.109.35".to_string(),

            login_port: 11000,

            chat_ip: "208.85.109.37".to_string(),

            chat_port: 8002,

            is_official: true,


            profiles_path: String::new(),

        });

    }



    // 2. HyddwnLauncher server + client profiles

    if let Ok(local) = std::env::var("LOCALAPPDATA") {

        let base = std::path::PathBuf::from(&local).join("Hyddwn Launcher");

        let server_json = base.join("serverprofiles.json");

        if server_json.exists() {

            let client_dir = {

                let cj = base.join("clientprofiles.json");

                std::fs::read_to_string(&cj)

                    .ok()

                    .and_then(|t| serde_json::from_str::<Vec<HyddwnClientProfile>>(&t).ok())

                    .and_then(|v| v.into_iter().next())

                    .map(|p| {

                        std::path::Path::new(&p.location)

                            .parent()

                            .map(|d| d.to_string_lossy().to_string())

                            .unwrap_or_default()

                    })

                    .unwrap_or_default()

            };

            if let Ok(text) = std::fs::read_to_string(&server_json) {

                if let Ok(profiles) = serde_json::from_str::<Vec<HyddwnServerProfile>>(&text) {

                    for p in profiles {

                        if p.is_official { continue; }

                        detected.push(DetectedProfile {

                            source: "hyddwn".to_string(),

                            name: if p.name.is_empty() { "HyddwnLauncher Server".to_string() } else { p.name },

                            client_dir: client_dir.clone(),

                            login_ip: p.login_ip,

                            login_port: p.login_port,

                            chat_ip: p.chat_ip,

                            chat_port: p.chat_port,

                            is_official: false,


                            profiles_path: String::new(),

                        });

                    }

                }

            }

        }

    }








    Ok(detected)

}



// ── Features.xml.compiled editor commands ─────────────────────────────────────



/// Extract and parse features.xml.compiled from an archive into structured JSON.

#[tauri::command]

fn get_features_from_archive(archive: String, key: Option<String>) -> Result<serde_json::Value, String> {

    use walkdir::WalkDir;

    let salts = mabi_pack2::load_salts();



    // Extract only features.xml.compiled to a temp dir, then parse

    // Unique, pre-wiped temp dir removed on drop (every error path included).
    let tmp_guard = VfsTempDir::new("mabi_feat_load")?;
    let tmp_dir = tmp_guard.0.clone();

    let tmp_str = tmp_dir.to_string_lossy().to_string();



    let _salt = mabi_pack2::extract::run_extract_with_key_search(

        &archive, &tmp_str, key,

        &salts,

        vec!["features.xml.compiled".to_string()],

        None, false, false, false, None,

    ).map_err(|e| { let _ = std::fs::remove_dir_all(&tmp_dir); e.to_string() })?;



    // Walk to find extracted file (path structure varies)

    let feat_path = WalkDir::new(&tmp_dir)

        .into_iter()

        .filter_map(|e| e.ok())

        .find(|e| e.file_name().to_string_lossy().to_lowercase() == "features.xml.compiled")

        .map(|e| e.into_path());



    let data = match feat_path {

        Some(p) => std::fs::read(&p).map_err(|e| e.to_string())?,

        None => {

            let _ = std::fs::remove_dir_all(&tmp_dir);

            return Err("features.xml.compiled not found in archive".to_string());

        }

    };



    let _ = std::fs::remove_dir_all(&tmp_dir);



    let parsed = mabi_pack2::common_ext::parse_features_compiled(&data)

        .ok_or_else(|| "Failed to parse features.xml.compiled binary format".to_string())?;



    serde_json::to_value(&parsed).map_err(|e| e.to_string())

}



/// Re-encode modified features and write back to archive.

#[tauri::command]

fn save_features_to_archive(

    archive: String,

    key: Option<String>,

    features_json: String,

) -> Result<serde_json::Value, String> {

    let features_data: mabi_pack2::common_ext::FeaturesData =

        serde_json::from_str(&features_json).map_err(|e| format!("Invalid JSON: {}", e))?;



    let binary = mabi_pack2::common_ext::encode_features_compiled(&features_data);



    // Extract archive to temp dir, overwrite features.xml.compiled, repack

    let salts = mabi_pack2::load_salts();

    // Unique, pre-wiped temp dir removed on drop (every error path included).
    let tmp_guard = VfsTempDir::new("mabi_feat")?;
    let tmp_dir = tmp_guard.0.clone();

    let tmp_str = tmp_dir.to_string_lossy().to_string();



    let salt_used = mabi_pack2::extract::run_extract_with_key_search(

        &archive, &tmp_str, key.clone(), &salts,

        vec![], None, false, false, false, None,

    ).map_err(|e| { let _ = std::fs::remove_dir_all(&tmp_dir); e.to_string() })?;



    // Write the re-encoded features.xml.compiled wherever it was extracted
    // (data/features.xml.compiled in the client; the path varies, as in load).
    let dest_buf = walkdir::WalkDir::new(&tmp_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| e.file_type().is_file() && e.file_name().to_string_lossy().to_lowercase() == "features.xml.compiled")
        .map(|e| e.into_path());
    let dest = match dest_buf.as_ref() {
        Some(p) => p,
        None => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err("Could not find features.xml.compiled in extracted data".to_string());
        }
    };



    std::fs::write(dest, &binary).map_err(|e| e.to_string())?;



    // Repack

    let key_str = key.as_deref().unwrap_or(&salt_used);

    let is_pack = archive.to_lowercase().ends_with(".pack");

    let prefix = if is_pack { Some("data") } else { None };



    mabi_pack2::pack::run_pack(&tmp_str, &archive, key_str, vec![], false, 0, prefix, None)

        .map_err(|e| { let _ = std::fs::remove_dir_all(&tmp_dir); e.to_string() })?;



    let _ = std::fs::remove_dir_all(&tmp_dir);



    Ok(serde_json::json!({

        "archive": archive,

        "features": features_data.features.len(),

        "servers": features_data.servers.len(),

        "bytes": binary.len(),

        "status": "saved",

    }))

}



/// Read locally installed Mabinogi version from Windows registry or detected game folder.
#[tauri::command]
fn get_mabi_version_local() -> Option<serde_json::Value> {
    let mut client_dir: Option<String> = None;
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        use winreg::RegKey;
        client_dir = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey("SOFTWARE\\Nexon\\Mabinogi")
            .ok()
            .and_then(|k| k.get_value::<String, _>("").ok())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
                for path in &["SOFTWARE\\WOW6432Node\\Nexon\\Mabinogi", "SOFTWARE\\Nexon\\Mabinogi"] {
                    if let Ok(k) = hklm.open_subkey(path) {
                        let dir: String = k.get_value("InstallLocation").unwrap_or_default();
                        if !dir.is_empty() { return Some(dir); }
                    }
                }
                None
            });
    }
    let client_dir = client_dir.or_else(|| {
        mabi_pack2::launcher::detect::find_game_exe()
            .and_then(|exe| exe.parent().map(|d| d.to_string_lossy().to_string()))
    })?;
    // Registry / config paths can carry mixed separators too.
    let client_dir = mabi_pack2::launcher::paths::normalize_path(&client_dir);
    let ver_path = std::path::Path::new(&client_dir).join("version.dat");
    let version_str = std::fs::read(&ver_path).ok()
        .filter(|b| b.len() >= 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string());
    Some(serde_json::json!({
        "installed_version": version_str.unwrap_or_default(),
        "client_dir": client_dir,
    }))
}

/// Resolve a default Mabinogi folder: detected install folder if found, otherwise
/// the folder containing the running executable (or current working directory).
#[tauri::command]
fn get_default_client_dir() -> String {
    use mabi_pack2::launcher::paths::normalize_path;
    // Real install first; then the installer's MABI_GAME_PATH folder (fresh Linux
    // setup where Client.exe has not been downloaded yet).
    if let Some(dir) = mabi_pack2::launcher::detect::default_game_dir()
        .map(|d| d.to_string_lossy().to_string())
    {
        let dir = normalize_path(&dir);
        if !dir.trim().is_empty() {
            return dir;
        }
    }
    let fallback = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_string()))
        .or_else(|| std::env::current_dir().ok().map(|d| d.to_string_lossy().to_string()))
        .unwrap_or_else(|| ".".to_string());
    normalize_path(&fallback)
}





/// Fetch latest Mabinogi version from Nexon public branch API (no login required).

#[tauri::command]

fn get_mabi_version_remote() -> Result<serde_json::Value, String> {

    let url = "https://www.nexon.com/api/game-build/v1/branch/games/10200/public";

    let body = ureq::get(url)
        .timeout(std::time::Duration::from_secs(10))
        .call()
        .map_err(|e| format!("HTTP error: {}", e))?
        .into_string()
        .map_err(|e| format!("HTTP error: {}", e))?;
    let body: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|e| format!("Parse error: {}", e))?;

    let manifest_url = body.get("manifestUrl")

        .and_then(|v| v.as_str()).unwrap_or("").to_string();

    let mut remote_version: i32 = manifest_url.split("/")

        .find(|s| s.ends_with("R") && s[..s.len().saturating_sub(1)].chars().all(|c| c.is_ascii_digit()))

        .and_then(|s| s[..s.len()-1].parse().ok())

        .unwrap_or(0);

    if remote_version == 0 {
        remote_version = mabi_pack2::launcher::patch::fetch_shaggy_api_version(0)
            .or_else(mabi_pack2::launcher::patch::fetch_shaggy_temp_version)
            .unwrap_or(0) as i32;
    }

    Ok(serde_json::json!({

        "remote_version": remote_version,

        "manifest_url": manifest_url,

    }))

}





/// Read cached game version from Nexon Launcher HTTP cache (no auth required).

#[tauri::command]

fn get_mabi_version_from_launcher_cache() -> Result<serde_json::Value, String> {

    #[cfg(target_os = "windows")]

    {

        let appdata = std::env::var("APPDATA").map_err(|e| e.to_string())?;

        let cache_path = std::path::PathBuf::from(&appdata)

            .join("NexonLauncher").join("Cache").join("Cache_Data").join("data_1");

        let (cached_version, cached_manifest_url): (Option<i32>, Option<String>) = if cache_path.exists() {

            let bytes = std::fs::read(&cache_path).unwrap_or_default();

            let text = String::from_utf8_lossy(&bytes);

            if let Some(pos) = text.find("\"manifestUrl\":\"http") {

                let start = pos + "\"manifestUrl\":\"".len();

                let rest = &text[start..];

                let end = rest.find('"').unwrap_or(rest.len());

                let url = rest[..end].to_string();

                let ver: Option<i32> = url.split('/')

                    .find(|s| s.ends_with('R') && s.len() > 1 && s[..s.len()-1].chars().all(|c| c.is_ascii_digit()))

                    .and_then(|s| s[..s.len()-1].parse().ok());

                (ver, Some(url))

            } else { (None, None) }

        } else { (None, None) };

        let local_manifest_hash: Option<String> = {

            let db_path = std::path::PathBuf::from(&appdata).join("NexonLauncher").join("installed-apps.db");

            std::fs::read_to_string(&db_path).ok()

                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())

                .and_then(|db| {

                    db["installedApps"]["10200"]["localManifest"]

                        .as_str()

                        .and_then(|p| std::fs::read_to_string(p).ok())

                        .map(|s| s.trim().to_string())

                })

        };

        let cdn_hash: Option<String> = ureq::get("http://download2.nexon.net/Game/nxl/games/10200/10200.manifest.hash")
            .timeout(std::time::Duration::from_secs(8))
            .call().ok()
            .and_then(|r| r.into_string().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() == 40);

        let update_available = match (&local_manifest_hash, &cdn_hash) {

            (Some(l), Some(c)) => Some(l != c),

            _ => None,

        };

        Ok(serde_json::json!({

            "cached_version": cached_version,

            "cached_manifest_url": cached_manifest_url,

            "local_manifest_hash": local_manifest_hash,

            "cdn_manifest_hash": cdn_hash,

            "update_available": update_available,

        }))

    }

    #[cfg(not(target_os = "windows"))]

    Err("Windows only".to_string())

}


/// Apply a .mod TOML file to an archive in-place.

#[tauri::command]

fn apply_mod(

    mod_toml: String,

    archive: Option<String>,

    key: Option<String>,

    mod_dir: Option<String>,

) -> Result<serde_json::Value, String> {

    let pkg = mabi_pack2::mod_file::ModPackage::from_str(&mod_toml)

        .map_err(|e| e.to_string())?;

    if !pkg.meta.enabled {
        if pkg.is_runtime_only() {
            let data_dir = mabi_pack2::launcher::profile::data_dir();
            let _ = std::fs::create_dir_all(&data_dir);
            let runtime_cfg = data_dir.join("runtime_patches.json");
            std::fs::write(&runtime_cfg, "[]").map_err(|e| e.to_string())?;
            return Ok(serde_json::json!({
                "name": pkg.meta.name, "version": pkg.meta.version, "type": "runtime",
                "patches_count": pkg.memory_patch_count(), "enabled_count": 0,
            }));
        }
        return Err("mod is disabled".to_string());
    }

    let patcher_root = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let src_dir = mod_dir.as_ref().map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let install_report = pkg.apply_install_directives(&src_dir, &patcher_root).ok();

    // Runtime-only (overlay / AOB) mod: arm the client-launch patches, touch no archive.
    if pkg.is_runtime_only() {
        let data_dir = mabi_pack2::launcher::profile::data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        let runtime_cfg = data_dir.join("runtime_patches.json");
        std::fs::write(&runtime_cfg, serde_json::to_string_pretty(&pkg.memory_patches).unwrap_or_default())
            .map_err(|e| e.to_string())?;
        let enabled = pkg.memory_patches.iter().filter(|p| p.enabled).count();
        return Ok(serde_json::json!({
            "name": pkg.meta.name, "version": pkg.meta.version, "type": "runtime",
            "patches_count": pkg.memory_patch_count(), "enabled_count": enabled,
            "install": install_report,
        }));
    }
    let archive = archive.ok_or("an archive path is required for archive mods")?;

    let dir = mod_dir

        .map(std::path::PathBuf::from)

        .unwrap_or_else(std::env::temp_dir);

    // Re-use the same logic as the REST API via a thin FFI through the core crate

    // Inline here to avoid coupling to src/api.rs internal helpers

    let salts = mabi_pack2::load_salts();

    let tmp = std::env::temp_dir().join(format!("mabi_mod_gui_{}", std::process::id()));

    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;

    let tmp_str = tmp.to_string_lossy().to_string();

    let salt_used = mabi_pack2::extract::run_extract_with_key_search(

        &archive, &tmp_str, key.clone(), &salts,

        vec![], None, false, false, false, None,

    ).map_err(|e| { let _ = std::fs::remove_dir_all(&tmp); e.to_string() })?;



    let mut replaced = 0usize; let mut deleted = 0usize; let mut patched = 0usize; let mut skipped = 0usize;

    use mabi_pack2::mod_file::FileAction;

    for entry in &pkg.files {
        if !entry.enabled { skipped += 1; continue; }

        let rel = entry.archive_path.replace('\\', std::path::MAIN_SEPARATOR_STR);

        let rel = rel.trim_start_matches("data/").trim_start_matches("data\\").to_string();

        let dest = tmp.join(&rel);

        match entry.action {

            FileAction::Delete => { if dest.exists() { std::fs::remove_file(&dest).ok(); deleted += 1; } else { skipped += 1; } }

            FileAction::Replace => {

                if let Some(src) = &entry.source {

                    let sp = if std::path::Path::new(src).is_absolute() { std::path::PathBuf::from(src) } else { dir.join(src) };

                    if let Some(p) = dest.parent() { std::fs::create_dir_all(p).ok(); }

                    std::fs::copy(&sp, &dest).map_err(|e| e.to_string())?; replaced += 1;

                } else { skipped += 1; }

            }

            FileAction::Patch => { skipped += 1; } // simplified; full logic is in api.rs

        }

    }



    // features toggle

    let has_feat = pkg.features.enable.as_ref().map_or(false, |v| !v.is_empty())

        || pkg.features.disable.as_ref().map_or(false, |v| !v.is_empty());

    if has_feat {

        if let Some(fp) = walkdir::WalkDir::new(&tmp).into_iter().filter_map(|e| e.ok())

            .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case("features.xml.compiled"))

            .map(|e| e.path().to_path_buf())

        {

            if let Ok(raw) = std::fs::read(&fp) {

                if let Some(mut fd) = mabi_pack2::common_ext::parse_features_compiled(&raw) {

                    let ph = |s: &str| u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok();

                    for h in pkg.features.enable.iter().flatten().filter_map(|s| ph(s)) {

                        if let Some(f) = fd.features.iter_mut().find(|f| f.hash == h) { f.conditions.retain(|c| !c.is_empty()); }

                    }

                    for h in pkg.features.disable.iter().flatten().filter_map(|s| ph(s)) {

                        if let Some(f) = fd.features.iter_mut().find(|f| f.hash == h) { f.conditions = vec!["FALSE".to_string()]; }

                    }

                    let _ = std::fs::write(&fp, mabi_pack2::common_ext::encode_features_compiled(&fd));

                    patched += 1;

                }

            }

        }

    }



    let ks = key.as_deref().unwrap_or(&salt_used);

    let pref = if std::path::Path::new(&archive).file_name().and_then(|n| n.to_str())

        .map(|n| n.to_lowercase().ends_with(".pack")).unwrap_or(false) { Some("data") } else { None };

    mabi_pack2::pack::run_pack(&tmp_str, &archive, ks, vec![], false, 0, pref, None)

        .map_err(|e| { let _ = std::fs::remove_dir_all(&tmp); e.to_string() })?;

    let _ = std::fs::remove_dir_all(&tmp);



    Ok(serde_json::json!({

        "name": pkg.meta.name, "version": pkg.meta.version,

        "archive": archive,

        "replaced": replaced, "deleted": deleted, "patched": patched, "skipped": skipped,

    }))

}



/// VFS change descriptor — one op per file operation.

#[derive(serde::Deserialize, Debug)]

#[serde(tag = "op", rename_all = "lowercase")]

enum VfsChange {

    Delete { path: String },

    Rename { from: String, to: String },

    Add { dest: String, local_src: String },

    /// `skip` / `rename` hold per-entry conflict decisions made in the List tab
    /// (entry paths compared case-insensitively with `/` separators).
    Merge {
        src_archive: String,
        src_key: Option<String>,
        #[serde(default)]
        skip: Vec<String>,
        #[serde(default)]
        rename: std::collections::HashMap<String, String>,
    },

}



/// Fresh, uniquely named temp folder for one VFS operation, deleted on drop
/// (success and every error path alike).
struct VfsTempDir(PathBuf);

impl VfsTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{}_{}_{}", tag, std::process::id(), n));
        // A leftover from a crashed run with the same pid must not leak into this one.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(VfsTempDir(dir))
    }
}

impl Drop for VfsTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Apply a list of VFS changes (delete/rename/add/merge) to an archive in-place.

#[tauri::command]

fn apply_vfs_changes(

    archive: String,

    key: Option<String>,

    changes: Vec<VfsChange>,

) -> Result<serde_json::Value, String> {

    use std::path::Path;



    let salts = mabi_pack2::load_salts();

    let tmp_guard = VfsTempDir::new("mabi_vfs")?;

    let tmp_dir = tmp_guard.0.clone();

    let tmp_str = tmp_dir.to_string_lossy().to_string();



    // Extract entire archive

    let salt_used = mabi_pack2::extract::run_extract_with_key_search(

        &archive, &tmp_str, key.clone(), &salts,

        vec![], None, false, false, false, None,

    ).map_err(|e| e.to_string())?;



    let mut stats = serde_json::json!({ "deleted": 0, "renamed": 0, "added": 0, "merged": 0 });



    // Entry path -> file under `root`, refusing `..`, absolute and drive paths.
    let join = |root: &Path, p: &str| -> Result<PathBuf, String> {
        mabi_pack2::common::safe_join(root, p.trim_start_matches(['/', '\\'])).map_err(|e| e.to_string())
    };
    // Same for a new entry name (rename / add target): also must be a valid entry path.
    let join_new = |root: &Path, p: &str| -> Result<PathBuf, String> {
        let rel = p.trim_start_matches(['/', '\\']);
        mabi_pack2::common::validate_entry_path(rel).map_err(|e| e.to_string())?;
        join(root, rel)
    };



    for change in &changes {

        match change {

            VfsChange::Delete { path } => {

                let target = join(&tmp_dir, path)?;

                if target.exists() {

                    std::fs::remove_file(&target).map_err(|e| e.to_string())?;

                    stats["deleted"] = (stats["deleted"].as_i64().unwrap_or(0) + 1).into();

                }

            }

            VfsChange::Rename { from, to } => {

                let src = join(&tmp_dir, from)?;

                let dst = join_new(&tmp_dir, to)?;

                if let Some(p) = dst.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }

                if src.exists() {

                    std::fs::rename(&src, &dst).map_err(|e| e.to_string())?;

                    stats["renamed"] = (stats["renamed"].as_i64().unwrap_or(0) + 1).into();

                }

            }

            VfsChange::Add { dest, local_src } => {

                let dst = join_new(&tmp_dir, dest)?;

                if let Some(p) = dst.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }

                std::fs::copy(Path::new(local_src), &dst).map_err(|e| e.to_string())?;

                stats["added"] = (stats["added"].as_i64().unwrap_or(0) + 1).into();

            }

            VfsChange::Merge { src_archive, src_key, skip, rename } => {

                let key_of = |p: &str| p.replace(['\\', '₩', '¥'], "/").trim_start_matches('/').to_lowercase();

                let skip: std::collections::HashSet<String> = skip.iter().map(|p| key_of(p)).collect();

                let rename: std::collections::HashMap<String, &String> = rename.iter().map(|(k, v)| (key_of(k), v)).collect();

                let merge_guard = VfsTempDir::new("mabi_vfs_merge")?;

                let merge_tmp = merge_guard.0.clone();

                let merge_str = merge_tmp.to_string_lossy().to_string();

                mabi_pack2::extract::run_extract_with_key_search(

                    src_archive, &merge_str, src_key.clone(), &salts,

                    vec![], None, false, false, false, None,

                ).map_err(|e| e.to_string())?;

                // Copy all files from merge_tmp into tmp_dir (overwrite = newer wins)

                let mut count = 0u32;

                for entry in walkdir::WalkDir::new(&merge_tmp).into_iter().filter_map(|e| e.ok()) {

                    if entry.file_type().is_file() {

                        let rel = entry.path().strip_prefix(&merge_tmp).unwrap();

                        let rel_key = key_of(&rel.to_string_lossy());

                        if skip.contains(&rel_key) { continue; }

                        let dst = match rename.get(&rel_key) {

                            Some(to) => join_new(&tmp_dir, to)?,

                            None => tmp_dir.join(rel),

                        };

                        if let Some(p) = dst.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }

                        std::fs::copy(entry.path(), &dst).map_err(|e| e.to_string())?;

                        count += 1;

                    }

                }

                drop(merge_guard);

                stats["merged"] = (stats["merged"].as_i64().unwrap_or(0) + count as i64).into();

            }

        }

    }



    // Repack modified tree back into archive

    let key_str = key.as_deref().unwrap_or(&salt_used);

    let archive_name = Path::new(&archive).file_name()

        .and_then(|n| n.to_str()).unwrap_or("");

    let prefix = if archive_name.to_lowercase().ends_with(".pack") { Some("data") } else { None };

    mabi_pack2::pack::run_pack(&tmp_str, &archive, key_str, vec![], false, 0, prefix, None)

        .map_err(|e| e.to_string())?;

    drop(tmp_guard);



    Ok(serde_json::json!({ "archive": archive, "changes": changes.len(), "stats": stats }))

}





/// Persist pending VFS changes to <archive>.pending.json.

/// Passing an empty array deletes the file.

#[tauri::command]

fn save_pending_changes(archive: String, changes: Vec<serde_json::Value>) -> Result<(), String> {

    let pending_path = format!("{}.pending.json", archive);

    if changes.is_empty() {

        if Path::new(&pending_path).exists() {

            let _ = fs::remove_file(&pending_path);

        }

    } else {

        let json = serde_json::to_string_pretty(&changes).map_err(|e| e.to_string())?;

        fs::write(&pending_path, &json).map_err(|e| e.to_string())?;

    }

    Ok(())

}



/// Load pending VFS changes from <archive>.pending.json.

#[tauri::command]

fn load_pending_changes(archive: String) -> Result<Vec<serde_json::Value>, String> {

    let pending_path = format!("{}.pending.json", archive);

    if !Path::new(&pending_path).exists() {

        return Ok(Vec::new());

    }

    let raw = fs::read_to_string(&pending_path).map_err(|e| e.to_string())?;

    Ok(serde_json::from_str(&raw).unwrap_or_default())

}



#[tauri::command]

fn convert_xml_compiled(archive_path: String, entry_path: String, key: Option<String>) -> Result<String, String> {

    let salts = mabi_pack2::load_salts();

    let tmp_dir = std::env::temp_dir().join(format!("mabi_feat_xml_{}", std::process::id()));

    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let clean = || { let _ = std::fs::remove_dir_all(&tmp_dir); };



    let fname = std::path::Path::new(&entry_path)

        .file_name()

        .map(|f| f.to_string_lossy().to_string())

        .unwrap_or_else(|| entry_path.clone());



    mabi_pack2::extract::run_extract_with_key_search(

        &archive_path, &tmp_dir.to_string_lossy(), key,

        &salts, vec![fname.clone()], None, false, false, false, None,

    ).map_err(|e| { clean(); e.to_string() })?;



    let extracted = walkdir::WalkDir::new(&tmp_dir).into_iter()

        .filter_map(|e| e.ok())

        .find(|e| e.file_name().to_string_lossy().to_lowercase() == fname.to_lowercase())

        .map(|e| e.into_path());



    let data = match extracted {

        Some(p) => std::fs::read(&p).map_err(|e| { clean(); e.to_string() })?,

        None => { clean(); return Err(format!("{} not found in archive", fname)); }

    };

    clean();



    let parsed = mabi_pack2::common_ext::parse_features_compiled(&data)

        .ok_or_else(|| "Failed to parse features.xml.compiled".to_string())?;



    // Emit as human-readable XML. FeatureEntry carries hash/hash_hex/conditions

    // and a readable name when the embedded name list knows the hash — a feature with no conditions listed is

    // enabled by default; ["FALSE"] is how apply_mod/handle_features_save

    // represent "disabled" (see their feature-toggle logic).

    // Names come from the embedded list and are plain identifiers, so no escaping is needed.
    let name_attr = |f: &mabi_pack2::common_ext::FeatureEntry| {
        f.name.as_deref().map(|n| format!(" name=\"{}\"", n)).unwrap_or_default()
    };
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<features>\n");

    for f in &parsed.features {

        let enabled = !f.conditions.iter().any(|c| c.eq_ignore_ascii_case("FALSE"));

        if f.conditions.is_empty() {

            xml.push_str(&format!("  <feature hash=\"{}\"{} enabled=\"{}\" />\n",

                f.hash_hex, name_attr(f), enabled));

        } else {

            xml.push_str(&format!("  <feature hash=\"{}\"{} enabled=\"{}\">\n",

                f.hash_hex, name_attr(f), enabled));

            for c in &f.conditions {

                xml.push_str(&format!("    <condition>{}</condition>\n", c));

            }

            xml.push_str("  </feature>\n");

        }

    }

    xml.push_str("</features>\n");

    Ok(xml)

}



#[tauri::command]

fn export_pmg_obj(archive_path: String, entry_path: String, key: Option<String>) -> Result<String, String> {

    let salts = mabi_pack2::load_salts();

    let tmp_dir = std::env::temp_dir().join(format!("mabi_pmg_obj_{}", std::process::id()));

    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    let clean = || { let _ = std::fs::remove_dir_all(&tmp_dir); };



    let fname = std::path::Path::new(&entry_path)

        .file_name()

        .map(|f| f.to_string_lossy().to_string())

        .unwrap_or_else(|| entry_path.clone());



    mabi_pack2::extract::run_extract_with_key_search(

        &archive_path, &tmp_dir.to_string_lossy(), key,

        &salts, vec![fname.clone()], None, false, false, false, None,

    ).map_err(|e| { clean(); e.to_string() })?;



    let extracted = walkdir::WalkDir::new(&tmp_dir).into_iter()

        .filter_map(|e| e.ok())

        .find(|e| e.file_name().to_string_lossy().to_lowercase() == fname.to_lowercase())

        .map(|e| e.into_path());



    let data = match extracted {

        Some(p) => std::fs::read(&p).map_err(|e| { clean(); e.to_string() })?,

        None => { clean(); return Err(format!("{} not found in archive", fname)); }

    };

    clean();



    let geo = parse_pmg_bytes(&data)?;

    let mut obj = String::from("# Exported by mabi-patcher\n");

    // `positions` is the flat local-space xyz array (see PmgGeometry / parse_pmg_bytes).

    let verts: Vec<[f32;3]> = geo.positions.chunks_exact(3)

        .map(|c| [c[0], c[1], c[2]]).collect();

    for v in &verts {

        obj.push_str(&format!("v {} {} {}\n", v[0], v[1], v[2]));

    }

    if geo.normals.len() == geo.positions.len() {

        for n in geo.normals.chunks_exact(3) {

            obj.push_str(&format!("vn {} {} {}\n", n[0], n[1], n[2]));

        }

    }

    if geo.uvs.len() / 2 == geo.positions.len() / 3 {

        for uv in geo.uvs.chunks_exact(2) {

            obj.push_str(&format!("vt {} {}\n", uv[0], uv[1]));

        }

    }

    for tri in geo.indices.chunks_exact(3) {

        let (a,b,c) = (tri[0]+1, tri[1]+1, tri[2]+1);

        if !geo.uvs.is_empty() && geo.normals.len() == geo.positions.len() {

            obj.push_str(&format!("f {0}/{0}/{0} {1}/{1}/{1} {2}/{2}/{2}\n", a, b, c));

        } else if geo.normals.len() == geo.positions.len() {

            obj.push_str(&format!("f {0}//{0} {1}//{1} {2}//{2}\n", a, b, c));

        } else {

            obj.push_str(&format!("f {} {} {}\n", a, b, c));

        }

    }

    Ok(obj)

}





#[derive(serde::Serialize, Clone)]
struct PatchProgressEvent {
    phase: String,
    current_file: String,
    parts_done: usize,
    parts_total: usize,
    files_done: usize,
    files_total: usize,
    pct: f64,
    speed_bps: Option<u64>,
    error: Option<String>,
}

#[derive(serde::Serialize, Clone)]
struct PatchWorkerEvent {
    worker_id: usize,
    phase: String,
    file_name: String,
    parts_done: usize,
    parts_total: usize,
}

/// Cancel flag for the running patch (Stop button).
static PATCH_CANCEL: once_cell::sync::Lazy<std::sync::Mutex<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    once_cell::sync::Lazy::new(Default::default);
/// Shared pause flag for the running patch (next to PATCH_CANCEL), driven by the
/// Pause/Resume button; the core honours it in run_patcher.
static PATCH_PAUSE: once_cell::sync::Lazy<std::sync::Mutex<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    once_cell::sync::Lazy::new(Default::default);

#[tauri::command]
fn patch_cancel() -> bool {
    PATCH_CANCEL.lock().unwrap().store(true, std::sync::atomic::Ordering::Relaxed);
    true
}

/// Pause the running patch (workers block before their next file).
#[tauri::command]
fn patch_pause() -> bool {
    PATCH_PAUSE.lock().unwrap().store(true, std::sync::atomic::Ordering::Relaxed);
    log::info!("[Patcher] Paused");
    true
}

/// Resume a paused patch.
#[tauri::command]
fn patch_resume() -> bool {
    PATCH_PAUSE.lock().unwrap().store(false, std::sync::atomic::Ordering::Relaxed);
    log::info!("[Patcher] Resumed");
    true
}

/// Cancel flag of the running file scan ("choose files"), separate from the patch's.
static SCAN_CANCEL: once_cell::sync::Lazy<std::sync::Mutex<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    once_cell::sync::Lazy::new(Default::default);

/// Stop the running file scan.
#[tauri::command]
fn patch_scan_cancel() -> bool {
    SCAN_CANCEL.lock().unwrap().store(true, std::sync::atomic::Ordering::Relaxed);
    true
}

/// Set while a patch or scan runs: only one may touch the install (and the
/// shared Stop / Pause flags) at a time.
static PATCH_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Error code returned when a patch/scan is already running (the UI translates it).
const PATCH_BUSY_ERR: &str = "patch_busy";

/// Holds PATCH_RUNNING for one patch/scan; released on drop (any return path).
struct PatchRunGuard;

impl PatchRunGuard {
    fn acquire() -> Result<Self, String> {
        PATCH_RUNNING
            .compare_exchange(false, true, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire)
            .map(|_| PatchRunGuard)
            .map_err(|_| PATCH_BUSY_ERR.to_string())
    }
}

impl Drop for PatchRunGuard {
    fn drop(&mut self) {
        PATCH_RUNNING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Fresh cancel + pause flags for a new patch run (shared with Stop / Pause).
fn new_patch_flags() -> (std::sync::Arc<std::sync::atomic::AtomicBool>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    *PATCH_CANCEL.lock().unwrap() = cancel.clone();
    *PATCH_PAUSE.lock().unwrap() = pause.clone();
    (cancel, pause)
}

/// Fill in the session's device id from the profile (same rule as the CLI's
/// profile_session): only when the session has none and the profile has a tag.
fn fill_session_device_id(session: &mut Option<SessionInfo>, profile_id: Option<&str>) {
    if let (Some(s), Some(id)) = (session.as_mut(), profile_id.filter(|s| !s.is_empty())) {
        if s.device_id.is_empty() {
            if let Ok(store) = mabi_pack2::launcher::profile::ProfileStore::load() {
                if let Some(p) = store.get(id).filter(|p| !p.device_tag.is_empty()) {
                    s.device_id = p.device_id();
                }
            }
        }
    }
}

/// Scan an install and list the files that need updating (no download), for the
/// "choose which files to update" dialog. Returns `{ need: [NeedItem], session }`.
#[tauri::command]
async fn patch_scan(
    game_path: String,
    verify: Option<bool>,
    max_workers: Option<u32>,
    ignore: Option<Vec<String>>,
    session: Option<SessionInfo>,
    profile_id: Option<String>,
) -> Result<serde_json::Value, String> {
    use mabi_pack2::launcher::patch::{self, PatchMode, PatchOptions};
    let guard = PatchRunGuard::acquire()?;
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    *SCAN_CANCEL.lock().unwrap() = cancel.clone();
    let opts = PatchOptions {
        mode: if verify == Some(true) { PatchMode::Verify } else { PatchMode::Update },
        max_workers: max_workers.unwrap_or(8).clamp(1, 32) as usize,
        ignore: ignore.unwrap_or_default(),
        cancel,
        ..PatchOptions::default()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let roots = patch::GameRoots::resolve(&game_path);
        let mut session = session;
        fill_session_device_id(&mut session, profile_id.as_deref());
        let need = patch::scan(&roots, session.as_mut(), &opts).map_err(|e| e.to_string())?;
        // A stopped scan returns a partial list: flag it so the UI doesn't offer it.
        let cancelled = opts.cancel.load(std::sync::atomic::Ordering::Relaxed);
        Ok(serde_json::json!({ "need": need, "session": session, "cancelled": cancelled }))
    }).await.map_err(|e| e.to_string())?
}

/// Every detected Mabinogi install (Nexon config, uninstall entries, well-known
/// folders) plus `extra` folders, de-duplicated, as install-root paths.
fn collect_install_folders(extra: &[String]) -> Vec<PathBuf> {
    use mabi_pack2::launcher::{detect, patch::GameRoots};
    let mut out: Vec<PathBuf> = Vec::new();
    let detected = detect::find_all_game_exes().into_iter().map(|exe| GameRoots::resolve(exe).install_root);
    let extras = extra.iter().filter(|s| !s.trim().is_empty()).map(|s| GameRoots::resolve(s.trim()).install_root);
    for p in extras.chain(detected) {
        let key = p.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase();
        if !out.iter().any(|o| o.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase() == key) {
            out.push(p);
        }
    }
    out
}

/// "Check all installs": detect every install (plus `extra` folders) and report
/// whether each is up to date. Returns `{ folders: [FolderStatus], session }`.
#[tauri::command]
async fn patch_check_all_installs(
    extra: Option<Vec<String>>,
    session: Option<SessionInfo>,
    profile_id: Option<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let folders = collect_install_folders(&extra.unwrap_or_default());
        let mut session = session;
        fill_session_device_id(&mut session, profile_id.as_deref());
        let statuses = mabi_pack2::launcher::patch::check_folders(&folders, session.as_mut());
        // Add the folder holding Client.exe (what the Launch tab wants) to each row.
        let rows: Vec<serde_json::Value> = statuses.into_iter().map(|st| {
            let client_dir = mabi_pack2::launcher::detect::exe_in_dir(std::path::Path::new(&st.path))
                .and_then(|exe| exe.parent().map(|d| d.display().to_string()))
                .unwrap_or_default();
            let mut v = serde_json::to_value(&st).unwrap_or_default();
            v["client_dir"] = serde_json::Value::String(client_dir);
            v
        }).collect();
        Ok(serde_json::json!({ "folders": rows, "session": session }))
    }).await.map_err(|e| e.to_string())?
}

/// Local vs. remote manifest. `game_path` may be the install root, appdata, patchdata
/// or Client.exe. The remote check needs a session (branch API).
#[tauri::command]
async fn check_patch_version(game_path: String, session: Option<SessionInfo>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use mabi_pack2::launcher::patch;
        let roots = patch::GameRoots::resolve(&game_path);
        let local_hash = roots.local_hash();
        let local_manifest = local_hash.as_ref()
            .and_then(|h| std::fs::read(roots.patchdata.join(h)).ok().and_then(|b| patch::Manifest::parse(h, &b).ok()));

        let mut session = session;
        let (remote_hash, remote_error) = match patch::remote_manifest_hash(session.as_mut()) {
            Ok(h) => (Some(h), None),
            Err(e) => (None, Some(auth_err(e))),
        };
        let local_is_latest = local_hash.is_some() && local_hash == remote_hash;
        let client_dir = client_dir_for(&game_path);
        let local_dat = patch::read_version_dat_file(&client_dir.join("version.dat"))
            .or_else(|| patch::read_version_dat(&roots));
        let local_version = local_manifest.as_ref()
            .and_then(|m| patch::lookup_managed_version(m.buildtime.round() as i64, local_dat, local_is_latest))
            // No installed manifest (or no number for it): version.dat beside Client.exe,
            // which mabi-patcher writes after each patch (Hyddwn's legacy ReadVersion).
            .or(local_dat);
        if local_is_latest {
            if let Some(v) = local_version.filter(|&v| v > 0) {
                let patchdata_dat = roots.patchdata.join("version.dat");
                let root_dat = roots.install_root.join("version.dat");
                let patchdata_stale = patchdata_dat.exists()
                    && patch::read_version_dat_file(&patchdata_dat) != Some(v);
                let root_stale = roots.install_root != roots.appdata
                    && root_dat.exists()
                    && patch::read_version_dat_file(&root_dat) != Some(v);
                if local_dat != Some(v) || patchdata_stale || root_stale {
                    patch::write_version_dat(&roots, v);
                    if client_dir != roots.appdata {
                        let _ = patch::write_version_dat_file(&client_dir.join("version.dat"), v);
                    }
                }
            }
        }
        let remote_version = match &remote_hash {
            Some(_) if local_is_latest => local_version,
            Some(h) => patch::load_manifest(&roots, h).ok()
                .and_then(|m| patch::lookup_managed_version(m.buildtime.round() as i64, None, true)),
            None => None,
        };
        let relogin_required = remote_error.as_deref().is_some_and(|e| e.starts_with(RELOGIN_MARKER));
        let needs_update = match (&local_hash, &remote_hash) {
            (_, None) => false,
            (Some(l), Some(r)) => l != r,
            (None, Some(_)) => true,
        };
        Ok(serde_json::json!({
            "local_version": local_version,
            "remote_version": remote_version,
            "local_hash": local_hash,
            "remote_hash": remote_hash,
            "needs_update": needs_update,
            "error": remote_error,
            "relogin_required": relogin_required,
            // Refreshed in place if a 401 forced an autologin; the UI should keep this one.
            "session": session,
        }))
    }).await.map_err(|e| e.to_string())?
}

/// Patch the game from Nexon's NXL CDN (core launcher::patch)
#[tauri::command]
async fn patch_game_files(
    game_path: String,
    max_workers: Option<u32>,
    force_repair: Option<bool>,
    verify: Option<bool>,
    _parallel_ops: Option<bool>,
    ignore: Option<Vec<String>>,
    session: Option<SessionInfo>,
    pre_patch_cmd: Option<String>,
    post_patch_cmd: Option<String>,
    only: Option<Vec<String>>,
    profile_id: Option<String>,
    profile_name: Option<String>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, serde_json::Value> {
    use mabi_pack2::launcher::patch::{self, PatchEvent, PatchMode, PatchOptions};
    // Held until this command returns (after the after-patch hook).
    let _guard = PatchRunGuard::acquire()?;
    let hook_dir = game_path.clone();
    let version_dir = game_path.clone();
    let hook_profile = profile_name.unwrap_or_default();
    let hook = move |cmd: &Option<String>, what: &str| -> Result<(), String> {
        if let Some(cmd) = cmd.as_ref().filter(|s| !s.trim().is_empty()) {
            let dir = std::path::Path::new(&hook_dir);
            log::info!("[Patcher] Running {} hook", what);
            mabi_pack2::launcher::launch::run_hook(cmd, dir, &hook_profile).map_err(|e| format!("{} hook failed: {}", what, e))?;
        }
        Ok(())
    };
    let (cancel, pause) = new_patch_flags();
    let mut session = session;
    fill_session_device_id(&mut session, profile_id.as_deref());
    let token_before = session.as_ref().map(|s| s.access_token.clone()).unwrap_or_default();
    let opts = PatchOptions {
        mode: if force_repair == Some(true) { PatchMode::ForceAll }
              else if verify == Some(true) { PatchMode::Verify }
              else { PatchMode::Update },
        max_workers: max_workers.unwrap_or(8).clamp(1, 32) as usize,
        ignore: ignore.unwrap_or_default(),
        scan_only: false,
        manifest_hash: None,
        cancel,
        only: only.filter(|v| !v.is_empty()),
        pause,
    };

    // The hooks run synchronously too: keep them off the async runtime.
    let result = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
        hook(&pre_patch_cmd, "Before-patch")?;
        let roots = patch::GameRoots::resolve(&game_path);
        let last_emit = std::sync::atomic::AtomicU64::new(0);
        let on_event = |ev: PatchEvent| {
            match ev {
                PatchEvent::Log { message } => log::info!("[Patcher] {}", message),
                PatchEvent::Scan { done, total, need, file } => {
                    let _ = app.emit("patch-progress", PatchProgressEvent {
                        phase: "scanning".into(), current_file: file,
                        parts_done: done, parts_total: total, files_done: need, files_total: total,
                        pct: done as f64 / total.max(1) as f64 * 10.0, speed_bps: None, error: None,
                    });
                }
                PatchEvent::Download { files_done, files_total, bytes, bytes_total, speed_bps, file } => {
                    // Rate-limit to ~10/s so WebView2 isn't flooded.
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                    let prev = last_emit.load(std::sync::atomic::Ordering::Relaxed);
                    if files_done == files_total || now.saturating_sub(prev) >= 100 {
                        last_emit.store(now, std::sync::atomic::Ordering::Relaxed);
                        let _ = app.emit("patch-progress", PatchProgressEvent {
                            phase: "installing".into(), current_file: file,
                            parts_done: files_done, parts_total: files_total, files_done, files_total,
                            pct: 10.0 + bytes as f64 / bytes_total.max(1) as f64 * 90.0,
                            speed_bps: Some(speed_bps), error: None,
                        });
                    }
                }
                PatchEvent::Worker { worker_id, phase, file, parts_done, parts_total } => {
                    let phase = if phase == "downloading" && parts_done > 0 { "assembling".to_string() } else { phase };
                    let _ = app.emit("patch-worker", PatchWorkerEvent {
                        worker_id, phase, file_name: file, parts_done, parts_total,
                    });
                }
            }
        };
        let r = patch::run_patcher(&roots, session.as_mut(), &opts, &on_event);
        let post_hook = match &r {
            Ok(r) if r.errors.is_empty() && !r.cancelled => hook(&post_patch_cmd, "After-patch"),
            _ => Ok(()),
        };
        Ok((r, post_hook, app, session))
    }).await.map_err(|e| e.to_string())?;
    let (r, post_hook, app, session) = result?;

    let done = |err: Option<String>| {
        let _ = app.emit("patch-progress", PatchProgressEvent {
            phase: if err.is_some() { "error".into() } else { "done".into() },
            current_file: String::new(), parts_done: 0, parts_total: 0, files_done: 0, files_total: 0,
            pct: 100.0, speed_bps: None, error: err,
        });
    };
    let r = match r {
        Ok(r) => { done(None); r }
        Err(e) => {
            let msg = auth_err(e);
            done(Some(msg.clone()));
            return Err(session_err(msg, &token_before, session.as_ref(), profile_id.as_deref()));
        }
    };
    if let Err(msg) = post_hook {
        return Err(session_err(msg, &token_before, session.as_ref(), profile_id.as_deref()));
    }
    let roots_for_ver = mabi_pack2::launcher::patch::GameRoots::resolve(&version_dir);
    let managed_version = r
        .managed_version
        .or_else(|| {
            mabi_pack2::launcher::patch::lookup_managed_version(
                r.buildtime.round() as i64,
                mabi_pack2::launcher::patch::read_version_dat(&roots_for_ver),
                true,
            )
        })
        .unwrap_or(0);
    if r.errors.is_empty() && !r.cancelled && managed_version > 0 {
        let client_dir = client_dir_for(&version_dir);
        if client_dir != roots_for_ver.appdata {
            let _ = mabi_pack2::launcher::patch::write_version_dat_file(
                &client_dir.join("version.dat"),
                managed_version,
            );
        }
        if mabi_pack2::launcher::patch::read_version_dat(&roots_for_ver) != Some(managed_version) {
            mabi_pack2::launcher::patch::write_version_dat(&roots_for_ver, managed_version);
        }
    }
    let message = if r.cancelled { Some("Patch cancelled — run Update again to resume".to_string()) }
        else if r.need.is_empty() { Some("Game is already up to date".to_string()) }
        else { None };
    Ok(serde_json::json!({
        "ok": r.errors.is_empty() && !r.cancelled,
        "patched": r.patched,
        "need": r.need.len(),
        "managed_version": managed_version,
        "manifest_hash": r.manifest_hash,
        "errors": r.errors,
        "cancelled": r.cancelled,
        "needs_elevation": r.needs_elevation,
        "message": message,
        "session": session,
    }))
}


#[tauri::command]
fn clear_patch_cache(game_path: String) -> Result<serde_json::Value, String> {
    let patchdata = mabi_pack2::launcher::patch::GameRoots::resolve(&game_path).patchdata;
    let cache = patchdata.join("Patch");
    if cache.exists() {
        std::fs::remove_dir_all(&cache).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "ok": true, "deleted": true }))
    } else {
        Ok(serde_json::json!({ "ok": true, "deleted": false }))
    }
}
/// Folder holding the profile's Client.exe (else the install's appdata).
fn client_dir_for(game_path: &str) -> std::path::PathBuf {
    mabi_pack2::launcher::detect::exe_in_dir(std::path::Path::new(game_path))
        .and_then(|exe| exe.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| mabi_pack2::launcher::patch::GameRoots::resolve(game_path).appdata)
}

#[tauri::command]
fn verify_game_files(game_path: String) -> Result<serde_json::Value, String> {
    use mabi_pack2::launcher::patch;
    let roots = patch::GameRoots::resolve(&game_path);
    let fail = |msg: String| Ok(serde_json::json!({ "ok": false, "version": 0, "error": msg, "missing": [], "mismatched": [] }));
    if !roots.patchdata.exists() {
        return fail(format!("patchdata directory not found ({})", roots.patchdata.display()));
    }
    let hash = match roots.local_hash() { Some(h) => h, None => return fail("no manifest hash found".into()) };
    let manifest = match std::fs::read(roots.patchdata.join(&hash)) {
        Ok(b) => patch::Manifest::parse(&hash, &b).map_err(|e| e.to_string())?,
        Err(_) => return fail(format!("manifest {} not in patchdata", &hash[..12.min(hash.len())])),
    };
    let root = manifest.content_root(&roots);
    let mut missing: Vec<String> = Vec::new();
    let mut mismatched: Vec<serde_json::Value> = Vec::new();
    let mut ok_count = 0u64;
    for e in manifest.entries.iter().filter(|e| !e.is_dir) {
        match std::fs::metadata(root.join(&e.path)) {
            Err(_) => missing.push(e.path.clone()),
            Ok(m) if e.fsize > 0 && m.len() != e.fsize => {
                mismatched.push(serde_json::json!({ "path": e.path, "expected": e.fsize, "actual": m.len() }));
            }
            _ => ok_count += 1,
        }
    }
    let version = patch::read_version_dat(&roots).unwrap_or(0) as u32;
    let managed_version = patch::lookup_managed_version(
        manifest.buildtime.round() as i64,
        (version > 0).then_some(version as i64),
        false,
    )
    .unwrap_or(version as i64);
    Ok(serde_json::json!({
        "ok": missing.is_empty() && mismatched.is_empty(),
        "local_version": version,
        "managed_version": managed_version,
        "version": managed_version,
        "buildtime": manifest.buildtime,
        "manifest_hash": hash,
        "files_ok": ok_count,
        "files_missing": missing.len(),
        "files_mismatched": mismatched.len(),
        "missing": &missing[..missing.len().min(50)],
        "mismatched": &mismatched[..mismatched.len().min(50)],
    }))
}

#[tauri::command]
fn repair_game_files(game_path: String) -> Result<serde_json::Value, String> {
    let game_dir = std::path::Path::new(&game_path);
    let mabdown = game_dir.join("MabiTDown.exe");
    if mabdown.exists() {
        std::process::Command::new(&mabdown)
            .arg("/repair")
            .current_dir(game_dir)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(serde_json::json!({ "action": "mabitydown_launched" }));
    }
    let nexon_launchers: &[&str] = &[
        r"C:\Program Files\Nexon\Nexon Client\NGMDll.exe",
        r"C:\Program Files (x86)\Nexon\Nexon Client\NGMDll.exe",
        r"C:\Program Files\Nexon\NXL\NGMDll.exe",
        r"C:\Program Files (x86)\Nexon\NXL\NGMDll.exe",
    ];
    for launcher in nexon_launchers {
        if std::path::Path::new(launcher).exists() {
            std::process::Command::new(launcher)
                .spawn()
                .map_err(|e| e.to_string())?;
            return Ok(serde_json::json!({ "action": "nexon_launcher_started", "path": launcher }));
        }
    }
    let mut result = verify_game_files(game_path)?;
    result["action"] = serde_json::json!("verify_only");
    Ok(result)
}





// ── mabi-patcher self-update ─────────────────────────────────────────────────
// GitHub answers /releases/latest with a redirect to /releases/tag/vX.Y.Z, so the
// newest version is read from that Location header (no API rate limit). The exe
// comes from /releases/latest/download/mabi-patcher.exe and lands beside the
// running exe as <name>.new.exe. It must start with "MZ" and print the expected
// version for --version before it replaces anything. Windows lets a running exe
// be renamed, so the old exe becomes <name>.old (deleted on the next start), the
// new one takes its name, and the app restarts into it.
const UPDATE_LATEST_URL: &str = "https://github.com/shaggyze/mabi-pack2/releases/latest";
const UPDATE_EXE_URL: &str = "https://github.com/shaggyze/mabi-pack2/releases/latest/download/mabi-patcher.exe";
const UPDATE_MAX_BYTES: u64 = 200 * 1024 * 1024;

#[derive(serde::Serialize)]
struct AppUpdateInfo {
    current: String,
    latest: String,
    newer: bool,
    page_url: String,
}

/// "v2.0.8" or "2.0.8-beta.1" -> (2, 0, 8). Missing parts count as 0.
fn parse_app_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches(|c| c == 'v' || c == 'V').split(|c| c == '-' || c == '+').next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().unwrap_or(Ok(0)).ok()?;
    let patch = parts.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

fn fetch_app_update_info(current: &str) -> Result<AppUpdateInfo, String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(15))
        .user_agent(concat!("mabi-patcher/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = match agent.get(UPDATE_LATEST_URL).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.to_string()),
    };
    let location = resp.header("location").ok_or_else(|| format!("GitHub sent HTTP {} with no redirect", resp.status()))?;
    let tag = location.rsplit("/tag/").next().filter(|t| *t != location).ok_or_else(|| format!("unexpected redirect: {}", location))?;
    let latest = tag.trim_start_matches(|c| c == 'v' || c == 'V').to_string();
    let newer = match (parse_app_version(&latest), parse_app_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    };
    let page_url = if location.starts_with("http") { location.to_string() } else { format!("https://github.com{}", location) };
    Ok(AppUpdateInfo { current: current.to_string(), latest, newer, page_url })
}

#[tauri::command]
async fn check_app_update(app: tauri::AppHandle) -> Result<AppUpdateInfo, String> {
    let current = app.package_info().version.to_string();
    tauri::async_runtime::spawn_blocking(move || fetch_app_update_info(&current))
        .await
        .map_err(|e| e.to_string())?
}

/// Deletes the exe left behind by the last update. Called once at startup. The
/// old process may still be exiting, so it retries for 10 seconds.
fn cleanup_old_app_exe() {
    let Ok(exe) = std::env::current_exe() else { return };
    let old = exe.with_extension("old");
    if !old.exists() {
        return;
    }
    std::thread::spawn(move || {
        for _ in 0..10 {
            if std::fs::remove_file(&old).is_ok() {
                log::info!("[UPDATE] Removed {}", old.display());
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        log::warn!("[UPDATE] Could not remove {}", old.display());
    });
}

/// Returns None when this exe is already the latest release: nothing is downloaded.
fn download_and_swap_app(current: &str) -> Result<Option<(String, std::path::PathBuf)>, String> {
    let info = fetch_app_update_info(current)?;
    if !info.newer {
        log::info!("[UPDATE] {} is already the latest version, skipping the download", current);
        return Ok(None);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("exe has no folder")?.to_path_buf();
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("mabi-patcher").to_string();
    let new_path = dir.join(format!("{}.new.exe", stem));
    let old_path = exe.with_extension("old");

    log::info!("[UPDATE] Downloading {} -> {}", UPDATE_EXE_URL, new_path.display());
    let resp = ureq::get(UPDATE_EXE_URL)
        .timeout(std::time::Duration::from_secs(300))
        .call()
        .map_err(|e| format!("download failed: {}", e))?;
    let write = (|| -> Result<u64, String> {
        let mut file = std::fs::File::create(&new_path)
            .map_err(|e| format!("cannot write to {} ({}). Run as administrator or update with the installer.", dir.display(), e))?;
        let mut reader = std::io::Read::take(resp.into_reader(), UPDATE_MAX_BYTES + 1);
        let n = std::io::copy(&mut reader, &mut file).map_err(|e| e.to_string())?;
        if n > UPDATE_MAX_BYTES {
            return Err("download is larger than 200 MB".into());
        }
        Ok(n)
    })();
    let fail = |msg: String| -> String {
        let _ = std::fs::remove_file(&new_path);
        msg
    };
    let size = write.map_err(fail)?;

    let head = std::fs::read(&new_path).map(|b| b.get(..2).map(|h| h == b"MZ").unwrap_or(false)).unwrap_or(false);
    if size < 1024 * 1024 || !head {
        return Err(fail(format!("downloaded file is not a Windows exe ({} bytes)", size)));
    }

    let mut cmd = std::process::Command::new(&new_path);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| fail(format!("downloaded exe does not run: {}", e)))?;
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    if !printed.contains(&info.latest) {
        return Err(fail(format!("downloaded exe reports \"{}\", expected {}", printed.trim(), info.latest)));
    }

    let _ = std::fs::remove_file(&old_path);
    std::fs::rename(&exe, &old_path).map_err(|e| fail(format!("cannot replace {} ({}). Run as administrator or update with the installer.", exe.display(), e)))?;
    if let Err(e) = std::fs::rename(&new_path, &exe) {
        let _ = std::fs::rename(&old_path, &exe);
        return Err(fail(format!("cannot move the new exe into place: {}", e)));
    }
    log::info!("[UPDATE] Installed mabi-patcher {} ({} bytes)", info.latest, size);
    Ok(Some((info.latest, exe)))
}

/// Downloads the latest mabi-patcher.exe, swaps it in and restarts the app.
/// Returns the installed version, or None when this exe is already the latest.
#[tauri::command]
async fn install_app_update(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let current = app.package_info().version.to_string();
    // The exe path comes from before the swap: after a rename Windows may report
    // the running image under its new .old name.
    let Some((latest, exe)) = tauri::async_runtime::spawn_blocking(move || download_and_swap_app(&current))
        .await
        .map_err(|e| e.to_string())??
    else {
        return Ok(None);
    };
    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        match std::process::Command::new(&exe).spawn() {
            Ok(_) => handle.exit(0),
            Err(e) => log::error!("[UPDATE] Restart failed, start {} by hand: {}", exe.display(), e),
        }
    });
    Ok(Some(latest))
}

// ── Elevated drag-and-drop (WM_DROPFILES) ────────────────────────────────────
// Windows (UIPI) blocks an OLE drop from a non-admin Explorer into an admin
// process. OLE delivers a drop to the first window under the cursor that holds
// an OleDropTargetInterface property: the WebView2 windows (wry's and
// Chromium's) and the frame (tao). While one exists, the drop just fails.
// When elevated, the app removes those registrations so OLE falls back to
// WM_DROPFILES on the frame, which ChangeWindowMessageFilterEx lets through.
// The subclassed WndProc re-emits the drop as the usual tauri://drag-drop
// event. Chromium registers again when it recreates a window, so the removal
// repeats every 2 seconds. The page uses no HTML5 drag-and-drop, so nothing
// inside the page depends on the removed targets.
#[cfg(windows)]
mod elevated_drop {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use tauri::{Emitter, Manager};
    use winapi::shared::minwindef::{BOOL, DWORD, LPARAM, LRESULT, TRUE, UINT, WPARAM};
    use winapi::shared::windef::{HWND, POINT, RECT};
    use winapi::um::libloaderapi::GetModuleHandleW;
    use winapi::um::ole2::RevokeDragDrop;
    use winapi::um::processthreadsapi::GetCurrentProcessId;
    use winapi::um::shellapi::{DragAcceptFiles, DragFinish, DragQueryFileW, DragQueryPoint, HDROP};
    use winapi::um::sysinfoapi::GetTickCount;
    use winapi::um::winuser::{
        CallWindowProcW, ChangeWindowMessageFilterEx, ClientToScreen, CreateWindowExW, DefWindowProcW,
        EnumChildWindows, GetAncestor, GetAsyncKeyState, GetClientRect, GetCursorPos, GetPropW,
        GetSystemMetrics, GetWindowThreadProcessId, IsIconic, IsWindowVisible, RegisterClassW, RemovePropW,
        SetLayeredWindowAttributes, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, WindowFromPoint,
        GA_ROOT, GWLP_WNDPROC, HWND_TOP, LWA_ALPHA, MA_NOACTIVATE, SM_SWAPBUTTON, SWP_NOACTIVATE,
        SWP_SHOWWINDOW, SW_HIDE, VK_LBUTTON, VK_RBUTTON, WM_COPYDATA, WM_DROPFILES, WM_ERASEBKGND,
        WM_MOUSEACTIVATE, WM_TIMER, WNDCLASSW, WNDPROC, WS_EX_ACCEPTFILES, WS_EX_LAYERED,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
    };
    const WM_COPYGLOBALDATA: UINT = 0x0049;
    const MSGFLT_ALLOW: DWORD = 1;
    const STRIP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

    static OLD_PROC: AtomicIsize = AtomicIsize::new(0);
    static APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Emits tauri://drag-drop for an HDROP; `pt` is in main-window client pixels.
    unsafe fn emit_drop(hdrop: HDROP) {
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, std::ptr::null_mut(), 0);
        let mut paths = Vec::with_capacity(count as usize);
        for i in 0..count {
            let len = DragQueryFileW(hdrop, i, std::ptr::null_mut(), 0);
            let mut buf = vec![0u16; len as usize + 1];
            DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as UINT);
            paths.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        let mut pt = POINT { x: 0, y: 0 };
        DragQueryPoint(hdrop, &mut pt);
        DragFinish(hdrop);
        if let Some(app) = APP.get() {
            log::info!("[DROP] WM_DROPFILES: {} file(s)", paths.len());
            let _ = app.emit("tauri://drag-drop", serde_json::json!({
                "paths": paths,
                "position": { "x": pt.x, "y": pt.y },
            }));
        }
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if msg == WM_DROPFILES {
            emit_drop(wp as HDROP);
            return 0;
        }
        if msg == WM_TIMER && wp == POLL_TIMER {
            poll_drag(hwnd);
            return 0;
        }
        let old: WNDPROC = std::mem::transmute(OLD_PROC.load(Ordering::Relaxed));
        CallWindowProcW(old, hwnd, msg, wp, lp)
    }

    // ── Drop overlay ──────────────────────────────────────────────────────────
    // Explorer drops through OLE onto the window under the cursor. Over the page
    // that is a WebView2 window of msedgewebview2.exe, which cannot take a drop
    // from a non-admin Explorer. While a drag that started outside this window is
    // over it, an invisible popup of this process (alpha 1, WS_EX_ACCEPTFILES,
    // message filter open) covers the client area, so OLE falls back to
    // WM_DROPFILES on a window that accepts it.

    const POLL_TIMER: usize = 0x4D50;
    const POLL_MS: UINT = 50;
    /// The overlay stays up this long after the button is released, so OLE's drop
    /// (which follows the release) still lands on it.
    const RELEASE_GRACE_MS: u32 = 300;
    static OVERLAY: AtomicIsize = AtomicIsize::new(0);
    static PREV_DOWN: AtomicBool = AtomicBool::new(false);
    /// The button went down over this window: an in-app drag, never an overlay.
    static ORIGIN_INSIDE: AtomicBool = AtomicBool::new(false);
    static RELEASED_AT: AtomicU32 = AtomicU32::new(0);
    static LAST_POS: AtomicIsize = AtomicIsize::new(-1);

    unsafe extern "system" fn overlay_proc(hwnd: HWND, msg: UINT, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_DROPFILES => {
                hide_overlay(false);
                emit_drop(wp as HDROP);
                0
            }
            WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
            WM_ERASEBKGND => 1,
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    unsafe fn create_overlay(frame: HWND) -> HWND {
        let class = wide("mabi_patcher_drop_overlay");
        let hinst = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(overlay_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_ACCEPTFILES,
            class.as_ptr(),
            std::ptr::null(),
            WS_POPUP,
            0, 0, 1, 1,
            frame, // owner: stays above the main window, never in the taskbar
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return hwnd;
        }
        // Alpha 1 of 255: invisible, but still hit by WindowFromPoint (alpha 0 is not).
        SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA);
        for m in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
            ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, std::ptr::null_mut());
        }
        DragAcceptFiles(hwnd, TRUE);
        hwnd
    }

    /// The main window's client area in screen coordinates.
    unsafe fn client_screen_rect(frame: HWND) -> RECT {
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(frame, &mut r);
        let mut tl = POINT { x: r.left, y: r.top };
        let mut br = POINT { x: r.right, y: r.bottom };
        ClientToScreen(frame, &mut tl);
        ClientToScreen(frame, &mut br);
        RECT { left: tl.x, top: tl.y, right: br.x, bottom: br.y }
    }

    unsafe fn hide_overlay(leave: bool) {
        let overlay = OVERLAY.load(Ordering::Relaxed) as HWND;
        if !overlay.is_null() && IsWindowVisible(overlay) != 0 {
            ShowWindow(overlay, SW_HIDE);
            LAST_POS.store(-1, Ordering::Relaxed);
            if leave {
                if let Some(app) = APP.get() {
                    let _ = app.emit("tauri://drag-leave", serde_json::Value::Null);
                }
            }
        }
    }

    /// Runs every POLL_MS on the main thread: shows the overlay while a drag that
    /// began outside this window is over it, and hides it afterwards.
    unsafe fn poll_drag(frame: HWND) {
        let overlay = OVERLAY.load(Ordering::Relaxed) as HWND;
        if overlay.is_null() {
            return;
        }
        // Minimized or hidden (tray): nothing to drop on.
        if IsIconic(frame) != 0 || IsWindowVisible(frame) == 0 {
            hide_overlay(true);
            return;
        }
        // GetAsyncKeyState reads the physical button; the drag button is the
        // logical left one.
        let vk = if GetSystemMetrics(SM_SWAPBUTTON) != 0 { VK_RBUTTON } else { VK_LBUTTON };
        let down = (GetAsyncKeyState(vk) as u16 & 0x8000) != 0;
        let was_down = PREV_DOWN.swap(down, Ordering::Relaxed);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        let under = WindowFromPoint(pt);
        let over_us = under == overlay || (!under.is_null() && GetAncestor(under, GA_ROOT) == frame);
        let r = client_screen_rect(frame);
        let in_client = pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom;

        if !down {
            if was_down {
                RELEASED_AT.store(GetTickCount(), Ordering::Relaxed);
            }
            ORIGIN_INSIDE.store(false, Ordering::Relaxed);
            if IsWindowVisible(overlay) != 0
                && GetTickCount().wrapping_sub(RELEASED_AT.load(Ordering::Relaxed)) >= RELEASE_GRACE_MS
            {
                hide_overlay(true);
            }
            return;
        }
        if !was_down {
            ORIGIN_INSIDE.store(over_us && under != overlay, Ordering::Relaxed);
        }
        if ORIGIN_INSIDE.load(Ordering::Relaxed) {
            return;
        }
        if over_us && in_client {
            if IsWindowVisible(overlay) == 0 {
                SetWindowPos(
                    overlay, HWND_TOP, r.left, r.top, r.right - r.left, r.bottom - r.top,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            // The page highlights the folder under the cursor from drag-over.
            let (x, y) = (pt.x - r.left, pt.y - r.top);
            let packed = ((x as isize) << 32) | (y as u32 as isize);
            if LAST_POS.swap(packed, Ordering::Relaxed) != packed {
                if let Some(app) = APP.get() {
                    let _ = app.emit("tauri://drag-over", serde_json::json!({ "position": { "x": x, "y": y } }));
                }
            }
        } else {
            hide_overlay(true);
        }
    }

    /// Removes the OLE drop target from one window. Windows of this process are
    /// revoked through OLE. The WebView2 windows belong to msedgewebview2.exe,
    /// so only their properties can be removed from here.
    unsafe fn strip(hwnd: HWND, removed: &mut usize) {
        let target = wide("OleDropTargetInterface");
        if GetPropW(hwnd, target.as_ptr()).is_null() {
            return;
        }
        let mut pid: DWORD = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == GetCurrentProcessId() {
            RevokeDragDrop(hwnd);
        } else {
            RemovePropW(hwnd, target.as_ptr());
            RemovePropW(hwnd, wide("OleEndPointID").as_ptr());
        }
        *removed += 1;
    }

    unsafe extern "system" fn strip_child(hwnd: HWND, lp: LPARAM) -> BOOL {
        strip(hwnd, &mut *(lp as *mut usize));
        TRUE
    }

    /// Strips every drop target in the frame's window tree and returns the count.
    /// Runs on the main thread, which registered this process's targets.
    fn strip_all(frame: isize) -> usize {
        let mut removed = 0usize;
        unsafe {
            let hwnd = frame as HWND;
            strip(hwnd, &mut removed);
            EnumChildWindows(hwnd, Some(strip_child), &mut removed as *mut usize as LPARAM);
        }
        removed
    }

    /// Enable WM_DROPFILES on the main window. Call once, only when elevated.
    pub fn install(app: &tauri::AppHandle) -> Result<(), String> {
        let win = app.get_window("main").ok_or("no main window")?;
        let hwnd = win.hwnd().map_err(|e| e.to_string())?.0 as HWND;
        let _ = APP.set(app.clone());
        unsafe {
            for m in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
                ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, std::ptr::null_mut());
            }
            let old = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, wndproc as *const () as isize);
            if old == 0 {
                return Err("SetWindowLongPtrW failed".into());
            }
            OLD_PROC.store(old, Ordering::Relaxed);
            DragAcceptFiles(hwnd, 1);
            let overlay = create_overlay(hwnd);
            if overlay.is_null() {
                log::warn!("[DROP] Could not create the drop overlay");
            } else {
                OVERLAY.store(overlay as isize, Ordering::Relaxed);
                SetTimer(hwnd, POLL_TIMER, POLL_MS, None);
            }
        }
        let frame = hwnd as isize;
        let handle = app.clone();
        std::thread::spawn(move || loop {
            let queued = handle.run_on_main_thread(move || {
                let n = strip_all(frame);
                if n > 0 {
                    log::info!("[DROP] Removed {} OLE drop target(s); elevated drops use WM_DROPFILES", n);
                }
            });
            if queued.is_err() {
                break;
            }
            std::thread::sleep(STRIP_INTERVAL);
        });
        Ok(())
    }
}

pub fn run() {

    // One mabi-patcher at a time: two copies fight over the fixed Nexon SDK pipe name and
    // over the same profiles. A second start just says so and exits (the first window stays).
    #[cfg(windows)]
    let _instance_guard = {
        use winapi::um::errhandlingapi::GetLastError;
        use winapi::um::synchapi::CreateMutexW;
        let name: Vec<u16> = "Local\\mabi-patcher.app.instance"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
        if unsafe { GetLastError() } == 183 {
            // ERROR_ALREADY_EXISTS
            log::warn!("[GUI] Another mabi-patcher is already running; bringing the existing one up");
            // No dialog: bring the window that is already open to the front and exit quietly.
            unsafe {
                use winapi::um::winuser::{FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE};
                let title: Vec<u16> = "mabi-patcher".encode_utf16().chain(std::iter::once(0)).collect();
                let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
            }
            std::process::exit(0);
        }
        handle
    };

    tauri::Builder::default()

        .plugin(tauri_plugin_dialog::init())

        .plugin(tauri_plugin_fs::init())

        .plugin(tauri_plugin_shell::init())

        .plugin(tauri_plugin_opener::init())
        .plugin(userscripts::plugin())

        .setup(|app| {

            let handle = app.handle();

            let config = get_config(handle.clone());

            init_logging(&handle, &config.log_level);

            cleanup_old_app_exe();

            // Restore the saved main-window position/size (clamped to the monitors
            // connected now) before the page reveals the window.
            restore_main_window_state(&handle);

            // Close WebView2 login pages and profile folders an earlier crash/restart left
            // behind (they keep the auth tray alive and are hard to close by hand).
            std::thread::spawn(|| {
                #[cfg(windows)]
                {
                    let webviews = cleanup_stale_webviews();
                    if webviews > 0 {
                        log::info!("[GUI] Closed {} leftover WebView2 process(es) from an earlier run", webviews);
                    }
                    let profiles = sweep_stale_login_profiles();
                    if profiles > 0 {
                        log::info!("[GUI] Removed {} stale login profile folder(s)", profiles);
                    }
                }
            });

            // Salts load once here: built-in list and salts.txt now, the remote list
            // in the background. The page re-reads them on "salts-updated".
            let salt_handle = handle.clone();
            mabi_pack2::init_salts(config.fetch_remote_salts, std::time::Duration::ZERO, Some(Box::new(move |count| {
                log::info!("[GUI] Remote salt list merged: {} salts", count);
                let _ = salt_handle.emit("salts-updated", count);
            })));

            mabi_pack2::launcher::auth::set_product_id(config.product_id);

            MINIMIZE_TO_TRAY.store(cfg!(windows) && config.minimize_to_tray, std::sync::atomic::Ordering::Relaxed);

            // Tray icon is Windows-only for now: on Linux it only shows with a desktop
            // AppIndicator host, and GNOME without one would hide the window for good.
            #[cfg(windows)]
            if let Err(e) = setup_tray(app) {
                log::warn!("[GUI] Tray icon unavailable: {}", e);
            }

            #[cfg(windows)]
            if is_ran_as_admin() {
                match elevated_drop::install(&handle) {
                    Ok(()) => log::info!("[GUI] Elevated: WM_DROPFILES drag-and-drop enabled"),
                    Err(e) => log::warn!("[GUI] Elevated drag-and-drop unavailable: {}", e),
                }
            }

            // `--minimized` (the Start with Windows entry): start hidden in the tray,
            // or minimized when there is no tray icon to restore the window from.
            let args: Vec<String> = std::env::args().skip(1).collect();
            // The window itself starts hidden; reveal_main_window keeps it in the tray.
            #[cfg(windows)]
            if mabi_pack2::launcher::autostart::wants_minimized(&args) {
                if let Some(tray) = app.tray_by_id(TRAY_ID) {
                    let _ = tray.set_visible(true);
                }
            }

            // The page shows the window after applying its theme and the startup
            // self-update check. This shows it anyway if the page never calls.
            {
                let h = handle.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(15));
                    reveal_main_window(h, None);
                });
            }

            warn!("[GUI] mabi-pack2 started, log_level={}", config.log_level);

            start_stats_refresher();

            std::thread::spawn(vfs_ops::remove_stale_dragout_dirs);

            if config.api_enabled {
                if let Err(e) = api_start(config.api_port) {
                    log::warn!("[API] Could not start on port {}: {}", config.api_port, e);
                }
            }

            auto_register_associations_silent(&config);



            // Handle CLI arguments (e.g. drag and drop onto EXE)

            let args: Vec<String> = std::env::args().collect();

            let full_sequence = args.contains(&"--full".to_string());

            for arg in args.iter().skip(1) {

                if arg != "--gui" && arg != "--full" && Path::new(arg).exists() {

                    debug!("[GUI] Auto-loading CLI argument: {} (full={})", arg, full_sequence);

                    use tauri::Emitter;

                    let _ = handle.emit("open-file", InitialFile { path: arg.clone(), full_sequence });

                    break;

                }

            }

            Ok(())

        })

        .on_window_event(|window, event| {
            // Persist the main window's geometry: debounce move/resize, and flush
            // on close/destroy (tray hide prevents close, so it is saved there too).
            if window.label() == "main" {
                match event {
                    tauri::WindowEvent::Moved(_) | tauri::WindowEvent::Resized(_) => {
                        schedule_window_state_save(window.app_handle());
                    }
                    tauri::WindowEvent::CloseRequested { .. } => {
                        flush_window_state(window.app_handle(), true);
                    }
                    tauri::WindowEvent::Destroyed => {
                        flush_window_state(window.app_handle(), false);
                    }
                    _ => {}
                }
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let tray_ok = window.app_handle().tray_by_id(TRAY_ID).is_some();
                if window.label() == "main" && tray_ok && MINIMIZE_TO_TRAY.load(std::sync::atomic::Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })

        .invoke_handler(tauri::generate_handler![
            check_app_update,
            install_app_update,

            get_app_version, reveal_main_window,

            list_pack_contents, create_archive, extract_pack_to,

            extract_file_to, create_patch, list_sequence_contents,

            get_preview_ext, parse_pmg_geometry, parse_set_header, parse_rgn, parse_area, parse_anievent, get_config, set_config,

            get_config_path_str, get_appdata_config_path, get_portable_config_path,

            is_portable_mode, set_portable_mode, reset_config, wipe_registry_associations,

            get_system_info, run_convert, get_app_exe_dir, open_log_file, open_folder,

            get_all_salts, is_ran_as_admin, register_associations, request_elevation,

            execute_terminal_command, get_initial_file, check_data_folder, detect_data_prefix, log_to_file, drain_log_buffer,

            preview_loose_file, get_entry_bytes, read_loose_bytes, find_loose_texture,

            get_mods_dir, detect_mod_capabilities, toggle_nps64_proxy, list_mod_files, load_mod_file, set_mod_item_enabled, set_mod_enabled, set_mods_enabled, sync_runtime_mod_patches, get_mod_template, get_api_port, api_start, api_stop, nexon_login_webview, nexon_launcher_open, nexon_pipe_release, cleanup_leftovers, monitor_wait_ready, mods_ui_feature, launcher_client_windows, launcher_wait_client_windows, clear_nexon_login,

            validate_hook, nexon_pipe_status,

            fetch_web_mods_catalog, install_web_mod, installed_web_mods_info, list_installed_web_mods, remove_web_mod, community_mod_connect, community_mod_disconnect, community_mod_sync, apply_mods_to_game,prepare_mods_cache,
            read_uotiara_install, set_uotiara_mods_installed,
            site::site_account, site::site_login, site::site_logout, site::site_get_selections, site::site_put_selections, site::site_upload_mod,
            site::browser_show, site::browser_set_bounds, site::browser_hide, site::browser_navigate, site::browser_action,
            site::browser_state, site::browser_set_theme, site::browser_tabs, site::browser_new_tab, site::browser_switch_tab, site::browser_close_tab,
            userscripts::userscripts_list, userscripts::userscripts_set_enabled, userscripts::userscripts_run_menu, userscripts::userscripts_import, userscripts::userscripts_dir,

            launcher_import_session, launcher_login, launcher_autologin, launcher_get_passport,

            launcher_check_maintenance, launcher_get_version, launcher_launch, launcher_login_otp, patch_cancel, patch_scan_cancel,

            launcher_list_profiles, launcher_save_profile, launcher_delete_profile, launcher_reset_profile,

            launcher_set_active_profile, launcher_load_profile, launcher_update_profile_session, launcher_restore_session, app_restart,

            detect_launcher_profiles,

            get_features_from_archive, save_features_to_archive,

            apply_vfs_changes,

            vfs_ops::vfs_stat_paths, vfs_ops::vfs_validate_entry_paths, vfs_ops::vfs_extract_entries, vfs_ops::vfs_drag_out,


            save_pending_changes, load_pending_changes,


            apply_mod,

            get_mabi_version_local, get_default_client_dir, get_mabi_version_remote, get_mabi_version_from_launcher_cache,

            convert_xml_compiled, export_pmg_obj, verify_game_files, repair_game_files, patch_game_files, check_patch_version, clear_patch_cache,

            patch_pause, patch_resume, patch_scan, patch_check_all_installs,

            launcher_save_profile_session,

            shared_config_load, shared_config_save, fetch_news, open_external_url, reset_login_cache, set_tray_labels, hide_to_tray,
            get_start_with_windows, set_start_with_windows,

            world_preview::itemdb_load, world_preview::itemdb_for_model, world_preview::itemdb_search,

            world_preview::propdb_load, world_preview::propdb_lookup, world_preview::set_model_names, world_preview::region_load

        ])



        .build(tauri::generate_context!())

        .expect("error while running tauri application")

        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                flush_window_state(app, true);
                if let Some(manager) = app.try_state::<WindowStateManager>() {
                    manager.writer.stop();
                }
                vfs_ops::remove_own_dragout_dir();
            }
        });

}




