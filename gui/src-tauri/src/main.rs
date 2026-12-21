// main.rs - Hybrid CLI/GUI
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::fs::OpenOptions;
use std::path::Path;
use clap::{Command, Arg, ArgAction};
use anyhow::Result;
use simplelog::{CombinedLogger, WriteLogger, TermLogger, LevelFilter, ConfigBuilder, TerminalMode, ColorChoice, SharedLogger};
use log::{debug, info, warn, trace};

// Fixed library name
use mabi_pack2::{load_salts, list, extract, pack, pack_v1};

#[cfg(target_os = "windows")]
fn is_ran_as_admin_fast() -> bool {
    use std::ptr;
    use winapi::um::processthreadsapi::{GetCurrentProcess, OpenProcessToken};
    use winapi::um::securitybaseapi::GetTokenInformation;
    use winapi::um::winnt::{TokenElevation, HANDLE, TOKEN_ELEVATION, TOKEN_QUERY};

    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 {
            let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
            let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
            if GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                size,
                &mut size,
            ) != 0
            {
                return elevation.TokenIsElevated != 0;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn request_elevation_fast() {
    use std::ptr;
    use winapi::um::shellapi::ShellExecuteW;
    use std::os::windows::ffi::OsStrExt;

    let path = std::env::current_exe().unwrap();
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb: Vec<u16> = std::ffi::OsStr::new("runas").encode_wide().chain(std::iter::once(0)).collect();

    // Re-quote args so file paths with spaces survive the ShellExecuteW lpParameters string.
    let orig_args: Vec<String> = std::env::args().skip(1).collect();
    let args_str: String = orig_args.iter()
        .map(|a| if a.contains(' ') { format!("\"{}\"", a) } else { a.clone() })
        .collect::<Vec<_>>()
        .join(" ");
    let params_w: Vec<u16> = std::ffi::OsStr::new(&args_str).encode_wide().chain(std::iter::once(0)).collect();
    let params_ptr = if args_str.is_empty() { ptr::null() } else { params_w.as_ptr() };

    unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            path_w.as_ptr(),
            params_ptr,
            ptr::null(),
            winapi::um::winuser::SW_SHOWNORMAL,
        );
    }
}

#[cfg(target_os = "windows")]
extern "C" {
    fn AttachConsole(dwProcessId: u32) -> i32;
    fn FreeConsole() -> i32;
}

#[cfg(target_os = "windows")]
fn is_webview2_installed() -> bool {
    use winreg::RegKey;
    use winreg::enums::*;
    let guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let checks: &[(_, &str)] = &[
        (HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients"),
        (HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\EdgeUpdate\\Clients"),
        (HKEY_CURRENT_USER,  "Software\\Microsoft\\EdgeUpdate\\Clients"),
    ];
    for (hive, base) in checks {
        if RegKey::predef(*hive).open_subkey(format!("{}\\{}", base, guid)).is_ok() {
            return true;
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn show_webview2_missing_dialog() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn MessageBoxW(hwnd: *mut std::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
        fn ShellExecuteW(hwnd: *mut std::ffi::c_void, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
    }
    fn wide(s: &str) -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() }

    let caption = wide("mabi-pack2 \u{2014} WebView2 Required");
    let text = wide(
        "Microsoft WebView2 Runtime is not installed.\n\
         mabi-pack2 requires WebView2 to display its GUI.\n\n\
         [Yes]    Auto-install (downloads ~1 MB bootstrapper and installs silently)\n\
         [No]     Open download page (install manually, then restart)\n\
         [Cancel] Exit"
    );
    let choice = unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 3 /* MB_YESNOCANCEL */)
    };

    match choice {
        6 /* IDYES */ => {
            // Download bootstrapper to temp, run /silent /install, wait
            let tmp = std::env::temp_dir().join("webview2setup.exe");
            let dl = std::process::Command::new("powershell")
                .args([
                    "-NoProfile", "-NonInteractive", "-Command",
                    &format!(
                        "Invoke-WebRequest -Uri 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile '{}'",
                        tmp.display()
                    ),
                ])
                .status();
            if dl.map(|s| s.success()).unwrap_or(false) {
                let installed = std::process::Command::new(&tmp)
                    .args(["/silent", "/install"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                let _ = std::fs::remove_file(&tmp);
                if installed {
                    return true; // caller should re-check and launch GUI
                }
            }
            // Install failed — tell user to try manually
            let err = wide("WebView2 installation failed.\nPlease download and install it manually from:\nhttps://developer.microsoft.com/microsoft-edge/webview2/");
            unsafe { MessageBoxW(std::ptr::null_mut(), err.as_ptr(), caption.as_ptr(), 0 /* MB_OK */); }
            false
        }
        7 /* IDNO */ => {
            let url  = wide("https://developer.microsoft.com/microsoft-edge/webview2/");
            let open = wide("open");
            unsafe { ShellExecuteW(std::ptr::null_mut(), open.as_ptr(), url.as_ptr(), std::ptr::null(), std::ptr::null(), 1); }
            false
        }
        _ /* IDCANCEL / closed */ => false,
    }
}

/// True when this Windows binary runs under Wine/Proton (ntdll exports wine_get_version).
/// WebView2 cannot be installed there, so the auto-install prompt would only fail.
#[cfg(target_os = "windows")]
fn running_under_wine() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    let dll: Vec<u16> = OsStr::new("ntdll.dll").encode_wide().chain(Some(0)).collect();
    unsafe {
        let h = winapi::um::libloaderapi::GetModuleHandleW(dll.as_ptr());
        if h.is_null() {
            return false;
        }
        !winapi::um::libloaderapi::GetProcAddress(h, b"wine_get_version\0".as_ptr() as *const i8).is_null()
    }
}

/// Tell the user (once) that the Windows GUI cannot run under Wine/Proton without
/// WebView2 and that we will not try to install it there.
#[cfg(target_os = "windows")]
fn show_wine_webview2_dialog() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn MessageBoxW(hwnd: *mut std::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    fn wide(s: &str) -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() }
    let caption = wide("mabi-pack2 \u{2014} WebView2 Required");
    let text = wide(
        "The Windows GUI needs Microsoft WebView2 Runtime, which cannot be installed under Wine/Proton.\n\n\
         Run the native Linux build (mabi-patcher) for the GUI. The CLI and the game launch helper still work under Wine/Proton."
    );
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 0x30 /* MB_ICONWARNING */); }
}

/// The GUI's config.json, looked up like `get_config_path` in lib.rs: portable
/// config.json next to the exe first, then the Tauri app config dir (the OS
/// config dir + the bundle identifier from tauri.conf.json).
fn gui_config_path() -> Option<std::path::PathBuf> {
    if let Ok(exe) = env::current_exe() {
        let portable = exe.with_file_name("config.json");
        if portable.exists() {
            return Some(portable);
        }
    }
    directories::BaseDirs::new()
        .map(|d| d.config_dir().join("com.shaggyze.mabi-patcher").join("config.json"))
}

/// PID file guarding the GUI against a second instance.
fn gui_instance_lock_path() -> std::path::PathBuf {
    #[cfg(windows)]
    let base = env::var_os("APPDATA").map(std::path::PathBuf::from).unwrap_or_else(env::temp_dir);
    #[cfg(not(windows))]
    let base = env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(env::temp_dir);
    base.join("com.shaggyze.mabi-patcher").join("instance.lock")
}

fn gui_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    { std::path::Path::new(&format!("/proc/{}", pid)).exists() }
    #[cfg(windows)]
    {
        use winapi::um::handleapi::CloseHandle;
        use winapi::um::processthreadsapi::OpenProcess;
        use winapi::um::winnt::PROCESS_QUERY_LIMITED_INFORMATION;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() { false } else { CloseHandle(h); true }
        }
    }
}

fn gui_instance_lock() -> Option<std::fs::File> {
    use std::io::Write;
    let path = gui_instance_lock_path();
    if let Some(dir) = path.parent() { let _ = std::fs::create_dir_all(dir); }
    if let Ok(existing) = std::fs::read_to_string(&path) {
        if let Ok(pid) = existing.trim().parse::<u32>() {
            if pid != std::process::id() && gui_pid_alive(pid) {
                return None;
            }
        }
    }
    let mut f = std::fs::File::create(&path).ok()?;
    let _ = write!(f, "{}", std::process::id());
    Some(f)
}

fn main() -> Result<()> {
    // `--app-bound-key`: isolated child that decrypts a browser's v20 key and exits,
    // so a crash in the browser's COM elevator can never take down the GUI.
    mabi_pack2::launcher::cookie_dec::run_app_bound_key_if_requested();
    // Copied as nexon_client.exe during a game launch: act as the stub and exit.
    mabi_pack2::launcher::launch::run_stub_if_requested();
    // `mcp`: built-in MCP server on stdio for AI clients.
    mabi_pack2::mcp::run_if_requested();

    let args: Vec<String> = env::args().collect();

    // `serve`: the REST API, headless, from the same exe.
    if args.get(1).map(String::as_str) == Some("serve") {
        #[cfg(target_os = "windows")]
        unsafe { AttachConsole(0xFFFFFFFF); }
        let _ = CombinedLogger::init(vec![TermLogger::new(
            LevelFilter::Info, ConfigBuilder::new().build(), TerminalMode::Mixed, ColorChoice::Auto,
        ) as Box<dyn SharedLogger>]);
        if let Err(e) = mabi_pack2::api::serve_from_args(&args[2..]) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    // Launcher/patcher CLI: `mabi-patcher.exe login|login-otp|check-update|update|launch ...`
    // (also accepts the `--cli <command>` form).
    {
        use mabi_pack2::launcher::cli as launcher_cli;
        let skip = if args.get(1).map(String::as_str) == Some("--cli") { 2 } else { 1 };
        if args.get(skip).map(|a| launcher_cli::NAMES.contains(&a.as_str())).unwrap_or(false) {
            #[cfg(target_os = "windows")]
            unsafe { AttachConsole(0xFFFFFFFF); }
            let _ = CombinedLogger::init(vec![TermLogger::new(
                LevelFilter::Warn, ConfigBuilder::new().build(), TerminalMode::Mixed, ColorChoice::Auto,
            ) as Box<dyn SharedLogger>]);
            let cli_args = std::iter::once(args[0].clone()).chain(args[skip..].iter().cloned());
            let matches = Command::new("mabi-patcher")
                .subcommand_required(true)
                .subcommands(launcher_cli::commands())
                .get_matches_from(cli_args);
            let (name, sub) = matches.subcommand().unwrap();
            let code = launcher_cli::run(name, sub).unwrap_or_else(|e| {
                eprintln!("Error: {}", e);
                1
            });
            std::process::exit(code);
        }
    }

    if args.len() > 1 {
        let first_arg = &args[1];
        let known_cmds = ["extract", "pack", "list", "batch", "convert", "full-sequence", "mod", "--convert", "--extract-all", "--extract-all-near", "--extract-here"];

        let is_explicit_cli = known_cmds.contains(&first_arg.as_str()) || (first_arg.starts_with('-') && !Path::new(first_arg).exists() && first_arg != "--gui" && first_arg != "--full" && first_arg != "--minimized");

        if is_explicit_cli {
            #[cfg(target_os = "windows")]
            unsafe { AttachConsole(0xFFFFFFFF); }

            println!("[mabi-pack2] Starting CLI mode...");
            let res = run_cli_logic();

            #[cfg(target_os = "windows")]
            unsafe { FreeConsole(); }

            return res;
        }
    }

    #[cfg(target_os = "windows")]
    {
        // Fast elevation check: if the user wants to run elevated, elevate instantly before loading WebView2 GUI
        let target_config = config_file_path();
        
        if target_config.exists() {
            if let Ok(config_str) = std::fs::read_to_string(&target_config) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&config_str) {
                    if v["patcher_run_elevated"].as_bool().unwrap_or(false) {
                        if !is_ran_as_admin_fast() {
                            request_elevation_fast();
                            std::process::exit(0);
                        }
                    }
                } else if config_str.contains("\"patcher_run_elevated\": true") || config_str.contains("\"patcher_run_elevated\":true") {
                    // Fallback string matching if JSON parsing fails for some reason
                    if !is_ran_as_admin_fast() {
                        request_elevation_fast();
                        std::process::exit(0);
                    }
                }
            }
        }
    }

    // One GUI instance only: a second click on the launcher must not start another
    // launcher window (which would auto-launch another game client). CLI/stub modes
    // returned above, so they are never blocked by a running GUI.
    let _instance_lock = match gui_instance_lock() {
        Some(lock) => lock,
        None => {
            eprintln!("mabi-patcher is already running");
            return Ok(());
        }
    };

    #[cfg(target_os = "windows")]
    if !is_webview2_installed() {
        // Wine/Proton cannot install WebView2 (the bootstrapper fails there): explain
        // instead of offering an install that can only fail.
        if running_under_wine() {
            log::warn!("[GUI] WebView2 is not installed and cannot be installed under Wine/Proton; use the native Linux GUI.");
            show_wine_webview2_dialog();
            return Ok(());
        }
        let installed = show_webview2_missing_dialog();
        if !installed {
            return Ok(());
        }
        // Fall through — auto-install succeeded, launch GUI below
    }

    mabi_pack2_gui_lib::run();
    Ok(())
}

/// Same lookup as the GUI's get_config_path: portable config.json next to
/// the exe first, else the app config dir (%APPDATA%\<identifier>).
fn config_file_path() -> std::path::PathBuf {
    let appdata = env::var("APPDATA").unwrap_or_default();
    let config_path = Path::new(&appdata)
        .join("com.shaggyze.mabi-patcher")
        .join("config.json");
    match env::current_exe().ok().map(|p| p.with_file_name("config.json")) {
        Some(p) if p.exists() => p,
        _ => config_path,
    }
}

/// The GUI setting `fetch_remote_salts` (on when missing or unreadable).
fn remote_salts_enabled() -> bool {
    std::fs::read_to_string(config_file_path()).ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|v| v["fetch_remote_salts"].as_bool())
        .unwrap_or(true)
}

fn run_cli_logic() -> Result<()> {
    mabi_pack2::init_salts_blocking(remote_salts_enabled());
    // Check for implicit file argument (drag and drop / double click)
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 {
        let file = &args[1];
        if file.to_lowercase().ends_with(".it") || file.to_lowercase().ends_with(".pack") {
            if Path::new(file).exists() {
                // Initialize a basic logger for implicit extraction
                let mut loggers: Vec<Box<dyn SharedLogger>> = Vec::new();
                loggers.push(TermLogger::new(LevelFilter::Info, ConfigBuilder::new().build(), TerminalMode::Mixed, ColorChoice::Auto));
                let _ = CombinedLogger::init(loggers);

                info!("[CLI] Implicit extraction requested for: {}", file);
                let p = Path::new(file);
                let out = p.with_extension("");
                let out_str = out.to_str().unwrap();
                let salts = load_salts();
                if file.to_lowercase().ends_with(".it") {
                    return extract::run_extract_with_key_search(file, out_str, None, &salts, vec![], None, false, false, false, None).map(|_| ());
                } else {
                    return pack_v1::run_extract_v1(file, out_str);
                }
            }
        }
    }

    let matches = Command::new("mabi-pack2")
        .version(env!("CARGO_PKG_VERSION"))
        .author("regomne <fallingsunz@gmail.com>")
        .arg(Arg::new("verbose").short('v').long("verbose").action(ArgAction::Count))
        .subcommand(
            Command::new("pack")
                .about("Create archive")
                .arg(Arg::new("input").short('i').long("input").value_name("FOLDER").required(true))
                .arg(Arg::new("output").short('o').long("output").value_name("PACK_NAME").required(true))
                .arg(Arg::new("key").short('k').long("key").value_name("KEY_SALT"))
                .arg(Arg::new("entries-key").long("entries-key").value_name("SALT").help("Separate entries-table salt").conflicts_with("template"))
                .arg(Arg::new("template").long("template").value_name("ORIGINAL.IT").help("Copy salts, cipher, IV and per-file settings from an original .it archive"))
                .arg(Arg::new("encrypt-files").long("encrypt-files").action(ArgAction::SetTrue).help("Encrypt file payloads as well as metadata").conflicts_with("template"))
                .arg(Arg::new("confirm-native-name").long("confirm-native-name").action(ArgAction::SetTrue).help("Confirm data_#####.it naming despite possible load order errors and game-update conflicts"))
                .arg(Arg::new("iv").long("iv").value_name("IV").default_value("0"))
                .arg(Arg::new("auto-dds").long("auto-dds").action(ArgAction::SetTrue))
                .arg(Arg::new("pack-version").long("pack-version").value_name("VERSION").default_value("999"))
                .arg(Arg::new("additional_data").long("additional_data").action(ArgAction::SetTrue))
                .arg(Arg::new("wrap-data").long("wrap-data").action(ArgAction::SetTrue).help("Wrap files in virtual 'data/' root"))
                .arg(Arg::new("compress-format").short('f').long("compress-format").value_name("EXTENSION").action(ArgAction::Append))
        )
        .subcommand(
            Command::new("extract")
                .about("Extract archive")
                .arg(Arg::new("input").short('i').long("input").value_name("PACK_NAME").required(true))
                .arg(Arg::new("output").short('o').long("output").value_name("FOLDER").help("Output folder (default: the archive name, in the current folder)"))
                .arg(Arg::new("key").short('k').long("key").value_name("KEY_SALT"))
                .arg(Arg::new("filter").short('f').long("filter").value_name("FILTER").action(ArgAction::Append))
                .arg(Arg::new("check_additional").short('c').long("check_additional").action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("list")
                .about("List archive")
                .arg(Arg::new("input").short('i').long("input").value_name("PACK_NAME").required(true))
                .arg(Arg::new("key").short('k').long("key").value_name("KEY_SALT"))
                .arg(Arg::new("output").short('o').long("output").value_name("FILE"))
                .arg(Arg::new("check_additional").short('c').long("check_additional").action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("batch")
                .about("Extract all .it/.pack archives in a folder into one merged output tree. Use --no-merge to keep each archive in its own subfolder.")
                .arg(Arg::new("input").short('i').long("input").value_name("FOLDER").required(true).help("Folder containing .it/.pack archives"))
                .arg(Arg::new("output").short('o').long("output").value_name("OUT_FOLDER").required(true).help("Destination folder"))
                .arg(Arg::new("key").short('k').long("key").value_name("KEY_SALT").help("Salt to try first (auto-detected if omitted)"))
                .arg(Arg::new("no-merge").long("no-merge").action(ArgAction::SetTrue).help("Extract each archive into its own named subfolder instead of merging"))
                .arg(Arg::new("filter").short('f').long("filter").value_name("FILTER").action(ArgAction::Append).help("Only extract files matching this regex"))
                .arg(Arg::new("jobs").short('j').long("jobs").value_name("N").default_value("1")
                    .help("Archives to extract in parallel (0 = auto: 2x CPU cores)"))
        )
        .subcommands(mabi_pack2::archive_cli::commands())
        .arg(Arg::new("convert").long("convert").value_name("FILE"))
        .arg(Arg::new("extract-all-near").long("extract-all-near").value_name("FILE"))
        .arg(Arg::new("extract-here").long("extract-here").value_name("FILE"))
        .get_matches();

    let verbose_level = matches.get_count("verbose");
    let (console_level, file_level) = match verbose_level {
        0 => (LevelFilter::Warn, LevelFilter::Info), 
        1 => (LevelFilter::Info, LevelFilter::Info),
        2 => (LevelFilter::Debug, LevelFilter::Debug),
        _ => (LevelFilter::Trace, LevelFilter::Trace),
    };
    
    let mut loggers: Vec<Box<dyn SharedLogger>> = Vec::new();
    loggers.push(TermLogger::new(console_level, ConfigBuilder::new().build(), TerminalMode::Mixed, ColorChoice::Auto));
    // Daily log beside the executable: ./Logs/mabi-patcher/mp_<YYYY-MM-DD>.txt
    let cli_log_path = mabi_pack2::launcher::default_log_path();
    if let Some(parent) = cli_log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(f) = OpenOptions::new().append(true).create(true).open(&cli_log_path) {
        loggers.push(WriteLogger::new(file_level, ConfigBuilder::new().build(), f));
    }
    let _ = CombinedLogger::init(loggers);

    trace!("[CLI] Initializing logic with verbose level: {}", verbose_level);
    let salts = load_salts();
    debug!("[CLI] Loaded {} salts for matching.", salts.len());

    // Try to load last key from GUI config as a fallback
    let mut gui_last_key = None;
    if let Some(config_path) = gui_config_path() {
        if config_path.exists() {
            if let Ok(content) = std::fs::read_to_string(config_path) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(k) = v["last_key"].as_str() {
                        debug!("[CLI] Found GUI last_key: {}", k);
                        gui_last_key = Some(k.to_string());
                    }
                }
            }
        }
    }

    if let Some(file) = matches.get_one::<String>("convert") {
        info!("[CLI] Conversion requested for: {}", file);
        let p = Path::new(file);
        let new_ext = if p.extension().map_or(false, |e| e == "it") { "pack" } else { "it" };
        let out = p.with_extension(new_ext);
        trace!("[CLI] Target output path: {:?}", out);
        return mabi_pack2::common_ext::convert(file, out.to_str().unwrap(), gui_last_key, true);
    }

    if let Some(file) = matches.get_one::<String>("extract-here") {
        info!("[CLI] Extract-here requested for: {}", file);
        let p = Path::new(file);
        let out = p.with_extension("");
        let out_str = out.to_str().unwrap();
        if file.to_lowercase().ends_with(".it") {
            debug!("[CLI] Running .it search-extraction to: {}", out_str);
            return extract::run_extract_with_key_search(file, out_str, None, &salts, vec![], None, false, false, false, None).map(|_| ());
        } else {
            debug!("[CLI] Running legacy .pack extraction to: {}", out_str);
            return pack_v1::run_extract_v1(file, out_str);
        }
    }

    if let Some(file) = matches.get_one::<String>("extract-all-near") {
        info!("[CLI] Batch extraction requested near: {}", file);
        let p = Path::new(file);
        if let Some(parent) = p.parent() {
            let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
            debug!("[CLI] Scanning directory: {:?}", dir);
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.filter_map(Result::ok) {
                    let path = entry.path();
                    if path.is_file() {
                        let ext = path.extension().unwrap_or_default().to_string_lossy().to_lowercase();
                        if ext == "it" || ext == "pack" {
                            let out = path.with_extension("");
                            let out_str = out.to_str().unwrap();
                            let path_str = path.to_str().unwrap();
                            trace!("[CLI] Auto-extracting neighbor: {}", path_str);
                            if ext == "it" {
                                let _ = extract::run_extract_with_key_search(path_str, out_str, None, &salts, vec![], None, false, false, false, None);
                            } else {
                                let _ = pack_v1::run_extract_v1(path_str, out_str);
                            }
                        }
                    }
                }
            }
        }
        return Ok(());
    }

    if let Some(sub_matches) = matches.subcommand_matches("extract") {
        let input = sub_matches.get_one::<String>("input").unwrap();
        // Same default as the standalone CLI: a folder named after the archive.
        let default_out = Path::new(input).file_stem().unwrap_or_default().to_string_lossy().into_owned();
        let output = sub_matches.get_one::<String>("output").unwrap_or(&default_out);
        let key = sub_matches.get_one::<String>("key").cloned();
        info!("[CLI] Subcommand 'extract': Input={}, Output={}", input, output);
        if input.to_lowercase().ends_with(".pack") {
            debug!("[CLI] Handling legacy .pack input.");
            return pack_v1::run_extract_v1(input, output);
        } else {
            let filters: Vec<String> = sub_matches.get_many::<String>("filter").map_or(Vec::new(), |v| v.map(|s| s.clone()).collect());
            debug!("[CLI] Handling .it input with {} regex filters.", filters.len());
            return extract::run_extract_with_key_search(input, output, key, &salts, filters, None, false, false, false, None).map(|_| ());
        }
    }

    if let Some(sub_matches) = matches.subcommand_matches("pack") {
        let input = sub_matches.get_one::<String>("input").unwrap();
        let output = sub_matches.get_one::<String>("output").unwrap();
        info!("[CLI] Subcommand 'pack': Input={}, Output={}", input, output);
        if output.to_lowercase().ends_with(".pack") {
            let ver = sub_matches.get_one::<String>("pack-version").unwrap().parse().unwrap_or(999);
            debug!("[CLI] Packing legacy v1 with version header {}.", ver);
            return pack_v1::run_pack_v1(input, output, ver);
        } else {
            let template_archive = sub_matches.get_one::<String>("template").cloned();
            let key = sub_matches.get_one::<String>("key").map(String::as_str).unwrap_or("");
            anyhow::ensure!(!key.is_empty() || template_archive.is_some(), "A header salt or --template is required for .it packing");
            let options = pack::PackOptions {
                entries_key: sub_matches.get_one::<String>("entries-key").cloned(),
                template_archive,
                encrypt_files: if sub_matches.get_flag("encrypt-files") { Some(true) } else { None },
                confirm_native_name: sub_matches.get_flag("confirm-native-name"),
            };
            let iv = sub_matches.get_one::<String>("iv").unwrap().parse::<u32>()?;
            let filters: Vec<&str> = sub_matches.get_many::<String>("compress-format").map_or(Vec::new(), |v| v.map(|s| s.as_str()).collect());
            debug!("[CLI] Packing modern .it with key {} and {} compression overrides.", key, filters.len());
            let wrap = sub_matches.get_flag("wrap-data");
            let path_prefix = if wrap { Some("data") } else { None };
            pack::validate_pack_request(input, output, path_prefix, options.confirm_native_name)?;
            return pack::run_pack_with_options(input, output, key, filters, false, iv, path_prefix, &options, None);
        }
    }

    if let Some(sub_matches) = matches.subcommand_matches("list") {
        let input = sub_matches.get_one::<String>("input").unwrap();
        let key = sub_matches.get_one::<String>("key").cloned();
        let output = sub_matches.get_one::<String>("output").map(|s| s.as_str());
        info!("[CLI] Subcommand 'list': Input={}, Output={:?}", input, output);
        if input.to_lowercase().ends_with(".pack") {
            debug!("[CLI] Listing legacy .pack.");
            let names = pack_v1::run_list_v1(input)?;
            for name in names { println!("{}", name); }
            return Ok(());
        } else {
            debug!("[CLI] Listing modern .it with search.");
            return match list::run_list_with_key_search(input, key, &salts, output) {
                Ok(()) => Ok(()),
                Err(e) => match mabi_pack2::placeholder_archive_size(input) {
                    Some(n) => {
                        if let Some(out) = output {
                            std::fs::write(out, "")?;
                        }
                        println!("{}", mabi_pack2::placeholder_archive_note(input, n));
                        Ok(())
                    }
                    None => Err(anyhow::anyhow!("{} ({})", mabi_pack2::header_search_failed_message(input, salts.len()), e)),
                },
            };
        }
    }

    if let Some(sub) = matches.subcommand_matches("batch") {
        let input = sub.get_one::<String>("input").unwrap();
        let output = sub.get_one::<String>("output").unwrap();
        let key = sub.get_one::<String>("key").cloned();
        let no_merge = sub.get_flag("no-merge");
        let filters: Vec<String> = sub.get_many::<String>("filter").map_or(Vec::new(), |v| v.map(|s| s.to_string()).collect());
        let jobs: usize = sub.get_one::<String>("jobs")
            .and_then(|s| s.parse::<usize>().ok())
            .map(|n| if n == 0 { std::thread::available_parallelism().map(|n| n.get() * 2).unwrap_or(8) } else { n })
            .unwrap_or(1);
        return mabi_pack2::common_ext::run_batch_extract(input, output, key, no_merge, filters, jobs);
    }

    if let Some((name, sub)) = matches.subcommand().filter(|(n, _)| mabi_pack2::archive_cli::NAMES.contains(n)) {
        return mabi_pack2::archive_cli::run(name, sub);
    }

    warn!("[CLI] No valid subcommand provided. Use --help for usage.");
    Ok(())
}
