pub mod auth;
pub mod autostart;
pub mod cli;
pub mod config;
pub mod cookie_dec;
pub mod cookies;
pub mod detect;
pub mod import_guard;
pub mod keystore;
pub mod launch;
pub mod news;
pub mod patch;
pub mod paths;
pub mod profile;
pub mod wine_env;
pub mod signature;

pub use auth::{AuthError, LoginResult, NexonSession};
pub use launch::{LaunchConfig, LaunchInfo};
pub use patch::{GameRoots, ManifestInfo, PatchMode, PatchOptions, PatchResult};
pub use profile::{Profile, ProfileStore, ProfileSummary};

/// Daily launcher log file path: `<base>\Logs\mabi-patcher\mp_<YYYY-MM-DD>.txt`.
/// One file per local day, appended across runs on that day.
pub fn log_path_in(base: &std::path::Path, date: &str) -> std::path::PathBuf {
    base.join("Logs").join("mabi-patcher").join(format!("mp_{}.txt", date))
}

/// Today's launcher log next to the running executable
/// (`./Logs/mabi-patcher/mp_<YYYY-MM-DD>.txt`), so portable installs keep their logs.
/// Falls back to the current directory when the executable path is unknown.
pub fn default_log_path() -> std::path::PathBuf {
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    log_path_in(&base, &date)
}

#[cfg(test)]
mod log_path_tests {
    #[test]
    fn daily_log_path_is_under_logs_mabi_patcher() {
        let base = std::path::Path::new(r"C:\app");
        let p = super::log_path_in(base, "2026-12-14");
        let expected = base
            .join("Logs")
            .join("mabi-patcher")
            .join("mp_2026-12-14.txt");
        assert_eq!(p, expected);
    }
}
