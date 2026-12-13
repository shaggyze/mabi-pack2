//! Path and hook-command hygiene for the launcher.
//!
//! Nexon's own data mixes separators: appconfig.json stores
//! C:/Nexon/Library/mabinogi, the registry stores C:\Nexon\Library\mabinogi,
//! and a hand-typed field can hold either. The same string travels through
//! detection, profiles.json and the UI, which is how a game folder ends up
//! displayed (and saved) as C:\Nexon/Library/mabinogi\appdata.
//!
//! Everything that stores or shows a launcher path goes through
//! [normalize_path] first, so one canonical form is kept.
//!
//! The same module validates hook commands ([validate_hook_command]) so the UI
//! can say whether a before/after patch/launch command will actually run.

use serde::Serialize;
use std::path::{Path, PathBuf};

/// Canonical form of a filesystem path typed or detected anywhere in the app.
///
/// * trims whitespace and surrounding quotes,
/// * expands %VARS% and a leading ~,
/// * uses the platform separator (Windows: backslash), collapsing runs of separators,
/// * drops a trailing separator except for a drive root (C:\),
/// * keeps an extended-length prefix (\\?\) intact.
///
/// Empty (or whitespace-only) input stays empty.
pub fn normalize_path(input: &str) -> String {
    let trimmed = input.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let expanded = expand_env(trimmed);
    if cfg!(windows) {
        normalize_windows(&expanded)
    } else {
        normalize_unix(&expanded)
    }
}

/// [normalize_path] for a Path.
pub fn normalize_pathbuf(path: &Path) -> String {
    normalize_path(&path.to_string_lossy())
}

/// Expand %NAME% variables (Windows style, kept on every platform so CLI
/// values behave the same) and a leading ~ home shortcut.
fn expand_env(input: &str) -> String {
    let mut s = input.to_string();
    for prefix in ["~/", "~\\"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if let Some(home) = home_dir() {
                let sep = std::path::MAIN_SEPARATOR;
                s = format!("{}{}{}", home.trim_end_matches(['/', '\\']), sep, rest);
                break;
            }
        }
    }
    if s == "~" {
        if let Some(home) = home_dir() {
            s = home;
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !v.is_empty() => out.push_str(&v),
                    _ => {
                        // Unknown variable: leave it exactly as written.
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn home_dir() -> Option<String> {
    std::env::var("USERPROFILE")
        .ok()
        .or_else(|| std::env::var("HOME").ok())
        .filter(|h| !h.trim().is_empty())
}

fn normalize_windows(s: &str) -> String {
    // Extended-length and device prefixes must keep their exact spelling.
    let (mut out, rest) = if let Some(r) = s.strip_prefix(r"\\?\") {
        (String::from(r"\\?\"), r)
    } else if let Some(r) = s.strip_prefix(r"\\.\") {
        (String::from(r"\\.\"), r)
    } else if s.as_bytes().len() >= 2 && is_sep(s.as_bytes()[0]) && is_sep(s.as_bytes()[1]) {
        // A UNC path (\\server\share) must keep BOTH leading separators. Collapsing them
        // turns it into a root-relative path on the current drive, which is exactly the
        // silent "Client.exe not found" corruption this normalizer exists to prevent.
        // "//server/share" is accepted too, so mixed-separator input normalizes the same.
        (String::from(r"\\"), &s[2..])
    } else {
        (String::new(), s)
    };
    let mut prev_sep = out.ends_with('\\');
    for ch in rest.chars() {
        if ch == '/' || ch == '\\' {
            if !prev_sep {
                out.push('\\');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    while out.ends_with('\\') && !is_windows_root(&out) {
        out.pop();
    }
    out
}

fn normalize_unix(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_sep {
                out.push('/');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// True for C:\ (a separator that must not be stripped); also true for the
/// extended-length spelling \\?\C:\.
fn is_windows_root(p: &str) -> bool {
    let core = p
        .strip_prefix(r"\\?\")
        .or_else(|| p.strip_prefix(r"\\.\"))
        .unwrap_or(p);
    let b = core.as_bytes();
    (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

// -- Hook command validation -------------------------------------------------

/// Result of checking one hook command before it is saved or run.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HookVerdict {
    /// Machine-readable outcome; the GUI localizes it:
    /// empty | ok | builtin | not_found | is_dir | unbalanced_quotes | unknown_placeholder.
    pub code: &'static str,
    /// ok (green) or warn (orange).
    pub level: &'static str,
    /// The program token after placeholder expansion (quotes removed).
    pub program: String,
    /// Absolute program path when it was found.
    pub resolved: String,
    /// Short English detail for the log; empty when there is nothing to add.
    pub detail: String,
}

impl HookVerdict {
    fn new(
        code: &'static str,
        level: &'static str,
        program: impl Into<String>,
        resolved: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self { code, level, program: program.into(), resolved: resolved.into(), detail: detail.into() }
    }

    pub fn is_ok(&self) -> bool {
        self.level == "ok"
    }
}

/// Check whether a hook command will start: empty (no hook) and resolvable
/// programs are ok; a missing program, a folder, an unsupported placeholder or a
/// broken command line is a warning.
///
/// Hooks run through cmd / sh and the hook runner substitutes **only** `%PROFILE%`.
/// The `{client_dir}`, `{exe}`, `{passport}` and `{args}` forms belong to the custom
/// launch command (see `launch.rs`); reporting those as valid here would show a green
/// status for a hook that cannot run, so they are warned about instead.
pub fn validate_hook_command(cmd: &str) -> HookVerdict {
    let cmd = cmd.trim();
    if cmd.is_empty() {
        return HookVerdict::new("empty", "ok", "", "", "");
    }
    if cmd.matches('"').count() % 2 == 1 {
        return HookVerdict::new("unbalanced_quotes", "warn", "", "", "");
    }
    let parts = crate::launcher::launch::split_command_line(cmd);
    let raw = parts.first().cloned().unwrap_or_default();
    let program = raw.trim().trim_matches('"').trim().to_string();
    if program.is_empty() {
        return HookVerdict::new("not_found", "warn", "", "", "");
    }
    // A launch-command placeholder is not substituted in a hook.
    if program.contains('{') || program.contains('}') {
        return HookVerdict::new(
            "unknown_placeholder",
            "warn",
            program,
            "",
            "only %PROFILE% is substituted in hooks",
        );
    }
    // %PROFILE% is expanded by the hook runner before cmd / sh sees the command, so the
    // path it builds cannot be checked here -- but it will be a valid command.
    if program.to_ascii_uppercase().contains("%PROFILE%") {
        return HookVerdict::new("ok", "ok", program, "", "%PROFILE% is substituted when the hook runs");
    }
    let looks_like_path = program.contains('\\')
        || program.contains('/')
        || (program.len() > 2 && program.as_bytes()[1] == b':');
    if looks_like_path {
        let normalized = normalize_path(&program);
        let p = Path::new(&normalized);
        if p.is_file() {
            return HookVerdict::new("ok", "ok", program, normalized, "");
        }
        if p.is_dir() {
            // A folder is not a program: the hook hands the raw command to cmd / sh, which
            // cannot start a directory. Say what to name instead of pretending it runs.
            let inner = runnables_in(p);
            let detail = if inner.is_empty() {
                "no program found in this folder".to_string()
            } else if inner.len() == 1 {
                format!("this is a folder; name the program inside it ({})", inner[0].file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default())
            } else {
                format!("{} programs in this folder; name one of them", inner.len())
            };
            return HookVerdict::new("is_dir", "warn", program, normalized, detail);
        }
        return HookVerdict::new("not_found", "warn", program, normalized, "");
    }
    if let Some(found) = resolve_program(&program) {
        return HookVerdict::new("ok", "ok", program, found.to_string_lossy().to_string(), "");
    }
    if is_shell_builtin(&program) {
        return HookVerdict::new("builtin", "ok", program, "", "");
    }
    HookVerdict::new("not_found", "warn", program, "", "")
}

/// Runnable files directly inside `dir` (an executable bit on Unix, a known
/// executable extension on Windows).
fn runnables_in(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return found };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) else { continue };
        #[cfg(windows)]
        let runnable = name.ends_with(".exe") || name.ends_with(".bat") || name.ends_with(".cmd");
        #[cfg(unix)]
        let runnable = {
            use std::os::unix::fs::PermissionsExt;
            p.metadata().map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
                && !name.ends_with(".so")
                && !name.ends_with(".d")
        };
        #[cfg(not(any(windows, unix)))]
        let runnable = false;
        if runnable {
            found.push(p);
        }
    }
    found.sort();
    found
}

/// Find a program by name: a path that exists, or a name on PATH (with
/// PATHEXT on Windows).
pub fn resolve_program(name: &str) -> Option<PathBuf> {
    let name = name.trim().trim_matches('"').trim();
    if name.is_empty() {
        return None;
    }
    let direct = Path::new(name);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let has_separator = name.contains('\\') || name.contains('/');
    if has_separator || direct.is_absolute() {
        // A path was meant: do not fall back to PATH lookups.
        return None;
    }
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect()
    } else {
        vec![String::new()]
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = dir.join(format!("{}{}", name, ext));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Commands cmd / sh run without a program on PATH (or that are always
/// available), so a hook starting with one is fine.
fn is_shell_builtin(name: &str) -> bool {
    const BUILTINS: [&str; 24] = [
        "echo", "cd", "chdir", "set", "start", "call", "copy", "move", "del", "erase", "mkdir",
        "md", "rmdir", "rd", "dir", "cls", "type", "if", "for", "title", "color", "timeout",
        "cmd", "sh",
    ];
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    BUILTINS.contains(&base.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_separators_become_native() {
        let got = normalize_path(r"C:\Nexon/Library/mabinogi\appdata");
        if cfg!(windows) {
            assert_eq!(got, r"C:\Nexon\Library\mabinogi\appdata");
        } else {
            assert!(!got.is_empty());
        }
    }

    #[test]
    fn quotes_spaces_and_double_separators_are_cleaned() {
        let got = normalize_path("  \"C:/Nexon//Library/mabinogi/appdata/\"  ");
        if cfg!(windows) {
            assert_eq!(got, r"C:\Nexon\Library\mabinogi\appdata");
        }
        assert_eq!(normalize_path("   "), "");
    }

    #[test]
    fn drive_roots_keep_their_separator() {
        if cfg!(windows) {
            assert_eq!(normalize_path("C:\\"), r"C:\");
            assert_eq!(normalize_path("C:/Nexon/Library/"), r"C:\Nexon\Library");
        }
    }

    #[test]
    fn unc_paths_keep_both_leading_separators() {
        if cfg!(windows) {
            assert_eq!(normalize_path(r"\\NAS\Games\mabinogi"), r"\\NAS\Games\mabinogi");
            assert_eq!(normalize_path("//NAS//Games/mabinogi/"), r"\\NAS\Games\mabinogi");
            assert_eq!(normalize_path("//server/share//"), r"\\server\share");
            // Extended-length paths keep their prefix and their root separator.
            assert_eq!(normalize_path(r"\\?\C:\Games\mabinogi"), r"\\?\C:\Games\mabinogi");
            assert_eq!(normalize_path(r"\\?\C:\"), r"\\?\C:\");
        }
    }

    #[test]
    fn unix_paths_keep_forward_slashes() {
        if !cfg!(windows) {
            assert_eq!(normalize_path("/home/u//game/"), "/home/u/game");
            assert_eq!(normalize_path("/"), "/");
        }
    }

    #[test]
    fn empty_hook_is_ok_and_missing_program_warns() {
        assert_eq!(validate_hook_command("   ").code, "empty");
        let missing = validate_hook_command("definitely-not-installed-xyz --flag");
        assert_eq!(missing.code, "not_found");
        assert_eq!(missing.level, "warn");
    }

    #[test]
    fn shell_builtins_are_accepted() {
        assert!(validate_hook_command("echo hello").is_ok());
        assert!(validate_hook_command("cmd /C echo %PROFILE%").is_ok());
    }

    #[test]
    fn broken_quotes_are_flagged() {
        let v = validate_hook_command("\"C:\\Program Files\\x.exe");
        assert_eq!(v.code, "unbalanced_quotes");
    }

    #[test]
    fn an_existing_program_path_passes() {
        let exe = std::env::current_exe().unwrap();
        let v = validate_hook_command(&format!("\"{}\" --flag", exe.display()));
        assert_eq!(v.code, "ok", "{:?}", v);
        assert!(v.is_ok());
    }

    #[test]
    fn a_folder_as_program_is_flagged() {
        // Use a private, empty folder: the system temp root can hold thousands of
        // files (and even a lone .exe), which made this slow and order-dependent.
        let dir = std::env::temp_dir().join(format!("mabi_hookdir_prog_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v = validate_hook_command(&format!("\"{}\"", dir.display()));
        assert_eq!(v.code, "is_dir");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn launch_command_placeholders_warn_in_hooks() {
        // A hook is handed to cmd / sh as written; only %PROFILE% is substituted, so the
        // launch-command forms must not be reported as runnable.
        // Only the program token is checked: braces later in the command line (a JSON
        // argument, say) are passed through to the program and are not placeholders.
        for cmd in ["{client_dir}/tools/hook.sh", "{exe}", "{passport} --foo"] {
            let v = validate_hook_command(cmd);
            assert_eq!(v.code, "unknown_placeholder", "{} -> {:?}", cmd, v);
            assert_eq!(v.level, "warn");
        }
    }

    #[test]
    fn profile_placeholder_hook_is_ok() {
        // %PROFILE% IS substituted by the hook runner.
        let v = validate_hook_command("%PROFILE%/run.bat");
        assert_eq!(v.code, "ok", "{:?}", v);
        let v = validate_hook_command(r"C:\tools\%PROFILE%\hook.exe");
        assert_eq!(v.code, "ok", "{:?}", v);
    }

    #[test]
    fn folder_with_one_runnable_still_warns() {
        // A folder with exactly one program used to be reported as ok, but the hook runner
        // starts the raw command, so a folder can never run: the verdict must say so.
        let dir = std::env::temp_dir().join(format!("mabi_hookdir_one_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = if cfg!(windows) { dir.join("tool.exe") } else { dir.join("tool") };
        std::fs::write(&exe, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755));
        }
        let v = validate_hook_command(&format!("\"{}\"", dir.display()));
        assert_eq!(v.code, "is_dir", "{:?}", v);
        assert!(v.detail.contains("name the program"), "{}", v.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_folder_hook_warns_with_a_reason() {
        let dir = std::env::temp_dir().join(format!("mabi_hookdir_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(runnables_in(&dir).is_empty());
        let v = validate_hook_command(&dir.to_string_lossy());
        assert_eq!(v.code, "is_dir");
        assert!(!v.detail.is_empty(), "the warning should say why");
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn missing_absolute_path_still_warns() {
        let v = validate_hook_command("/definitely/not/here/hook.sh");
        assert_eq!(v.level, "warn");
        assert_eq!(v.code, "not_found");
    }

    #[test]
    fn shell_builtin_is_ok() {
        assert!(validate_hook_command("cd /tmp && echo hi").is_ok());
    }
}
