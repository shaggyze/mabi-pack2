//! Wine / Proton environment detection for the Linux/macOS launch hand-off.
//!
//! The native Linux binary authenticates natively and hands the session to the
//! Windows `mabi-patcher.exe` helper running under Wine or Proton. Until now the
//! runner and prefix had to be supplied via environment variables (MABI_WINE,
//! WINEPREFIX, ...). This module finds them automatically, in this order:
//!
//!   1. the process environment (MABI_WINE / WINE / MABI_WINE_KIND / WINEPREFIX /
//!      STEAM_COMPAT_DATA_PATH / MABI_WINE_EXE / MABI_GAME_PATH)
//!   2. the installer-written env file
//!      (`${XDG_CONFIG_HOME:-~/.config}/mabi-patcher/wine.env`, override
//!      MABI_WINE_ENV_FILE)
//!   3. auto-detection:
//!        - Proton installations (GE-Proton/custom first, then Steam Proton)
//!        - system Wine (`wine` / `wine64` on PATH)
//!        - helper `mabi-patcher.exe` next to this binary / in the install folder
//!
//! A Proton runner is either a generated/legacy wrapper (invoked as
//! `runner <exe> <args>`, e.g. the `proton-wine` wrapper) or the `proton` script
//! itself (invoked as `proton run <exe> <args>`). Wine is invoked directly:
//! `wine <exe> <args>`.
//!
//! The env file is line-oriented `KEY='value'` (matching quotes are stripped,
//! `export KEY=...` is accepted); the installer in `scripts/install.sh` writes it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use serde::Serialize;

/// Install folder used by `scripts/install.sh` (`~/.local/share/mabi-patcher`).
pub const DEFAULT_INSTALL_DIR: &str = ".local/share/mabi-patcher";
/// File name of the installer-written env file.
pub const WINE_ENV_BASENAME: &str = "wine.env";
/// DLLs that must load from the game folder (native) under Wine/Proton.
/// Mabinogi ships them in appdata, and without the overrides Client.exe crashes
/// in __default_crash_handler on some Wine/Proton builds.
pub const DLL_OVERRIDES: [&str; 5] = ["vcruntime140", "vcruntime140_1", "msvcp140", "concrt140", "dbghelp"];
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RunnerKind {
    Wine,
    Proton,
}

impl RunnerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RunnerKind::Wine => "wine",
            RunnerKind::Proton => "proton",
        }
    }
}

/// Inputs for detection, kept explicit so tests can use temp homes/paths without
/// mutating the process environment.
#[derive(Debug, Clone)]
pub struct DetectContext {
    pub env: BTreeMap<String, String>,
    pub home: PathBuf,
    pub env_file: PathBuf,
    pub exe_dir: Option<PathBuf>,
    pub path_dirs: Vec<PathBuf>,
}

impl DetectContext {
    /// Context from the current process: env vars, HOME, config env file, the
    /// directory of the running executable and PATH.
    pub fn from_process() -> Self {
        let env = process_env();
        let home = process_home(&env);
        let env_file = env_file_path_for(&env, &home);
        let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
        let mut path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).filter(|d| !d.as_os_str().is_empty()).collect())
            .unwrap_or_default();
        // Desktop launchers sometimes hand over a minimal PATH; keep the standard
        // system directories as a fallback for finding wine/wineboot.
        for d in ["/usr/local/bin", "/usr/bin", "/bin"] {
            let d = PathBuf::from(d);
            if d.is_dir() && !path_dirs.contains(&d) {
                path_dirs.push(d);
            }
        }
        DetectContext { env, home, env_file, exe_dir, path_dirs }
    }
}

/// `${MABI_WINE_ENV_FILE:-<config>/mabi-patcher/wine.env}` for the current process.
pub fn env_file_path() -> PathBuf {
    let env = process_env();
    let home = process_home(&env);
    env_file_path_for(&env, &home)
}

/// Process environment as UTF-8 strings without panicking on non-Unicode values
/// (an unrelated non-UTF-8 env var must not break launch/detection).
fn process_env() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v.to_string_lossy().into_owned())))
        .collect()
}

fn process_home(env: &BTreeMap<String, String>) -> PathBuf {
    env.get("HOME")
        .or_else(|| env.get("USERPROFILE"))
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn env_file_path_for(env: &BTreeMap<String, String>, home: &Path) -> PathBuf {
    if let Some(p) = env.get("MABI_WINE_ENV_FILE").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return expand_tilde(p, home);
    }
    let config = env
        .get("XDG_CONFIG_HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| expand_tilde(s, home))
        .unwrap_or_else(|| home.join(".config"));
    config.join("mabi-patcher").join(WINE_ENV_BASENAME)
}

/// Parse a `KEY='value'` env file. Matching single/double quotes are stripped,
/// `export ` prefixes and `#` comments are accepted, and values keep their spaces.
pub fn parse_env_file(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        out.insert(key.to_string(), unquote(value.trim()));
    }
    out
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.starts_with('\'') {
        // Shell single-quote word, including the sq() escaping for an embedded
        // apostrophe: 'a'\''b' -> a'b. Anything outside quotes is copied; a
        // backslash outside quotes escapes the next character.
        let mut out = String::new();
        let mut in_quote = false;
        let mut chars = v.chars();
        while let Some(c) = chars.next() {
            if in_quote {
                if c == '\'' {
                    in_quote = false;
                } else {
                    out.push(c);
                }
            } else if c == '\'' {
                in_quote = true;
            } else if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let mut out = String::new();
        let mut chars = v[1..v.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    v.to_string()
}

fn read_env_file(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path).map(|t| parse_env_file(&t)).unwrap_or_default()
}

fn expand_tilde(v: &str, home: &Path) -> PathBuf {
    let v = v.trim();
    if v == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = v.strip_prefix("~/").or_else(|| v.strip_prefix("~\\")) {
        return home.join(rest);
    }
    PathBuf::from(v)
}

fn norm(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn norm_str(p: &str, home: &Path) -> PathBuf {
    norm(&expand_tilde(p, home))
}

fn first_nonempty<'a>(a: Option<&'a String>, b: Option<&'a String>) -> Option<&'a str> {
    a.or(b).map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

fn basename(s: &str) -> String {
    let s = s.trim_matches('"');
    s.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(s).to_string()
}

fn is_executable_file(p: &Path) -> bool {
    let Ok(md) = std::fs::metadata(p) else { return false };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve a bare command name on PATH, or validate a path-like runner.
fn command_available(runner: &str, ctx: &DetectContext) -> bool {
    let runner = runner.trim();
    if runner.is_empty() {
        return false;
    }
    if runner.contains('/') || runner.contains('\\') {
        return is_executable_file(&expand_tilde(runner, &ctx.home));
    }
    ctx.path_dirs.iter().any(|d| is_executable_file(&d.join(runner)))
}

fn find_on_path(name: &str, ctx: &DetectContext) -> Option<PathBuf> {
    ctx.path_dirs.iter().map(|d| d.join(name)).find(|p| is_executable_file(p))
}

fn data_dir(ctx: &DetectContext) -> PathBuf {
    ctx.env
        .get("XDG_DATA_HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| expand_tilde(s, &ctx.home))
        .unwrap_or_else(|| ctx.home.join(".local").join("share"))
}

fn default_proton_compat(ctx: &DetectContext) -> PathBuf {
    data_dir(ctx).join("mabi-patcher").join("proton-compat")
}

fn steam_roots(ctx: &DetectContext) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.is_dir() {
            let c = norm(&p);
            if !out.contains(&c) {
                out.push(c);
            }
        }
    };
    for rel in [
        ".steam/root",
        ".steam/steam",
        ".local/share/Steam",
        ".var/app/com.valvesoftware.Steam/.local/share/Steam",
        ".var/app/com.valvesoftware.Steam/data/Steam",
    ] {
        add(ctx.home.join(rel));
    }
    for p in ["/usr/share/steam", "/usr/lib/steam", "/usr/local/share/steam"] {
        add(PathBuf::from(p));
    }
    out
}

fn default_steam_client_path(ctx: &DetectContext) -> Option<PathBuf> {
    let roots = steam_roots(ctx);
    // Prefer ~/.steam/root (what Proton wrappers usually export), then the rest.
    if let Some(r) = roots.iter().find(|r| r.ends_with(".steam/root") || r.ends_with("Steam")) {
        return Some(r.clone());
    }
    roots.into_iter().next()
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtonInstall {
    /// Directory that contains `proton` (e.g. .../GE-Proton11-17-x86_64).
    pub dir: PathBuf,
    /// The `proton` launcher script.
    pub proton: PathBuf,
    /// Directory name, e.g. `GE-Proton11-17-x86_64` or `Proton 9.0`.
    pub name: String,
}

fn version_key(s: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(cur.parse().unwrap_or(0));
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.parse().unwrap_or(0));
    }
    out
}

fn proton_rank(name: &str, explicit: bool) -> u8 {
    let l = lower(name);
    if explicit {
        0
    } else if l.contains("ge-proton") {
        1
    } else if !l.starts_with("proton") {
        2
    } else {
        3
    }
}

/// Proton installations found on this machine, best first: MABI_PROTON_DIR, then
/// GE-Proton/custom builds (newest version first), then stock Steam Proton.
pub fn proton_installations(ctx: &DetectContext) -> Vec<ProtonInstall> {
    let mut raw: Vec<(ProtonInstall, bool)> = Vec::new();
    let mut add = |dir: PathBuf, explicit: bool| {
        let proton = dir.join("proton");
        if !is_executable_file(&proton) {
            return;
        }
        let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let key = norm(&proton);
        if let Some((_, ex)) = raw.iter_mut().find(|(p, _)| norm(&p.proton) == key) {
            *ex = *ex || explicit;
            return;
        }
        raw.push((ProtonInstall { dir, proton, name }, explicit));
    };

    if let Some(d) = first_nonempty(ctx.env.get("MABI_PROTON_DIR"), None) {
        add(expand_tilde(d, &ctx.home), true);
    }

    // Installer-downloaded GE-Proton under ~/.local/share/mabi-patcher/proton/*.
    let mabi_proton = data_dir(ctx).join("mabi-patcher").join("proton");
    if let Ok(rd) = std::fs::read_dir(&mabi_proton) {
        for e in rd.flatten() {
            if e.path().is_dir() {
                add(e.path(), false);
            }
        }
    }

    for root in steam_roots(ctx) {
        let tools = root.join("compatibilitytools.d");
        if let Ok(rd) = std::fs::read_dir(&tools) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    add(e.path(), false);
                }
            }
        }
        let common = root.join("steamapps").join("common");
        if let Ok(rd) = std::fs::read_dir(&common) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.to_ascii_lowercase().starts_with("proton") && e.path().is_dir() {
                    add(e.path(), false);
                }
            }
        }
    }

    raw.sort_by(|(a, ea), (b, eb)| {
        let ra = proton_rank(&a.name, *ea);
        let rb = proton_rank(&b.name, *eb);
        ra.cmp(&rb)
            .then_with(|| version_key(&b.name).cmp(&version_key(&a.name)))
            .then_with(|| b.name.cmp(&a.name))
    });
    raw.into_iter().map(|(p, _)| p).collect()
}

fn find_wine(ctx: &DetectContext) -> Option<PathBuf> {
    for name in ["wine", "wine64"] {
        if let Some(p) = find_on_path(name, ctx) {
            return Some(p);
        }
    }
    None
}

/// Prefix component of a path that lives inside a Wine prefix (`.../drive_c/...`).
pub fn prefix_from_client_path(exe: &Path) -> Option<PathBuf> {
    let can = norm(exe);
    let mut prefix = PathBuf::new();
    for comp in can.components() {
        if comp.as_os_str() == "drive_c" {
            if prefix.as_os_str().is_empty() {
                return None;
            }
            return Some(prefix);
        }
        prefix.push(comp.as_os_str());
    }
    None
}

/// For a Proton prefix (`<compat>/pfx`), the `STEAM_COMPAT_DATA_PATH` directory.
pub fn compat_from_prefix(prefix: &Path) -> Option<PathBuf> {
    let name = prefix.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.eq_ignore_ascii_case("pfx") {
        return prefix.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf);
    }
    None
}

fn is_proton_like_runner(runner: &str) -> bool {
    let base = lower(&basename(runner));
    if base == "proton" || base.starts_with("proton") {
        return true;
    }
    let l = lower(runner);
    l.contains("compatibilitytools.d") || l.contains("steamapps/common/proton")
}

/// Classify a runner string. Returns (kind, extra args, direct proton script).
fn classify_runner(runner: &str, kind_hint: Option<&str>) -> (RunnerKind, Vec<String>, bool) {
    let base = lower(&basename(runner));
    let hint = kind_hint.map(lower);
    let proton_like = is_proton_like_runner(runner);
    let kind = match hint.as_deref() {
        Some("proton") => RunnerKind::Proton,
        // A proton-* wrapper is Proton even if an older config labelled it "wine";
        // invoking it as a Wine binary would bypass its compat dir and prefix setup.
        Some("wine") if proton_like => RunnerKind::Proton,
        Some("wine") => RunnerKind::Wine,
        _ if proton_like => RunnerKind::Proton,
        _ => RunnerKind::Wine,
    };
    let proton_dir_script = base.starts_with("proton")
        && Path::new(runner)
            .parent()
            .map(|p| p.join("files").is_dir() || p.join("compatibilitytool.vdf").is_file())
            .unwrap_or(false);
    if kind == RunnerKind::Proton && (base == "proton" || proton_dir_script) {
        (kind, vec!["run".to_string()], true)
    } else {
        (kind, Vec::new(), false)
    }
}

fn find_helper(ctx: &DetectContext, file: &BTreeMap<String, String>, override_value: Option<&str>) -> Option<PathBuf> {
    if let Some(h) = override_value.map(str::trim).filter(|s| !s.is_empty()) {
        // An explicit MABI_WINE_EXE is honoured even when missing, so the error
        // says which path is wrong instead of silently using another helper.
        return Some(expand_tilde(h, &ctx.home));
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &ctx.exe_dir {
        cands.push(dir.join("mabi-patcher.exe"));
        cands.push(dir.join("mabi-patcher-win-x86_64.exe"));
    }
    let install = data_dir(ctx).join("mabi-patcher");
    cands.push(install.join("mabi-patcher.exe"));
    cands.push(install.join("mabi-patcher-win-x86_64.exe"));
    cands.push(ctx.home.join(".local").join("bin").join("mabi-patcher.exe"));
    if let Some(p) = file.get("MABI_WINE_EXE").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        cands.insert(0, expand_tilde(p, &ctx.home));
    }
    cands.into_iter().find(|p| p.is_file())
}

/// The detection result, ready for reporting and for the launch path.
#[derive(Debug, Clone, Serialize)]
pub struct WineSetup {
    pub kind: RunnerKind,
    /// Runner executable or command (wine binary, proton script, or a wrapper).
    pub runner: String,
    /// Extra arguments before the helper path (e.g. `run` for the proton script).
    pub runner_args: Vec<String>,
    pub runner_found: bool,
    /// WINEPREFIX for Wine; `<compat>/pfx` for Proton when known.
    pub prefix: PathBuf,
    /// STEAM_COMPAT_DATA_PATH for Proton when known.
    pub compat_data: Option<PathBuf>,
    pub client_install_path: Option<PathBuf>,
    /// True when this side should initialize the prefix and apply DLL overrides.
    pub manage_prefix: bool,
    /// Windows `mabi-patcher.exe` helper used by the Wine hand-off (may be missing).
    pub helper: Option<PathBuf>,
    /// Default game folder from wine.env / MABI_GAME_PATH.
    pub game_path: Option<PathBuf>,
    pub env_file: PathBuf,
    pub env_file_exists: bool,
    /// Where the choice came from: `env`, `wine.env`, `auto:wine`, `auto:proton` or `none`.
    pub source: String,
    /// Missing pieces: `runner`, `helper`.
    pub missing: Vec<String>,
    pub ready: bool,
}

impl WineSetup {
    fn finish(mut self) -> WineSetup {
        self.runner_found = !self.runner.is_empty() && self.runner_found;
        let mut missing = Vec::new();
        if !self.runner_found {
            missing.push("runner".to_string());
        }
        if !self.helper.as_ref().map(|p| p.is_file()).unwrap_or(false) {
            missing.push("helper".to_string());
        }
        self.missing = missing;
        self.ready = self.missing.is_empty();
        self
    }
}

/// Detect the Wine/Proton setup for `client` (the game's Client.exe, when known).
pub fn detect(client: Option<&Path>) -> WineSetup {
    resolve(client, &DetectContext::from_process())
}

/// Resolve the setup from an explicit context (pure apart from filesystem reads).
pub fn resolve(client: Option<&Path>, ctx: &DetectContext) -> WineSetup {
    let file = read_env_file(&ctx.env_file);
    let env_file_exists = ctx.env_file.is_file();

    // Runner sources are chosen as a unit: an explicit runner in the process
    // environment must not be mixed with a stale wine.env's KIND/WINEPREFIX/COMPAT.
    // (An unrelated WINE=1 value is ignored unless it is actually executable.)
    let env_mabi = first_nonempty(ctx.env.get("MABI_WINE"), None);
    let env_wine = first_nonempty(ctx.env.get("WINE"), None).filter(|r| command_available(r, ctx));
    let env_runner = env_mabi.or(env_wine);
    let file_runner = first_nonempty(file.get("MABI_WINE"), file.get("WINE"));
    let helper_override = first_nonempty(ctx.env.get("MABI_WINE_EXE"), file.get("MABI_WINE_EXE"));
    let game_path = first_nonempty(ctx.env.get("MABI_GAME_PATH"), file.get("MABI_GAME_PATH"))
        .map(|s| expand_tilde(s, &ctx.home));

    let client_prefix = client.and_then(prefix_from_client_path);
    let client_compat = client_prefix.as_deref().and_then(compat_from_prefix);

    // ── 1. Pick the runner ───────────────────────────────────────────────────
    let mut runner = String::new();
    let mut source = "none";
    let mut used_file = false;

    if let Some(r) = env_runner {
        runner = r.to_string();
        source = "env";
    } else if let Some(r) = file_runner {
        if command_available(r, ctx) {
            runner = r.to_string();
            source = "wine.env";
            used_file = true;
        }
    }

    // Per-key precedence: process env wins; wine.env keys only apply when the
    // runner itself came from wine.env (so auto-detection never inherits a stale
    // runner's prefix/compat/kind).
    let file_key = |k: &str| if used_file { file.get(k) } else { None };
    let kind_hint = first_nonempty(ctx.env.get("MABI_WINE_KIND"), file_key("MABI_WINE_KIND"));
    let winprefix_in = first_nonempty(ctx.env.get("WINEPREFIX"), file_key("WINEPREFIX"));
    let compat_in = first_nonempty(ctx.env.get("STEAM_COMPAT_DATA_PATH"), file_key("STEAM_COMPAT_DATA_PATH"));
    let client_install_in = first_nonempty(
        ctx.env.get("STEAM_COMPAT_CLIENT_INSTALL_PATH"),
        file_key("STEAM_COMPAT_CLIENT_INSTALL_PATH"),
    );

    if runner.is_empty() {
        let proton = proton_installations(ctx);
        let wine = find_wine(ctx);
        if client_compat.is_some() {
            // Game already lives inside a Proton prefix: use Proton for it.
            if let Some(p) = proton.first() {
                runner = p.proton.to_string_lossy().to_string();
                source = "auto:proton";
            } else if let Some(w) = wine {
                runner = w.to_string_lossy().to_string();
                source = "auto:wine";
            }
        } else if let Some(w) = wine {
            // Plain ~/.wine or an arbitrary game folder: system Wine is the least
            // surprising choice when it is installed.
            runner = w.to_string_lossy().to_string();
            source = "auto:wine";
        } else if let Some(p) = proton.first() {
            runner = p.proton.to_string_lossy().to_string();
            source = "auto:proton";
        }
    }

    let runner_found = !runner.is_empty() && command_available(&runner, ctx);
    let (kind, runner_args, direct_proton) = if runner.is_empty() {
        (RunnerKind::Wine, Vec::new(), false)
    } else {
        classify_runner(&runner, kind_hint)
    };

    // ── 2. Prefix / Proton compat data ───────────────────────────────────────
    let manage_prefix: bool;
    let mut compat_data: Option<PathBuf> = None;
    let mut client_install_path: Option<PathBuf> = None;
    let prefix: PathBuf;

    match kind {
        RunnerKind::Wine => {
            // A game inside a Proton */pfx must not turn that pfx into a system-Wine
            // prefix (running wineboot overrides there can corrupt a Proton prefix).
            // Use an explicit Wine prefix, or the plain ~/.wine, and reach the game
            // through its Z: path instead.
            let p = winprefix_in
                .map(|v| norm_str(v, &ctx.home))
                .or_else(|| {
                    if client_compat.is_some() {
                        None
                    } else {
                        client_prefix.clone()
                    }
                })
                .unwrap_or_else(|| ctx.home.join(".wine"));
            prefix = p;
            manage_prefix = true;
        }
        RunnerKind::Proton => {
            let compat = if let Some(c) = compat_in {
                Some(norm_str(c, &ctx.home))
            } else if direct_proton {
                Some(client_compat.clone().unwrap_or_else(|| default_proton_compat(ctx)))
            } else if let Some(c) = client_compat.clone() {
                Some(c)
            } else if let Some(p) = winprefix_in.and_then(|v| compat_from_prefix(&norm_str(v, &ctx.home))) {
                Some(p)
            } else {
                None
            };

            prefix = match &compat {
                Some(c) => c.join("pfx"),
                None => winprefix_in
                    .map(|v| norm_str(v, &ctx.home))
                    .or_else(|| client_prefix.clone())
                    .unwrap_or_else(|| default_proton_compat(ctx).join("pfx")),
            };
            if compat.is_some() {
                compat_data = compat;
                // GE-Proton's proton run requires STEAM_COMPAT_CLIENT_INSTALL_PATH
                // (KeyError in setup_prefix otherwise), even on a Steam-less machine
                // with a downloaded GE-Proton. Fall back to ~/.steam/root like the
                // installer does; it does not have to exist.
                client_install_path = client_install_in
                    .map(|v| norm_str(v, &ctx.home))
                    .or_else(|| default_steam_client_path(ctx))
                    .or_else(|| Some(ctx.home.join(".steam").join("root")));
            } else if let Some(ci) = client_install_in {
                client_install_path = Some(norm_str(ci, &ctx.home));
            }
            // Only a direct proton script can be driven for prefix init/overrides;
            // a wrapper (proton-wine, ...) owns its own prefix setup.
            manage_prefix = direct_proton && compat_data.is_some();
        }
    }

    // ── 3. Helper exe and game path ──────────────────────────────────────────
    let helper = find_helper(ctx, &file, helper_override);

    WineSetup {
        kind,
        runner,
        runner_args,
        runner_found,
        prefix,
        compat_data,
        client_install_path,
        manage_prefix,
        helper,
        game_path,
        env_file: ctx.env_file.clone(),
        env_file_exists,
        source: source.to_string(),
        missing: Vec::new(),
        ready: false,
    }
    .finish()
}

/// Read `MABI_GAME_PATH` from the environment or the installer's wine.env.
/// Used as a default game folder before Client.exe exists (fresh installs).
pub fn game_path_hint() -> Option<PathBuf> {
    let ctx = DetectContext::from_process();
    let file = read_env_file(&ctx.env_file);
    first_nonempty(ctx.env.get("MABI_GAME_PATH"), file.get("MABI_GAME_PATH")).map(|s| expand_tilde(s, &ctx.home))
}

/// Prefixes worth scanning for an existing game / companion temp dirs: configured
/// env values, the installer's dedicated prefixes and the common dedicated ones.
pub fn configured_prefixes() -> Vec<PathBuf> {
    let ctx = DetectContext::from_process();
    let file = read_env_file(&ctx.env_file);
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.as_os_str().is_empty() {
            return;
        }
        let c = norm(&p);
        if !out.contains(&c) {
            out.push(c);
        }
    };
    for key in ["WINEPREFIX"] {
        if let Some(v) = first_nonempty(ctx.env.get(key), file.get(key)) {
            add(norm_str(v, &ctx.home));
        }
    }
    if let Some(v) = first_nonempty(ctx.env.get("STEAM_COMPAT_DATA_PATH"), file.get("STEAM_COMPAT_DATA_PATH")) {
        add(norm_str(v, &ctx.home).join("pfx"));
    }
    let data = data_dir(&ctx);
    add(data.join("mabi-patcher").join("prefix"));
    add(data.join("mabi-patcher").join("proton-compat").join("pfx"));
    add(data.join("mabi-proton-compat").join("pfx"));
    add(ctx.home.join(".wine"));
    out
}

fn section_has_overrides(user_reg: &str) -> bool {
    let mut in_section = false;
    let mut seen: BTreeMap<String, bool> = DLL_OVERRIDES.iter().map(|d| (lower(d), false)).collect();
    for raw in user_reg.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_section = lower(line).starts_with("[software\\\\wine\\\\dlloverrides]");
            continue;
        }
        if !in_section {
            continue;
        }
        let l = lower(line);
        for dll in DLL_OVERRIDES {
            let key = lower(dll);
            if l.starts_with(&format!("\"{}\"", key)) && l.contains("native") && l.contains("builtin") {
                if let Some(v) = seen.get_mut(&key) {
                    *v = true;
                }
            }
        }
    }
    seen.values().all(|v| *v)
}

fn overrides_present(prefix: &Path) -> bool {
    std::fs::read_to_string(prefix.join("user.reg")).map(|t| section_has_overrides(&t)).unwrap_or(false)
}

fn wait_timeout(mut child: std::process::Child, dur: Duration) -> std::io::Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st);
        }
        if start.elapsed() >= dur {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn quiet_command(program: &str, args: &[&str], envs: &[(&str, String)]) -> Result<std::process::ExitStatus> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().map_err(|e| anyhow!("could not run {}: {}", program, e))?;
    wait_timeout(child, Duration::from_secs(300)).map_err(|e| anyhow!("{} did not finish: {}", program, e))
}

fn reg_add_args(dll: &str) -> Vec<String> {
    vec![
        "reg".into(),
        "add".into(),
        r"HKCU\Software\Wine\DllOverrides".into(),
        "/v".into(),
        dll.into(),
        "/t".into(),
        "REG_SZ".into(),
        "/d".into(),
        "native,builtin".into(),
        "/f".into(),
    ]
}

fn win_envs(prefix: &Path) -> Vec<(&'static str, String)> {
    vec![("WINEPREFIX", prefix.display().to_string()), ("WINEDEBUG", "-all".to_string())]
}

fn proton_envs(setup: &WineSetup) -> Vec<(&'static str, String)> {
    let mut envs: Vec<(&'static str, String)> = vec![("WINEDEBUG", "-all".to_string()), ("PROTON_LOG", "0".to_string())];
    if let Some(c) = &setup.compat_data {
        envs.push(("STEAM_COMPAT_DATA_PATH", c.display().to_string()));
    }
    if let Some(ci) = &setup.client_install_path {
        envs.push(("STEAM_COMPAT_CLIENT_INSTALL_PATH", ci.display().to_string()));
    }
    envs
}

/// Apply the detected runner's environment to a command (WINEPREFIX / STEAM_*).
pub fn apply_to_command(setup: &WineSetup, cmd: &mut std::process::Command) {
    match setup.kind {
        RunnerKind::Wine => {
            cmd.env("WINEPREFIX", &setup.prefix);
        }
        RunnerKind::Proton => {
            if let Some(c) = &setup.compat_data {
                cmd.env("STEAM_COMPAT_DATA_PATH", c);
            }
            if let Some(ci) = &setup.client_install_path {
                cmd.env("STEAM_COMPAT_CLIENT_INSTALL_PATH", ci);
            }
        }
    }
}

/// Make sure the selected prefix exists, is initialized, and has the DLL overrides
/// Mabinogi needs. No-op when the wrapper owns the prefix or everything is ready.
pub fn ensure_prefix(setup: &WineSetup) -> Result<()> {
    if setup.runner.is_empty() {
        return Ok(());
    }
    if setup.kind == RunnerKind::Proton {
        // Proton refuses to run when STEAM_COMPAT_DATA_PATH does not exist.
        if let Some(c) = &setup.compat_data {
            std::fs::create_dir_all(c).map_err(|e| anyhow!("could not create {}: {}", c.display(), e))?;
        }
    }
    if !setup.manage_prefix || setup.runner_args.is_empty() && setup.kind == RunnerKind::Proton {
        return Ok(());
    }
    match setup.kind {
        RunnerKind::Wine => ensure_wine_prefix(setup),
        RunnerKind::Proton => ensure_proton_prefix(setup),
    }
}

fn ensure_wine_prefix(setup: &WineSetup) -> Result<()> {
    let prefix = &setup.prefix;
    std::fs::create_dir_all(prefix).map_err(|e| anyhow!("could not create {}: {}", prefix.display(), e))?;
    let initialized = prefix.join("system.reg").is_file() && prefix.join("user.reg").is_file();
    if !initialized {
        log::info!("Initializing Wine prefix {} with {}", prefix.display(), setup.runner);
        let runner_path = Path::new(&setup.runner);
        let wineboot = match runner_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(dir) => {
                let sib = dir.join("wineboot");
                if !is_executable_file(&sib) {
                    return Err(anyhow!(
                        "The Wine prefix {} is not initialized and no wineboot was found next to {}. \
                         Initialize it with the matching Wine ({} --init) or set WINEPREFIX to an existing prefix.",
                        prefix.display(),
                        setup.runner,
                        sib.display()
                    ));
                }
                sib.to_string_lossy().to_string()
            }
            // Bare runner name (wine, wine64, ...): its wineboot is next on PATH.
            None => "wineboot".to_string(),
        };
        let mut envs = win_envs(prefix);
        envs.push(("WINEDLLOVERRIDES", "mscoree,mshtml=".to_string()));
        let st = quiet_command(&wineboot, &["--init"], &envs)
            .map_err(|e| anyhow!("Wine prefix setup failed ({}): {}", wineboot, e))?;
        if !st.success() {
            return Err(anyhow!("wineboot --init failed for {} ({})", prefix.display(), st));
        }
    }
    if !overrides_present(prefix) {
        apply_wine_overrides(setup, prefix);
    }
    Ok(())
}

fn apply_wine_overrides(setup: &WineSetup, prefix: &Path) {
    let envs = win_envs(prefix);
    for dll in DLL_OVERRIDES {
        let args = reg_add_args(dll);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match quiet_command(&setup.runner, &refs, &envs) {
            Ok(st) if st.success() => {}
            Ok(st) => log::warn!("wine reg add {} failed ({})", dll, st),
            Err(e) => log::warn!("wine reg add {} failed: {}", dll, e),
        }
    }
    if overrides_present(prefix) {
        log::info!("Applied Wine DLL overrides in {}", prefix.display());
    }
}

fn ensure_proton_prefix(setup: &WineSetup) -> Result<()> {
    let Some(compat) = &setup.compat_data else { return Ok(()) };
    std::fs::create_dir_all(compat).map_err(|e| anyhow!("could not create {}: {}", compat.display(), e))?;
    let prefix = compat.join("pfx");
    let envs = proton_envs(setup);
    let initialized = prefix.join("system.reg").is_file() && prefix.join("user.reg").is_file();
    if !initialized {
        log::info!("Initializing Proton prefix {} with {}", compat.display(), setup.runner);
        let env_refs: Vec<(&str, String)> = envs.iter().map(|(k, v)| (*k, v.clone())).collect();
        let st = quiet_command(&setup.runner, &["run", "cmd", "/c", "exit"], &env_refs)
            .map_err(|e| anyhow!("Proton prefix setup failed ({}): {}", setup.runner, e))?;
        if !st.success() {
            return Err(anyhow!("Proton prefix init failed for {} ({})", compat.display(), st));
        }
    }
    if !overrides_present(&prefix) {
        let env_refs: Vec<(&str, String)> = envs.iter().map(|(k, v)| (*k, v.clone())).collect();
        for dll in DLL_OVERRIDES {
            let mut args: Vec<String> = vec!["runinprefix".into()];
            args.extend(reg_add_args(dll));
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            match quiet_command(&setup.runner, &refs, &env_refs) {
                Ok(st) if st.success() => {}
                Ok(st) => log::warn!("proton reg add {} failed ({})", dll, st),
                Err(e) => log::warn!("proton reg add {} failed: {}", dll, e),
            }
        }
        if overrides_present(&prefix) {
            log::info!("Applied Proton DLL overrides in {}", prefix.display());
        }
    }
    Ok(())
}

/// Explanation for a missing runner alone; None when a runner was found. Direct
/// launches do not need the Windows helper, so they use this instead of
/// [`missing_error`].
pub fn missing_runner_error(setup: &WineSetup) -> Option<String> {
    if setup.runner_found && !setup.runner.is_empty() {
        return None;
    }
    let mut m = "No Wine or Proton runner found. Run the Linux installer (scripts/install.sh, or curl -fsSL https://shaggyze.website/mabipatcher/install.sh | bash), or install Wine/Proton and set MABI_WINE (plus WINEPREFIX for Wine / MABI_WINE_KIND=proton for Proton).".to_string();
    if setup.runner.is_empty() {
        m.push_str(" No MABI_WINE, WINE or wine.env entry is set.");
    } else {
        m.push_str(&format!(" MABI_WINE points at {} which was not found.", setup.runner));
    }
    Some(m)
}

/// Human-readable explanation for missing runner/helper pieces; None when ready.
pub fn missing_error(setup: &WineSetup) -> Option<String> {
    let helper_ok = setup.helper.as_ref().map(|p| p.is_file()).unwrap_or(false);
    let mut parts: Vec<String> = Vec::new();
    if let Some(m) = missing_runner_error(setup) {
        parts.push(m);
    }
    if !helper_ok {
        let expected = setup
            .helper
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "mabi-patcher.exe".to_string());
        parts.push(format!(
            "Wine launch needs the Windows helper mabi-patcher.exe (expected at {}). Put mabi-patcher.exe next to \
             the Linux binary, install it with scripts/install.sh, or set MABI_WINE_EXE.",
            expected
        ));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// Text report for `mabi-patcher wine-info`.
pub fn format_report(setup: &WineSetup) -> String {
    let mut out = String::new();
    out.push_str("Linux launch environment\n");
    out.push_str(&format!("  status:       {}\n", if setup.ready { "ready" } else { "NOT READY" }));
    let args = if setup.runner_args.is_empty() { String::new() } else { format!(" {}", setup.runner_args.join(" ")) };
    out.push_str(&format!(
        "  runner:       {}{} ({}{})\n",
        if setup.runner.is_empty() { "(not found)" } else { &setup.runner },
        args,
        setup.kind.as_str(),
        if setup.runner_found { "" } else { ", missing" }
    ));
    out.push_str(&format!("  source:       {}\n", setup.source));
    out.push_str(&format!("  prefix:       {}\n", setup.prefix.display()));
    if let Some(c) = &setup.compat_data {
        out.push_str(&format!("  compat data:  {}\n", c.display()));
    }
    if let Some(ci) = &setup.client_install_path {
        out.push_str(&format!("  steam path:   {}\n", ci.display()));
    }
    out.push_str(&format!(
        "  helper:       {}{}\n",
        setup.helper.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "(not found)".to_string()),
        match &setup.helper {
            Some(p) if p.is_file() => "",
            _ => " (missing)",
        }
    ));
    out.push_str(&format!(
        "  env file:     {} ({})\n",
        setup.env_file.display(),
        if setup.env_file_exists { "found" } else { "not found" }
    ));
    if let Some(g) = &setup.game_path {
        out.push_str(&format!("  game path:    {}\n", g.display()));
    }
    if let Some(m) = missing_error(setup) {
        out.push_str(&format!("  problem:      {}\n", m));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(home: &Path) -> DetectContext {
        DetectContext {
            env: BTreeMap::new(),
            home: home.to_path_buf(),
            env_file: home.join(".config/mabi-patcher/wine.env"),
            exe_dir: None,
            path_dirs: Vec::new(),
        }
    }

    fn temp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mabi-wine-env-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_exec(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn parses_env_file_quotes_export_and_comments() {
        let m = parse_env_file(
            "# comment\nMABI_WINE='/opt/GE-Proton/proton'\nexport MABI_WINE_KIND=proton\nWINEPREFIX=\"$HOME/pfx\"\nSQ='it'\\''s'\nBAD LINE\nX=a=b\n",
        );
        assert_eq!(m.get("MABI_WINE").map(String::as_str), Some("/opt/GE-Proton/proton"));
        assert_eq!(m.get("MABI_WINE_KIND").map(String::as_str), Some("proton"));
        assert_eq!(m.get("WINEPREFIX").map(String::as_str), Some("$HOME/pfx"));
        assert_eq!(m.get("SQ").map(String::as_str), Some("it's"));
        assert_eq!(m.get("X").map(String::as_str), Some("a=b"));
        assert!(!m.contains_key("BAD LINE"));
    }

    #[test]
    fn proton_wrapper_labelled_wine_stays_proton() {
        let (kind, args, direct) = classify_runner("/home/u/.local/bin/proton-wine", Some("wine"));
        assert_eq!(kind, RunnerKind::Proton);
        assert!(args.is_empty(), "a wrapper takes the exe directly");
        assert!(!direct);
        let (kind, args, direct) = classify_runner("/opt/GE-Proton11-17/proton", Some("wine"));
        assert_eq!(kind, RunnerKind::Proton);
        assert_eq!(args, vec!["run".to_string()]);
        assert!(direct);
        let (kind, args, direct) = classify_runner("/usr/bin/wine", Some("wine"));
        assert_eq!(kind, RunnerKind::Wine);
        assert!(args.is_empty());
        assert!(!direct);
    }

    #[test]
    fn env_file_runner_proton_script_gets_run_and_compat() {
        let home = temp_home("proton-script");
        let proton = home.join("GE-Proton11-17-x86_64/proton");
        write_exec(&proton);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.env_file = home.join("wine.env");
        std::fs::write(
            &c.env_file,
            format!(
                "MABI_WINE='{}'\nMABI_WINE_KIND='proton'\nSTEAM_COMPAT_DATA_PATH='{}'\nMABI_WINE_EXE='{}'\n",
                proton.display(),
                home.join("compat").display(),
                helper.display()
            ),
        )
        .unwrap();
        let s = resolve(None, &c);
        assert_eq!(s.kind, RunnerKind::Proton);
        assert_eq!(s.runner_args, vec!["run".to_string()]);
        assert!(s.runner_found);
        assert_eq!(s.compat_data.as_deref(), Some(home.join("compat").as_path()));
        assert_eq!(s.prefix, home.join("compat").join("pfx"));
        assert!(s.manage_prefix);
        assert!(s.ready, "missing: {:?}", s.missing);
        assert!(s.helper.as_deref().unwrap().is_file());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn explicit_proton_wrapper_does_not_invent_a_compat_path() {
        let home = temp_home("wrapper");
        let wrapper = home.join(".local/bin/proton-wine");
        write_exec(&wrapper);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.env.insert("MABI_WINE".into(), wrapper.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), helper.display().to_string());
        let s = resolve(Some(&home.join(".wine/drive_c/Nexon/Library/mabinogi/appdata/Client.exe")), &c);
        assert_eq!(s.kind, RunnerKind::Proton);
        assert!(s.runner_args.is_empty(), "wrapper takes the exe directly");
        assert_eq!(s.compat_data, None, "wrapper owns STEAM_COMPAT_DATA_PATH");
        assert!(!s.manage_prefix);
        assert_eq!(s.prefix, norm(&home.join(".wine")));
        assert_eq!(s.source, "env");
    }

    #[test]
    fn wine_kind_uses_client_prefix_and_sets_manage_prefix() {
        let home = temp_home("wine-prefix");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.env.insert("MABI_WINE".into(), wine.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), helper.display().to_string());
        let client = home.join("prefix/drive_c/Nexon/Library/mabinogi/appdata/Client.exe");
        let s = resolve(Some(&client), &c);
        assert_eq!(s.kind, RunnerKind::Wine);
        assert_eq!(s.prefix, norm(&home.join("prefix")));
        assert!(s.manage_prefix);
        assert_eq!(s.compat_data, None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn auto_detects_proton_when_game_is_inside_pfx() {
        let home = temp_home("auto-proton");
        let proton = home.join(".steam/root/compatibilitytools.d/GE-Proton11-17-x86_64/proton");
        write_exec(&proton);
        let helper = home.join(".local/share/mabi-patcher/mabi-patcher.exe");
        std::fs::create_dir_all(helper.parent().unwrap()).unwrap();
        std::fs::write(&helper, b"MZ").unwrap();
        let c = ctx(&home);
        let compat = home.join(".local/share/Steam/steamapps/compatdata/123/pfx");
        let client = compat.join("drive_c/Nexon/Library/mabinogi/appdata/Client.exe");
        std::fs::create_dir_all(client.parent().unwrap()).unwrap();
        std::fs::write(&client, b"MZ").unwrap();
        let s = resolve(Some(&client), &c);
        assert_eq!(s.kind, RunnerKind::Proton);
        assert_eq!(s.source, "auto:proton");
        assert_eq!(s.runner_args, vec!["run".to_string()]);
        assert_eq!(s.compat_data, Some(norm(&compat.parent().unwrap().to_path_buf())));
        assert_eq!(s.prefix, norm(&compat));
        assert!(s.ready, "missing: {:?}", s.missing);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn auto_prefers_system_wine_for_plain_wine_game() {
        let home = temp_home("auto-wine");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.path_dirs = vec![home.join("bin")];
        c.exe_dir = Some(home.clone());
        let s = resolve(Some(&home.join(".wine/drive_c/Nexon/Library/mabinogi/appdata/Client.exe")), &c);
        assert_eq!(s.kind, RunnerKind::Wine);
        assert_eq!(s.source, "auto:wine");
        // Compare as paths: Windows keeps the separator style used in the joined path.
        assert_eq!(norm(Path::new(&s.runner)), norm(&wine));
        assert_eq!(s.prefix, norm(&home.join(".wine")));
        assert!(s.ready, "missing: {:?}", s.missing);
        assert_eq!(missing_error(&s), None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_runner_and_helper_are_reported() {
        let home = temp_home("missing");
        let c = ctx(&home);
        let s = resolve(None, &c);
        assert!(!s.runner_found);
        assert!(!s.ready);
        assert!(s.missing.contains(&"runner".to_string()));
        assert!(s.missing.contains(&"helper".to_string()));
        let msg = missing_error(&s).unwrap();
        assert!(msg.contains("No Wine or Proton runner"), "{}", msg);
        assert!(msg.contains("mabi-patcher.exe"), "{}", msg);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_explicit_helper_is_not_replaced_by_a_fallback() {
        let home = temp_home("helper-override");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let fallback = home.join("mabi-patcher.exe");
        std::fs::write(&fallback, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.env.insert("MABI_WINE".into(), wine.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), home.join("nope/mabi-patcher.exe").display().to_string());
        c.exe_dir = Some(home.clone());
        let s = resolve(None, &c);
        assert_eq!(s.helper.as_deref(), Some(home.join("nope/mabi-patcher.exe").as_path()));
        assert!(s.missing.contains(&"helper".to_string()));
        assert!(missing_error(&s).unwrap().contains("nope/mabi-patcher.exe"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proton_without_steam_still_sets_client_install_path() {
        let home = temp_home("proton-nosteam");
        let proton = home.join(".local/share/mabi-patcher/proton/GE-Proton11-17-x86_64/proton");
        write_exec(&proton);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let compat = home.join(".local/share/mabi-patcher/proton-compat");
        let mut c = ctx(&home);
        c.env.insert("MABI_WINE".into(), proton.display().to_string());
        c.env.insert("MABI_WINE_KIND".into(), "proton".into());
        c.env.insert("STEAM_COMPAT_DATA_PATH".into(), compat.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), helper.display().to_string());
        let s = resolve(None, &c);
        assert_eq!(s.kind, RunnerKind::Proton);
        assert_eq!(s.compat_data.as_deref(), Some(compat.as_path()));
        assert_eq!(
            s.client_install_path.as_deref(),
            Some(home.join(".steam/root").as_path()),
            "GE-Proton needs STEAM_COMPAT_CLIENT_INSTALL_PATH even without Steam"
        );
        assert!(s.ready, "missing: {:?}", s.missing);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn env_runner_ignores_stale_wine_env_kind_prefix_and_compat() {
        let home = temp_home("env-wins");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.env_file = home.join("wine.env");
        std::fs::write(
            &c.env_file,
            "MABI_WINE='/old/proton'\nMABI_WINE_KIND='proton'\nWINEPREFIX='/old/prefix'\nSTEAM_COMPAT_DATA_PATH='/old/compat'\n",
        )
        .unwrap();
        c.env.insert("MABI_WINE".into(), wine.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), helper.display().to_string());
        let s = resolve(None, &c);
        assert_eq!(s.source, "env");
        assert_eq!(s.kind, RunnerKind::Wine, "env runner must not inherit wine.env's KIND");
        assert_eq!(s.compat_data, None, "env runner must not inherit wine.env's COMPAT");
        assert_eq!(s.prefix, home.join(".wine"), "env runner must not inherit wine.env's WINEPREFIX");
        assert!(s.manage_prefix);
        assert!(s.ready, "missing: {:?}", s.missing);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn system_wine_never_uses_a_proton_pfx_as_its_prefix() {
        let home = temp_home("wine-no-pfx");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let helper = home.join("mabi-patcher.exe");
        std::fs::write(&helper, b"MZ").unwrap();
        let mut c = ctx(&home);
        c.path_dirs = vec![home.join("bin")];
        c.exe_dir = Some(home.clone());
        let pfx = home.join(".local/share/mabi-proton-compat/pfx");
        let client = pfx.join("drive_c/Nexon/Library/mabinogi/appdata/Client.exe");
        std::fs::create_dir_all(client.parent().unwrap()).unwrap();
        std::fs::write(&client, b"MZ").unwrap();
        let s = resolve(Some(&client), &c);
        assert_eq!(s.kind, RunnerKind::Wine);
        assert_eq!(s.source, "auto:wine");
        assert_eq!(s.prefix, home.join(".wine"), "must not run wineboot over a Proton pfx");
        assert_ne!(s.prefix, pfx);
        assert!(s.ready, "missing: {:?}", s.missing);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn proton_symlink_in_a_proton_dir_still_gets_run() {
        let home = temp_home("proton-symlink");
        let dir = home.join("GE-Proton11-17-x86_64");
        std::fs::create_dir_all(dir.join("files")).unwrap();
        let link = dir.join("proton-ge");
        write_exec(&link);
        let (kind, args, direct) = classify_runner(link.to_str().unwrap(), None);
        assert_eq!(kind, RunnerKind::Proton);
        assert_eq!(args, vec!["run".to_string()]);
        assert!(direct);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn helper_only_missing_does_not_claim_the_runner_is_missing() {
        let home = temp_home("helper-only");
        let wine = home.join("bin/wine");
        write_exec(&wine);
        let mut c = ctx(&home);
        c.env.insert("MABI_WINE".into(), wine.display().to_string());
        c.env.insert("MABI_WINE_EXE".into(), home.join("nope/mabi-patcher.exe").display().to_string());
        let s = resolve(None, &c);
        assert!(s.runner_found, "fake wine should be found");
        let msg = missing_error(&s).expect("helper is missing");
        assert!(!msg.contains("No Wine or Proton runner"), "{}", msg);
        assert!(!msg.contains("MABI_WINE points at"), "{}", msg);
        assert!(msg.contains("Wine launch needs the Windows helper"), "{}", msg);
        assert!(msg.contains("nope/mabi-patcher.exe"), "{}", msg);
        // A direct launch only needs the runner.
        assert_eq!(missing_runner_error(&s), None);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn section_override_detection_scopes_to_dll_overrides_key() {
        let reg = "[Software\\\\Wine\\\\DllOverrides] 1\n\"vcruntime140\"=\"native,builtin\"\n\"vcruntime140_1\"=\"native,builtin\"\n\"msvcp140\"=\"native,builtin\"\n\"concrt140\"=\"native,builtin\"\n\"dbghelp\"=\"native,builtin\"\n";
        assert!(section_has_overrides(reg));
        let only_appdefaults = "[Software\\\\Wine\\\\AppDefaults\\\\Client.exe\\\\DllOverrides]\n\"vcruntime140\"=\"native,builtin\"\n";
        assert!(!section_has_overrides(only_appdefaults));
    }

    #[test]
    fn compat_from_prefix_only_matches_pfx() {
        assert_eq!(compat_from_prefix(Path::new("/x/compat/pfx")), Some(PathBuf::from("/x/compat")));
        assert_eq!(compat_from_prefix(Path::new("/x/.wine")), None);
        assert_eq!(compat_from_prefix(Path::new("pfx")), None);
    }

    #[test]
    fn game_path_hint_reads_env_then_file() {
        // No process env mutation: exercise the same precedence through context data.
        let home = temp_home("game-hint");
        let file = home.join("wine.env");
        std::fs::write(&file, "MABI_GAME_PATH='~/games/mabi/appdata'\n").unwrap();
        let m = read_env_file(&file);
        let got = m.get("MABI_GAME_PATH").map(|s| expand_tilde(s, &home));
        assert_eq!(got, Some(home.join("games/mabi/appdata")));
        let _ = std::fs::remove_dir_all(&home);
    }
}
