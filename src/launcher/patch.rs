// Nexon NXL manifest patcher for Mabinogi NA (product 10200).
//
// Follows the NXL patcher flow:
//   1. Remote manifest hash: branch API manifestUrl (needs a session; the public
//      CDN 10200.manifest.hash is a stale 2014 manifest).
//   2. Manifest: GET .../10200/<hash> → zlib → JSON { files: { b64(utf16 path): {fsize, mtime, objects, objects_fsize} } }
//   3. Diff: missing / size changed / objects[] changed vs. the installed manifest
//      (verify mode SHA1-checks every part; force mode re-downloads everything).
//      objects[i] = SHA1 of decompressed part i (4 MiB parts); objects_fsize[i] = compressed size.
//   4. Parts: GET https://download2.nexon.net/Game/nxl/games/10200/10200/<xx>/<hash> → zlib,
//      concatenated in order into `<file>.~nxlpatch`, then renamed over the target.
//   5. On full success: write patchdata/10200.manifest.hash and keep patchdata/<hash>
//      (the compressed manifest) so the next update can diff against it.
//
// Files are patched by a pool of `max_workers` threads; each file fetches up to
// PARTS_PER_FILE parts at once, and a global limiter caps simultaneous HTTP requests
// so the CDN doesn't throttle us.

use anyhow::{anyhow, Result};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use super::auth::{self, NexonSession, API_BASE};

/// CDN base for the default product (10200). Kept for callers that only patch
/// Mabinogi; the product-id–aware patch path uses [`cdn_base`] instead.
/// Upper bound for `PatchOptions::max_workers` (CLI `--workers`, API `max_workers`).
pub const MAX_WORKERS: usize = 32;
pub const CDN_BASE: &str = "http://download2.nexon.net/Game/nxl/games/10200/";
/// Part base for the default product (10200). See [`part_base`] for the
/// product-id–aware variant used by the patcher.
pub const PART_BASE: &str = "https://download2.nexon.net/Game/nxl/games/10200/10200/";

/// CDN base for the active product: `…/games/<pid>/` (manifest + hash live here).
pub fn cdn_base() -> String {
    format!("http://download2.nexon.net/Game/nxl/games/{}/", auth::product_id())
}
/// Part base for the active product: `…/games/<pid>/<pid>/` (file parts live under `<xx>/`).
pub fn part_base() -> String {
    let pid = auth::product_id();
    format!("https://download2.nexon.net/Game/nxl/games/{}/{}/", pid, pid)
}
const PARTS_PER_FILE: usize = 4;
const PART_RETRIES: u32 = 3;
// Size limits for what the CDN sends (Rua uses the same values): a hostile or
// broken response cannot exhaust memory or disk.
const MAX_MANIFEST_DOWNLOAD: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_PLAIN: u64 = 256 * 1024 * 1024;
const MAX_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_MANIFEST_ENTRIES: usize = 200_000;
const MAX_PARTS_PER_FILE: usize = 4096;

static CDN: Lazy<reqwest::blocking::Client> = Lazy::new(|| {
    reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(180))
        .pool_max_idle_per_host(64)
        .user_agent(auth::USER_AGENT)
        .build()
        .expect("failed to build CDN client")
});

// ── Paths ─────────────────────────────────────────────────────────────────────

/// Resolved install layout. Accepts the install root, `appdata\`, `patchdata\`
/// or the path to `Client.exe`.
#[derive(Debug, Clone, Serialize)]
pub struct GameRoots {
    /// Folder that holds `appdata\` and `patchdata\` (e.g. C:\Nexon\Library\mabinogi).
    pub install_root: PathBuf,
    pub appdata: PathBuf,
    pub patchdata: PathBuf,
}

impl GameRoots {
    pub fn resolve(path: impl AsRef<Path>) -> GameRoots {
        // Nexon's appconfig.json mixes `C:/…` with `…\appdata`; keep one form.
        let normalized = crate::launcher::paths::normalize_path(&path.as_ref().to_string_lossy());
        let mut p = if normalized.is_empty() {
            path.as_ref().to_path_buf()
        } else {
            std::path::PathBuf::from(normalized)
        };
        if p.extension().map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false) {
            p = p.parent().map(Path::to_path_buf).unwrap_or(p);
        }
        let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let base = if name == "patchdata" || name == "appdata" {
            p.parent().map(Path::to_path_buf).unwrap_or(p.clone())
        } else {
            p.clone()
        };
        let appdata = if base.join("appdata").is_dir() { base.join("appdata") } else { base.clone() };
        // Usual layout is <root>\patchdata; some installs keep it under appdata.
        let patchdata = if base.join("patchdata").is_dir() || !appdata.join("patchdata").is_dir() {
            base.join("patchdata")
        } else {
            appdata.join("patchdata")
        };
        GameRoots { install_root: base, appdata, patchdata }
    }

    pub fn hash_file(&self) -> PathBuf {
        self.patchdata.join(format!("{}.manifest.hash", auth::product_id()))
    }

    pub fn local_hash(&self) -> Option<String> {
        std::fs::read_to_string(self.hash_file())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn client_exe(&self) -> PathBuf {
        self.appdata.join("Client.exe")
    }
}

// ── Manifest ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ManifestEntry {
    /// Decoded relative path with native separators.
    pub path: String,
    pub fsize: u64,
    pub mtime: u64,
    pub objects: Vec<String>,
    pub objects_fsize: Vec<u64>,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub hash: String,
    pub buildtime: f64,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    pub fn parse(hash: &str, compressed: &[u8]) -> Result<Manifest> {
        let json = zlib_decompress_max(compressed, MAX_MANIFEST_PLAIN).map_err(|e| anyhow!("manifest decompress: {}", e))?;
        let v: serde_json::Value = serde_json::from_slice(&json)?;
        let files = v["files"].as_object().ok_or_else(|| anyhow!("manifest has no files"))?;
        if files.len() > MAX_MANIFEST_ENTRIES {
            return Err(anyhow!("manifest lists {} files (limit {})", files.len(), MAX_MANIFEST_ENTRIES));
        }
        let mut entries = Vec::with_capacity(files.len());
        for (key, f) in files {
            let objects: Vec<String> = f["objects"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if objects.is_empty() {
                continue;
            }
            let fsize = f["fsize"].as_f64().unwrap_or(0.0) as u64;
            let raw_path = decode_path(key);
            if objects.len() > MAX_PARTS_PER_FILE || fsize > MAX_FILE_BYTES || raw_path.chars().count() > crate::common::MAX_ENTRY_PATH_LEN {
                log::warn!("[PATCH] skipping oversized manifest entry: {}", raw_path);
                continue;
            }
            // Never let a manifest entry point outside the install folder.
            if let Err(e) = crate::common::safe_join(Path::new(""), &raw_path) {
                log::warn!("[PATCH] skipping manifest entry: {}", e);
                continue;
            }
            entries.push(ManifestEntry {
                path: raw_path.replace('\\', std::path::MAIN_SEPARATOR_STR),
                fsize,
                mtime: f["mtime"].as_f64().unwrap_or(0.0) as u64,
                is_dir: objects[0] == "__DIR__",
                objects_fsize: f["objects_fsize"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_f64().map(|n| n as u64)).collect())
                    .unwrap_or_default(),
                objects,
            });
        }
        Ok(Manifest { hash: hash.to_string(), buildtime: v["buildtime"].as_f64().unwrap_or(0.0), entries })
    }

    /// Folder manifest paths are relative to: the install root when paths start with
    /// `appdata\`, otherwise the appdata folder itself.
    pub fn content_root(&self, roots: &GameRoots) -> PathBuf {
        let prefix = format!("appdata{}", std::path::MAIN_SEPARATOR);
        let with_prefix = self.entries.iter().filter(|e| e.path.to_lowercase().starts_with(&prefix)).count();
        if with_prefix * 2 > self.entries.len() { roots.install_root.clone() } else { roots.appdata.clone() }
    }
}

/// Fetch the current remote manifest hash from the authenticated branch API
/// (manifestUrl → body is the hash). The public `10200.manifest.hash` on the CDN
/// is a stale 2014 manifest — patching against it would downgrade files, so a
/// Nexon session is required. A 401 refreshes `session` in place (persist it).
pub fn remote_manifest_hash(session: Option<&mut NexonSession>) -> Result<String> {
    let session = session.ok_or_else(|| {
        anyhow!("Log in first — the current game manifest is only available with a Nexon session.")
    })?;
    let info = fetch_manifest(session)?;
    // The hash names the manifest every part is checked against, so it must come
    // over HTTPS from a Nexon host (Rua's SecureManifestUrl): an http:// spoof
    // could otherwise steer the whole update.
    let secure = secure_manifest_url(&info.manifest_url)?;
    if let Ok(resp) = CDN.get(&secure).send().and_then(|r| r.error_for_status()) {
        if is_nexon_https(resp.url()) {
            if let Ok(body) = resp.text() {
                if is_hash(body.trim()) {
                    return Ok(body.trim().to_string());
                }
            }
        }
    }
    // Some branch URLs point straight at the manifest blob; its name is the hash.
    info.manifest_url
        .rsplit('/')
        .next()
        .filter(|s| is_hash(s))
        .map(String::from)
        .ok_or_else(|| anyhow!("Could not determine manifest hash from {}", info.manifest_url))
}

/// True for an `https://` URL on nexon.net / nexon.com (or a subdomain), default port.
fn is_nexon_https(u: &reqwest::Url) -> bool {
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    u.scheme() == "https"
        && u.username().is_empty()
        && u.port().is_none()
        && ["nexon.net", "nexon.com"].iter().any(|d| host == *d || host.ends_with(&format!(".{}", d)))
}

/// Branch `manifestUrl` rewritten to HTTPS; refused unless it is a Nexon host.
fn secure_manifest_url(url: &str) -> Result<String> {
    let mut u = reqwest::Url::parse(url.trim())
        .map_err(|_| anyhow!("Nexon returned an invalid manifest address: {}", url))?;
    if u.scheme() == "http" {
        let _ = u.set_scheme("https");
        // http://host:80 would otherwise keep port 80 under https.
        if u.port() == Some(80) {
            let _ = u.set_port(None);
        }
    }
    if !is_nexon_https(&u) {
        return Err(anyhow!(
            "Secure game updating is unavailable: Nexon returned a manifest address that is not an HTTPS Nexon server ({}).",
            url
        ));
    }
    Ok(u.to_string())
}

/// Load manifest `hash` from patchdata, downloading (and caching) it if missing.
pub fn load_manifest(roots: &GameRoots, hash: &str) -> Result<Manifest> {
    let cached = roots.patchdata.join(hash);
    if let Ok(bytes) = std::fs::read(&cached) {
        if let Ok(m) = Manifest::parse(hash, &bytes) {
            return Ok(m);
        }
    }
    let resp = CDN.get(format!("{}{}", cdn_base(), hash)).send()?.error_for_status()?;
    let bytes = read_max(resp, MAX_MANIFEST_DOWNLOAD)?;
    let m = Manifest::parse(hash, &bytes)?;
    if std::fs::create_dir_all(&roots.patchdata).is_ok() {
        let _ = std::fs::write(&cached, &bytes);
    }
    Ok(m)
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub local_hash: Option<String>,
    pub remote_hash: String,
    pub update_available: bool,
}

/// Compare local and remote manifests. A 401 refreshes `session` in place (persist it).
pub fn check_update(roots: &GameRoots, session: Option<&mut NexonSession>) -> Result<UpdateCheck> {
    let remote_hash = remote_manifest_hash(session)?;
    let local_hash = roots.local_hash();
    Ok(UpdateCheck {
        update_available: local_hash.as_deref() != Some(remote_hash.as_str()),
        local_hash,
        remote_hash,
    })
}

/// Per-folder update status for the multi-install check (a folder-select dialog).
#[derive(Debug, Clone, Serialize)]
pub struct FolderStatus {
    pub path: String,
    pub local_hash: Option<String>,
    pub remote_hash: Option<String>,
    /// true = an update is available, false = up to date, None = `error` is set.
    pub update_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Check each game folder against Nexon's current manifest and report whether it
/// is up to date or needs an update. The remote hash is fetched once and reused
/// across folders (so one session refresh covers them all). A 401 refreshes
/// `session` in place — persist it afterwards.
pub fn check_folders(folders: &[PathBuf], mut session: Option<&mut NexonSession>) -> Vec<FolderStatus> {
    let remote = match remote_manifest_hash(session.as_deref_mut()) {
        Ok(h) => h,
        Err(e) => {
            // No remote hash → every folder reports the same error.
            return folders.iter().map(|p| FolderStatus {
                path: p.display().to_string(),
                local_hash: None,
                remote_hash: None,
                update_available: None,
                error: Some(e.to_string()),
            }).collect();
        }
    };
    folders.iter().map(|p| {
        let roots = GameRoots::resolve(p);
        let local = roots.local_hash();
        FolderStatus {
            path: p.display().to_string(),
            update_available: Some(local.as_deref() != Some(remote.as_str())),
            local_hash: local,
            remote_hash: Some(remote.clone()),
            error: None,
        }
    }).collect()
}

/// Scan an install and return the files that need updating (status + size), without
/// downloading. Thin wrapper over [`run_patcher`] in `scan_only` mode, for the
/// "choose which files to update" dialog. Each [`NeedItem`]'s `reason` is one of
/// `New` / `Size changed` / `Content changed` / `Re-download`.
pub fn scan(
    roots: &GameRoots,
    session: Option<&mut NexonSession>,
    opts: &PatchOptions,
) -> Result<Vec<NeedItem>> {
    let opts = PatchOptions { scan_only: true, ..opts.clone() };
    Ok(run_patcher(roots, session, &opts, &|_| {})?.need)
}

// ── Patching ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchMode {
    /// Missing, size-changed, or objects[] changed vs. installed manifest.
    Update,
    /// Like Update, plus recompress+SHA1 check of size-matching files.
    Verify,
    /// Re-download everything.
    ForceAll,
}

#[derive(Clone)]
pub struct PatchOptions {
    pub mode: PatchMode,
    pub max_workers: usize,
    /// Wildcard patterns (`*`, `?`, case-insensitive) for files never touched.
    pub ignore: Vec<String>,
    /// Scan only; don't download.
    pub scan_only: bool,
    /// Patch against this manifest hash instead of the remote one.
    pub manifest_hash: Option<String>,
    pub cancel: Arc<AtomicBool>,
    /// When set, only these manifest paths are considered (case-insensitive, `\`
    /// and `/` interchangeable) — a "choose which files to update" allow-list.
    /// `None` = every file (the normal diff). Ignored entries are still skipped.
    pub only: Option<Vec<String>>,
    /// Shared pause flag: while set, workers block before each file (and the scan
    /// pauses) until it clears or `cancel` is set. Sits next to `cancel`.
    pub pause: Arc<AtomicBool>,
}

impl Default for PatchOptions {
    fn default() -> Self {
        PatchOptions {
            mode: PatchMode::Update,
            max_workers: 8,
            ignore: Vec::new(),
            scan_only: false,
            manifest_hash: None,
            cancel: Arc::new(AtomicBool::new(false)),
            only: None,
            pause: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Block while `pause` is set, returning early if `cancel` is set. Polls at 100ms.
/// Returns true if `path` is a custom LibLoader/Auryn `nps64.dll` that should not be
/// overwritten by Nexon's official `nps64.dll` during patching or repair.
pub fn is_protected_nps64(path: &Path) -> bool {
    let is_nps64 = path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("nps64.dll"));
    if !is_nps64 {
        return false;
    }
    // nps64.dat is a backup of the official DLL, not proof that the current one is custom:
    // after the proxy is disabled the stock DLL is back, and Nexon's own nps64.dll update
    // must still be allowed to overwrite it. Only a DLL that differs from that backup is
    // protected by this shortcut.
    let dat = path.with_file_name("nps64.dat");
    if dat.exists() {
        match (std::fs::read(path), std::fs::read(&dat)) {
            (Ok(cur), Ok(stock)) if cur != stock => return true,
            _ => {}
        }
    }
    if let Ok(mut f) = std::fs::File::open(path) {
        let mut buf = Vec::new();
        let _ = (&mut f).take(2 * 1024 * 1024).read_to_end(&mut buf);
        const MARKERS: &[&[u8]] = &[
            b"nps64.dat",
            b"NpsEntryPoint",
            b"LibLoader",
            b"Loader.cfg",
            b"NPS64_CAPABILITY_KEY",
        ];
        if MARKERS.iter().any(|m| buf.windows(m.len()).any(|w| w == *m)) {
            return true;
        }
    }
    false
}

fn wait_if_paused(pause: &AtomicBool, cancel: &AtomicBool) {
    while pause.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// True if `path` equals one of `only` (case-insensitive, `\`/`/` interchangeable).
fn in_allow_list(path: &str, only: &[String]) -> bool {
    let norm = |s: &str| s.replace('\\', "/").trim_start_matches('/').to_lowercase();
    let p = norm(path);
    only.iter().any(|o| norm(o) == p)
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PatchEvent {
    Log { message: String },
    Scan { done: usize, total: usize, need: usize, file: String },
    Download { files_done: usize, files_total: usize, bytes: u64, bytes_total: u64, speed_bps: u64, file: String },
    Worker { worker_id: usize, phase: String, file: String, parts_done: usize, parts_total: usize },
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NeedItem {
    pub path: String,
    pub size: u64,
    /// Current size on disk, -1 = missing.
    pub local_size: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PatchResult {
    pub manifest_hash: String,
    pub buildtime: f64,
    pub managed_version: Option<i64>,
    pub need: Vec<NeedItem>,
    pub patched: usize,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub needs_elevation: bool,
    pub up_to_date: bool,
}

/// Run the patcher. `on_event` is called from worker threads.
/// A 401 while fetching the manifest refreshes `session` in place (persist it).
pub fn run_patcher(
    roots: &GameRoots,
    session: Option<&mut NexonSession>,
    opts: &PatchOptions,
    on_event: &(dyn Fn(PatchEvent) + Sync),
) -> Result<PatchResult> {
    let log = |m: String| on_event(PatchEvent::Log { message: m });

    let hash = match &opts.manifest_hash {
        Some(h) => h.clone(),
        None => remote_manifest_hash(session)?,
    };
    let local_hash = roots.local_hash();
    log(format!("Remote manifest {} (local {})", short(&hash), local_hash.as_deref().map(short).unwrap_or("none")));

    let manifest = load_manifest(roots, &hash)?;
    let content_root = manifest.content_root(roots);
    log(format!("{} manifest entries, install root {}", manifest.entries.len(), content_root.display()));

    // Installed manifest, for objects[] diff (catches same-size content changes).
    let old: HashMap<String, Vec<String>> = match (&local_hash, opts.mode) {
        (Some(lh), PatchMode::Update) if *lh != hash => std::fs::read(roots.patchdata.join(lh))
            .ok()
            .and_then(|b| Manifest::parse(lh, &b).ok())
            .map(|m| m.entries.into_iter().map(|e| (e.path.to_lowercase(), e.objects)).collect())
            .unwrap_or_default(),
        _ => HashMap::new(),
    };

    let candidates: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| !e.is_dir && !is_ignored(&e.path, &opts.ignore))
        .filter(|e| opts.only.as_ref().is_none_or(|only| in_allow_list(&e.path, only)))
        .collect();

    // ── Scan ──
    let total = candidates.len();
    let scanned = AtomicUsize::new(0);
    let need: Mutex<Vec<(NeedItem, &ManifestEntry)>> = Mutex::new(Vec::new());
    {
        use rayon::prelude::*;
        candidates.par_iter().for_each(|e| {
            wait_if_paused(&opts.pause, &opts.cancel);
            if opts.cancel.load(Ordering::Relaxed) {
                return;
            }
            let full = content_root.join(&e.path);
            if is_protected_nps64(&full) {
                log(format!(
                    "[Patcher] Protecting custom LibLoader/Auryn {} from Nexon overwrite.",
                    e.path
                ));
                let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                if done % 250 == 0 || done == total {
                    on_event(PatchEvent::Scan { done, total, need: need.lock().unwrap().len(), file: e.path.clone() });
                }
                return;
            }
            let local_size = std::fs::metadata(&full).map(|m| m.len() as i64).unwrap_or(-1);
            let reason = if opts.mode == PatchMode::ForceAll {
                Some("Re-download")
            } else if local_size < 0 {
                Some("New")
            } else if local_size as u64 != e.fsize {
                Some("Size changed")
            } else if old.get(&e.path.to_lowercase()).map(|o| *o != e.objects).unwrap_or(false) {
                Some("Content changed")
            } else if opts.mode == PatchMode::Verify && !verify_file_parts(&full, e) {
                Some("Content changed")
            } else {
                None
            };
            if let Some(r) = reason {
                need.lock().unwrap().push((
                    NeedItem { path: e.path.clone(), size: e.fsize, local_size, reason: r.into() },
                    e,
                ));
            }
            let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
            if done % 250 == 0 || done == total {
                on_event(PatchEvent::Scan { done, total, need: need.lock().unwrap().len(), file: e.path.clone() });
            }
        });
    }

    let mut need = need.into_inner().unwrap();
    need.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    let mut result = PatchResult {
        manifest_hash: hash.clone(),
        buildtime: manifest.buildtime,
        need: need.iter().map(|(n, _)| n.clone()).collect(),
        ..Default::default()
    };

    if opts.cancel.load(Ordering::Relaxed) {
        // Don't store the new hash — unscanned files would be hidden next time.
        result.cancelled = true;
        log("Scan cancelled.".into());
        return Ok(result);
    }
    log(format!("{} files need updating", need.len()));

    if need.is_empty() {
        // A partial (`only`) run checked just the selected files, so the rest may
        // still be out of date: keep the old hash so the next update rescans them.
        if opts.only.is_none() {
            write_hash(roots, &hash);
            result.up_to_date = true;
            if !opts.scan_only {
                result.managed_version = sync_version_after_patch(
                    roots,
                    manifest.buildtime,
                    opts.manifest_hash.is_none(),
                    &log,
                );
            }
        }
        log("Already up to date.".into());
        return Ok(result);
    }
    if opts.scan_only {
        return Ok(result);
    }

    // ── Download ──
    let files_total = need.len();
    let bytes_total: u64 = need.iter().map(|(n, _)| n.size).sum();
    let queue = Mutex::new(need.into_iter().map(|(_, e)| e).collect::<Vec<_>>());
    let files_done = AtomicUsize::new(0);
    let bytes_done = AtomicU64::new(0);
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let elevation = AtomicBool::new(false);
    let workers = opts.max_workers.clamp(1, MAX_WORKERS);
    let limiter = Limiter::new(workers * 2);
    let started = std::time::Instant::now();

    std::thread::scope(|s| {
        for worker_id in 0..workers {
            let (queue, files_done, bytes_done, errors, elevation, limiter, content_root) =
                (&queue, &files_done, &bytes_done, &errors, &elevation, &limiter, &content_root);
            s.spawn(move || loop {
                wait_if_paused(&opts.pause, &opts.cancel);
                if opts.cancel.load(Ordering::Relaxed) {
                    break;
                }
                let entry = match queue.lock().unwrap().pop() {
                    Some(e) => e,
                    None => break,
                };
                let parts_total = entry.objects.len();
                on_event(PatchEvent::Worker {
                    worker_id, phase: "downloading".into(), file: entry.path.clone(), parts_done: 0, parts_total,
                });
                let progress = |parts_done: usize| {
                    on_event(PatchEvent::Worker {
                        worker_id, phase: "downloading".into(), file: entry.path.clone(), parts_done, parts_total,
                    })
                };
                match patch_file(entry, content_root, limiter, &opts.cancel, &progress) {
                    Ok(()) => {
                        let fd = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                        let bd = bytes_done.fetch_add(entry.fsize, Ordering::Relaxed) + entry.fsize;
                        let secs = started.elapsed().as_secs_f64().max(0.001);
                        on_event(PatchEvent::Download {
                            files_done: fd, files_total, bytes: bd, bytes_total,
                            speed_bps: (bd as f64 / secs) as u64, file: entry.path.clone(),
                        });
                        on_event(PatchEvent::Worker {
                            worker_id, phase: "done".into(), file: entry.path.clone(), parts_done: parts_total, parts_total,
                        });
                    }
                    Err(e) => {
                        if let Some(io) = e.downcast_ref::<std::io::Error>() {
                            if io.kind() == std::io::ErrorKind::PermissionDenied {
                                elevation.store(true, Ordering::Relaxed);
                            }
                        }
                        on_event(PatchEvent::Worker {
                            worker_id, phase: "error".into(), file: entry.path.clone(), parts_done: 0, parts_total,
                        });
                        errors.lock().unwrap().push(format!("{}: {}", entry.path, e));
                    }
                }
            });
        }
    });

    result.patched = files_done.load(Ordering::Relaxed);
    result.errors = errors.into_inner().unwrap();
    result.needs_elevation = elevation.load(Ordering::Relaxed);
    result.cancelled = opts.cancel.load(Ordering::Relaxed);

    if result.cancelled {
        log("Cancelled — hash not updated, will resume on next update.".into());
    } else if result.errors.is_empty() {
        if opts.only.is_none() {
            write_hash(roots, &hash);
            result.up_to_date = true;
            result.managed_version = sync_version_after_patch(
                roots,
                manifest.buildtime,
                opts.manifest_hash.is_none(),
                &log,
            );
        }
        log(format!("Patch complete: {} files.", result.patched));
    } else {
        log(format!("Patch finished with {} errors — hash not updated.", result.errors.len()));
    }
    Ok(result)
}

/// Download, decompress and assemble one file; parts fetched in parallel, written in order.
fn patch_file(
    e: &ManifestEntry,
    root: &Path,
    limiter: &Limiter,
    cancel: &AtomicBool,
    progress: &(dyn Fn(usize) + Sync),
) -> Result<()> {
    let dest = crate::common::safe_join(root, &e.path)?;
    refuse_links(root, &dest)?;
    if is_protected_nps64(&dest) {
        return Ok(());
    }
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp_name = dest.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".~nxlpatch");
    let tmp = dest.with_file_name(tmp_name);

    let result = (|| -> Result<()> {
        let mut out = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp)?);
        let done = AtomicUsize::new(0);
        for chunk in e.objects.chunks(PARTS_PER_FILE) {
            if cancel.load(Ordering::Relaxed) {
                return Err(anyhow!("cancelled"));
            }
            let datas: Vec<Result<Vec<u8>>> = std::thread::scope(|s| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|obj| {
                        let done = &done;
                        s.spawn(move || {
                            let d = fetch_part(obj, limiter);
                            progress(done.fetch_add(1, Ordering::Relaxed) + 1);
                            d
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(anyhow!("part thread panicked")))).collect()
            });
            for d in datas {
                out.write_all(&d?)?;
            }
        }
        out.flush()?;
        drop(out);
        let written = std::fs::metadata(&tmp)?.len();
        if e.fsize > 0 && written != e.fsize {
            return Err(anyhow!("size mismatch after assemble: got {} expected {}", written, e.fsize));
        }
        if dest.exists() {
            // Clear read-only so the rename can replace it.
            if let Ok(meta) = std::fs::metadata(&dest) {
                let mut perm = meta.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perm.set_readonly(false);
                let _ = std::fs::set_permissions(&dest, perm);
            }
        }
        std::fs::rename(&tmp, &dest)?;
        if e.mtime > 0 {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(e.mtime);
            if let Ok(f) = std::fs::File::options().write(true).open(&dest) {
                let _ = f.set_modified(t);
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn fetch_part(obj: &str, limiter: &Limiter) -> Result<Vec<u8>> {
    // Part names are hex SHA1s; reject anything else (short or non-ASCII names
    // would also panic when sliced).
    let prefix = obj
        .get(..2)
        .filter(|_| obj.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| anyhow!("bad part name {:?}", obj))?;
    let url = format!("{}{}/{}", part_base(), prefix, obj);
    let mut last = anyhow!("no attempts");
    for attempt in 0..PART_RETRIES {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500 * (1 << attempt)));
        }
        let _permit = limiter.acquire();
        let res = (|| -> Result<Vec<u8>> {
            let raw = read_max(CDN.get(&url).send()?.error_for_status()?, MAX_PART_BYTES)?;
            let data = zlib_decompress_max(&raw, MAX_PART_BYTES).map_err(|e| anyhow!("decompress {}: {}", obj, e))?;
            // Part names are the SHA1 of the decompressed bytes — reject corrupt downloads.
            if !sha1_hex(&data).eq_ignore_ascii_case(obj) {
                return Err(anyhow!("checksum mismatch for part {}", obj));
            }
            Ok(data)
        })();
        match res {
            Ok(d) => return Ok(d),
            Err(e) => last = e,
        }
    }
    Err(anyhow!("{} after {} attempts: {}", url, PART_RETRIES, last))
}

/// Decompressed size of every part except the last.
pub const PART_SIZE: u64 = 4 * 1024 * 1024;

/// objects[i] is the SHA1 of decompressed part i; parts are PART_SIZE bytes
/// (last one is the remainder). objects_fsize is the *compressed* size, so it
/// can't be used as a split point.
pub fn verify_file_parts(path: &Path, e: &ManifestEntry) -> bool {
    if e.objects.is_empty() || (e.fsize + PART_SIZE - 1) / PART_SIZE.max(1) != e.objects.len() as u64 && e.fsize > 0 {
        return true; // unexpected layout — size check already passed
    }
    let mut f = match std::fs::File::open(path) {
        Ok(f) => std::io::BufReader::with_capacity(1 << 20, f),
        Err(_) => return false,
    };
    let mut buf = Vec::new();
    let mut left = e.fsize;
    for obj in &e.objects {
        let n = left.min(PART_SIZE);
        left -= n;
        buf.resize(n as usize, 0);
        if f.read_exact(&mut buf).is_err() || !sha1_hex(&buf).eq_ignore_ascii_case(obj) {
            return false;
        }
    }
    true
}

fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    Sha1::digest(data).iter().map(|b| format!("{:02x}", b)).collect()
}

// ── Branch / maintenance (authenticated) ─────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct ManifestInfo {
    pub manifest_url: String,
    /// Integer version extracted from manifest URL when present (legacy format).
    pub version: i32,
}

#[derive(Deserialize)]
struct BranchResponse {
    #[serde(rename = "manifestUrl")]
    manifest_url: Option<String>,
}

/// GET /game-build/v1/branch/games/10200/public → manifestUrl.
/// Refreshes `session` in place once on 401 (persist it afterwards).
pub fn fetch_manifest(session: &mut NexonSession) -> Result<ManifestInfo> {
    auth::with_refresh(session, |s| fetch_manifest_once(s))
}

/// One branch request, no refresh: a 401 comes back as `AuthError::SessionExpired`
/// so the caller's retry wrapper (`with_refresh` / `with_session_retry`) handles it.
pub fn fetch_manifest_once(s: &NexonSession) -> Result<ManifestInfo> {
    let resp = CDN
        .get(format!("{}/game-build/v1/branch/games/{}/public", API_BASE, auth::product_id()))
        .header("Cookie", s.cookie_header())
        .bearer_auth(s.access_token.clone())
        .send()?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if status.as_u16() == 401 {
        return Err(auth::AuthError::SessionExpired("branch info".into()).into());
    }
    if !status.is_success() {
        return Err(anyhow!("Branch info failed ({}): {}", status, body));
    }
    let branch: BranchResponse = serde_json::from_str(&body)?;
    let manifest_url = branch.manifest_url.ok_or_else(|| anyhow!("No manifestUrl in branch response"))?;
    let version = extract_version(&manifest_url);
    Ok(ManifestInfo { manifest_url, version })
}

/// Latest game version. Refreshes `session` in place once on 401.
pub fn get_latest_version(session: &mut NexonSession) -> Result<i32> {
    Ok(fetch_manifest(session)?.version)
}

/// True if Mabinogi is under maintenance; see [`maintenance_state`].
pub fn is_maintenance(session: &NexonSession) -> Result<bool> {
    Ok(maintenance_state(session)?.0)
}

/// Maintenance from Nexon's endpoint (HTTP 200 = maintenance; it answers 401
/// without a valid session) or from an open maintenance notice in the news
/// feed, which works logged out. Returns the notice when there is one.
pub fn maintenance_state(session: &NexonSession) -> Result<(bool, Option<super::news::MaintenanceWindow>)> {
    let notice = super::news::active_maintenance();
    let endpoint = CDN
        .get(format!("{}/maintenance/v1/products/{}", API_BASE, auth::product_id()))
        .query(&[("lang", "en")])
        .header("Cookie", session.cookie_header())
        .send()
        .map(|r| r.status().is_success());
    match (endpoint, notice) {
        (Ok(true), n) => Ok((true, n)),
        (_, Some(n)) => Ok((true, Some(n))),
        (Ok(false), None) => Ok((false, None)),
        (Err(e), None) => Err(e.into()),
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Caps simultaneous HTTP requests across all workers.
struct Limiter {
    count: Mutex<usize>,
    cv: Condvar,
    max: usize,
}

struct Permit<'a>(&'a Limiter);

impl Limiter {
    fn new(max: usize) -> Self {
        Limiter { count: Mutex::new(0), cv: Condvar::new(), max }
    }
    fn acquire(&self) -> Permit<'_> {
        let mut c = self.count.lock().unwrap();
        while *c >= self.max {
            c = self.cv.wait(c).unwrap();
        }
        *c += 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.count.lock().unwrap() -= 1;
        self.0.cv.notify_one();
    }
}

fn write_hash(roots: &GameRoots, hash: &str) {
    let _ = std::fs::create_dir_all(&roots.patchdata);
    if let Err(e) = std::fs::write(roots.hash_file(), hash) {
        log::warn!("could not write manifest hash: {}", e);
    }
}

// ── Version number lookup & version.dat sync ─────────────────────────────────

pub const SHAGGY_VERSION_API: &str = "https://shaggyze.website/api/mabi-version";
pub const SHAGGY_VERSION_TXT: &str = "https://shaggyze.website/MABIVERSION.txt";
pub const PROFESSOR_VERSION_API: &str = "http://theproffessorslaboratory.net/api.php";

/// Parse a managed version number from plain text (`"517"` / `"-516"`) or JSON
/// (`{"version": 517}` / `{"managed_version": "518"}`). Zero or errors yield `None`.
pub fn parse_version_response(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        for key in ["version", "managed_version"] {
            if let Some(v) = val.get(key) {
                if let Some(n) = v.as_i64() {
                    return (n != 0).then_some(n.abs());
                }
                if let Some(s) = v.as_str() {
                    if let Ok(n) = s.trim().parse::<i64>() {
                        return (n != 0).then_some(n.abs());
                    }
                }
            }
        }
        return None;
    }
    trimmed
        .parse::<i64>()
        .ok()
        .and_then(|n| (n != 0).then_some(n.abs()))
}

pub fn fetch_shaggy_api_version(buildtime: i64) -> Option<i64> {
    let url = format!("{}?buildtime={}", SHAGGY_VERSION_API, buildtime);
    let text = CDN
        .get(&url)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .ok()?;
    parse_version_response(&text)
}

pub fn fetch_shaggy_temp_version() -> Option<i64> {
    let text = CDN
        .get(SHAGGY_VERSION_TXT)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .ok()?;
    parse_version_response(&text)
}

pub fn fetch_professor_version_signed(buildtime: i64) -> Option<i64> {
    if buildtime <= 0 {
        return None;
    }
    let body = format!("Action=CV&buildtime={}", buildtime);
    let text = CDN
        .post(PROFESSOR_VERSION_API)
        .timeout(std::time::Duration::from_secs(10))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .ok()?;
    // Positive = exact match; negative = newer than theproffessorslaboratory's table.
    text.trim()
        .parse::<i64>()
        .ok()
        .filter(|&n| n != 0)
}

/// Resolve the managed game version without ever downgrading a newer `version.dat`.
pub fn resolve_managed_version_from(
    api_ver: Option<i64>,
    prof_signed: Option<i64>,
    temp_latest: impl FnOnce() -> Option<i64>,
    fallback_local: Option<i64>,
    allow_latest_file: bool,
) -> Option<i64> {
    if let Some(v) = api_ver.filter(|&v| v > 0) {
        return Some(v);
    }
    let local = fallback_local.filter(|&v| (1..1_000_000).contains(&v));
    if allow_latest_file {
        let shaggy = temp_latest().filter(|&s| s > 0);
        let prof = prof_signed.map(i64::abs).filter(|&p| p > 0);
        [shaggy, prof, local].into_iter().flatten().max()
    } else {
        let prof_exact = prof_signed.filter(|&p| p > 0);
        let prof_guess = prof_signed.map(i64::abs).filter(|&g| g > 0);
        if let Some(p) = prof_exact {
            return Some(local.map_or(p, |l| l.max(p)));
        }
        [local, prof_guess]
            .into_iter()
            .flatten()
            .max()
            .or_else(|| temp_latest().filter(|&s| s > 0))
    }
}

pub fn lookup_managed_version(
    buildtime: i64,
    fallback_local: Option<i64>,
    allow_latest_file: bool,
) -> Option<i64> {
    resolve_managed_version_from(
        fetch_shaggy_api_version(buildtime),
        fetch_professor_version_signed(buildtime),
        fetch_shaggy_temp_version,
        fallback_local,
        allow_latest_file,
    )
}

/// Reads a `version.dat` file (4-byte little-endian `u32`); `None` when missing or 0.
pub fn read_version_dat_file(path: &Path) -> Option<i64> {
    let b = std::fs::read(path).ok()?;
    let v = u32::from_le_bytes(b.get(..4)?.try_into().ok()?);
    (v > 0).then_some(v as i64)
}

/// Reads `appdata/version.dat` under `roots`.
pub fn read_version_dat(roots: &GameRoots) -> Option<i64> {
    read_version_dat_file(&roots.appdata.join("version.dat"))
}

/// Crash-safely writes a 4-byte little-endian `version.dat`, clearing any read-only attribute.
pub fn write_version_dat_file(path: &Path, version: i64) -> Result<()> {
    let v = u32::try_from(version)
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow!("invalid version {}", version))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perm = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        let _ = std::fs::set_permissions(path, perm);
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("version.dat")
    ));
    let bytes = v.to_le_bytes();
    let res = (|| -> Result<()> {
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        if std::fs::rename(&tmp, path).is_err() {
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            if std::fs::rename(&tmp, path).is_err() {
                let mut f = std::fs::File::create(path)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
            }
        }
        Ok(())
    })();
    if tmp.exists() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Writes `version.dat` inside `appdata/` and updates any existing copy in
/// `patchdata/` or `install_root/` so older tools never see a stale version.
pub fn write_version_dat(roots: &GameRoots, version: i64) -> Vec<PathBuf> {
    let mut targets = vec![roots.appdata.join("version.dat")];
    let patchdata_dat = roots.patchdata.join("version.dat");
    if patchdata_dat != targets[0] && patchdata_dat.exists() {
        targets.push(patchdata_dat);
    }
    let root_dat = roots.install_root.join("version.dat");
    if root_dat != targets[0] && root_dat.exists() && !targets.contains(&root_dat) {
        targets.push(root_dat);
    }
    let mut written = Vec::new();
    for path in targets {
        match write_version_dat_file(&path, version) {
            Ok(()) => {
                log::info!("[Patcher] Wrote version {} to {}", version, path.display());
                written.push(path);
            }
            Err(e) => {
                log::warn!("[Patcher] Could not write {}: {}", path.display(), e);
            }
        }
    }
    written
}

fn sync_version_after_patch(
    roots: &GameRoots,
    buildtime: f64,
    allow_latest_file: bool,
    log_msg: &dyn Fn(String),
) -> Option<i64> {
    let version = lookup_managed_version(
        buildtime.round() as i64,
        read_version_dat(roots),
        allow_latest_file,
    )?;
    if version > 0 {
        let written = write_version_dat(roots, version);
        if !written.is_empty() {
            log_msg(format!("Updated version.dat to v{}", version));
        }
    }
    Some(version)
}

pub fn zlib_decompress(data: &[u8]) -> std::io::Result<Vec<u8>> {
    zlib_decompress_max(data, MAX_MANIFEST_PLAIN)
}

/// zlib (or raw deflate after a 2-byte header) decompression that fails once the
/// output passes `max` bytes, so a small download can't expand without bound.
pub fn zlib_decompress_max(data: &[u8], max: u64) -> std::io::Result<Vec<u8>> {
    match read_max(flate2::read::ZlibDecoder::new(data), max) {
        Ok(out) => Ok(out),
        // Too large is final; any other zlib error may be a raw deflate stream.
        Err(e) if is_over_limit(&e) || data.len() <= 2 => Err(e),
        Err(_) => read_max(flate2::read::DeflateDecoder::new(&data[2..]), max),
    }
}

#[derive(Debug)]
struct OverLimit(u64);
impl std::fmt::Display for OverLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "data exceeds its {}-byte limit", self.0)
    }
}
impl std::error::Error for OverLimit {}

fn is_over_limit(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<OverLimit>())
}

/// Read all of `r`, failing with an [`OverLimit`] error once it passes `max` bytes.
fn read_max(r: impl Read, max: u64) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(std::io::Error::other(OverLimit(max)));
    }
    Ok(out)
}

/// Refuse a target reached through a junction or symlink below `root`: a planted
/// link must not redirect game file writes outside the game folder.
fn refuse_links(root: &Path, dest: &Path) -> Result<()> {
    let rel = dest.strip_prefix(root).map_err(|_| anyhow!("{} is outside {}", dest.display(), root.display()))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(_) => break, // not created yet: nothing below it exists either
        };
        #[cfg(windows)]
        let link = {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        };
        #[cfg(not(windows))]
        let link = meta.file_type().is_symlink();
        if link {
            return Err(anyhow!("The game folder contains a link at {}. Remove it before updating.", cur.display()));
        }
    }
    Ok(())
}

/// base64 → UTF-16LE → strip BOM and trailing control chars/spaces.
pub fn decode_path(key: &str) -> String {
    use base64::Engine;
    let bytes = match base64::engine::general_purpose::STANDARD.decode(key) {
        Ok(b) => b,
        Err(_) => return key.to_string(),
    };
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
        .trim_start_matches('\u{FEFF}')
        .trim_end_matches(|c: char| c.is_control() || c == ' ')
        .to_string()
}

/// Case-insensitive wildcard match (`*`, `?`) against the path or its file name.
pub fn is_ignored(path: &str, patterns: &[String]) -> bool {
    let norm = path.replace('\\', "/").to_lowercase();
    let name = norm.rsplit('/').next().unwrap_or(&norm).to_string();
    patterns.iter().any(|p| {
        let p = p.trim().replace('\\', "/").to_lowercase();
        !p.is_empty() && (wildcard(&p, &norm) || (!p.contains('/') && wildcard(&p, &name)))
    })
}

fn wildcard(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

fn is_hash(s: &str) -> bool {
    s.len() >= 32 && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn short(h: &str) -> &str {
    &h[..h.len().min(12)]
}

/// Legacy Hyddwn version format: `.../12345R/...` → 12345.
fn extract_version(url: &str) -> i32 {
    url.split('/')
        .filter_map(|seg| seg.strip_suffix('R'))
        .filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
        .find_map(|d| d.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_url_forced_to_nexon_https() {
        assert_eq!(
            secure_manifest_url("http://download2.nexon.net/Game/nxl/games/10200/10200.manifest.hash").unwrap(),
            "https://download2.nexon.net/Game/nxl/games/10200/10200.manifest.hash"
        );
        assert!(secure_manifest_url("http://download2.nexon.net:80/x").unwrap().starts_with("https://download2.nexon.net/"));
        assert!(secure_manifest_url("https://evil.example/nexon.net").is_err());
        assert!(secure_manifest_url("https://nexon.net.evil.example/x").is_err());
        assert!(secure_manifest_url("https://download2.nexon.net:8443/x").is_err());
        assert!(secure_manifest_url("ftp://download2.nexon.net/x").is_err());
    }

    #[test]
    fn fetch_part_rejects_bad_names_without_panicking() {
        let limiter = Limiter::new(1);
        for bad in ["", "a", "é", "éa0", "../x", "zz"] {
            let e = fetch_part(bad, &limiter).unwrap_err().to_string();
            assert!(e.contains("bad part name"), "{:?}: {}", bad, e);
        }
    }

    #[test]
    fn wildcard_ignore() {
        let pats = vec!["*.ini".to_string(), "package/mod_*.it".to_string()];
        assert!(is_ignored("appdata\\Options.INI", &pats));
        assert!(is_ignored("package\\mod_ui.it", &pats));
        assert!(!is_ignored("package\\data_001.it", &pats));
    }

    #[test]
    fn decode_utf16_bom_path() {
        use base64::Engine;
        let mut b = vec![0xFF, 0xFE];
        for u in "appdata\\Client.exe\0".encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        let key = base64::engine::general_purpose::STANDARD.encode(b);
        assert_eq!(decode_path(&key), "appdata\\Client.exe");
    }

    /// Live CDN round trip using the public (old) manifest; root-level files only.
    /// `cargo test --lib live_patch_small -- --ignored`
    #[test]
    #[ignore]
    fn live_patch_small() {
        let hash = CDN.get(format!("{}{}.manifest.hash", cdn_base(), auth::product_id())).send().unwrap().text().unwrap();
        let tmp = std::env::temp_dir().join(format!("mabi_live_{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("appdata")).unwrap();
        let roots = GameRoots::resolve(&tmp);
        let opts = PatchOptions {
            ignore: vec!["*/*".into()], // root files only (includes multi-part Client.exe)
            manifest_hash: Some(hash.trim().into()),
            max_workers: 4,
            ..Default::default()
        };
        let r = run_patcher(&roots, None, &opts, &|e| if let PatchEvent::Log { message } = e { println!("{}", message) }).unwrap();
        println!("need={} patched={} errors={:?}", r.need.len(), r.patched, r.errors);
        assert!(r.errors.is_empty() && r.patched > 0 && r.patched == r.need.len());
        assert_eq!(roots.local_hash().as_deref(), Some(hash.trim()));
        // Second run: nothing to do.
        let r2 = run_patcher(&roots, None, &opts, &|_| {}).unwrap();
        assert!(r2.need.is_empty() && r2.up_to_date);
        // Verify mode: recompress+SHA1 must accept the files we just wrote.
        let v = run_patcher(&roots, None, &PatchOptions { mode: PatchMode::Verify, ..opts.clone() }, &|_| {}).unwrap();
        assert!(v.need.is_empty(), "verify flagged good files: {:?}", v.need);
        // Corrupt one byte without changing the size → verify must catch it.
        let f = roots.appdata.join("unicows.dll");
        let mut b = std::fs::read(&f).unwrap();
        b[1000] ^= 0xFF;
        std::fs::write(&f, b).unwrap();
        let v = run_patcher(&roots, None, &PatchOptions { mode: PatchMode::Verify, ..opts.clone() }, &|_| {}).unwrap();
        assert_eq!(v.need.len(), 1);
        assert_eq!(v.patched, 1);
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn decompress_stops_at_limit() {
        use flate2::{write::ZlibEncoder, Compression};
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![0u8; 1 << 20]).unwrap();
        let small = enc.finish().unwrap();
        assert_eq!(zlib_decompress_max(&small, 1 << 20).unwrap().len(), 1 << 20);
        let err = zlib_decompress_max(&small, 1000).unwrap_err();
        assert!(is_over_limit(&err), "{}", err);
        assert!(read_max(&b"12345"[..], 4).is_err());
        assert_eq!(read_max(&b"1234"[..], 4).unwrap(), b"1234");
    }

    #[cfg(windows)]
    #[test]
    fn refuses_writes_through_junctions() {
        let base = std::env::temp_dir().join(format!("mabi_link_test_{}", std::process::id()));
        let root = base.join("game");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        assert!(refuse_links(&root, &root.join("data").join("a.it")).is_ok());
        let link = root.join("data");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"]).arg(&link).arg(&outside)
            .output().map(|o| o.status.success()).unwrap_or(false);
        if made {
            assert!(refuse_links(&root, &link.join("a.it")).is_err());
        }
        let _ = std::process::Command::new("cmd").args(["/C", "rmdir"]).arg(&link).output();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn manifest_drops_paths_outside_install() {
        use flate2::{write::ZlibEncoder, Compression};
        let json = serde_json::json!({ "buildtime": 1, "files": {
            "appdata\\Client.exe": { "fsize": 1, "objects": ["a"], "objects_fsize": [1] },
            "..\\..\\evil.dll": { "fsize": 1, "objects": ["b"], "objects_fsize": [1] },
            "C:\\Windows\\evil.dll": { "fsize": 1, "objects": ["c"], "objects_fsize": [1] },
            "\\abs.dll": { "fsize": 1, "objects": ["d"], "objects_fsize": [1] },
        }});
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json.to_string().as_bytes()).unwrap();
        let m = Manifest::parse("h", &enc.finish().unwrap()).unwrap();
        let paths: Vec<_> = m.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec![format!("appdata{}Client.exe", std::path::MAIN_SEPARATOR)]);
    }

    #[test]
    fn allow_list_matches_case_and_separator_insensitively() {
        let only = vec!["appdata/Client.exe".to_string(), "package\\data_001.it".to_string()];
        assert!(in_allow_list("appdata\\client.exe", &only));
        assert!(in_allow_list("package/data_001.it", &only));
        assert!(!in_allow_list("appdata\\other.dll", &only));
    }

    #[test]
    fn pause_returns_when_cancelled() {
        let pause = AtomicBool::new(true);
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(50));
                cancel.store(true, Ordering::Relaxed);
            });
            // Blocks on pause, then unblocks once cancel is set (not just pause clear).
            wait_if_paused(&pause, &cancel);
        });
        assert!(cancel.load(Ordering::Relaxed));
    }

    #[test]
    fn roots_from_any_folder() {
        let tmp = std::env::temp_dir().join(format!("mabi_roots_{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("appdata")).unwrap();
        std::fs::create_dir_all(tmp.join("patchdata")).unwrap();
        for p in [tmp.clone(), tmp.join("appdata"), tmp.join("patchdata"), tmp.join("appdata").join("Client.exe")] {
            let r = GameRoots::resolve(&p);
            assert_eq!(r.install_root, tmp);
            assert_eq!(r.patchdata, tmp.join("patchdata"));
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn parse_version_response_handles_plain_and_json() {
        assert_eq!(parse_version_response("517\n"), Some(517));
        assert_eq!(parse_version_response("-517"), Some(517));
        assert_eq!(parse_version_response(r#"{"version": 517}"#), Some(517));
        assert_eq!(parse_version_response(r#"{"managed_version": "518"}"#), Some(518));
        assert_eq!(parse_version_response("ERROR"), None);
        assert_eq!(parse_version_response("0"), None);
        assert_eq!(parse_version_response(r#"{"version": 0}"#), None);
    }

    #[test]
    fn resolve_managed_version_respects_priority_and_never_downgrades_local() {
        // Own API wins immediately without needing the temp file.
        assert_eq!(
            resolve_managed_version_from(Some(518), Some(-515), || Some(517), Some(515), true),
            Some(518)
        );
        // Older local install with exact positive professor match is NOT clobbered by MABIVERSION.txt.
        assert_eq!(
            resolve_managed_version_from(None, Some(515), || Some(517), Some(514), false),
            Some(515)
        );
        // Logged-out startup does not downgrade an already-updated version.dat when professor lags.
        assert_eq!(
            resolve_managed_version_from(None, Some(516), || Some(517), Some(517), false),
            Some(517)
        );
        // Latest build with stale negative professor guess uses MABIVERSION.txt.
        assert_eq!(
            resolve_managed_version_from(None, Some(-515), || Some(517), None, true),
            Some(517)
        );
        // Latest build never downgrades version.dat if MABIVERSION.txt is unreachable and professor lags.
        assert_eq!(
            resolve_managed_version_from(None, Some(516), || None, Some(517), true),
            Some(517)
        );
        // Older/non-latest local install: keep local version.dat when professor fails,
        // and lift stale local version.dat (e.g. 484) up to professor's lower bound when negative.
        assert_eq!(
            resolve_managed_version_from(None, None, || Some(517), Some(514), false),
            Some(514)
        );
        assert_eq!(
            resolve_managed_version_from(None, Some(-515), || Some(517), Some(484), false),
            Some(515)
        );
        assert_eq!(
            resolve_managed_version_from(None, Some(-515), || Some(517), Some(517), false),
            Some(517)
        );
    }

    #[test]
    fn write_version_dat_clears_readonly_and_syncs_patchdata_copy() {
        let tmp = std::env::temp_dir().join(format!("mabi_verdat_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("appdata")).unwrap();
        std::fs::create_dir_all(tmp.join("patchdata")).unwrap();
        let app_dat = tmp.join("appdata").join("version.dat");
        let patch_dat = tmp.join("patchdata").join("version.dat");
        std::fs::write(&app_dat, 484u32.to_le_bytes()).unwrap();
        let mut perm = std::fs::metadata(&app_dat).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(&app_dat, perm).unwrap();
        std::fs::write(&patch_dat, 508u32.to_le_bytes()).unwrap();

        let roots = GameRoots::resolve(&tmp);
        let written = write_version_dat(&roots, 517);
        assert_eq!(written.len(), 2);
        assert_eq!(read_version_dat(&roots), Some(517));
        assert_eq!(read_version_dat_file(&patch_dat), Some(517));
        assert!(!tmp.join("appdata").join("version.dat.tmp").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn protects_custom_nps64_dll_and_dat_from_overwrite() {
        let tmp = std::env::temp_dir().join(format!("mabi_nps64_prot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let dll = tmp.join("nps64.dll");
        let dat = tmp.join("nps64.dat");
        let other = tmp.join("Client.exe");

        // Regular nps64.dll without .dat or custom markers is not protected
        std::fs::write(&dll, b"MZ_NEXON_ORIGINAL").unwrap();
        std::fs::write(&other, b"nps64.dat").unwrap();
        assert!(!is_protected_nps64(&dll));
        assert!(!is_protected_nps64(&other));

        // Presence of nps64.dat protects nps64.dll
        std::fs::write(&dat, b"MZ_DAT").unwrap();
        assert!(is_protected_nps64(&dll));

        // Even without nps64.dat, LibLoader/Auryn markers in nps64.dll protect it
        let _ = std::fs::remove_file(&dat);
        std::fs::write(&dll, b"MZ...LibLoader...nps64.dat").unwrap();
        assert!(is_protected_nps64(&dll));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
