// Multi-account profile manager.
//
// Profiles store per-account launcher configuration and session tokens so
// users can switch between Nexon accounts or Mabinogi installs without
// re-entering credentials each time.
//
// Storage: JSON file at %APPDATA%\mabi-patcher\profiles.json (Windows)
// or ~/.config/mabi-patcher/profiles.json (Linux/Mac — future use).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

// ── Profile model ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    /// UUID v4 — stable identifier across renames.
    pub id: String,
    /// User-visible display name (e.g. "Main Account", "Alt").
    pub name: String,
    /// Nexon email address.
    pub email: String,
    /// NxLSession cookie — empty if not remembered.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_token: String,
    /// Seconds until session_token expires (unix epoch).
    #[serde(default)]
    pub session_expires_at: u64,
    /// Unix time the user last signed in (browser, email or import). Session
    /// checks and renewals keep it, so the GUI can show time signed in.
    #[serde(default)]
    pub session_started_at: u64,
    /// Mabinogi installation directory containing Client.exe.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_dir: String,
    /// Whether to auto-login with saved session on profile selection.
    #[serde(default)]
    pub auto_login: bool,
    /// Unix timestamp of profile creation.
    pub created_at: u64,
    /// Unix timestamp of last login.
    #[serde(default)]
    pub last_login_at: u64,
    /// Profile origin: "nexon", "hyddwn", "kanan", or "manual".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_type: String,
    /// External launcher this profile was imported from (e.g. "nexon_launcher", "hyddwn", "kanan"),
    /// or empty for profiles managed directly by mabi-patcher.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub imported_from: String,
    /// Per-profile device-id tag (a per-profile DeviceId). Hashed with the
    /// machine id to form this profile's deviceId, so two profiles never share
    /// one (which would make them invalidate each other). Empty = the legacy
    /// machine-only id, so pre-existing profiles keep working unchanged.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_tag: String,
    /// Login server IP (for custom/private servers).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub login_ip: String,
    /// Login server port.
    #[serde(default)]
    pub login_port: u16,
    /// Chat server IP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chat_ip: String,
    /// Chat server port.
    #[serde(default)]
    pub chat_port: u16,
    /// Whether this profile uses the official Nexon servers.
    #[serde(default)]
    pub is_official: bool,
    /// Full cookie session (AToken/g_AToken/NexonUserID...). Needed for browser/SSO
    /// accounts, which can't be refreshed from NxLSession alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<crate::launcher::auth::NexonSession>,
}

impl Profile {
    pub fn new(name: &str, email: &str) -> Self {
        Self {
            id: new_uuid(),
            name: name.to_string(),
            email: email.to_string(),
            session_token: String::new(),
            session_expires_at: 0,
            session_started_at: 0,
            client_dir: String::new(),
            auto_login: false,
            created_at: unix_now(),
            last_login_at: 0,
            profile_type: "nexon".to_string(),
            imported_from: String::new(),
            // New profiles get a distinct device-id tag (their name); legacy
            // profiles loaded from disk keep the empty tag → machine-only id.
            device_tag: name.to_string(),
            login_ip: String::new(),
            login_port: 0,
            chat_ip: String::new(),
            chat_port: 0,
            is_official: true,
            session: None,
        }
    }

    /// This profile's deviceId: the machine id hashed with [`Self::device_tag`].
    /// An empty tag yields the legacy machine-only id.
    pub fn device_id(&self) -> String {
        crate::launcher::auth::device_id(&self.device_tag)
    }

    /// True when the stored session is known to have expired (its recorded
    /// expiry has passed). An unknown expiry (0) is never "expired": callers
    /// then try the session and let the server decide.
    pub fn session_expired(&self) -> bool {
        self.session_expires_at != 0 && unix_now() >= self.session_expires_at
    }

    /// A stored session that is not known to be expired. An unknown expiry (0)
    /// counts as valid: Nexon decides when the session is used.
    /// A new sign-in at `now`: the signed-in clock restarts, and the previous
    /// session's expiry is cleared (the following [`Self::apply_session`] sets the real one).
    pub fn apply_login(&mut self, now: u64) {
        self.session_started_at = now;
        self.session_expires_at = 0;
    }

    /// Store `session` at `now`. `expires_in_secs` 0 = unknown: the expiry of an
    /// in-place refresh is used if one happened, else the stored expiry is kept.
    pub fn apply_session(&mut self, session: &crate::launcher::auth::NexonSession, expires_in_secs: i32, now: u64) {
        self.session_token = session.session_token.clone();
        let expires_in_secs = if expires_in_secs > 0 {
            expires_in_secs
        } else {
            session.refreshed_expires_in.unwrap_or(0)
        };
        self.session = Some(crate::launcher::auth::NexonSession { refreshed_expires_in: None, ..session.clone() });
        if expires_in_secs > 0 {
            self.session_expires_at = now + expires_in_secs as u64;
        }
        // Profiles saved before session_started_at existed: start from the last login.
        if self.session_started_at == 0 {
            self.session_started_at = if self.last_login_at > 0 { self.last_login_at } else { now };
        }
        self.last_login_at = now;
    }

    pub fn is_session_valid(&self) -> bool {
        !self.session_token.is_empty() && {
            let now = unix_now();
            // Allow a 60-second grace window for clock skew
            self.session_expires_at == 0 || self.session_expires_at > now.saturating_sub(60)
        }
    }

    /// External launcher this profile was imported from, if any.
    pub fn imported_source(&self) -> Option<&str> {
        if !self.imported_from.is_empty() {
            Some(self.imported_from.as_str())
        } else if matches!(self.profile_type.as_str(), "nexon_launcher" | "hyddwn" | "kanan") {
            Some(self.profile_type.as_str())
        } else if self.profile_type == "nexon"
            && self.email.is_empty()
            && self.name == "Nexon NA (Official)"
        {
            Some("nexon_launcher")
        } else {
            None
        }
    }

    pub fn is_launcher_imported(&self) -> bool {
        self.imported_source().is_some()
    }
}

// ── Profile store ─────────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    pub profiles: Vec<Profile>,
    /// ID of the last-used profile (auto-selected on launch).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_id: String,
}

/// Session secret kept in the OS keychain instead of profiles.json: the
/// NxLSession token and the full session struct. Matches the reference launcher's cookie blob.
#[derive(Serialize, Deserialize, Default)]
struct KeySecret {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    session_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<crate::launcher::auth::NexonSession>,
}

impl ProfileStore {
    pub fn load() -> Result<Self> {
        let path = profiles_path()?;
        Self::load_from(&path, crate::launcher::keystore::available())
    }

    fn load_from(path: &Path, use_keystore: bool) -> Result<Self> {
        let bak = path.with_extension("json.bak");
        let prev = path.with_extension("json.prev");
        let mut store: Option<ProfileStore> = None;
        let mut recovered_from_backup = false;

        if path.exists() {
            match std::fs::read_to_string(path)
                .map_err(|e| anyhow!("{}", e))
                .and_then(|text| serde_json::from_str::<ProfileStore>(&text).map_err(|e| anyhow!("{}", e)))
            {
                Ok(s) => store = Some(s),
                Err(e) => {
                    log::warn!("[Profile] {} is corrupt ({}); attempting recovery", path.display(), e);
                    let quarantine = path.with_extension(format!("json.corrupt.{}", unix_now()));
                    if std::fs::rename(path, &quarantine).is_err() {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        }

        if store.is_none() {
            for candidate in [&bak, &prev] {
                if !candidate.exists() {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(candidate) {
                    if let Ok(s) = serde_json::from_str::<ProfileStore>(&text) {
                        log::info!("[Profile] Recovered profiles from {}", candidate.display());
                        store = Some(s);
                        recovered_from_backup = true;
                        break;
                    }
                }
            }
        }

        let mut store = store.unwrap_or_default();
        // Keychain-backed sessions: hydrate secrets out of the OS store, and
        // transparently migrate any plaintext tokens still sitting in the file.
        let mut has_plaintext = false;
        if use_keystore {
            for p in &mut store.profiles {
                if !p.session_token.is_empty() || p.session.is_some() {
                    // Plaintext secret still in the file: migrated below.
                    has_plaintext = true;
                } else if let Some(blob) = crate::launcher::keystore::load_secret(&p.id) {
                    if let Ok(secret) = serde_json::from_str::<KeySecret>(&blob) {
                        p.session_token = secret.session_token;
                        p.session = secret.session;
                    }
                }
            }
        }
        if recovered_from_backup || has_plaintext {
            // Restore recovered backup (or rewrite after migrating plaintext secrets).
            // Non-fatal if the rewrite fails (in-memory store is already usable).
            let _ = store.write_file_to(path, use_keystore);
        }
        Ok(store)
    }

    pub fn save(&self) -> Result<()> {
        let path = profiles_path()?;
        self.write_file_to(&path, crate::launcher::keystore::available())
    }

    /// Write profiles.json crash-safely with a flushed `.tmp`, `.bak` backup of the
    /// previous valid file, and atomic replace. When `strip_secrets` is set
    /// (keychain available), session tokens are written to the keychain and blanked.
    fn write_file_to(&self, path: &Path, strip_secrets: bool) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = if strip_secrets {
            serde_json::to_string_pretty(&self.stripped_copy(crate::launcher::keystore::store_secret))?
        } else {
            serde_json::to_string_pretty(self)?
        };

        if path.exists() {
            if let Ok(existing_bytes) = std::fs::read(path) {
                if serde_json::from_slice::<ProfileStore>(&existing_bytes).is_ok() {
                    let bak_tmp = path.with_extension("json.bak.tmp");
                    let bak = path.with_extension("json.bak");
                    if let Err(e) = write_synced(&bak_tmp, &existing_bytes).and_then(|()| atomic_replace(&bak_tmp, &bak)) {
                        log::warn!("[Profile] Failed to update backup {}: {}", bak.display(), e);
                        let _ = std::fs::remove_file(&bak_tmp);
                    }
                }
            }
        }

        let tmp = path.with_extension("json.tmp");
        write_synced(&tmp, json.as_bytes())?;
        if let Err(e) = atomic_replace(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    /// Persist each profile's secret via `store` (the keychain) and return a
    /// copy for profiles.json. Only profiles whose own write succeeded have
    /// their secrets blanked; any other keeps them in the file, so a failed
    /// keychain write never loses a session.
    fn stripped_copy(&self, mut store: impl FnMut(&str, &str) -> Result<(), String>) -> ProfileStore {
        let mut out = ProfileStore { active_id: self.active_id.clone(), profiles: Vec::with_capacity(self.profiles.len()) };
        for p in &self.profiles {
            let mut copy = p.clone();
            if !p.session_token.is_empty() || p.session.is_some() {
                let secret = KeySecret { session_token: p.session_token.clone(), session: p.session.clone() };
                let stored = serde_json::to_string(&secret)
                    .map_err(|e| e.to_string())
                    .and_then(|blob| store(&p.id, &blob))
                    .is_ok();
                if stored {
                    copy.session_token = String::new();
                    copy.session = None;
                }
            }
            out.profiles.push(copy);
        }
        out
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Profile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn upsert(&mut self, profile: Profile) {
        if let Some(existing) = self.get_mut(&profile.id) {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
    }

    pub fn delete(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.active_id == id {
            self.active_id = self.profiles.first().map(|p| p.id.clone()).unwrap_or_default();
        }
        self.profiles.len() < before
    }

    pub fn active(&self) -> Option<&Profile> {
        if self.active_id.is_empty() {
            self.profiles.first()
        } else {
            self.get(&self.active_id)
        }
    }
}

// ── Public operations ─────────────────────────────────────────────────────────

/// List all saved profiles (without exposing session tokens).
pub fn list_profiles() -> Result<Vec<ProfileSummary>> {
    let store = ProfileStore::load()?;
    Ok(store.profiles.iter().map(ProfileSummary::from).collect())
}

/// Create or update a profile. Returns the profile ID.
pub fn save_profile(profile: Profile) -> Result<String> {
    let mut store = ProfileStore::load()?;
    let id = profile.id.clone();
    store.upsert(profile);
    store.save()?;
    Ok(id)
}

/// Delete a profile by ID.
pub fn delete_profile(id: &str) -> Result<bool> {
    let mut store = ProfileStore::load()?;
    let deleted = store.delete(id);
    if deleted {
        // Remove the keychain-held session too, so it doesn't linger.
        crate::launcher::keystore::delete_secret(id);
    }
    store.save()?;
    Ok(deleted)
}

/// Load the full profile (including session token) by ID.
pub fn load_profile(id: &str) -> Result<Profile> {
    let store = ProfileStore::load()?;
    store.get(id).cloned().ok_or_else(|| anyhow!("Profile '{}' not found", id))
}

/// Set the active profile and persist.
pub fn set_active_profile(id: &str) -> Result<()> {
    let mut store = ProfileStore::load()?;
    if store.get(id).is_none() {
        return Err(anyhow!("Profile '{}' not found", id));
    }
    store.active_id = id.to_string();
    store.save()
}

/// Update session token + expiry on a profile after login.
pub fn update_session(id: &str, session_token: &str, expires_in_secs: i32) -> Result<()> {
    let mut store = ProfileStore::load()?;
    let profile = store.get_mut(id).ok_or_else(|| anyhow!("Profile '{}' not found", id))?;
    profile.session_token = session_token.to_string();
    // Keep the stored full session in step, so it doesn't override the newer token.
    if let Some(s) = profile.session.as_mut() {
        s.session_token = session_token.to_string();
    }
    // 0 = Nexon gave no expiry: keep it unknown.
    profile.session_expires_at = if expires_in_secs > 0 { unix_now() + expires_in_secs as u64 } else { 0 };
    profile.last_login_at = unix_now();
    store.save()
}

/// Record a new sign-in on a profile: the signed-in clock restarts, and an expiry
/// left from the previous session is cleared (the next save sets the real one).
pub fn mark_login(id: &str) -> Result<()> {
    let mut store = ProfileStore::load()?;
    let profile = store.get_mut(id).ok_or_else(|| anyhow!("Profile not found: {}", id))?;
    profile.apply_login(unix_now());
    store.save()
}

/// Store a full session (and its NxLSession) on a profile after login/refresh.
pub fn save_session(id: &str, session: &crate::launcher::auth::NexonSession, expires_in_secs: i32) -> Result<()> {
    let mut store = ProfileStore::load()?;
    let profile = store.get_mut(id).ok_or_else(|| anyhow!("Profile not found: {}", id))?;
    profile.apply_session(session, expires_in_secs, unix_now());
    store.save()
}

/// [`save_session`] for a fresh login or import: the signed-in clock restarts
/// ([`mark_login`]) and the new session is stored, in one save.
pub fn save_login(id: &str, session: &crate::launcher::auth::NexonSession, expires_in_secs: i32) -> Result<()> {
    let mut store = ProfileStore::load()?;
    let profile = store.get_mut(id).ok_or_else(|| anyhow!("Profile not found: {}", id))?;
    let now = unix_now();
    profile.apply_login(now);
    profile.apply_session(session, expires_in_secs, now);
    store.save()
}

// ── Summary (safe for IPC — no session token) ─────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub email: String,
    pub client_dir: String,
    pub auto_login: bool,
    pub has_session: bool,
    pub session_valid: bool,
    /// Unix time the stored session (NxLSession) expires; 0 = unknown / none.
    #[serde(default)]
    pub session_expires_at: u64,
    /// Unix time of the last sign-in; 0 = unknown / none.
    #[serde(default)]
    pub session_started_at: u64,
    pub created_at: u64,
    pub last_login_at: u64,
    pub profile_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub imported_from: String,
    #[serde(default)]
    pub is_launcher_imported: bool,
    pub login_ip: String,
    pub login_port: u16,
    pub chat_ip: String,
    pub chat_port: u16,
    pub is_official: bool,
}

impl From<&Profile> for ProfileSummary {
    fn from(p: &Profile) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            email: p.email.clone(),
            client_dir: p.client_dir.clone(),
            auto_login: p.auto_login,
            has_session: !p.session_token.is_empty(),
            session_valid: p.is_session_valid(),
            session_expires_at: if p.session_token.is_empty() { 0 } else { p.session_expires_at },
            session_started_at: if p.session_token.is_empty() { 0 } else { p.session_started_at },
            created_at: p.created_at,
            last_login_at: p.last_login_at,
            profile_type: p.profile_type.clone(),
            imported_from: p.imported_source().unwrap_or("").to_string(),
            is_launcher_imported: p.is_launcher_imported(),
            login_ip: p.login_ip.clone(),
            login_port: p.login_port,
            chat_ip: p.chat_ip.clone(),
            chat_port: p.chat_port,
            is_official: p.is_official,
        }
    }
}

/// Compact time left until `expires_at` (unix seconds) at `now`: "29d 4h",
/// "2h 15m", "45m", "<1m" or "Expired". `None` when the expiry is unknown (0).
/// The GUI shows the same countdown (gui/src/app.ts `formatExpiry`).
pub fn format_expiry(expires_at: u64, now: u64) -> Option<String> {
    if expires_at == 0 {
        return None;
    }
    if now >= expires_at {
        return Some("Expired".into());
    }
    let left = expires_at - now;
    let (d, h, m) = (left / 86_400, left % 86_400 / 3_600, left % 3_600 / 60);
    Some(if d > 0 {
        format!("{}d {}h", d, h)
    } else if h > 0 {
        format!("{}h {}m", h, m)
    } else if m > 0 {
        format!("{}m", m)
    } else {
        "<1m".into()
    })
}

/// [`format_expiry`] of this profile's session, now.
pub fn session_time_left(p: &Profile) -> Option<String> {
    format_expiry(p.session_expires_at, unix_now())
}

// ── Storage path ──────────────────────────────────────────────────────────────

fn profiles_path() -> Result<PathBuf> {
    Ok(data_dir().join("profiles.json"))
}

/// `%APPDATA%\mabi-patcher` on Windows, `~/.config/mabi-patcher` elsewhere.
pub fn data_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."))
    } else {
        dirs_next()
    };
    base.join("mabi-patcher")
}

#[cfg(windows)]
fn dirs_next() -> PathBuf { PathBuf::from(".") }
#[cfg(not(windows))]
fn dirs_next() -> PathBuf {
    std::env::var("HOME")
        .map(|h| PathBuf::from(h).join(".config"))
        .unwrap_or_else(|_| PathBuf::from("."))
}

// ── Utilities ─────────────────────────────────────────────────────────────────

fn write_synced(dest: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(dest)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn atomic_replace(tmp: &Path, dest: &Path) -> Result<()> {
    let prev = dest.with_extension("json.prev");
    if prev.exists() {
        let _ = std::fs::remove_file(&prev);
    }
    let had_dest = dest.exists();
    if had_dest {
        std::fs::rename(dest, &prev)?;
    }
    if let Err(e) = std::fs::rename(tmp, dest) {
        if had_dest {
            let _ = std::fs::rename(&prev, dest);
        }
        return Err(e.into());
    }
    if had_dest {
        let _ = std::fs::remove_file(&prev);
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn new_uuid() -> String {
    // Simple UUID v4 without external crate.
    // Seeds with the time in nanoseconds, the pid, a per-process counter and a stack
    // address, so ids created in the same second (or the same call site) differ.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = nanos.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    let dummy = 0u64;
    let addr = &dummy as *const _ as u64;
    let seed = (t ^ addr ^ ((std::process::id() as u64) << 32) ^ count.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
    let mut state = seed;
    let mut next = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xff) as u8
    };
    let mut b = [0u8; 16];
    for byte in &mut b { *byte = next(); }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_countdown_format() {
        let now = 1_700_000_000;
        assert_eq!(format_expiry(0, now), None);
        assert_eq!(format_expiry(now - 5, now).as_deref(), Some("Expired"));
        assert_eq!(format_expiry(now, now).as_deref(), Some("Expired"));
        assert_eq!(format_expiry(now + 30, now).as_deref(), Some("<1m"));
        assert_eq!(format_expiry(now + 45 * 60 + 59, now).as_deref(), Some("45m"));
        assert_eq!(format_expiry(now + 2 * 3600 + 15 * 60, now).as_deref(), Some("2h 15m"));
        assert_eq!(format_expiry(now + 3600, now).as_deref(), Some("1h 0m"));
        assert_eq!(format_expiry(now + 29 * 86400 + 4 * 3600 + 59 * 60, now).as_deref(), Some("29d 4h"));
        assert_eq!(format_expiry(now + 86400, now).as_deref(), Some("1d 0h"));
    }

    #[test]
    fn session_expired_only_when_known() {
        let mut p = Profile::new("x", "x@example.com");
        assert!(!p.session_expired(), "unknown expiry");
        p.session_expires_at = unix_now() - 10;
        assert!(p.session_expired());
        p.session_expires_at = unix_now() + 3600;
        assert!(!p.session_expired());
        p.session_token = "tok".into();
        assert_eq!(ProfileSummary::from(&p).session_expires_at, p.session_expires_at);
        p.session_token.clear();
        assert_eq!(ProfileSummary::from(&p).session_expires_at, 0, "no session, no countdown");
    }

    fn test_session(token: &str) -> crate::launcher::auth::NexonSession {
        let mut s = crate::launcher::auth::NexonSession::default();
        s.session_token = token.into();
        s
    }

    #[test]
    fn unknown_expiry_counts_as_valid() {
        let mut p = Profile::new("x", "x@example.com");
        assert!(!p.is_session_valid(), "no token");
        p.session_token = "tok".into();
        assert!(p.is_session_valid(), "token, unknown expiry");
        p.session_expires_at = unix_now() - 3600;
        assert!(!p.is_session_valid(), "known and past");
    }

    #[test]
    fn login_with_unknown_expiry_clears_old_expiry_and_starts_clock() {
        let mut p = Profile::new("x", "x@example.com");
        p.apply_session(&test_session("old"), 3600, 1_000);
        assert_eq!(p.session_expires_at, 4_600);
        p.apply_login(9_000);
        p.apply_session(&test_session("new"), 0, 9_000);
        assert_eq!(p.session_expires_at, 0, "no stale expiry from the old session");
        assert_eq!(p.session_started_at, 9_000);
        assert!(p.is_session_valid());
    }

    #[test]
    fn renewal_keeps_signed_in_clock() {
        let mut p = Profile::new("x", "x@example.com");
        p.apply_login(1_000);
        p.apply_session(&test_session("a"), 28_740, 1_000);
        p.apply_session(&test_session("b"), 0, 5_000);
        assert_eq!(p.session_started_at, 1_000, "restore/refresh keeps the clock");
        assert_eq!(p.session_expires_at, 29_740, "unknown keeps the stored expiry");
        assert_eq!(p.last_login_at, 5_000);
    }

    #[test]
    fn legacy_profile_clock_starts_at_last_login() {
        let mut p = Profile::new("x", "x@example.com");
        p.last_login_at = 2_000;
        p.apply_session(&test_session("a"), 0, 7_000);
        assert_eq!(p.session_started_at, 2_000);
        let mut fresh = Profile::new("y", "y@example.com");
        fresh.apply_session(&test_session("a"), 0, 7_000);
        assert_eq!(fresh.session_started_at, 7_000, "first save ever");
    }

    #[test]
    fn summary_hides_times_without_a_session() {
        let mut p = Profile::new("x", "x@example.com");
        p.apply_login(1_000);
        p.apply_session(&test_session("a"), 100, 1_000);
        assert_eq!(ProfileSummary::from(&p).session_started_at, 1_000);
        p.session_token.clear();
        let s = ProfileSummary::from(&p);
        assert_eq!((s.session_started_at, s.session_expires_at), (0, 0), "not logged in = 0");
    }

    #[test]
    fn stripped_copy_keeps_secrets_whose_keychain_write_failed() {
        let mut ok = Profile::new("ok", "a@example.com");
        ok.session_token = "tok-a".into();
        let mut bad = Profile::new("bad", "b@example.com");
        bad.session_token = "tok-b".into();
        let none = Profile::new("none", "c@example.com");
        let bad_id = bad.id.clone();
        let store = ProfileStore { profiles: vec![ok, bad, none], active_id: String::new() };

        let mut written = Vec::new();
        let out = store.stripped_copy(|id, blob| {
            if id == bad_id { return Err("blob too large".into()); }
            written.push((id.to_string(), blob.to_string()));
            Ok(())
        });

        assert_eq!(out.profiles[0].session_token, "", "stored secret is blanked");
        assert_eq!(out.profiles[1].session_token, "tok-b", "failed write keeps the secret in the file");
        assert_eq!(out.profiles[2].session_token, "");
        assert_eq!(written.len(), 1, "profiles without a secret are not written");
        assert!(written[0].1.contains("tok-a"));
    }

    #[test]
    fn launcher_imported_origin_detection() {
        let mut p1 = Profile::new("Custom Imported", "");
        p1.imported_from = "nexon_launcher".into();
        assert_eq!(p1.imported_source(), Some("nexon_launcher"));
        assert!(p1.is_launcher_imported());
        let s1 = ProfileSummary::from(&p1);
        assert_eq!(s1.imported_from, "nexon_launcher");
        assert!(s1.is_launcher_imported);

        let mut legacy = Profile::new("Nexon NA (Official)", "");
        legacy.profile_type = "nexon".into();
        assert_eq!(legacy.imported_source(), Some("nexon_launcher"));
        assert!(legacy.is_launcher_imported());

        let mut hyddwn = Profile::new("MyServer", "");
        hyddwn.profile_type = "hyddwn".into();
        assert_eq!(hyddwn.imported_source(), Some("hyddwn"));
        assert!(hyddwn.is_launcher_imported());

        let manual = Profile::new("Main", "user@example.com");
        assert_eq!(manual.imported_source(), None);
        assert!(!manual.is_launcher_imported());
        let s_manual = ProfileSummary::from(&manual);
        assert_eq!(s_manual.imported_from, "");
        assert!(!s_manual.is_launcher_imported);
    }

    #[test]
    fn write_creates_backup_and_recovers_from_nul_corruption() {
        let dir = std::env::temp_dir().join(format!("mabi-profile-bak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");

        let mut store = ProfileStore::default();
        let p1 = Profile::new("First", "a@example.com");
        store.active_id = p1.id.clone();
        store.upsert(p1);
        store.write_file_to(&path, false).unwrap();
        assert!(!path.with_extension("json.bak").exists());

        // Second save creates .bak from the first valid profiles.json.
        let p2 = Profile::new("Second", "b@example.com");
        store.upsert(p2);
        store.write_file_to(&path, false).unwrap();
        assert!(path.with_extension("json.bak").is_file());

        // Simulate NTFS NUL-corruption of profiles.json.
        std::fs::write(&path, vec![0u8; 1620]).unwrap();
        let recovered = ProfileStore::load_from(&path, false).unwrap();
        assert_eq!(recovered.profiles.len(), 1);
        assert_eq!(recovered.profiles[0].name, "First");
        // Corrupt file was quarantined and profiles.json was restored.
        let corrupt_files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt."))
            .collect();
        assert_eq!(corrupt_files.len(), 1);
        assert!(serde_json::from_str::<ProfileStore>(&std::fs::read_to_string(&path).unwrap()).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_without_backup_quarantines_and_starts_fresh() {
        let dir = std::env::temp_dir().join(format!("mabi-profile-nul-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");

        std::fs::write(&path, vec![0u8; 1620]).unwrap();
        let mut store = ProfileStore::load_from(&path, false).unwrap();
        assert!(store.profiles.is_empty());
        assert!(!path.exists());

        let corrupt_files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt."))
            .collect();
        assert_eq!(corrupt_files.len(), 1);

        // Immediately saving a new profile succeeds cleanly.
        let p = Profile::new("Recovered", "");
        store.upsert(p);
        store.write_file_to(&path, false).unwrap();
        let reloaded = ProfileStore::load_from(&path, false).unwrap();
        assert_eq!(reloaded.profiles.len(), 1);
        assert_eq!(reloaded.profiles[0].name, "Recovered");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
