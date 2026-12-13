// Remembers session imports that came back expired, so the history is visible.
//
// A flag means "this source produced a session that could no longer be refreshed".
// It is ADVISORY: the caller (import_or_refresh_nexon_launcher_session) records the
// flag and still attempts the import when the user asks for one -- a stale flag must
// never make the launcher look broken. The flag expires by itself, and a successful
// import clears it.
//
// A flag records the source's file modification time and the target profile's
// session expiry, so "is this the same dead session?" can be answered:
//   - the source file changed (the user logged in to that launcher again),
//   - the profile's own session expiry changed, or
//   - the flag is simply old (MAX_BLOCK_AGE_SECS). A stuck flag used to block
//     imports forever, which made the launcher look broken even after clearing
//     its cache; expiring it keeps the record useful without trapping a user.
// The public helpers below answer that question; callers decide what to do.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// How long a flag may block an import. Nexon's launcher only rewrites its
/// cookie store when the user actually signs in, so an unchanged file says very
/// little after a couple of hours -- trying again is cheaper than staying stuck.
pub const MAX_BLOCK_AGE_SECS: u64 = 2 * 60 * 60;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Flag {
    /// Source file mtime (unix seconds) when the expired session was imported.
    pub source_mtime: u64,
    /// Target profile's `session_expires_at` at that time (0 = none).
    pub profile_expires_at: u64,
    /// When the flag was set (unix seconds). 0 = written by an older build, so
    /// its age is unknown and it must not block anything.
    pub flagged_at: u64,
}

fn store_path() -> PathBuf {
    crate::launcher::profile::data_dir().join("import_flags.json")
}

fn load() -> HashMap<String, Flag> {
    std::fs::read_to_string(store_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save(map: &HashMap<String, Flag>) {
    let path = store_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string_pretty(map) {
        let _ = std::fs::write(path, text);
    }
}

/// Current time in unix seconds (0 when the clock is before the epoch).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Modification time of `path` in unix seconds (0 when unreadable).
pub fn file_mtime(path: &Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether `flag` is still young enough to be trusted.
pub fn is_fresh(flag: &Flag, now: u64) -> bool {
    flag.flagged_at > 0 && now.saturating_sub(flag.flagged_at) < MAX_BLOCK_AGE_SECS
}

/// Whether `flag` still blocks an import given the source's current mtime and
/// the profile's current session expiry.
pub fn blocks(flag: &Flag, source_mtime: u64, profile_expires_at: u64) -> bool {
    is_fresh(flag, now_secs())
        && source_mtime <= flag.source_mtime
        && profile_expires_at == flag.profile_expires_at
}

/// The flag blocking an import from `source`, if any.
pub fn blocked(source: &str, source_mtime: u64, profile_expires_at: u64) -> Option<Flag> {
    load().get(source).copied().filter(|f| blocks(f, source_mtime, profile_expires_at))
}

/// Record that `source` produced an expired session.
pub fn flag(source: &str, source_mtime: u64, profile_expires_at: u64) {
    let mut map = load();
    let flagged_at = now_secs();
    map.insert(source.to_string(), Flag { source_mtime, profile_expires_at, flagged_at });
    save(&map);
}

/// Forget the flag for `source` (after a good import).
pub fn clear(source: &str) {
    let mut map = load();
    if map.remove(source).is_some() {
        save(&map);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_source_and_profile_stay_blocked() {
        let f = Flag { source_mtime: 100, profile_expires_at: 500, flagged_at: now_secs() };
        assert!(blocks(&f, 100, 500));
    }

    #[test]
    fn newer_source_file_unblocks() {
        let f = Flag { source_mtime: 100, profile_expires_at: 500, flagged_at: now_secs() };
        assert!(!blocks(&f, 101, 500));
    }

    #[test]
    fn changed_profile_expiry_unblocks() {
        let f = Flag { source_mtime: 100, profile_expires_at: 500, flagged_at: now_secs() };
        assert!(!blocks(&f, 100, 900));
    }

    #[test]
    fn stale_flag_expires() {
        let f = Flag {
            source_mtime: 100,
            profile_expires_at: 500,
            flagged_at: now_secs().saturating_sub(MAX_BLOCK_AGE_SECS + 1),
        };
        assert!(!blocks(&f, 100, 500), "an old flag must not block imports forever");
    }

    #[test]
    fn legacy_flag_without_timestamp_expires() {
        let f = Flag { source_mtime: 100, profile_expires_at: 500, flagged_at: 0 };
        assert!(!blocks(&f, 100, 500), "flags from older builds have no age, so they cannot block");
    }
}
