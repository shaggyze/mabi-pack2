/// mabi-patcher `.mod` instruction file — TOML-based mod package descriptor.
///
/// A `.mod` file tells mabi-patcher how to build a mod archive:
/// - metadata for the WebUI to display
/// - which files to replace/delete inside the archive
/// - feature flag toggles (features.xml.compiled round-trip)
/// - pack/extract settings
/// - API exposure metadata
/// - runtime memory patches applied at client launch (overlay-style AOB)
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModMeta {
    pub name: String,
    pub version: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
    /// Target game region: "NA" | "TW" | "JP" | "KR"
    pub game: Option<String>,
    pub min_game_version: Option<u32>,
    #[serde(default = "default_patch_enabled")]
    pub enabled: bool,
    pub tags: Option<Vec<String>>,
    pub homepage: Option<String>,
}

impl Default for ModMeta {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: None,
            author: None,
            description: None,
            game: None,
            min_game_version: None,
            enabled: true,
            tags: None,
            homepage: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PackSettings {
    /// Archive filename to produce (e.g. "uotiara_00001.it")
    pub output: Option<String>,
    /// Encryption salt for packing
    pub pack_key: Option<String>,
    /// Salt for extracting the base archive before patching
    pub extract_key: Option<String>,
    /// Wrap output directory in data/ subfolder
    pub wrap_data: Option<bool>,
    /// Pack version (1 = v1/pack, 2 = v2/it)
    pub pack_version: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    Replace,
    Delete,
    Patch,
}

impl Default for FileAction {
    fn default() -> Self { FileAction::Replace }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModFile {
    /// Path inside the archive (e.g. "data/db/cutscene/c2/iria_finding.xml")
    pub archive_path: String,
    /// Local file to use as replacement (relative to .mod file). Required for Replace/Patch.
    pub source: Option<String>,
    #[serde(default)]
    pub action: FileAction,
    /// Whether this file op is applied (default: true). Toggled from the GUI.
    /// Declared before `patches` so TOML serialization keeps scalars ahead of
    /// the array-of-tables (avoids a "value after table" serialize error).
    #[serde(default = "default_patch_enabled")]
    pub enabled: bool,
    /// Binary patch: list of (offset_hex, original_hex, patched_hex)
    pub patches: Option<Vec<BytePatch>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytePatch {
    pub offset: String, // hex string e.g. "0x1A4"
    pub original: String,
    pub patched: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeatureSettings {
    pub enable: Option<Vec<String>>,
    pub disable: Option<Vec<String>>,
}

/// Runtime memory patch (overlay-style AOB), applied to a live process at
/// client launch by the launch-patch engine. Mirrors the `patches.json`
/// schema so `.mod` files can carry client
/// patches directly instead of a separate JSON. Consumed by `aob_patch`
/// (the aob_patch draft) once that lands in-crate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPatch {
    /// Human-readable patch name, e.g. "uncap_production".
    pub name: String,
    /// Module to scan/patch; defaults to the game client.
    #[serde(default = "default_patch_target")]
    pub target: String,
    /// AOB signature: space-separated hex bytes; `?` or `??` = wildcard.
    pub pattern: String,
    /// Replacement bytes: space-separated hex; a `?` leaves that byte unchanged.
    pub patch: String,
    /// Bytes past the match start where the patch is written (default 0).
    #[serde(default)]
    pub offset: usize,
    /// Apply only to the Nth match (1-based). Omit = every match.
    pub n: Option<usize>,
    /// Whether this specific patch is enabled (default: true).
    #[serde(default = "default_patch_enabled")]
    pub enabled: bool,
    /// Category for UI grouping (e.g. "Fixes", "Information", "Camera")
    #[serde(default)]
    pub category: Option<String>,
    /// Description of what the patch does
    #[serde(default)]
    pub description: Option<String>,
}

fn default_patch_enabled() -> bool {
    true
}

fn default_patch_target() -> String {
    "Client.exe".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiSettings {
    /// Expose this mod via the REST API
    pub public: Option<bool>,
    /// Override the API endpoint path
    pub endpoint: Option<String>,
    /// Allow WebUI users to install this mod remotely
    pub allow_remote: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallSettings {
    /// Target subfolder under patcher root for this mod file (default: "mods").
    pub target_folder: Option<String>,
    /// Files or binaries to install into the patcher's working directory (exe root).
    #[serde(default)]
    pub working_dir_files: Vec<String>,
    /// Event hooks to configure automatically in the patcher's config.json.
    #[serde(default)]
    pub hooks: Option<InstallHooks>,
    /// General patcher settings to configure.
    #[serde(default)]
    pub settings: Option<InstallConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallHooks {
    pub before_launch: Option<String>,
    pub after_launch: Option<String>,
    pub before_patch: Option<String>,
    pub after_patch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallConfig {
    pub mod_files: Option<bool>,
    pub auto_launch: Option<bool>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstallReport {
    pub target_folder: String,
    pub working_dir_files_installed: Vec<String>,
    pub hooks_configured: std::collections::BTreeMap<String, String>,
    pub settings_updated: std::collections::BTreeMap<String, bool>,
}

/// Optional launcher-integration names declared by a runtime mod. The launcher only knows
/// these generic keys; the actual variable and flag names live in the `.mod` data, so no
/// companion project name has to appear in the launcher's source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntegrationSettings {
    /// Env var carrying the profile name to the companion/hook processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_env: Option<String>,
    /// Env var carrying the 1-based launch slot (1..16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_env: Option<String>,
    /// Env var carrying the Client.exe PID (set after spawn; inherited by post-launch hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_env: Option<String>,
    /// Env var set to `1` while Launch All is running and cleared for single launches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_all_env: Option<String>,
    /// `%TEMP%` ready-flag file name pattern; `{pid}` is replaced by the Client PID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_flag: Option<String>,
    /// `%TEMP%` context file name pattern; `{pid}` is replaced by the Client PID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx_file: Option<String>,
}

/// Top-level `.mod` file structure.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModPackage {
    pub meta: ModMeta,
    #[serde(default)]
    pub pack: PackSettings,
    #[serde(default)]
    pub files: Vec<ModFile>,
    #[serde(default)]
    pub features: FeatureSettings,
    /// Runtime AOB memory patches applied at client launch (optional).
    #[serde(default)]
    pub memory_patches: Vec<MemoryPatch>,
    pub api: Option<ApiSettings>,
    /// Installation directives for mabi-patcher working directory, /mods folder, and settings.
    pub install: Option<InstallSettings>,
    /// Optional launcher-integration names (see [IntegrationSettings]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration: Option<IntegrationSettings>,
    /// Optional GUI capability switches declared by the mod, e.g. `[ui] launch_all = true`.
    /// Each key is a feature name the launcher knows; the mod decides whether it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<toml::Table>,
    /// Any other top-level tables/keys the mod carries — for example an overlay engine's own
    /// `[<prefix>.builtin]` toggle block. Kept verbatim so a Mods-UI toggle rewrites the file
    /// without dropping data this build does not interpret.
    #[serde(flatten)]
    pub extra: toml::Table,
}

impl ModPackage {
    /// Parse a `.mod` file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_str(&text)
    }

    /// Parse from TOML string.
    pub fn from_str(toml: &str) -> Result<Self> {
        let pkg: ModPackage = toml::from_str(toml)
            .map_err(|e| anyhow::anyhow!("Failed to parse .mod file: {}", e))?;
        pkg.validate()?;
        Ok(pkg)
    }

    fn validate(&self) -> Result<()> {
        if self.meta.name.is_empty() {
            bail!(".mod file must have [meta] name");
        }
        for f in &self.files {
            if f.archive_path.is_empty() {
                bail!("Each [[files]] entry must have archive_path");
            }
            crate::common::validate_entry_path(&f.archive_path)
                .map_err(|e| anyhow::anyhow!("[[files]] archive_path: {}", e))?;
            if matches!(f.action, FileAction::Replace | FileAction::Patch) && f.source.is_none() && f.patches.is_none() {
                bail!("[[files]] entry '{}' with action replace/patch must have source or patches", f.archive_path);
            }
        }
        for mp in &self.memory_patches {
            if mp.name.is_empty() {
                bail!("Each [[memory_patches]] entry must have a name");
            }
            if mp.pattern.trim().is_empty() {
                bail!("[[memory_patches]] '{}' must have a non-empty pattern", mp.name);
            }
            if mp.patch.trim().is_empty() {
                bail!("[[memory_patches]] '{}' must have a non-empty patch", mp.name);
            }
            // Each token must be a 1-byte hex value or a wildcard.
            for (field, val) in [("pattern", &mp.pattern), ("patch", &mp.patch)] {
                for tok in val.split_whitespace() {
                    let ok = tok == "?" || tok == "??" || (tok.len() == 2 && u8::from_str_radix(tok, 16).is_ok());
                    if !ok {
                        bail!("[[memory_patches]] '{}' {} has invalid token '{}' (want hex byte or ?)", mp.name, field, tok);
                    }
                }
            }
        }
        Ok(())
    }

    /// Serialize back to TOML.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| anyhow::anyhow!("Serialize error: {}", e))
    }

    /// Path inside `extra` to the engine's builtin toggle table, if the mod carries one:
    /// a table named `builtin` or ending in `.builtin` (e.g. `[<engine>.builtin]`).
    fn builtin_path(&self) -> Option<Vec<String>> {
        fn find(tbl: &toml::Table, prefix: Vec<String>) -> Option<Vec<String>> {
            for (k, v) in tbl {
                let Some(sub) = v.as_table() else { continue };
                let mut path = prefix.clone();
                path.push(k.clone());
                if k == "builtin" || k.ends_with(".builtin") {
                    return Some(path);
                }
                if let Some(inner) = find(sub, path) {
                    return Some(inner);
                }
            }
            None
        }
        find(&self.extra, Vec::new())
    }

    fn builtin_table(&self) -> Option<&toml::Table> {
        let path = self.builtin_path()?;
        let mut cur: &toml::Table = &self.extra;
        for seg in &path {
            cur = cur.get(seg)?.as_table()?;
        }
        Some(cur)
    }

    fn builtin_table_mut(&mut self) -> Option<&mut toml::Table> {
        let path = self.builtin_path()?;
        let mut cur: &mut toml::Table = &mut self.extra;
        for seg in &path {
            cur = cur.get_mut(seg)?.as_table_mut()?;
        }
        Some(cur)
    }

    /// Boolean toggles from the engine's builtin table (sorted by name). Shown in the Mods UI
    /// next to the memory patches so the engine's fast toggles are visible and switchable.
    pub fn engine_flags(&self) -> Vec<(String, bool)> {
        let Some(t) = self.builtin_table() else { return Vec::new() };
        let mut out: Vec<(String, bool)> = t
            .iter()
            .filter_map(|(k, v)| v.as_bool().map(|b| (k.clone(), b)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Flip one engine builtin toggle in place. False when the key is not a boolean in the table.
    pub fn set_engine_flag(&mut self, name: &str, enabled: bool) -> bool {
        match self.builtin_table_mut().and_then(|t| t.get_mut(name)) {
            Some(v) if v.is_bool() => {
                *v = toml::Value::Boolean(enabled);
                true
            }
            _ => false,
        }
    }

    /// A GUI capability switch from the mod's `[ui]` table (e.g. `launch_all`). Absent or
    /// non-boolean means off. The launcher never hardcodes which installs may use a feature:
    /// a mod that provides it declares the switch.
    pub fn ui_feature(&self, name: &str) -> bool {
        self.ui
            .as_ref()
            .and_then(|t| t.get(name))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    /// True when the engine toggles ask for its log to be mirrored into the launcher log.
    pub fn engine_logs_to_patcher(&self) -> bool {
        self.engine_flags()
            .iter()
            .any(|(k, v)| (k == "log_to_patcher" || k == "console_to_patcher") && *v)
    }

    pub fn is_api_public(&self) -> bool {
        self.api.as_ref().and_then(|a| a.public).unwrap_or(false)
    }

    /// Count total file operations defined in this mod.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Count runtime memory patches defined in this mod.
    pub fn memory_patch_count(&self) -> usize {
        self.memory_patches.len()
    }

    /// True if this mod contains runtime memory patches and no archive file replacements.
    pub fn is_runtime_only(&self) -> bool {
        self.files.is_empty() && !self.memory_patches.is_empty()
    }

    /// Returns "runtime", "archive", or "hybrid".
    pub fn mod_type(&self) -> &'static str {
        if self.files.is_empty() && !self.memory_patches.is_empty() {
            "runtime"
        } else if !self.files.is_empty() && self.memory_patches.is_empty() {
            "archive"
        } else if !self.files.is_empty() && !self.memory_patches.is_empty() {
            "hybrid"
        } else {
            "empty"
        }
    }

    /// Process and apply installation directives from the `.mod` file:
    /// - Copies binaries/working_dir_files to the patcher's working directory.
    /// - Updates event hooks in `config.json` (e.g. before_launch = "Companion.exe").
    /// - Returns an InstallReport detailing what was applied.
    pub fn apply_install_directives(&self, source_dir: &Path, patcher_root: &Path) -> Result<InstallReport> {
        let mut report = InstallReport::default();
        let Some(install) = &self.install else {
            return Ok(report);
        };

        report.target_folder = install.target_folder.clone().unwrap_or_else(|| "mods".to_string());

        // 1. Copy files to patcher working directory
        for filename in &install.working_dir_files {
            let src = source_dir.join(filename);
            let dest = patcher_root.join(filename);
            if src.exists() {
                std::fs::copy(&src, &dest)
                    .map_err(|e| anyhow::anyhow!("Failed to copy {} to working directory: {}", filename, e))?;
                report.working_dir_files_installed.push(filename.clone());
            }
        }

        // 2. Configure event hooks in config.json
        if let Some(hooks) = &install.hooks {
            let mut cfg = crate::launcher::config::Config::load().unwrap_or_default();
            let mut changed = false;

            if let Some(bl) = &hooks.before_launch {
                cfg.hooks.before_launch = bl.clone();
                changed = true;
                report.hooks_configured.insert("before_launch".into(), bl.clone());
            }
            if let Some(al) = &hooks.after_launch {
                cfg.hooks.after_launch = al.clone();
                changed = true;
                report.hooks_configured.insert("after_launch".into(), al.clone());
            }
            if let Some(bp) = &hooks.before_patch {
                cfg.hooks.before_patch = bp.clone();
                changed = true;
                report.hooks_configured.insert("before_patch".into(), bp.clone());
            }
            if let Some(ap) = &hooks.after_patch {
                cfg.hooks.after_patch = ap.clone();
                changed = true;
                report.hooks_configured.insert("after_patch".into(), ap.clone());
            }

            if changed {
                let _ = cfg.save();
            }
        }

        // 3. Configure settings toggles
        if let Some(settings) = &install.settings {
            if let Some(mf) = settings.mod_files {
                report.settings_updated.insert("mod_files".into(), mf);
            }
            if let Some(al) = settings.auto_launch {
                report.settings_updated.insert("auto_launch".into(), al);
            }
            if let Some(en) = settings.enabled {
                report.settings_updated.insert("enabled".into(), en);
            }
        }

        Ok(report)
    }
}

/// Scan a directory for .mod files and return their paths + parsed metadata.
pub fn scan_mods(dir: &Path) -> Vec<(std::path::PathBuf, Result<ModPackage>)> {
    let mut results = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e == "mod").unwrap_or(false) {
                let pkg = ModPackage::load(&path);
                results.push((path, pkg));
            }
        }
    }
    results.sort_by(|a, b| a.0.cmp(&b.0));
    results
}

/// Generate a template `.mod` file as a TOML string.
pub fn template() -> &'static str {
    r#"# mabi-patcher .mod instruction file
# https://github.com/shaggyze/mabi-pack2

[meta]
name        = "My Mod"
version     = "1.0.0"
author      = "YourName"
description = "Brief description of what this mod does"
game        = "NA"
tags        = ["performance", "visual"]

[pack]
output      = "uotiara_00001.it"
pack_key    = "})wWb4?-sVGHNoPKpc"
extract_key = "@6QeTuOaDgJlZcBm#9"
wrap_data   = true

# --- File replacements -------------------------------------------------------
# Each [[files]] entry maps one archive path to a local file (or deletes it).

[[files]]
archive_path = "data/db/cutscene/c2/iria_finding.xml"
source       = "mod_files/iria_finding.xml"
action       = "replace"

# [[files]]
# archive_path = "data/gfx/fx/effect/heavy_effect.xml"
# action       = "delete"

# --- Feature flag toggles ----------------------------------------------------
[features]
enable  = []
disable = []

# --- Runtime memory patches (overlay-style AOB) --------------------------
# Applied to the live client at launch by the launch-patch engine. `pattern`
# uses space-separated hex bytes with `?`/`??` wildcards; `patch` is the
# replacement bytes written at (match + offset). `n` targets the Nth match.
#
# [[memory_patches]]
# name    = "uncap_production"
# target  = "Client.exe"
# pattern = "0F B7 ? ? 3B D8 0F 47 ? 89 9C ? ? ? ? ? BA ? ? ? ? 48 8B"
# patch   = "66 B8 FF FF"
# offset  = 0
# n       = 1

# --- Install directives (optional) -------------------------------------------
# Directs mabi-patcher to install binaries to its working directory, copy the
# .mod file into the /mods folder, and configure launch hooks in settings.
#
# [install]
# target_folder     = "mods"
# working_dir_files = ["Companion.exe"]
#
# [install.hooks]
# before_launch = "Companion.exe"
#
# [install.settings]
# mod_files = true
# enabled   = true

# --- API settings (optional) -------------------------------------------------
[api]
public       = false
allow_remote = false
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_schema_parses_and_roundtrips() {
        let toml_src = r#"
[meta]
name = "Overlay Companion"
version = "1.0.0"

[install]
target_folder = "mods"
working_dir_files = ["Companion.exe"]

[install.hooks]
before_launch = "Companion.exe"

[install.settings]
mod_files = true
enabled = true
"#;
        let pkg = ModPackage::from_str(toml_src).expect("should parse install table");
        let install = pkg.install.expect("install settings present");
        assert_eq!(install.target_folder.as_deref(), Some("mods"));
        assert_eq!(install.working_dir_files, vec!["Companion.exe"]);
        assert_eq!(install.hooks.unwrap().before_launch.as_deref(), Some("Companion.exe"));
        assert_eq!(install.settings.unwrap().mod_files, Some(true));
    }

    fn mod_with_path(path: &str) -> String {
        format!("[meta]\nname = \"t\"\nversion = \"1\"\n\n[[files]]\narchive_path = {:?}\naction = \"delete\"\n", path)
    }

    #[test]
    fn archive_path_is_validated() {
        assert!(ModPackage::from_str(&mod_with_path("data/db/a.xml")).is_ok());
        for bad in ["../../evil.dll", "C:/Windows/evil.dll", "data/a|b.xml", "/abs.xml"] {
            let e = ModPackage::from_str(&mod_with_path(bad)).unwrap_err();
            assert!(e.to_string().contains("archive_path"), "{}: {}", bad, e);
        }
        let long = format!("data/{}", "a".repeat(300));
        assert!(ModPackage::from_str(&mod_with_path(&long)).is_err());
    }

    #[test]
    fn memory_patches_are_validated() {
        let toml_valid = r#"
[meta]
name = "patch_test"
version = "1"

[[memory_patches]]
name = "zoom"
target = "Client.exe"
pattern = "48 8B ? ? FF 52 ? 84 C0"
patch = "90 90"
offset = 0
n = 1
"#;
        let pkg = ModPackage::from_str(toml_valid).expect("should parse valid memory patch");
        assert_eq!(pkg.memory_patch_count(), 1);

        let toml_invalid_token = r#"
[meta]
name = "patch_test"
version = "1"

[[memory_patches]]
name = "bad_hex"
pattern = "GG 8B ??"
patch = "90"
"#;
        assert!(ModPackage::from_str(toml_invalid_token).is_err());
    }

    #[test]
    fn meta_enabled_defaults_true_and_roundtrips() {
        let legacy_toml = r#"
[meta]
name = "legacy_mod"
version = "1.0"

[[files]]
archive_path = "data/db/a.xml"
action = "delete"
"#;
        let mut pkg = ModPackage::from_str(legacy_toml).expect("legacy .mod without enabled should parse");
        assert!(pkg.meta.enabled);

        pkg.meta.enabled = false;
        let serialized = pkg.to_toml().expect("should serialize .mod");
        let reparsed = ModPackage::from_str(&serialized).expect("re-parsed .mod should be valid");
        assert!(!reparsed.meta.enabled);
    }

    #[test]
    fn partial_integration_and_launch_all_env_roundtrip() {
        let src = r#"
[meta]
name = "runtime_mod"
version = "1.0"

[integration]
launch_all_env = "COMPANION_LAUNCH_ALL"
ctx_file = "companion_ctx_{pid}.txt"
"#;
        let mut pkg = ModPackage::from_str(src).expect("parse");
        let int = pkg.integration.as_ref().expect("integration block");
        assert_eq!(int.launch_all_env.as_deref(), Some("COMPANION_LAUNCH_ALL"));
        assert!(int.profile_env.is_none());
        let text = pkg.to_toml().expect("serialize partial integration");
        assert!(!text.contains("profile_env"), "absent keys must not be serialized");
        let back = ModPackage::from_str(&text).expect("reparse");
        assert_eq!(back.integration.as_ref().unwrap().launch_all_env.as_deref(), Some("COMPANION_LAUNCH_ALL"));
        assert_eq!(back.integration.as_ref().unwrap().ctx_file.as_deref(), Some("companion_ctx_{pid}.txt"));
        // Clearing the field must still serialize.
        pkg.integration.as_mut().unwrap().launch_all_env = None;
        let text = pkg.to_toml().expect("serialize without launch_all_env");
        assert!(!text.contains("launch_all_env"));
    }

    #[test]
    fn engine_block_and_integration_survive_roundtrip() {
        let src = r#"
[meta]
name = "runtime_mod"
version = "1.0"

[ui]
launch_all = true

[integration]
profile_env = "COMPANION_PROFILE_NAME"
index_env = "COMPANION_CLIENT_INDEX"
pid_env = "COMPANION_CLIENT_PID"
launch_all_env = "COMPANION_LAUNCH_ALL"
ready_flag = "companion_ready_{pid}.flag"
ctx_file = "companion_ctx_{pid}.txt"

[overlay.builtin]
enable_multiclient = true
enable_overlay = false
log_to_patcher = true

[[memory_patches]]
name = "zoom"
pattern = "48 8B ? ? FF 52 ? 84 C0"
patch = "90 90"
"#;
        let mut pkg = ModPackage::from_str(src).expect("parse");
        assert!(pkg.ui_feature("launch_all"));
        assert!(!pkg.ui_feature("something_else"));
        let int = pkg.integration.as_ref().expect("integration block");
        assert_eq!(int.index_env.as_deref(), Some("COMPANION_CLIENT_INDEX"));
        assert_eq!(int.ready_flag.as_deref(), Some("companion_ready_{pid}.flag"));
        assert_eq!(
            pkg.engine_flags(),
            vec![
                ("enable_multiclient".to_string(), true),
                ("enable_overlay".to_string(), false),
                ("log_to_patcher".to_string(), true),
            ]
        );
        assert!(pkg.engine_logs_to_patcher());
        assert!(pkg.set_engine_flag("enable_overlay", true));
        assert!(!pkg.set_engine_flag("nope", true));
        pkg.memory_patches[0].enabled = false;

        let text = pkg.to_toml().expect("serialize");
        let back = ModPackage::from_str(&text).expect("reparse");
        assert_eq!(back.integration.as_ref().unwrap().pid_env.as_deref(), Some("COMPANION_CLIENT_PID"));
        assert_eq!(back.integration.as_ref().unwrap().launch_all_env.as_deref(), Some("COMPANION_LAUNCH_ALL"));
        assert_eq!(
            back.engine_flags(),
            vec![
                ("enable_multiclient".to_string(), true),
                ("enable_overlay".to_string(), true),
                ("log_to_patcher".to_string(), true),
            ],
            "engine builtin table must survive a Mods-UI rewrite; serialized was:\n{}",
            text
        );
        assert!(!back.memory_patches[0].enabled);
        assert!(back.ui_feature("launch_all"), "ui switches must survive a Mods-UI rewrite");
    }
}
