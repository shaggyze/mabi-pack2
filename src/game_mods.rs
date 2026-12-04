//! Puts installed mods into the game: builds `appdata\package\uotiara_00001.it`
//! from the loose files the uotiara installer left in `appdata\data` (mapped as
//! UOTiaraPack.bat maps them), then every installed mod archive on top, in order.
//! The new archive is listed before it replaces the old one, and the first
//! replacement keeps the previous archive as `uotiara_00001.it.bak`.
//!
//! Entries are copied between archives as stored (compressed and encrypted), so
//! a merge reads and writes each payload once. Only loose files and entries that
//! move to data\local are compressed again. The packed loose files are cached in
//! `mods\.cache` until a loose file changes.

use crate::common::{self, FileEntry, FLAG_ALL_ENCRYPTED, FLAG_COMPRESSED, FLAG_HEAD_ENCRYPTED};
use crate::encryption::Snow2Mode;
use anyhow::{Context, Error};
use memmap2::Mmap;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

pub const ARCHIVE: &str = "uotiara_00001.it";
pub const PACK_ARCHIVE: &str = "uotiara_00001.pack";
const HEADER_SALT: &str = "@6QeTuOaDgJlZcBm#9";
const ENTRIES_SALT: &str = "})wWb4?-sVGHNoPKpc";
/// Extensions UOTiaraPack.bat compresses (the pack defaults plus `-f .jpg`).
const COMPRESS_EXT: [&str; 7] = [".txt", ".xml", ".dds", ".pmg", ".set", ".raw", ".jpg"];

fn default_true() -> bool {
    true
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallMethods {
    #[serde(default)]
    pub data_folder: bool,
    #[serde(default = "default_true")]
    pub it_package: bool,
    #[serde(default)]
    pub pack_package: bool,
    #[serde(default = "default_true")]
    pub mod_files: bool,
}

impl Default for InstallMethods {
    fn default() -> Self {
        Self {
            data_folder: false,
            it_package: true,
            pack_package: false,
            mod_files: true,
        }
    }
}

#[derive(serde::Serialize, Debug)]
pub struct ApplyReport {
    pub archive: String,
    pub mods: usize,
    pub files: usize,
    /// Mod archives that could not be read, with the reason.
    pub skipped: Vec<String>,
}

/// The `.it` and `.pack` files under `mods_root\web` (by file name, so MOD id
/// order) and then `mods_root\community` (all account folders).
pub fn installed_archives(mods_root: &Path) -> Vec<PathBuf> {
    let mut disabled_sources: HashSet<String> = HashSet::new();
    let mut disabled_prefixes: HashSet<String> = HashSet::new();

    if let Ok(rd) = std::fs::read_dir(mods_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("mod")) {
                if let Ok(pkg) = crate::mod_file::ModPackage::load(&path) {
                    if !pkg.meta.enabled {
                        let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                        if stem.starts_with("MOD") && stem.len() >= 7 {
                            disabled_prefixes.insert(stem[..7].to_ascii_lowercase());
                        }
                        for f in &pkg.files {
                            if let Some(src) = &f.source {
                                let norm = src.replace('/', "\\").to_ascii_lowercase();
                                disabled_sources.insert(norm);
                            }
                        }
                    }
                }
            }
        }
    }

    fn collect(
        dir: &Path,
        mods_root: &Path,
        disabled_sources: &HashSet<String>,
        disabled_prefixes: &HashSet<String>,
        out: &mut Vec<PathBuf>,
    ) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items {
            if p.is_dir() {
                if !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')) {
                    collect(&p, mods_root, disabled_sources, disabled_prefixes, out);
                }
            } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("it") || e.eq_ignore_ascii_case("pack")) {
                let fname = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let fname_lower = fname.to_ascii_lowercase();
                if fname_lower.starts_with("mod") && fname_lower.len() >= 7 && disabled_prefixes.contains(&fname_lower[..7]) {
                    continue;
                }
                if let Ok(rel) = p.strip_prefix(mods_root) {
                    let rel_norm = rel.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
                    if disabled_sources.contains(&rel_norm) {
                        continue;
                    }
                }
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    collect(&mods_root.join("web"), mods_root, &disabled_sources, &disabled_prefixes, &mut out);
    collect(&mods_root.join("community"), mods_root, &disabled_sources, &disabled_prefixes, &mut out);
    out
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if p.is_dir() { walk_files(&p, out) } else { out.push(p) }
    }
}

fn set_readonly(path: &Path, on: bool) {
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(on);
        let _ = std::fs::set_permissions(path, perms);
    }
}

/// Held while mod files are written, removed or merged, so an install never
/// rewrites a file the merge has open.
pub fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The game reads code and xml from data\local (as UOTiaraPack.bat maps them).
fn game_name(name: &str) -> String {
    let name = name.replace('/', "\\");
    let lower = name.to_ascii_lowercase();
    for d in ["code", "xml"] {
        let prefix = format!("data\\{}\\", d);
        if lower.starts_with(&prefix) {
            return format!("data\\local\\{}\\{}", d, &name[prefix.len()..]);
        }
    }
    name
}

/// The loose uotiara files with their archive names, mapped as UOTiaraPack.bat does.
fn loose_files(data: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut add = |dir: &Path, prefix: &str| {
        let mut files = Vec::new();
        walk_files(dir, &mut files);
        for f in files {
            if let Ok(rel) = f.strip_prefix(dir) {
                out.push((format!("{}\\{}", prefix, rel.to_string_lossy().replace('/', "\\")), f));
            }
        }
    };
    add(&data.join("code"), "data\\local\\code");
    add(&data.join("xml"), "data\\local\\xml");
    for d in ["db", "gfx", "locale", "material", "sound"] {
        add(&data.join(d), &format!("data\\{}", d));
    }
    let features = data.join("features.xml.compiled");
    if features.is_file() { out.push(("data\\features.xml.compiled".to_string(), features)); }
    out
}

/// An entry as stored: compressed, unencrypted, ready for the archive.
fn encode(name: String, data: Vec<u8>) -> Result<(FileEntry, Vec<u8>), Error> {
    let lower = name.to_ascii_lowercase();
    let compress = COMPRESS_EXT.iter().any(|e| lower.ends_with(e));
    let original_size = data.len() as u32;
    let raw = if compress {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&data)?;
        e.finish()?
    } else { data };
    Ok((FileEntry {
        name, checksum: 0, flags: if compress { FLAG_COMPRESSED } else { 0 }, offset: 0,
        original_size, raw_size: raw.len() as u32, key: [0; 16],
    }, raw))
}

/// One open `.it` archive.
struct Source {
    mmap: Mmap,
    entries: Vec<FileEntry>,
    content_off: u64,
    iv: u32,
    mode: Snow2Mode,
}

/// Open a `.it` archive, trying the uotiara salts and the name website packages
/// were packed under (the header offset comes from the name) first.
fn open_it(path: &Path, salts: &[String]) -> Result<Source, Error> {
    let file = std::fs::File::open(path)?;
    let mmap = unsafe { Mmap::map(&file)? };
    let own = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut names = vec![ARCHIVE.to_string()];
    for n in [own, "data.it".into(), String::new()] { if !names.contains(&n) { names.push(n); } }
    let mut keys = vec![HEADER_SALT.to_string(), ENTRIES_SALT.to_string()];
    for s in salts { if !keys.contains(s) { keys.push(s.clone()); } }
    for name in &names {
        for hs in &keys {
            let Ok(Some((_, h_off, iv, mode))) = common::find_header_only(&mut Cursor::new(&mmap[..]), name, hs) else { continue };
            for es in std::iter::once(ENTRIES_SALT).chain(keys.iter().map(|s| s.as_str())) {
                if let Ok((_, entries, content_off)) = common::read_meta_iv_mode_two_key(name, hs, es, &mut Cursor::new(&mmap[..]), h_off, iv, mode) {
                    return Ok(Source { mmap, entries, content_off, iv, mode });
                }
            }
        }
    }
    anyhow::bail!("no known salt opens this archive")
}

impl Source {
    /// The entry as stored for the merged archive under `name`. A stored
    /// payload is reused when its encryption still matches; otherwise the file
    /// is decoded and encoded again.
    fn take(&self, ent: &FileEntry, name: String) -> Result<(FileEntry, Vec<u8>), Error> {
        if !self.reencodes(ent, &name) {
            let raw = self.stored(ent)?.to_vec();
            return Ok((FileEntry { name, offset: 0, checksum: 0, ..ent.clone() }, raw));
        }
        let data = crate::extract::extract_single_file_to_memory(&self.mmap, self.content_off, ent, self.iv, self.mode)?;
        encode(name, data)
    }

    /// An encrypted payload must be decoded when its name (part of the file
    /// key) or its cipher settings differ from the merged archive's.
    fn reencodes(&self, ent: &FileEntry, name: &str) -> bool {
        let encrypted = ent.flags & (FLAG_ALL_ENCRYPTED | FLAG_HEAD_ENCRYPTED) != 0;
        let same_cipher = self.iv == 0 && matches!(self.mode, Snow2Mode::Sub);
        encrypted && (name != ent.name || !same_cipher)
    }

    fn stored(&self, ent: &FileEntry) -> Result<&[u8], Error> {
        if ent.raw_size == 0 { return Ok(&[]); }
        let start = self.content_off + ent.offset as u64 * 1024;
        let end = start + ent.raw_size as u64;
        anyhow::ensure!(end <= self.mmap.len() as u64, "{} extends past the archive end", ent.name);
        Ok(&self.mmap[start as usize..end as usize])
    }

    /// Decode a stored payload to prove it reads back, so a corrupt mod is
    /// skipped and never copied into the game archive.
    fn check(&self, ent: &FileEntry) -> Result<(), Error> {
        let data = crate::extract::extract_single_file_to_memory(&self.mmap, self.content_off, ent, self.iv, self.mode)
            .with_context(|| format!("{} does not decode", ent.name))?;
        anyhow::ensure!(data.len() == ent.original_size as usize,
            "{} decodes to {} bytes, expected {}", ent.name, data.len(), ent.original_size);
        Ok(())
    }
}

/// Files in merge order, by lowercase archive name: a later source for the
/// same name replaces the earlier one. Each value is (input, index, name).
#[derive(Default)]
struct Merge(BTreeMap<String, (usize, usize, String)>);

/// A source the merge reads from: an open archive, or loose files on disk.
enum Input { Archive(Source), Files(Vec<PathBuf>) }

impl Merge {
    /// Checks every entry first, so one bad mod is skipped and the others install.
    /// With `decode`, stored payloads that are copied as is are decoded too.
    fn add_archive(&mut self, inputs: &mut Vec<Input>, source: Source, decode: bool) -> Result<(), Error> {
        let names = source.entries.par_iter().map(|ent| {
            let name = game_name(&ent.name);
            common::validate_entry_path(&name)?;
            if source.reencodes(ent, &name) {
                source.take(ent, name.clone())?;
            } else {
                source.stored(ent)?;
                if decode { source.check(ent)?; }
            }
            Ok(name)
        }).collect::<Result<Vec<_>, Error>>()?;
        let src = inputs.len();
        for (i, name) in names.into_iter().enumerate() {
            self.0.insert(name.to_ascii_lowercase(), (src, i, name));
        }
        inputs.push(Input::Archive(source));
        Ok(())
    }

    fn add_files(&mut self, inputs: &mut Vec<Input>, files: Vec<(String, PathBuf)>) -> Result<(), Error> {
        for (name, _) in &files { common::validate_entry_path(name)?; }
        let src = inputs.len();
        let mut paths = Vec::with_capacity(files.len());
        for (i, (name, path)) in files.into_iter().enumerate() {
            self.0.insert(name.to_ascii_lowercase(), (src, i, name));
            paths.push(path);
        }
        inputs.push(Input::Files(paths));
        Ok(())
    }

    /// Encode the merged files (in parallel) and write the archive.
    fn write(&self, inputs: &[Input], out: &Path) -> Result<usize, Error> {
        let items = self.0.values().collect::<Vec<_>>().into_par_iter()
            .map(|(src, i, name)| match &inputs[*src] {
                Input::Archive(source) => source.take(&source.entries[*i], name.clone()),
                Input::Files(paths) => std::fs::read(&paths[*i]).map_err(Error::from).and_then(|data| encode(name.clone(), data)),
            }.with_context(|| format!("pack {}", name)))
            .collect::<Result<Vec<_>, Error>>()?;
        let count = items.len();
        crate::pack::write_raw_archive(&out.to_string_lossy(), HEADER_SALT, ENTRIES_SALT, 0, items)?;
        Ok(count)
    }

    /// Decode and write all merged entries into `staging_root` for `.pack` creation.
    fn stage_for_pack(&self, inputs: &[Input], staging_root: &Path) -> Result<usize, Error> {
        let mut dirs = BTreeSet::new();
        let mut targets = Vec::with_capacity(self.0.len());
        for (src, i, name) in self.0.values() {
            let dest = crate::common::safe_join(staging_root, name)?;
            if let Some(parent) = dest.parent() {
                dirs.insert(parent.to_path_buf());
            }
            targets.push((*src, *i, name, dest));
        }
        for dir in dirs {
            std::fs::create_dir_all(&dir)?;
        }
        targets.into_par_iter().try_for_each(|(src, i, name, dest)| -> Result<(), Error> {
            let bytes = match &inputs[src] {
                Input::Archive(source) => crate::extract::extract_single_file_to_memory(
                    &source.mmap,
                    source.content_off,
                    &source.entries[i],
                    source.iv,
                    source.mode,
                )?,
                Input::Files(paths) => std::fs::read(&paths[i])?,
            };
            std::fs::write(&dest, bytes).with_context(|| format!("stage {}", name))?;
            Ok(())
        })?;
        Ok(self.0.len())
    }
}
/// A cheap fingerprint of the loose files: names, sizes and change times.
fn loose_signature(files: &[(String, PathBuf)]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ARCHIVE.hash(&mut h);
    for (name, path) in files {
        name.hash(&mut h);
        if let Ok(m) = std::fs::metadata(path) {
            m.len().hash(&mut h);
            m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos()).hash(&mut h);
        }
    }
    format!("{:016x}", h.finish())
}

/// A mod file's path, size and change time: a mod that decoded once under this
/// key is not decoded again until the file changes.
fn mod_key(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
    Some(format!("{}|{}|{}", path.display(), m.len(), t))
}

/// The `mod_key`s of mods that decoded on an earlier apply or startup check.
fn read_decoded(path: &Path) -> HashSet<String> {
    std::fs::read_to_string(path).map(|s| s.lines().map(String::from).collect()).unwrap_or_default()
}

/// Replace the list by rename: the CLI and the GUI may write it at once. A
/// lost write only means those mods are decoded again.
fn write_decoded(path: &Path, keys: Vec<String>) {
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() { return; }
    let tmp = dir.join(format!("decoded-{}.tmp", std::process::id()));
    if std::fs::write(&tmp, keys.join("\n")).is_err() || std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// The packed loose files, rebuilt only when a loose file changed.
fn loose_archive(files: Vec<(String, PathBuf)>, cache: &Path) -> Result<PathBuf, Error> {
    std::fs::create_dir_all(cache)?;
    let archive = cache.join(ARCHIVE);
    let sig_path = cache.join("loose.sig");
    let sig = loose_signature(&files);
    if archive.is_file() && std::fs::read_to_string(&sig_path).is_ok_and(|s| s.trim() == sig) {
        return Ok(archive);
    }
    // The CLI and the GUI may rebuild at once: each writes its own file and
    // renames it in, so the cache is always one complete archive.
    let mut merge = Merge::default();
    let mut inputs = Vec::new();
    let check = files.clone();
    merge.add_files(&mut inputs, files)?;
    let tmp_dir = cache.join(format!("build-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let built = tmp_dir.join(ARCHIVE);
    let written = merge.write(&inputs, &built).and_then(|_| {
        let _ = std::fs::remove_file(&sig_path);
        std::fs::rename(&built, &archive)?;
        // A loose file that changed during the build leaves no signature, so
        // the next apply builds again.
        if loose_signature(&check) == sig { std::fs::write(&sig_path, &sig)?; }
        Ok(())
    });
    let _ = std::fs::remove_dir_all(&tmp_dir);
    written?;
    Ok(archive)
}

/// A `.pack` mod, extracted to a temporary folder (its entries are relative to data\).
fn pack_files(archive: &Path, tmp: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    let data = tmp.join("data");
    std::fs::create_dir_all(&data)?;
    crate::extract::run_extract_with_key_search(&archive.to_string_lossy(), &data.to_string_lossy(), None, &[], vec![],
        None, false, false, false, None)?;
    let mut files = Vec::new();
    walk_files(&data, &mut files);
    Ok(files.into_iter().filter_map(|f| {
        let rel = f.strip_prefix(tmp).ok()?.to_string_lossy().replace('/', "\\");
        Some((game_name(&rel), f))
    }).collect())
}

#[derive(serde::Serialize, Debug)]
pub struct PrepareReport {
    /// Loose uotiara files in appdata\data.
    pub loose_files: usize,
    /// Installed mod archives (.it and .pack).
    pub mods: usize,
    /// The game's archive was built from these loose files and mods, and none
    /// of them (nor the archive) changed since.
    pub up_to_date: bool,
}

/// Written after an install: a fingerprint of its inputs and of the result.
const INSTALLED_SIG: &str = "installed.sig";

/// The loose files' and each mod archive's fingerprint, read before a build.
fn inputs_key(loose: &[(String, PathBuf)], mods: &[PathBuf]) -> String {
    let mut key = loose_signature(loose);
    for m in mods { key.push('\n'); key.push_str(&mod_key(m).unwrap_or_default()); }
    key
}

/// The inputs plus the base `.bak` (used when there are no loose files) and
/// the installed archive, as they are after the install.
fn install_signature(inputs: &str, no_loose: bool, backup: &Path, dest: &Path) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    inputs.hash(&mut h);
    if no_loose { mod_key(backup).hash(&mut h); }
    mod_key(dest).hash(&mut h);
    format!("{:016x}", h.finish())
}

fn data_manifest_path(mods_root: &Path, appdata: &Path) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    appdata.to_string_lossy().replace('/', "\\").to_ascii_lowercase().hash(&mut h);
    mods_root.join(".cache").join(format!("data_extracted_{:016x}.txt", h.finish()))
}

fn read_extracted_manifest(manifest_path: &Path) -> Vec<String> {
    std::fs::read_to_string(manifest_path)
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

fn clean_extracted_data_files(data_dir: &Path, manifest_path: &Path) {
    let entries = read_extracted_manifest(manifest_path);
    if entries.is_empty() {
        let _ = std::fs::remove_file(manifest_path);
        return;
    }
    for rel in entries {
        if let Ok(path) = crate::common::safe_join(data_dir, &rel) {
            if path.is_file() {
                let _ = std::fs::remove_file(&path);
            }
            let mut cur = path.parent();
            while let Some(dir) = cur {
                if dir == data_dir || !dir.starts_with(data_dir) {
                    break;
                }
                if std::fs::remove_dir(dir).is_err() {
                    break;
                }
                cur = dir.parent();
            }
        }
    }
    let _ = std::fs::remove_file(manifest_path);
}

fn strip_data_prefix(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("data\\") || lower.starts_with("data/") {
        &name[5..]
    } else {
        name
    }
}

fn extract_mods_to_data_folder(
    data_dir: &Path,
    archives: &[PathBuf],
    salts: &[String],
    work: &Path,
    manifest_path: &Path,
) -> Result<(usize, usize, Vec<String>), Error> {
    std::fs::create_dir_all(data_dir)?;
    let mut owned = BTreeSet::new();
    let mut owned_lower = HashSet::new();
    let mut mods_ok = 0usize;
    let mut files_written = 0usize;
    let mut skipped = Vec::new();

    for (i, archive) in archives.iter().enumerate() {
        let mod_name = archive.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let is_pack = archive.extension().is_some_and(|e| e.eq_ignore_ascii_case("pack"));
        let res: Result<usize, Error> = if is_pack {
            pack_files(archive, &work.join(format!("data_pack_{}", i))).and_then(|files| {
                let mut staged = Vec::with_capacity(files.len());
                for (name, src) in files {
                    let rel = strip_data_prefix(&name).to_string();
                    let bytes = std::fs::read(&src)?;
                    let dest = crate::common::safe_join(data_dir, &rel)?;
                    staged.push((rel, dest, bytes));
                }
                for (rel, dest, bytes) in staged {
                    let norm_rel = rel.replace(['/', '¥', '₩'], "\\");
                    let lower_rel = norm_rel.to_ascii_lowercase();
                    let track = owned_lower.contains(&lower_rel) || !dest.exists();
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&dest, bytes)?;
                    if track {
                        owned_lower.insert(lower_rel);
                        owned.insert(norm_rel);
                    }
                    files_written += 1;
                }
                Ok(1)
            })
        } else {
            open_it(archive, salts).and_then(|source| {
                let mut decoded = Vec::with_capacity(source.entries.len());
                for ent in &source.entries {
                    let rel = strip_data_prefix(&ent.name).to_string();
                    let dest = crate::common::safe_join(data_dir, &rel)?;
                    let bytes = crate::extract::extract_single_file_to_memory(
                        &source.mmap,
                        source.content_off,
                        ent,
                        source.iv,
                        source.mode,
                    )?;
                    decoded.push((rel, dest, bytes));
                }
                for (rel, dest, bytes) in decoded {
                    let norm_rel = rel.replace(['/', '¥', '₩'], "\\");
                    let lower_rel = norm_rel.to_ascii_lowercase();
                    let track = owned_lower.contains(&lower_rel) || !dest.exists();
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&dest, bytes)?;
                    if track {
                        owned_lower.insert(lower_rel);
                        owned.insert(norm_rel);
                    }
                    files_written += 1;
                }
                Ok(1)
            })
        };
        match res {
            Ok(_) => mods_ok += 1,
            Err(e) => skipped.push(format!("{}: {}", mod_name, e)),
        }
    }

    if owned.is_empty() {
        let _ = std::fs::remove_file(manifest_path);
    } else {
        if let Some(parent) = manifest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = owned.into_iter().collect::<Vec<_>>().join("\n");
        std::fs::write(manifest_path, body)?;
    }

    Ok((mods_ok, files_written, skipped))
}

/// Pack the loose uotiara files into the cache ahead of time (at startup), so
/// the first apply only copies stored entries, and report whether the game's
/// archive still matches the loose files and mods.
pub fn prepare(game_path: &Path, mods_root: &Path) -> Result<PrepareReport, Error> {
    let _guard = lock();
    let started = std::time::Instant::now();
    let appdata = crate::launcher::patch::GameRoots::resolve(game_path).appdata;
    let package = appdata.join("package");
    let data_dir = appdata.join("data");
    let data_manifest = data_manifest_path(mods_root, &appdata);
    let extracted_paths: HashSet<PathBuf> = read_extracted_manifest(&data_manifest)
        .into_iter()
        .filter_map(|rel| crate::common::safe_join(&data_dir, &rel).ok())
        .collect();
    let loose: Vec<(String, PathBuf)> = loose_files(&data_dir)
        .into_iter()
        .filter(|(_, p)| !extracted_paths.contains(p))
        .collect();
    let count = loose.len();
    let archives = installed_archives(mods_root);
    let dest = package.join(ARCHIVE);
    let backup = package.join(format!("{}.bak", ARCHIVE));
    // Nothing to build: an apply would fail, so there is nothing to bring up to date.
    let nothing = count == 0 && archives.is_empty();
    let up_to_date = nothing || std::fs::read_to_string(mods_root.join(".cache").join(INSTALLED_SIG))
        .is_ok_and(|s| s.lines().next().unwrap_or("").trim() == install_signature(&inputs_key(&loose, &archives), count == 0, &backup, &dest));
    if count > 0 {
        loose_archive(loose, &mods_root.join(".cache"))?;
        log::info!("[MODS] loose uotiara files ready ({} files) in {:?}", count, started.elapsed());
    }
    // Decode new or changed .it mods now, so an apply only copies them.
    let decoded_path = mods_root.join(".cache").join("decoded.txt");
    let mut decoded = read_decoded(&decoded_path);
    let mut added = 0;
    for archive in archives.iter().cloned() {
        if !archive.extension().is_some_and(|e| e.eq_ignore_ascii_case("it")) { continue; }
        let Some(key) = mod_key(&archive) else { continue };
        if decoded.contains(&key) { continue; }
        let ok = open_it(&archive, &[]).is_ok_and(|s| s.entries.par_iter().all(|e| s.check(e).is_ok()));
        if ok { decoded.insert(key); added += 1; }
    }
    if added > 0 {
        write_decoded(&decoded_path, decoded.into_iter().collect());
        log::info!("[MODS] {} mods decoded and ready in {:?}", added, started.elapsed());
    }
    log::info!("[MODS] {} installed mods, game archive {}", archives.len(), if up_to_date { "up to date" } else { "needs a rebuild" });
    Ok(PrepareReport { loose_files: count, mods: archives.len(), up_to_date })
}
/// Build and install the merged archive. `game_path` is any path the patcher
/// accepts (install root, appdata, patchdata or Client.exe).
///
/// The base is the loose uotiara files in appdata\data. When that folder holds
/// none, the base is the archive from before mabi-patcher first replaced it
/// (`.bak`), or the current archive when there is no `.bak` yet, so the
/// uotiara content is never replaced by mods alone.
pub fn apply(game_path: &Path, mods_root: &Path, salts: &[String]) -> Result<ApplyReport, Error> {
    apply_with_methods(game_path, mods_root, salts, InstallMethods::default())
}

/// Apply installed website/community mods according to the selected `InstallMethods`.
pub fn apply_with_methods(
    game_path: &Path,
    mods_root: &Path,
    salts: &[String],
    methods: InstallMethods,
) -> Result<ApplyReport, Error> {
    let _guard = lock();
    let started = std::time::Instant::now();
    let appdata = crate::launcher::patch::GameRoots::resolve(game_path).appdata;
    let package = appdata.join("package");
    let data_dir = appdata.join("data");
    let data_manifest = data_manifest_path(mods_root, &appdata);

    // Always clean previously extracted mod files from data/ first so they never
    // become part of the loose base and are cleanly removed when toggled off.
    clean_extracted_data_files(&data_dir, &data_manifest);

    if !methods.it_package && !methods.pack_package && !methods.data_folder {
        return Ok(ApplyReport {
            archive: String::new(),
            mods: 0,
            files: 0,
            skipped: vec![],
        });
    }

    if methods.it_package || methods.pack_package {
        anyhow::ensure!(package.is_dir(), "no package folder in {}", appdata.display());
    }

    let dest = package.join(ARCHIVE);
    let backup = package.join(format!("{}.bak", ARCHIVE));

    // A per-process folder: the CLI and the GUI may run at the same time.
    let work = appdata.join(format!(".mabi-patcher-mods-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let result = (|| {
        let archives = installed_archives(mods_root);
        let mut targets: Vec<String> = Vec::new();
        let mut report = ApplyReport { archive: String::new(), mods: 0, files: 0, skipped: vec![] };

        if methods.it_package || methods.pack_package {
            let mut merge = Merge::default();
            let mut inputs: Vec<Input> = Vec::new();
            let loose = loose_files(&data_dir);
            // Read before the build: a file that changes during it makes the next check stale.
            let read_key = inputs_key(&loose, &archives);
            let no_loose = loose.is_empty();
            let sig_path = mods_root.join(".cache").join(INSTALLED_SIG);
            // The last install recorded the archive it wrote. A different archive there
            // now came from the uotiara installer: it is the new base, so the rebuild
            // keeps its content and does not go back to the older .bak.
            let installed_key = std::fs::read_to_string(&sig_path).ok().and_then(|s| s.lines().nth(1).map(String::from));
            if no_loose && dest.is_file() && installed_key.is_some_and(|k| Some(k) != mod_key(&dest)) {
                set_readonly(&backup, false);
                std::fs::copy(&dest, &backup).context("keep the replaced uotiara archive as the base")?;
            }
            let base = if !loose.is_empty() {
                Some(loose_archive(loose, &mods_root.join(".cache"))?)
            } else if backup.is_file() { Some(backup.clone()) } else if dest.is_file() { Some(dest.clone()) } else { None };
            if let Some(base) = base {
                let source = open_it(&base, salts).with_context(|| format!("read the uotiara base {}", base.display()))?;
                merge.add_archive(&mut inputs, source, false)?;
            }
            log::info!("[MODS] base read in {:?}", started.elapsed());

            // Mods that decoded on an earlier apply, unchanged since.
            let decoded_path = mods_root.join(".cache").join("decoded.txt");
            let decoded = read_decoded(&decoded_path);
            let mut passed = Vec::new();
            for (i, archive) in archives.iter().enumerate() {
                let name = archive.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let is_pack = archive.extension().is_some_and(|e| e.eq_ignore_ascii_case("pack"));
                let key = if is_pack { None } else { mod_key(archive) };
                let opened = if is_pack {
                    pack_files(archive, &work.join(format!("pack{}", i))).and_then(|files| merge.add_files(&mut inputs, files))
                } else {
                    open_it(archive, salts).and_then(|source| {
                        // Read the key again once the file is mapped: a file replaced
                        // since the first read must be decoded.
                        let cached = key.as_ref().is_some_and(|k| decoded.contains(k)) && mod_key(archive) == key;
                        merge.add_archive(&mut inputs, source, !cached)
                    })
                };
                match opened {
                    Ok(()) => { report.mods += 1; passed.extend(key); }
                    Err(e) => report.skipped.push(format!("{}: {}", name, e)),
                }
            }
            write_decoded(&decoded_path, passed);
            anyhow::ensure!(!merge.0.is_empty(), "nothing to install: no uotiara files in {} and no readable mods", data_dir.display());
            log::info!("[MODS] {} mods read in {:?}", report.mods, started.elapsed());

            let out_dir = work.join("out");
            std::fs::create_dir_all(&out_dir)?;

            if methods.it_package {
                // Write under the final name (the header offset depends on it), check
                // the result opens, then swap it in.
                let built = out_dir.join(ARCHIVE);
                report.files = merge.write(&inputs, &built)?;
                log::info!("[MODS] written in {:?}", started.elapsed());
                let (entries, ..) = crate::common_ext::run_list_with_key_search_data(
                    &built.to_string_lossy(), Some(HEADER_SALT.to_string()), salts, None)
                    .context("the built archive does not open; the game copy was not changed")?;
                anyhow::ensure!(entries.len() == report.files,
                    "the built archive lists {} files, expected {}; the game copy was not changed", entries.len(), report.files);

                if dest.exists() && !backup.exists() {
                    std::fs::copy(&dest, &backup).context("back up the current archive")?;
                }
                // Same volume: rename swaps the whole file, so a failure leaves the old one.
                let had = dest.exists();
                let _ = std::fs::remove_file(&sig_path);
                set_readonly(&dest, false);
                let swapped = std::fs::rename(&built, &dest)
                    .with_context(|| format!("replace {} (is the game running?)", dest.display()));
                if swapped.is_ok() || had { set_readonly(&dest, true); }
                swapped?;
                // The startup check compares against this to find a stale game archive.
                // Line 1: the startup check. Line 2: this archive, to spot a replacement.
                let _ = std::fs::write(&sig_path, format!("{}\n{}",
                    install_signature(&read_key, no_loose, &backup, &dest), mod_key(&dest).unwrap_or_default()));
                targets.push(dest.to_string_lossy().to_string());
                log::info!("[MODS] installed .it in {:?}", started.elapsed());
            }

            if methods.pack_package {
                let pack_staging = work.join("pack_staging");
                std::fs::create_dir_all(&pack_staging)?;
                let expected_count = merge.stage_for_pack(&inputs, &pack_staging)?;
                let pack_input = if pack_staging.join("data").is_dir() {
                    pack_staging.join("data")
                } else {
                    pack_staging.clone()
                };
                let built_pack = out_dir.join(PACK_ARCHIVE);
                crate::pack_v1::run_pack_v1(&pack_input.to_string_lossy(), &built_pack.to_string_lossy(), 999)?;
                let pack_entries = crate::pack_v1::run_list_v1_data(&built_pack.to_string_lossy())
                    .context("the built .pack archive does not open; the game copy was not changed")?;
                anyhow::ensure!(pack_entries.len() == expected_count,
                    "the built .pack archive lists {} files, expected {}; the game copy was not changed", pack_entries.len(), expected_count);

                let pack_dest = package.join(PACK_ARCHIVE);
                let pack_backup = package.join(format!("{}.bak", PACK_ARCHIVE));
                if pack_dest.exists() && !pack_backup.exists() {
                    std::fs::copy(&pack_dest, &pack_backup).context("back up the current .pack archive")?;
                }
                let had_pack = pack_dest.exists();
                set_readonly(&pack_dest, false);
                let swapped_pack = std::fs::rename(&built_pack, &pack_dest)
                    .with_context(|| format!("replace {} (is the game running?)", pack_dest.display()));
                if swapped_pack.is_ok() || had_pack { set_readonly(&pack_dest, true); }
                swapped_pack?;
                if report.files == 0 {
                    report.files = expected_count;
                }
                targets.push(pack_dest.to_string_lossy().to_string());
                log::info!("[MODS] installed .pack in {:?}", started.elapsed());
            }

            drop(inputs);
        }

        if methods.data_folder {
            let (data_mods, data_files, data_skipped) =
                extract_mods_to_data_folder(&data_dir, &archives, salts, &work, &data_manifest)?;
            if !methods.it_package && !methods.pack_package {
                report.mods = data_mods;
                report.files = data_files;
                report.skipped = data_skipped;
            } else {
                if report.mods == 0 {
                    report.mods = data_mods;
                }
                report.files += data_files;
                for s in data_skipped {
                    if !report.skipped.contains(&s) {
                        report.skipped.push(s);
                    }
                }
            }
            targets.push(data_dir.to_string_lossy().to_string());
            log::info!("[MODS] extracted {} mod files to {} in {:?}", data_files, data_dir.display(), started.elapsed());
        }

        report.archive = targets.join(", ");
        Ok(report)
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_and_xml_move_to_local() {
        assert_eq!(game_name("data/code/a.txt"), "data\\local\\code\\a.txt");
        assert_eq!(game_name("data\\XML\\B.xml"), "data\\local\\xml\\B.xml");
        assert_eq!(game_name("data\\local\\xml\\c.xml"), "data\\local\\xml\\c.xml");
        assert_eq!(game_name("data\\gfx\\d.dds"), "data\\gfx\\d.dds");
    }

    #[test]
    fn corrupt_stored_payload_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mabi-mods-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(ARCHIVE);
        let item = encode("data\\gfx\\a.txt".into(), b"uotiara ".repeat(400)).unwrap();
        crate::pack::write_raw_archive(&path.to_string_lossy(), HEADER_SALT, ENTRIES_SALT, 0, vec![item]).unwrap();

        let good = open_it(&path, &[]).unwrap();
        good.check(&good.entries[0]).unwrap();
        let start = (good.content_off + good.entries[0].offset as u64 * 1024) as usize;
        drop(good);

        let mut bytes = std::fs::read(&path).unwrap();
        for b in &mut bytes[start + 4..start + 24] { *b ^= 0xA5; }
        std::fs::write(&path, &bytes).unwrap();
        let bad = open_it(&path, &[]).unwrap();
        assert!(bad.check(&bad.entries[0]).is_err());
        let mut merge = Merge::default();
        let mut inputs = Vec::new();
        let ent_check = merge.add_archive(&mut inputs, bad, true);
        assert!(ent_check.is_err() && merge.0.is_empty());
        drop(inputs);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_reports_a_stale_game_archive() {
        let root = std::env::temp_dir().join(format!("mabi-mods-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let appdata = root.join("appdata");
        let mods = root.join("mods");
        std::fs::create_dir_all(appdata.join("data").join("xml")).unwrap();
        std::fs::create_dir_all(appdata.join("package")).unwrap();
        let loose = appdata.join("data").join("xml").join("a.xml");
        std::fs::write(&loose, b"<a/>").unwrap();

        let salts = vec![ENTRIES_SALT.to_string()];
        // Never installed: stale.
        assert!(!prepare(&appdata, &mods).unwrap().up_to_date);
        apply(&appdata, &mods, &salts).unwrap();
        let report = prepare(&appdata, &mods).unwrap();
        assert!(report.up_to_date);
        assert_eq!((report.loose_files, report.mods), (1, 0));

        // A uotiara update changes a loose file: the game archive is stale.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&loose, b"<a version=\"515\"/>").unwrap();
        assert!(!prepare(&appdata, &mods).unwrap().up_to_date);
        apply(&appdata, &mods, &salts).unwrap();
        assert!(prepare(&appdata, &mods).unwrap().up_to_date);

        // A newly installed mod makes it stale too.
        std::fs::create_dir_all(mods.join("web")).unwrap();
        let item = encode("data\\gfx\\m.txt".into(), b"mod".to_vec()).unwrap();
        crate::pack::write_raw_archive(&mods.join("web").join("MOD0001.it").to_string_lossy(), HEADER_SALT, ENTRIES_SALT, 0, vec![item]).unwrap();
        let report = prepare(&appdata, &mods).unwrap();
        assert!(!report.up_to_date);
        assert_eq!(report.mods, 1);
        set_readonly(&appdata.join("package").join(ARCHIVE), false);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn replaced_uotiara_archive_becomes_the_base() {
        let root = std::env::temp_dir().join(format!("mabi-mods-replaced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let appdata = root.join("appdata");
        let mods = root.join("mods");
        let package = appdata.join("package");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::create_dir_all(mods.join("web")).unwrap();
        let salts = vec![ENTRIES_SALT.to_string()];
        let dest = package.join(ARCHIVE);
        let uotiara = |text: &[u8]| {
            set_readonly(&dest, false);
            let item = encode("data\\gfx\\uotiara.txt".into(), text.to_vec()).unwrap();
            crate::pack::write_raw_archive(&dest.to_string_lossy(), HEADER_SALT, ENTRIES_SALT, 0, vec![item]).unwrap();
        };
        let item = encode("data\\gfx\\m.txt".into(), b"mod".to_vec()).unwrap();
        crate::pack::write_raw_archive(&mods.join("web").join("MOD0001.it").to_string_lossy(), HEADER_SALT, ENTRIES_SALT, 0, vec![item]).unwrap();

        uotiara(b"v514");
        apply(&appdata, &mods, &salts).unwrap();
        assert!(prepare(&appdata, &mods).unwrap().up_to_date);

        // The uotiara installer writes a new archive over the merged one.
        std::thread::sleep(std::time::Duration::from_millis(20));
        uotiara(b"v515 build");
        assert!(!prepare(&appdata, &mods).unwrap().up_to_date);
        apply(&appdata, &mods, &salts).unwrap();
        let built = open_it(&dest, &salts).unwrap();
        let ent = built.entries.iter().find(|e| e.name.ends_with("uotiara.txt")).unwrap();
        let data = crate::extract::extract_single_file_to_memory(&built.mmap, built.content_off, ent, built.iv, built.mode).unwrap();
        assert_eq!(data, b"v515 build");
        assert!(built.entries.iter().any(|e| e.name.ends_with("m.txt")));
        drop(built);
        set_readonly(&dest, false);
        set_readonly(&package.join(format!("{}.bak", ARCHIVE)), false);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_data_folder_extracts_and_cleans_up() {
        let root = std::env::temp_dir().join(format!("mabi-mods-data-folder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let appdata = root.join("appdata");
        let mods = root.join("mods");
        let data_dir = appdata.join("data");
        std::fs::create_dir_all(data_dir.join("xml")).unwrap();
        std::fs::create_dir_all(mods.join("web")).unwrap();

        let pre_existing = data_dir.join("xml").join("user_keep.xml");
        std::fs::write(&pre_existing, b"<keep/>").unwrap();

        let item = encode("data\\gfx\\mod_added.txt".into(), b"mod-bytes".to_vec()).unwrap();
        crate::pack::write_raw_archive(
            &mods.join("web").join("MOD0002.it").to_string_lossy(),
            HEADER_SALT,
            ENTRIES_SALT,
            0,
            vec![item],
        )
        .unwrap();

        let salts = vec![ENTRIES_SALT.to_string()];
        let methods_data = InstallMethods {
            data_folder: true,
            it_package: false,
            pack_package: false,
            mod_files: true,
        };
        let report = apply_with_methods(&appdata, &mods, &salts, methods_data).unwrap();
        assert_eq!(report.mods, 1);
        assert_eq!(report.files, 1);
        let extracted = data_dir.join("gfx").join("mod_added.txt");
        assert_eq!(std::fs::read(&extracted).unwrap(), b"mod-bytes");
        assert_eq!(std::fs::read(&pre_existing).unwrap(), b"<keep/>");
        assert!(!appdata.join("package").join(ARCHIVE).exists());

        // Disabling data_folder cleans up extracted mod files while preserving pre-existing user files.
        let methods_off = InstallMethods {
            data_folder: false,
            it_package: false,
            pack_package: false,
            mod_files: true,
        };
        let report_off = apply_with_methods(&appdata, &mods, &salts, methods_off).unwrap();
        assert_eq!(report_off.mods, 0);
        assert_eq!(report_off.files, 0);
        assert!(!extracted.exists());
        assert_eq!(std::fs::read(&pre_existing).unwrap(), b"<keep/>");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_pack_package_builds_valid_pack() {
        let root = std::env::temp_dir().join(format!("mabi-mods-pack-pkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let appdata = root.join("appdata");
        let mods = root.join("mods");
        let package = appdata.join("package");
        std::fs::create_dir_all(appdata.join("data").join("xml")).unwrap();
        std::fs::create_dir_all(&package).unwrap();
        std::fs::create_dir_all(mods.join("web")).unwrap();

        std::fs::write(appdata.join("data").join("xml").join("base.xml"), b"<base/>").unwrap();
        let item = encode("data\\gfx\\mod_item.txt".into(), b"hello-pack".to_vec()).unwrap();
        crate::pack::write_raw_archive(
            &mods.join("web").join("MOD0003.it").to_string_lossy(),
            HEADER_SALT,
            ENTRIES_SALT,
            0,
            vec![item],
        )
        .unwrap();

        let salts = vec![ENTRIES_SALT.to_string()];
        let methods = InstallMethods {
            data_folder: false,
            it_package: false,
            pack_package: true,
            mod_files: true,
        };
        let report = apply_with_methods(&appdata, &mods, &salts, methods).unwrap();
        assert_eq!(report.mods, 1);
        assert_eq!(report.files, 2);
        let pack_out = package.join(PACK_ARCHIVE);
        assert!(pack_out.is_file());
        assert!(!package.join(ARCHIVE).exists());

        let entries = crate::pack_v1::run_list_v1_data(&pack_out.to_string_lossy()).unwrap();
        let names: Vec<String> = entries.into_iter().map(|e| e.name.to_ascii_lowercase()).collect();
        assert!(names.iter().any(|n| n.ends_with("base.xml")), "missing base.xml in {:?}", names);
        assert!(names.iter().any(|n| n.ends_with("mod_item.txt")), "missing mod_item.txt in {:?}", names);

        set_readonly(&pack_out, false);
        let _ = std::fs::remove_dir_all(&root);
    }
}
