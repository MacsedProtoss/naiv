//! Pure-Rust static Mach-O `LC_LOAD_DYLIB` / `dylib_use_command` / `LC_RPATH` recursive
//! dependency closure checker powered by `object` (Mach-O + split `DyldCache`) + custom
//! rootfs-jailed `dyld` path resolver (`nai-mkrootfs check-deps`).
//!
//! Covers modern macOS 13–26.x arm64e semantics:
//! - Thin 64-bit Mach-O and Fat32/Fat64 universal binaries (arm64e/arm64 slice grading via `object`)
//! - Traditional `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` / `LC_LOAD_UPWARD_DYLIB`
//!   AND modern `dylib_use_command` (`DYLIB_USE_MARKER = 0x1a741800` flags)
//! - Separate `LC_LOAD_DYLINKER` verification (not mis-recursed as a regular dylib)
//! - Split `dyld_shared_cache_arm64e` (`.01`, `.02.dylddata`, `.03.dyldreadonly`, `.04.dyldlinkedit`, ...)
//!   via `object::read::macho::DyldCache` PLUS `dylibsTrie` alias walker (resolving `/usr/lib/libSystem.dylib`,
//!   `/usr/lib/libc.dylib`, and all 6,000+ cache aliases)
//! - Rootfs-jailed component-by-component symlink resolution (zero `fs::canonicalize` host leakage)
//! - `dyld`-faithful inherited `RpathFrame` stack (each frame expands `@loader_path` relative to its
//!   declaring image, `@executable_path` relative to the root executable)
//! - SDK >= 14.0 no-default-fallback policy (`LC_BUILD_VERSION` SDK check; pre-14 fallback only)

use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use object::macho::{
    self, DyldCacheHeader, DylibUseFlags, MachHeader64, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_ARM64_ALL,
    CPU_SUBTYPE_MASK, CPU_TYPE_ARM64, DYLIB_USE_DELAYED_INIT, DYLIB_USE_REEXPORT, DYLIB_USE_UPWARD,
    DYLIB_USE_WEAK_LINK, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_RPATH, MH_EXECUTE,
};
use object::read::macho::{
    DyldCache, FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64,
};
use object::LittleEndian as LE;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

/// One parsed dynamic library load dependency with full modern `dylib_use_command` attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachoDependency {
    pub install_name: String,
    pub weak: bool,
    pub reexport: bool,
    pub upward: bool,
    pub delayed_init: bool,
}

/// Parsed Mach-O binary metadata and dependency list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MachoDeps {
    /// Mach-O `filetype` (`MH_EXECUTE = 2`, `MH_DYLIB = 6`, `MH_BUNDLE = 8`, etc.).
    pub filetype: u32,
    pub cputype: u32,
    /// Masked CPU subtype (`CPU_SUBTYPE_ARM64_ALL = 0`, `CPU_SUBTYPE_ARM64E = 2`).
    pub cpusubtype: u32,
    /// Packed Apple SDK version from `LC_BUILD_VERSION` (major = `sdk >> 16`, minor = `(sdk >> 8) & 0xff`).
    pub sdk_version: Option<u32>,
    pub dynamic_linker: Option<String>,
    pub dependencies: Vec<MachoDependency>,
    pub rpaths: Vec<String>,
}

impl MachoDeps {
    /// Apple dyld disables default library/framework fallbacks for binaries linked against macOS SDK >= 14.0.
    pub fn uses_legacy_fallbacks(&self) -> bool {
        match self.sdk_version {
            Some(sdk) => (sdk >> 16) < 14,
            None => false,
        }
    }
}

/// One unresolved dynamic library (or dynamic linker) reference reported by `check_deps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingDep {
    pub binary: String,
    pub dylib: String,
    pub weak: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Load chain leading to `binary` when reached transitively from an executable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via_chain: Vec<String>,
}

/// Shared cache verification mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheCheckMode {
    /// Index canonical paths + `dylibsTrie` aliases; treat cache hits as terminal leaves (fast).
    #[default]
    Index,
    /// Additionally inspect Mach-O dependencies inside mapped split sub-caches recursively.
    Recursive,
}

/// Configuration for `check_deps`.
#[derive(Clone, Debug)]
pub struct DepsCheckArgs {
    /// Root directory of the staged macOS System volume.
    pub root_dir: PathBuf,
    /// Optional subpaths relative to `root_dir` to scan (defaults to entire `root_dir`).
    pub scan_paths: Vec<PathBuf>,
    /// Optional path to a real `dyld_shared_cache_arm64e` main file. When omitted, auto-discovers
    /// standard Cryptex / System locations inside `root_dir` if present.
    pub dyld_cache: Option<PathBuf>,
    /// Whether to stop at shared cache hits (`Index`) or also chase in-cache Mach-O dependents (`Recursive`).
    pub cache_mode: CacheCheckMode,
    /// When no real `dyld_shared_cache` is found/provided, heuristically treat standard Apple
    /// shared-cache libraries as present.
    pub assume_apple_shared_cache: bool,
}

/// Summary report returned by `check_deps`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepsCheckReport {
    pub ok: bool,
    pub scanned_binaries: usize,
    pub dyld_cache_images: usize,
    pub dyld_cache_aliases: usize,
    pub missing_required: Vec<MissingDep>,
    pub missing_weak: Vec<MissingDep>,
    pub missing_dylinkers: Vec<MissingDep>,
    pub warnings: Vec<String>,
}

/// Parsed Mach-O slice from `data[offset..]` using `object`.
fn parse_macho64_slice(data: &[u8], offset: u64) -> Result<Option<MachoDeps>> {
    let Ok(hdr) = MachHeader64::<LE>::parse(data, offset) else {
        return Ok(None);
    };
    let filetype = hdr.filetype(LE).0;
    let cputype = hdr.cputype(LE).0;
    let cpusubtype = hdr.cpusubtype(LE).0 & !CPU_SUBTYPE_MASK;

    let mut deps = MachoDeps {
        filetype,
        cputype,
        cpusubtype,
        ..Default::default()
    };

    let Ok(mut cmds) = hdr.load_commands(LE, data, offset) else {
        return Ok(Some(deps));
    };

    while let Ok(Some(cmd)) = cmds.next() {
        let raw_cmd = cmd.cmd();
        if let Ok(Some(dylib)) = cmd.dylib() {
            if let Ok(name_bytes) = cmd.string(LE, dylib.dylib.name) {
                if let Ok(name) = std::str::from_utf8(name_bytes) {
                    let mut weak = raw_cmd == LC_LOAD_WEAK_DYLIB;
                    let mut reexport = raw_cmd == LC_REEXPORT_DYLIB;
                    let mut upward = raw_cmd == LC_LOAD_UPWARD_DYLIB;
                    let mut delayed_init = raw_cmd == LC_LAZY_LOAD_DYLIB;

                    // Modern macOS `dylib_use_command` (`DYLIB_USE_MARKER = 0x1a741800`)
                    if let Ok(Some(flags)) = cmd.dylib_use_flags(LE, dylib) {
                        weak = (flags & DYLIB_USE_WEAK_LINK) != DylibUseFlags(0);
                        reexport = (flags & DYLIB_USE_REEXPORT) != DylibUseFlags(0);
                        upward = (flags & DYLIB_USE_UPWARD) != DylibUseFlags(0);
                        delayed_init = (flags & DYLIB_USE_DELAYED_INIT) != DylibUseFlags(0);
                    }
                    // Apple JustInTimeLoader clears weakLink when combined with reExport.
                    if reexport && weak {
                        weak = false;
                    }

                    deps.dependencies.push(MachoDependency {
                        install_name: name.to_string(),
                        weak,
                        reexport,
                        upward,
                        delayed_init,
                    });
                }
            }
        } else if raw_cmd == LC_RPATH {
            if let Ok(LoadCommandVariant::Rpath(rp)) = cmd.variant() {
                if let Ok(bytes) = cmd.string(LE, rp.path) {
                    if let Ok(s) = std::str::from_utf8(bytes) {
                        deps.rpaths.push(s.to_string());
                    }
                }
            }
        } else if raw_cmd == LC_LOAD_DYLINKER {
            if let Ok(LoadCommandVariant::LoadDylinker(dl)) = cmd.variant() {
                if let Ok(bytes) = cmd.string(LE, dl.name) {
                    if let Ok(s) = std::str::from_utf8(bytes) {
                        deps.dynamic_linker = Some(s.to_string());
                    }
                }
            }
        } else if let Ok(LoadCommandVariant::BuildVersion(bv, _)) = cmd.variant() {
            deps.sdk_version = Some(bv.sdk.get(LE).0);
        }
    }

    Ok(Some(deps))
}

/// Grade an arm64/arm64e slice inside a Universal Binary (prefer `arm64e` or `arm64` over `x86_64`).
fn slice_grade(cputype: u32, cpusubtype: u32) -> u8 {
    let sub = cpusubtype & !CPU_SUBTYPE_MASK;
    if cputype == CPU_TYPE_ARM64.0 {
        if sub == CPU_SUBTYPE_ARM64E.0 {
            3
        } else if sub == CPU_SUBTYPE_ARM64_ALL.0 {
            2
        } else {
            1
        }
    } else {
        0
    }
}

/// Parse a Mach-O thin 64-bit binary or Fat32/Fat64 universal binary using `object`, selecting the
/// highest-graded arm64e/arm64 slice. Returns `Ok(None)` when `path` is not a Mach-O file.
pub fn parse_macho_deps(path: &Path) -> Result<Option<MachoDeps>> {
    let file = File::open(path).with_context(|| format!("open '{}'", path.display()))?;
    let len = file.metadata()?.len();
    if len < 32 {
        return Ok(None);
    }
    // SAFETY: read-only static inspection of immutable build/rootfs files.
    let mmap = unsafe { Mmap::map(&file) }.with_context(|| format!("mmap '{}'", path.display()))?;
    parse_macho_deps_bytes(&mmap[..])
}

/// Parse Mach-O dependencies from an in-memory byte slice (used by both file reads and unit tests).
pub fn parse_macho_deps_bytes(data: &[u8]) -> Result<Option<MachoDeps>> {
    if data.len() < 32 {
        return Ok(None);
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

    if magic_le == macho::MH_MAGIC_64 {
        return parse_macho64_slice(data, 0);
    }

    if magic_be == macho::FAT_MAGIC {
        let Ok(fat) = MachOFatFile32::parse(data) else {
            return Ok(None);
        };
        if let Some(best) = select_best_fat_arch(fat.arches()) {
            let (off, sz) = best.file_range();
            if let Some(slice) = data.get(off as usize..(off + sz) as usize) {
                return parse_macho64_slice(slice, 0);
            }
        }
        return Ok(None);
    }

    if magic_be == macho::FAT_MAGIC_64 {
        let Ok(fat) = MachOFatFile64::parse(data) else {
            return Ok(None);
        };
        if let Some(best) = select_best_fat_arch(fat.arches()) {
            let (off, sz) = best.file_range();
            if let Some(slice) = data.get(off as usize..(off + sz) as usize) {
                return parse_macho64_slice(slice, 0);
            }
        }
        return Ok(None);
    }

    Ok(None)
}

fn select_best_fat_arch<A: FatArch>(arches: &[A]) -> Option<&A> {
    let mut best: Option<(&A, u8)> = None;
    for a in arches {
        let g = slice_grade(a.cputype().0, a.cpusubtype().0);
        if best.is_none() || g > best.unwrap().1 {
            best = Some((a, g));
        }
    }
    best.map(|(a, _)| a)
}

// -------------------------------------------------------------------------------------------------
// Split `dyld_shared_cache` loader (`object::read::macho::DyldCache` + `dylibsTrie` alias walker)
// -------------------------------------------------------------------------------------------------

/// Decoded `dyld_shared_cache` index covering canonical `imagesOffset` paths, all `dylibsTrie`
/// aliases (`/usr/lib/libSystem.dylib`, `/usr/lib/libc.dylib`, ...), and optional split sub-cache
/// Mach-O dependency access.
pub struct DyldCacheIndex {
    /// Canonical paths indexed by image_index.
    pub canonical_paths: Vec<String>,
    /// All known paths (canonical + `dylibsTrie` aliases) mapped to canonical image_index.
    pub path_to_index: HashMap<String, usize>,
    /// Number of extra alias paths discovered from `dylibsTrie`.
    pub alias_count: usize,
    /// Optional parsed in-cache Mach-O dependencies per image_index (populated in `Recursive` mode).
    pub image_deps: HashMap<usize, MachoDeps>,
    /// Non-fatal diagnostics (e.g. missing `.symbols` or degraded single-file header mode).
    pub warnings: Vec<String>,
}

impl DyldCacheIndex {
    pub fn empty() -> Self {
        Self {
            canonical_paths: Vec::new(),
            path_to_index: HashMap::new(),
            alias_count: 0,
            image_deps: HashMap::new(),
            warnings: Vec::new(),
        }
    }

    /// Load a real split (or single-file) `dyld_shared_cache_arm64e`.
    ///
    /// Uses `object::read::macho::DyldCache::subcache_suffixes` & `DyldCache::parse` when all
    /// declared sub-caches are present alongside `cache_path`, and walks `dylibsTrie` to index
    /// every path alias. Gracefully degrades to header-only `imagesOffset` parsing when sub-cache
    /// files (or `.symbols`) are absent in stripped environments or synthetic unit tests.
    pub fn load(cache_path: &Path, mode: CacheCheckMode) -> Result<Self> {
        let main_file = File::open(cache_path)
            .with_context(|| format!("open dyld shared cache '{}'", cache_path.display()))?;
        let main_len = main_file.metadata()?.len();
        if main_len < 0x40 {
            bail!(
                "dyld shared cache '{}' is too small ({main_len} bytes)",
                cache_path.display()
            );
        }
        // SAFETY: read-only static inspection of immutable dyld shared cache files.
        let main_map = unsafe { Mmap::map(&main_file) }
            .with_context(|| format!("mmap '{}'", cache_path.display()))?;
        let main_bytes = &main_map[..];
        if !main_bytes.starts_with(b"dyld_v1") {
            bail!(
                "'{}' does not start with dyld_v1 magic",
                cache_path.display()
            );
        }

        let mut warnings = Vec::new();
        let suffixes = DyldCache::<LE>::subcache_suffixes(main_bytes).unwrap_or_default();
        let mut sub_maps: Vec<Mmap> = Vec::with_capacity(suffixes.len());
        let mut missing_subcaches = Vec::new();

        for suffix in &suffixes {
            if !suffix.starts_with('.') || suffix.contains('/') || suffix.contains("..") {
                warnings.push(format!("ignoring suspicious subcache suffix '{suffix}'"));
                continue;
            }
            let mut sub_os = cache_path.as_os_str().to_os_string();
            sub_os.push(suffix);
            let sub_path = PathBuf::from(sub_os);
            if sub_path.is_file() {
                let sf = File::open(&sub_path)
                    .with_context(|| format!("open subcache '{}'", sub_path.display()))?;
                // SAFETY: immutable dyld subcache file.
                let sm = unsafe { Mmap::map(&sf) }
                    .with_context(|| format!("mmap subcache '{}'", sub_path.display()))?;
                sub_maps.push(sm);
            } else {
                missing_subcaches.push(suffix.clone());
            }
        }

        // Attempt full `object::DyldCache::parse` when subcaches are present
        if missing_subcaches.is_empty() {
            let sub_refs: Vec<&[u8]> = sub_maps.iter().map(|m| &m[..]).collect();
            match DyldCache::<LE>::parse(main_bytes, &sub_refs) {
                Ok(parsed) => {
                    let res = Self::from_parsed_dyld_cache(main_bytes, &parsed, mode, warnings)?;
                    if !res.canonical_paths.is_empty() {
                        return Ok(res);
                    }
                    warnings = res.warnings;
                }
                Err(e) => {
                    warnings.push(format!(
                        "full DyldCache::parse failed ({e}); falling back to header-only image index"
                    ));
                }
            }
        } else {
            warnings.push(format!(
                "missing {} subcache file(s) ({:?}); using degraded header-only image index",
                missing_subcaches.len(),
                missing_subcaches
            ));
        }

        Self::from_header_only(main_bytes, warnings)
    }

    fn from_parsed_dyld_cache(
        main_bytes: &[u8],
        cache: &DyldCache<'_, LE>,
        mode: CacheCheckMode,
        mut warnings: Vec<String>,
    ) -> Result<Self> {
        let mut canonical_paths = Vec::new();
        let mut path_to_index = HashMap::new();
        let mut image_deps = HashMap::new();

        for (idx, img) in cache.images().enumerate() {
            let path = img.path().unwrap_or("").to_string();
            if !path.is_empty() {
                path_to_index.insert(path.clone(), idx);
            }
            canonical_paths.push(path);

            if mode == CacheCheckMode::Recursive {
                if let Ok((data, off)) = img.image_data_and_offset() {
                    if let Ok(Some(deps)) = parse_macho64_slice(data, off) {
                        image_deps.insert(idx, deps);
                    }
                }
            }
        }

        let canonical_count = canonical_paths.len();
        let mut alias_count = 0usize;

        if let Ok(hdr) = DyldCacheHeader::<LE>::parse(main_bytes) {
            let trie_addr = hdr.dylibs_trie_addr.get(LE);
            let trie_size = hdr.dylibs_trie_size.get(LE);
            if trie_addr != 0 && trie_size != 0 {
                if let Some((buf, start)) = cache.data_and_offset_for_address(trie_addr) {
                    if let Some(end) = start.checked_add(trie_size) {
                        if let Some(trie_slice) = buf.get(start as usize..end as usize) {
                            match walk_dylibs_trie(trie_slice, canonical_count) {
                                Ok(entries) => {
                                    for (raw_path, img_idx) in entries {
                                        if let Ok(s) = String::from_utf8(raw_path) {
                                            if let std::collections::hash_map::Entry::Vacant(e) =
                                                path_to_index.entry(s)
                                            {
                                                e.insert(img_idx);
                                                alias_count += 1;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    warnings.push(format!("dylibsTrie walk skipped: {e}"));
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            canonical_paths,
            path_to_index,
            alias_count,
            image_deps,
            warnings,
        })
    }

    /// Header-only fallback reading `imagesOffsetOld` (`0x18`) or modern `imagesOffset` (`0x1c0`)
    /// directly from `main_bytes` (supports stripped caches missing `.symbols` and synthetic caches).
    fn from_header_only(main_bytes: &[u8], warnings: Vec<String>) -> Result<Self> {
        let read_u32 = |off: usize| -> u32 {
            main_bytes
                .get(off..off + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0)
        };
        let old_off = read_u32(0x18) as usize;
        let old_cnt = read_u32(0x1c) as usize;
        let (img_off, img_cnt) = if old_off != 0 && old_cnt != 0 {
            (old_off, old_cnt)
        } else if main_bytes.len() >= 0x1c8 {
            (read_u32(0x1c0) as usize, read_u32(0x1c4) as usize)
        } else {
            (0, 0)
        };

        let mut canonical_paths = Vec::with_capacity(img_cnt);
        let mut path_to_index = HashMap::with_capacity(img_cnt);
        if img_off != 0 && img_cnt != 0 {
            let tbl_end = img_off.saturating_add(img_cnt.saturating_mul(32));
            if tbl_end <= main_bytes.len() {
                for i in 0..img_cnt {
                    let po = read_u32(img_off + i * 32 + 24) as usize;
                    let s = if po > 0 && po < main_bytes.len() {
                        let rest = &main_bytes[po..];
                        let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        std::str::from_utf8(&rest[..nul]).unwrap_or("").to_string()
                    } else {
                        String::new()
                    };
                    if !s.is_empty() {
                        path_to_index.insert(s.clone(), i);
                    }
                    canonical_paths.push(s);
                }
            }
        }

        Ok(Self {
            canonical_paths,
            path_to_index,
            alias_count: 0,
            image_deps: HashMap::new(),
            warnings,
        })
    }
}

fn read_uleb128(input: &mut &[u8]) -> Result<usize, &'static str> {
    let mut n = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&b, rest) = input.split_first().ok_or("short ULEB128")?;
        *input = rest;
        let part = (b & 0x7f) as usize;
        if part > usize::MAX >> shift {
            return Err("ULEB128 overflow");
        }
        n |= part << shift;
        if b < 0x80 {
            return Ok(n);
        }
    }
    Err("invalid ULEB128")
}

/// Walk Apple's `dyld_shared_cache` `dylibsTrie` (terminal payload = ULEB128 image index).
pub fn walk_dylibs_trie(
    trie: &[u8],
    image_count: usize,
) -> Result<BTreeMap<Vec<u8>, usize>, &'static str> {
    let mut pending = vec![(0usize, Vec::new())];
    let mut seen = HashSet::new();
    let mut result = BTreeMap::new();

    while let Some((off, path)) = pending.pop() {
        if !seen.insert(off) {
            return Err("repeated trie node");
        }
        let mut s = trie.get(off..).ok_or("trie offset out of bounds")?;
        let term_len = read_uleb128(&mut s)?;
        if term_len != 0 {
            let mut term = s.get(..term_len).ok_or("truncated trie terminal")?;
            let img_idx = read_uleb128(&mut term)?;
            if img_idx >= image_count {
                return Err("trie image index out of bounds");
            }
            result.entry(path.clone()).or_insert(img_idx);
            s = &s[term_len..];
        }
        let (&children, mut rest) = s.split_first().ok_or("missing trie child count")?;
        for _ in 0..children {
            let n = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or("missing trie edge NUL")?;
            if n == 0 || path.len() + n > 4096 {
                return Err("invalid trie edge");
            }
            let mut key = path.clone();
            key.extend_from_slice(&rest[..n]);
            rest = &rest[n + 1..];
            let next_off = read_uleb128(&mut rest)?;
            pending.push((next_off, key));
        }
    }
    Ok(result)
}

/// Convenience helper returning all known image paths (canonical + `dylibsTrie` aliases).
pub fn load_dyld_shared_cache_images(cache_path: &Path) -> Result<BTreeSet<String>> {
    let idx = DyldCacheIndex::load(cache_path, CacheCheckMode::Index)?;
    Ok(idx.path_to_index.into_keys().collect())
}

fn auto_discover_dyld_cache(root_dir: &Path) -> Option<PathBuf> {
    for rel in [
        "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
        "System/Library/dyld/dyld_shared_cache_arm64e",
        "Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
    ] {
        let p = root_dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

// -------------------------------------------------------------------------------------------------
// RootFS-jailed symlink resolution & Apple `dyld` path / RPATH / fallback resolution
// -------------------------------------------------------------------------------------------------

fn heuristic_in_apple_shared_cache(dylib: &str) -> bool {
    matches!(
        dylib,
        "/usr/lib/libSystem.B.dylib"
            | "/usr/lib/libSystem.dylib"
            | "/usr/lib/libc.dylib"
            | "/usr/lib/libobjc.A.dylib"
            | "/usr/lib/libc++.1.dylib"
            | "/usr/lib/libc++abi.dylib"
            | "/usr/lib/libz.1.dylib"
            | "/usr/lib/libiconv.2.dylib"
            | "/usr/lib/libsqlite3.dylib"
            | "/usr/lib/libxml2.2.dylib"
            | "/usr/lib/libicucore.A.dylib"
            | "/usr/lib/libcompression.dylib"
            | "/usr/lib/libbz2.1.0.dylib"
            | "/usr/lib/libncurses.5.4.dylib"
            | "/usr/lib/libresolv.9.dylib"
            | "/usr/lib/libbsm.0.dylib"
            | "/usr/lib/libpam.2.dylib"
            | "/usr/lib/libxar.1.dylib"
            | "/usr/lib/libcharset.1.dylib"
            | "/usr/lib/libenergytrace.dylib"
            | "/usr/lib/libDiagnosticMessagesClient.dylib"
    ) || dylib.starts_with("/usr/lib/system/")
        || dylib.starts_with("/usr/lib/swift/")
        || dylib.starts_with("/System/Library/Frameworks/")
        || dylib.starts_with("/System/Library/PrivateFrameworks/")
}

fn normalize_virtual_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if out != Path::new("/") {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Resolve a virtual path `/a/b/c` component-by-component strictly inside `root_dir`, following
/// both intermediate directory symlinks (e.g. `Versions/Current -> A`) and final file symlinks
/// (e.g. `Foo -> Versions/Current/Foo`) without EVER calling `std::fs::canonicalize` or escaping
/// to the host filesystem!
pub fn resolve_in_root(root_dir: &Path, virt_path: &str) -> Option<(String, PathBuf)> {
    let mut pending: Vec<String> = Vec::new();
    for c in Path::new(virt_path).components().rev() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => pending.push("..".to_string()),
            Component::Normal(s) => pending.push(s.to_string_lossy().to_string()),
            Component::Prefix(_) => return None,
        }
    }

    let mut resolved_parts: Vec<String> = Vec::new();
    let mut symlink_hops = 0usize;

    while let Some(part) = pending.pop() {
        if part == ".." {
            resolved_parts.pop();
            continue;
        }
        resolved_parts.push(part);
        let mut host = root_dir.to_path_buf();
        for seg in &resolved_parts {
            host.push(seg);
        }
        let md = fs::symlink_metadata(&host).ok()?;
        if md.file_type().is_symlink() {
            symlink_hops += 1;
            if symlink_hops > 40 {
                return None; // symlink loop
            }
            let target = fs::read_link(&host).ok()?;
            // Pop the symlink segment itself before applying relative or absolute target
            resolved_parts.pop();
            if target.is_absolute() {
                // Absolute symlink stays jailed inside `root_dir`!
                resolved_parts.clear();
            }
            let mut target_parts = Vec::new();
            for c in target.components() {
                match c {
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir => target_parts.push("..".to_string()),
                    Component::Normal(s) => target_parts.push(s.to_string_lossy().to_string()),
                    Component::Prefix(_) => return None,
                }
            }
            // Push target components in reverse onto `pending` so they resolve before remaining path
            for tp in target_parts.into_iter().rev() {
                pending.push(tp);
            }
        }
    }

    let mut virt = String::from("/");
    virt.push_str(&resolved_parts.join("/"));
    let mut host = root_dir.to_path_buf();
    for seg in &resolved_parts {
        host.push(seg);
    }
    if host.exists() {
        Some((virt, host))
    } else {
        None
    }
}

/// One frame in the `dyld` inherited `@rpath` stack (records the declaring image's real directory
/// so `@loader_path` inside an ancestor's `LC_RPATH` expands relative to that ancestor!).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RpathFrame {
    loader_dir: PathBuf,
    rpaths: Vec<String>,
}

fn expand_rpath_entry(raw: &str, loader_dir: &Path, executable_dir: &Path) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "@loader_path" {
        return Some(loader_dir.to_string_lossy().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("@loader_path/") {
        return Some(
            normalize_virtual_path(&loader_dir.join(rest))
                .to_string_lossy()
                .to_string(),
        );
    }
    if trimmed == "@executable_path" {
        return Some(executable_dir.to_string_lossy().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("@executable_path/") {
        return Some(
            normalize_virtual_path(&executable_dir.join(rest))
                .to_string_lossy()
                .to_string(),
        );
    }
    if trimmed.starts_with('/') {
        return Some(
            normalize_virtual_path(Path::new(trimmed))
                .to_string_lossy()
                .to_string(),
        );
    }
    // Relative RPATH (e.g. `../Frameworks` or `lib`) has process-CWD semantics and is NOT
    // blindly rewritten to `@loader_path`.
    None
}

fn expand_dylib_candidates(
    loader_dir: &Path,
    executable_dir: &Path,
    rpath_stack: &[RpathFrame],
    dylib: &str,
    use_legacy_fallbacks: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    if let Some(tail) = dylib.strip_prefix("@rpath/") {
        let clean_tail = tail.trim_start_matches('/');
        let mut cands = Vec::new();
        // Search from innermost (current loader) outward to root executable, matching Apple dyld!
        for frame in rpath_stack.iter().rev() {
            for rp in &frame.rpaths {
                match expand_rpath_entry(rp, &frame.loader_dir, executable_dir) {
                    Some(base) => {
                        let cand = normalize_virtual_path(&Path::new(&base).join(clean_tail))
                            .to_string_lossy()
                            .to_string();
                        if !cands.contains(&cand) {
                            cands.push(cand);
                        }
                    }
                    None => {
                        warnings.push(format!("UNRESOLVED_RELATIVE_RPATH: '{rp}'"));
                    }
                }
            }
        }
        // Only pre-macOS-14 SDK binaries have Apple's legacy default fallbacks (never `$HOME/lib`).
        if use_legacy_fallbacks {
            let fallback_dirs: &[&str] = if clean_tail.contains(".framework/") {
                &["/Library/Frameworks", "/System/Library/Frameworks"]
            } else {
                &["/usr/local/lib", "/usr/lib"]
            };
            for fb in fallback_dirs {
                let cand = normalize_virtual_path(&Path::new(fb).join(clean_tail))
                    .to_string_lossy()
                    .to_string();
                if !cands.contains(&cand) {
                    cands.push(cand);
                }
            }
        }
        return (cands, warnings);
    }

    if let Some(rest) = dylib.strip_prefix("@loader_path/") {
        return (
            vec![normalize_virtual_path(&loader_dir.join(rest))
                .to_string_lossy()
                .to_string()],
            warnings,
        );
    }
    if let Some(rest) = dylib.strip_prefix("@executable_path/") {
        return (
            vec![normalize_virtual_path(&executable_dir.join(rest))
                .to_string_lossy()
                .to_string()],
            warnings,
        );
    }
    (
        vec![normalize_virtual_path(Path::new(dylib))
            .to_string_lossy()
            .to_string()],
        warnings,
    )
}

fn collect_regular_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                out.push(p);
            }
        }
    }
    Ok(())
}

enum DepResolution {
    /// Satisfied by `dyld_shared_cache` (`Some(img_idx)` when backed by a real parsed cache).
    InSharedCache(Option<usize>),
    /// Satisfied by an on-disk file inside `root_dir`: `(resolved_virt_path, host_path)`.
    OnDisk(String, PathBuf),
    Missing,
}

struct GraphChecker<'a> {
    root_dir: &'a Path,
    cache_index: &'a DyldCacheIndex,
    cache_mode: CacheCheckMode,
    use_heuristic: bool,
    parse_cache: HashMap<PathBuf, Option<MachoDeps>>,
    scanned_set: HashSet<String>,
    reached_from_exec: HashSet<String>,
    visited_states: HashSet<(String, String, Vec<RpathFrame>)>,
    active_stack: HashSet<String>,
    missing_req: BTreeMap<(String, String), MissingDep>,
    missing_weak: BTreeMap<(String, String), MissingDep>,
    missing_dylinkers: BTreeMap<(String, String), MissingDep>,
    warnings: BTreeSet<String>,
}

impl<'a> GraphChecker<'a> {
    fn parse_cached(&mut self, host_path: &Path) -> Option<MachoDeps> {
        if let Some(hit) = self.parse_cache.get(host_path) {
            return hit.clone();
        }
        let parsed = parse_macho_deps(host_path).ok().flatten();
        self.parse_cache
            .insert(host_path.to_path_buf(), parsed.clone());
        parsed
    }

    fn resolve_dep(
        &mut self,
        loader_dir: &Path,
        executable_dir: &Path,
        rpath_stack: &[RpathFrame],
        dylib: &str,
        use_legacy_fallbacks: bool,
    ) -> DepResolution {
        let (candidates, warns) = expand_dylib_candidates(
            loader_dir,
            executable_dir,
            rpath_stack,
            dylib,
            use_legacy_fallbacks,
        );
        for w in warns {
            self.warnings.insert(w);
        }
        for cand in &candidates {
            if let Some((rvirt, rhost)) = resolve_in_root(self.root_dir, cand) {
                return DepResolution::OnDisk(rvirt, rhost);
            }
            if let Some(&img_idx) = self.cache_index.path_to_index.get(cand) {
                return DepResolution::InSharedCache(Some(img_idx));
            }
            if self.use_heuristic && heuristic_in_apple_shared_cache(cand) {
                return DepResolution::InSharedCache(None);
            }
        }
        DepResolution::Missing
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_on_disk(
        &mut self,
        virt_bin: &str,
        host_bin: &Path,
        executable_dir: &Path,
        rpath_stack: &[RpathFrame],
        via_chain: &[String],
        from_exec: bool,
    ) {
        let Some(deps) = self.parse_cached(host_bin) else {
            return;
        };
        self.visit_deps(
            virt_bin,
            &deps,
            executable_dir,
            rpath_stack,
            via_chain,
            from_exec,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_deps(
        &mut self,
        virt_bin: &str,
        deps: &MachoDeps,
        executable_dir: &Path,
        inherited_stack: &[RpathFrame],
        via_chain: &[String],
        from_exec: bool,
    ) {
        self.scanned_set.insert(virt_bin.to_string());
        if from_exec {
            self.reached_from_exec.insert(virt_bin.to_string());
        }

        // Check `LC_LOAD_DYLINKER` separately as runtime environment dependency (never recursed as dylib).
        if let Some(ref dl) = deps.dynamic_linker {
            if resolve_in_root(self.root_dir, dl).is_none()
                && !self.cache_index.path_to_index.contains_key(dl)
            {
                self.missing_dylinkers
                    .entry((virt_bin.to_string(), dl.clone()))
                    .or_insert_with(|| MissingDep {
                        binary: virt_bin.to_string(),
                        dylib: dl.clone(),
                        weak: false,
                        kind: Some("dylinker".to_string()),
                        via_chain: via_chain.to_vec(),
                    });
            }
        }

        let loader_dir = Path::new(virt_bin)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();

        let mut next_stack = inherited_stack.to_vec();
        if !deps.rpaths.is_empty() {
            next_stack.push(RpathFrame {
                loader_dir: loader_dir.clone(),
                rpaths: deps.rpaths.clone(),
            });
        }

        let state_key = (
            virt_bin.to_string(),
            executable_dir.to_string_lossy().to_string(),
            next_stack.clone(),
        );
        if !self.visited_states.insert(state_key) {
            return;
        }
        if !self.active_stack.insert(virt_bin.to_string()) {
            return;
        }

        let mut next_chain = via_chain.to_vec();
        next_chain.push(virt_bin.to_string());
        let legacy_fb = deps.uses_legacy_fallbacks();

        for dep in &deps.dependencies {
            match self.resolve_dep(
                &loader_dir,
                executable_dir,
                &next_stack,
                &dep.install_name,
                legacy_fb,
            ) {
                DepResolution::InSharedCache(opt_idx) => {
                    if self.cache_mode == CacheCheckMode::Recursive {
                        if let Some(img_idx) = opt_idx {
                            if let Some(child_deps) =
                                self.cache_index.image_deps.get(&img_idx).cloned()
                            {
                                let child_virt = self
                                    .cache_index
                                    .canonical_paths
                                    .get(img_idx)
                                    .cloned()
                                    .unwrap_or_else(|| dep.install_name.clone());
                                self.visit_deps(
                                    &child_virt,
                                    &child_deps,
                                    executable_dir,
                                    &next_stack,
                                    &next_chain,
                                    from_exec,
                                );
                            }
                        }
                    }
                }
                DepResolution::OnDisk(child_virt, child_host) => {
                    self.visit_on_disk(
                        &child_virt,
                        &child_host,
                        executable_dir,
                        &next_stack,
                        &next_chain,
                        from_exec,
                    );
                }
                DepResolution::Missing => {
                    let target_map = if dep.weak {
                        &mut self.missing_weak
                    } else {
                        &mut self.missing_req
                    };
                    target_map
                        .entry((virt_bin.to_string(), dep.install_name.clone()))
                        .or_insert_with(|| MissingDep {
                            binary: virt_bin.to_string(),
                            dylib: dep.install_name.clone(),
                            weak: dep.weak,
                            kind: None,
                            via_chain: via_chain.to_vec(),
                        });
                }
            }
        }

        self.active_stack.remove(virt_bin);
    }
}

/// Run recursive, `dyld`-faithful Mach-O dynamic library dependency verification across `args.root_dir`.
pub fn check_deps(args: &DepsCheckArgs) -> Result<DepsCheckReport> {
    let resolved_cache_path = args
        .dyld_cache
        .clone()
        .or_else(|| auto_discover_dyld_cache(&args.root_dir));

    let cache_index = match &resolved_cache_path {
        Some(p) => DyldCacheIndex::load(p, args.cache_mode)?,
        None => DyldCacheIndex::empty(),
    };
    let use_heuristic = resolved_cache_path.is_none() && args.assume_apple_shared_cache;

    let mut files = Vec::new();
    if args.scan_paths.is_empty() {
        collect_regular_files(&args.root_dir, &mut files)?;
    } else {
        for sp in &args.scan_paths {
            let target = if sp.is_absolute() {
                sp.clone()
            } else {
                args.root_dir.join(sp)
            };
            if target.exists() {
                collect_regular_files(&target, &mut files)?;
            }
        }
    }

    let mut warnings: BTreeSet<String> = cache_index.warnings.iter().cloned().collect();
    let mut checker = GraphChecker {
        root_dir: &args.root_dir,
        cache_index: &cache_index,
        cache_mode: args.cache_mode,
        use_heuristic,
        parse_cache: HashMap::new(),
        scanned_set: HashSet::new(),
        reached_from_exec: HashSet::new(),
        visited_states: HashSet::new(),
        active_stack: HashSet::new(),
        missing_req: BTreeMap::new(),
        missing_weak: BTreeMap::new(),
        missing_dylinkers: BTreeMap::new(),
        warnings: BTreeSet::new(),
    };

    // Partition scanned files into root executables (`MH_EXECUTE`) and libraries/bundles.
    let mut executables = Vec::new();
    let mut others = Vec::new();
    for file in files {
        let Some(deps) = checker.parse_cached(&file) else {
            continue;
        };
        let rel = file
            .strip_prefix(&args.root_dir)
            .unwrap_or(&file)
            .to_path_buf();
        let virt = normalize_virtual_path(&Path::new("/").join(&rel))
            .to_string_lossy()
            .to_string();
        if deps.filetype == MH_EXECUTE.0 {
            executables.push((virt, file));
        } else {
            others.push((virt, file));
        }
    }

    // Pass 1: traverse every root executable with its own independent `@executable_path` & RPATH stack.
    for (virt, host) in executables {
        let exec_dir = Path::new(&virt)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        checker.visit_on_disk(&virt, &host, &exec_dir, &[], &[], true);
    }

    // Pass 2: traverse any standalone libraries/bundles not already verified via an executable.
    for (virt, host) in others {
        if checker.reached_from_exec.contains(&virt) {
            continue;
        }
        let own_dir = Path::new(&virt)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        checker.visit_on_disk(&virt, &host, &own_dir, &[], &[], false);
    }

    warnings.extend(checker.warnings);
    let missing_required: Vec<MissingDep> = checker.missing_req.into_values().collect();
    let missing_weak: Vec<MissingDep> = checker.missing_weak.into_values().collect();
    let missing_dylinkers: Vec<MissingDep> = checker.missing_dylinkers.into_values().collect();

    Ok(DepsCheckReport {
        ok: missing_required.is_empty(),
        scanned_binaries: checker.scanned_set.len(),
        dyld_cache_images: cache_index.canonical_paths.len(),
        dyld_cache_aliases: cache_index.alias_count,
        missing_required,
        missing_weak,
        missing_dylinkers,
        warnings: warnings.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MH_DYLIB: u32 = 6;

    /// Build a minimal valid 64-bit arm64 Mach-O binary supporting standard LC_LOAD_DYLIB,
    /// LC_LOAD_WEAK_DYLIB, modern `dylib_use_command` (`DYLIB_USE_MARKER = 0x1a741800`),
    /// LC_RPATH, LC_LOAD_DYLINKER, and LC_BUILD_VERSION.
    #[allow(clippy::too_many_arguments)]
    fn build_synthetic_macho64_full(
        filetype: u32,
        cpusubtype: u32,
        required: &[&str],
        weak: &[&str],
        extended_use: &[(&str, u32)],
        rpaths: &[&str],
        dylinker: Option<&str>,
        sdk_major: Option<u32>,
    ) -> Vec<u8> {
        let mut cmds = Vec::new();
        let mut ncmds = 0u32;

        let push_dylib_cmd = |buf: &mut Vec<u8>, cmd: u32, name: &str, ts: u32, flags: u32| {
            let header_len = 24usize;
            let str_bytes = name.as_bytes();
            let raw_len = header_len + str_bytes.len() + 1;
            let aligned = (raw_len + 7) & !7;
            buf.extend_from_slice(&cmd.to_le_bytes());
            buf.extend_from_slice(&(aligned as u32).to_le_bytes());
            buf.extend_from_slice(&(header_len as u32).to_le_bytes());
            buf.extend_from_slice(&ts.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(str_bytes);
            buf.resize(buf.len() + (aligned - header_len - str_bytes.len()), 0);
        };

        let push_str_cmd = |buf: &mut Vec<u8>, cmd: u32, text: &str| {
            let header_len = 12usize;
            let str_bytes = text.as_bytes();
            let raw_len = header_len + str_bytes.len() + 1;
            let aligned = (raw_len + 7) & !7;
            buf.extend_from_slice(&cmd.to_le_bytes());
            buf.extend_from_slice(&(aligned as u32).to_le_bytes());
            buf.extend_from_slice(&(header_len as u32).to_le_bytes());
            buf.extend_from_slice(str_bytes);
            buf.resize(buf.len() + (aligned - header_len - str_bytes.len()), 0);
        };

        let push_dylib_use_cmd = |buf: &mut Vec<u8>, name: &str, flags: u32| {
            // `struct dylib_use_command` is 28 bytes before string: cmd(0), cmdsize(4),
            // nameoff(8)=28, marker(12)=DYLIB_USE_MARKER, current_ver(16), compat_ver(20), flags(24).
            let header_len = 28usize;
            let str_bytes = name.as_bytes();
            let raw_len = header_len + str_bytes.len() + 1;
            let aligned = (raw_len + 7) & !7;
            buf.extend_from_slice(&macho::LC_LOAD_DYLIB.0.to_le_bytes());
            buf.extend_from_slice(&(aligned as u32).to_le_bytes());
            buf.extend_from_slice(&(header_len as u32).to_le_bytes());
            buf.extend_from_slice(&macho::DYLIB_USE_MARKER.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(str_bytes);
            buf.resize(buf.len() + (aligned - header_len - str_bytes.len()), 0);
        };

        for r in required {
            push_dylib_cmd(&mut cmds, macho::LC_LOAD_DYLIB.0, r, 0, 0);
            ncmds += 1;
        }
        for w in weak {
            push_dylib_cmd(&mut cmds, LC_LOAD_WEAK_DYLIB.0, w, 0, 0);
            ncmds += 1;
        }
        for (name, flags) in extended_use {
            push_dylib_use_cmd(&mut cmds, name, *flags);
            ncmds += 1;
        }
        for rp in rpaths {
            push_str_cmd(&mut cmds, LC_RPATH.0, rp);
            ncmds += 1;
        }
        if let Some(dl) = dylinker {
            push_str_cmd(&mut cmds, LC_LOAD_DYLINKER.0, dl);
            ncmds += 1;
        }
        if let Some(major) = sdk_major {
            // LC_BUILD_VERSION (24 bytes): cmd, cmdsize, platform(1=macOS), minos, sdk, ntools
            cmds.extend_from_slice(&macho::LC_BUILD_VERSION.0.to_le_bytes());
            cmds.extend_from_slice(&24u32.to_le_bytes());
            cmds.extend_from_slice(&1u32.to_le_bytes()); // PLATFORM_MACOS
            cmds.extend_from_slice(&(13u32 << 16).to_le_bytes());
            cmds.extend_from_slice(&(major << 16).to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            ncmds += 1;
        }

        let mut out = Vec::with_capacity(32 + cmds.len());
        out.extend_from_slice(&macho::MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&CPU_TYPE_ARM64.0.to_le_bytes());
        out.extend_from_slice(&cpusubtype.to_le_bytes());
        out.extend_from_slice(&filetype.to_le_bytes());
        out.extend_from_slice(&ncmds.to_le_bytes());
        out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cmds);
        out
    }

    fn build_synthetic_macho64(required: &[&str], weak: &[&str], rpaths: &[&str]) -> Vec<u8> {
        build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            required,
            weak,
            &[],
            rpaths,
            None,
            Some(15),
        )
    }

    fn build_synthetic_dyld_cache(images: &[&str]) -> Vec<u8> {
        let img_tbl_off = 0x200usize;
        let str_tbl_off = img_tbl_off + images.len() * 32;
        let mut strings = Vec::new();
        let mut str_offs = Vec::new();
        for img in images {
            str_offs.push((str_tbl_off + strings.len()) as u32);
            strings.extend_from_slice(img.as_bytes());
            strings.push(0);
        }

        let mut buf = vec![0u8; str_tbl_off + strings.len()];
        buf[0..15].copy_from_slice(b"dyld_v1  arm64e");
        buf[0x1c0..0x1c4].copy_from_slice(&(img_tbl_off as u32).to_le_bytes());
        buf[0x1c4..0x1c8].copy_from_slice(&(images.len() as u32).to_le_bytes());
        for (i, po) in str_offs.iter().enumerate() {
            let base = img_tbl_off + i * 32;
            buf[base + 24..base + 28].copy_from_slice(&po.to_le_bytes());
        }
        buf[str_tbl_off..].copy_from_slice(&strings);
        buf
    }

    #[test]
    fn check_deps_resolves_rpath_loader_path_dyld_cache_and_reports_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/lib/custom")).unwrap();

        fs::write(root.join("usr/lib/custom/liblocal.dylib"), b"dummy").unwrap();
        fs::write(root.join("usr/bin/libsibling.dylib"), b"dummy").unwrap();

        let bin = build_synthetic_macho64(
            &[
                "/usr/lib/libSystem.B.dylib",
                "@rpath/liblocal.dylib",
                "@loader_path/libsibling.dylib",
                "/System/Library/PrivateFrameworks/MissingPriv.framework/MissingPriv",
            ],
            &["/usr/lib/libOptionalWeak.dylib"],
            &["@loader_path/../lib/custom/"], // trailing slash verified too
        );
        fs::write(root.join("usr/bin/tool"), &bin).unwrap();

        let cache_path = tmp.path().join("dyld_shared_cache_arm64e");
        fs::write(
            &cache_path,
            build_synthetic_dyld_cache(&["/usr/lib/libSystem.B.dylib"]),
        )
        .unwrap();

        let report = check_deps(&DepsCheckArgs {
            root_dir: root,
            scan_paths: vec![],
            dyld_cache: Some(cache_path),
            cache_mode: CacheCheckMode::Index,
            assume_apple_shared_cache: false,
        })
        .unwrap();

        assert!(!report.ok);
        assert_eq!(report.scanned_binaries, 1);
        assert_eq!(report.dyld_cache_images, 1);
        assert_eq!(report.missing_required.len(), 1);
        assert_eq!(
            report.missing_required[0].dylib,
            "/System/Library/PrivateFrameworks/MissingPriv.framework/MissingPriv"
        );
        assert_eq!(report.missing_weak.len(), 1);
        assert_eq!(
            report.missing_weak[0].dylib,
            "/usr/lib/libOptionalWeak.dylib"
        );
    }

    #[test]
    fn nested_rpath_inheritance_and_cross_hop_executable_path_succeed_without_false_positives() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("Applications/Demo.app/Contents/MacOS")).unwrap();
        fs::create_dir_all(
            root.join(
                "Applications/Demo.app/Contents/Frameworks/LibB.framework/Versions/A/Private",
            ),
        )
        .unwrap();
        fs::create_dir_all(root.join("Applications/Demo.app/Contents/Helpers")).unwrap();

        let app = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/LibB.framework/LibB"],
            &[],
            &[],
            &["@executable_path/../Frameworks"],
            None,
            Some(15),
        );
        fs::write(root.join("Applications/Demo.app/Contents/MacOS/Demo"), &app).unwrap();

        // Intermediate directory symlink (`Versions/Current -> A`) AND binary symlink (`LibB -> Versions/Current/LibB`)
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                "A",
                root.join(
                    "Applications/Demo.app/Contents/Frameworks/LibB.framework/Versions/Current",
                ),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "Versions/Current/LibB",
                root.join("Applications/Demo.app/Contents/Frameworks/LibB.framework/LibB"),
            )
            .unwrap();
        }

        // LibB resolves `@loader_path/Private/libP.dylib` relative to its realpath `Versions/A/`,
        // inherits App's `@rpath` for `@rpath/libC.dylib`, AND resolves `@executable_path` to App!
        let lib_b = build_synthetic_macho64_full(
            MH_DYLIB,
            CPU_SUBTYPE_ARM64E.0,
            &[
                "@loader_path/Private/libP.dylib",
                "@rpath/libC.dylib",
                "@executable_path/../Helpers/libD.dylib",
            ],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        fs::write(
            root.join("Applications/Demo.app/Contents/Frameworks/LibB.framework/Versions/A/LibB"),
            &lib_b,
        )
        .unwrap();

        let leaf = build_synthetic_macho64_full(
            MH_DYLIB,
            CPU_SUBTYPE_ARM64E.0,
            &[],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        fs::write(
            root.join(
                "Applications/Demo.app/Contents/Frameworks/LibB.framework/Versions/A/Private/libP.dylib",
            ),
            &leaf,
        )
        .unwrap();
        fs::write(
            root.join("Applications/Demo.app/Contents/Frameworks/libC.dylib"),
            &leaf,
        )
        .unwrap();
        fs::write(
            root.join("Applications/Demo.app/Contents/Helpers/libD.dylib"),
            &leaf,
        )
        .unwrap();

        let rep = check_deps(&DepsCheckArgs {
            root_dir: root,
            scan_paths: vec![],
            dyld_cache: None,
            cache_mode: CacheCheckMode::Index,
            assume_apple_shared_cache: false,
        })
        .unwrap();
        assert!(
            rep.ok,
            "expected nested @rpath + realpath @loader_path + @executable_path closure to pass, got: {:?}",
            rep.missing_required
        );
        assert_eq!(rep.scanned_binaries, 5);
    }

    #[test]
    fn rootfs_jailed_absolute_symlink_never_escapes_to_host() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/local/lib")).unwrap();
        fs::create_dir_all(root.join("opt/vendor/lib")).unwrap();
        fs::write(root.join("opt/vendor/lib/libfoo.dylib"), b"in-rootfs").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            "/opt/vendor/lib/libfoo.dylib",
            root.join("usr/local/lib/libfoo.dylib"),
        )
        .unwrap();

        let (virt, host) = resolve_in_root(&root, "/usr/local/lib/libfoo.dylib").unwrap();
        assert_eq!(virt, "/opt/vendor/lib/libfoo.dylib");
        assert!(
            host.starts_with(&root),
            "resolved path escaped rootfs: {host:?}"
        );
    }

    #[test]
    fn dylib_use_command_extended_flags_and_dylinker_checked_accurately() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/bin")).unwrap();

        // Modern `dylib_use_command` with DYLIB_USE_WEAK_LINK (must be classified as weak, NOT required!)
        // + DYLIB_USE_REEXPORT | DYLIB_USE_WEAK_LINK (Apple clears weakLink -> classified as required!)
        // + missing LC_LOAD_DYLINKER `/usr/lib/dyld`
        let bin = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            &[],
            &[],
            &[
                ("/usr/lib/libWeakExtended.dylib", DYLIB_USE_WEAK_LINK.0),
                (
                    "/usr/lib/libReexportStrong.dylib",
                    (DYLIB_USE_REEXPORT | DYLIB_USE_WEAK_LINK).0,
                ),
            ],
            &[],
            Some("/usr/lib/dyld"),
            Some(15),
        );
        fs::write(root.join("usr/bin/modern"), &bin).unwrap();

        let rep = check_deps(&DepsCheckArgs {
            root_dir: root,
            scan_paths: vec![],
            dyld_cache: None,
            cache_mode: CacheCheckMode::Index,
            assume_apple_shared_cache: false,
        })
        .unwrap();

        assert!(!rep.ok);
        assert_eq!(rep.missing_required.len(), 1);
        assert_eq!(
            rep.missing_required[0].dylib,
            "/usr/lib/libReexportStrong.dylib"
        );
        assert_eq!(rep.missing_weak.len(), 1);
        assert_eq!(rep.missing_weak[0].dylib, "/usr/lib/libWeakExtended.dylib");
        assert_eq!(rep.missing_dylinkers.len(), 1);
        assert_eq!(rep.missing_dylinkers[0].dylib, "/usr/lib/dyld");
    }

    #[test]
    fn single_entry_scan_recursively_catches_missing_transitive_dep_with_via_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/lib/priv")).unwrap();

        let app = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/libMid.dylib"],
            &[],
            &[],
            &["@loader_path/../lib/priv"],
            None,
            Some(15),
        );
        fs::write(root.join("usr/bin/app"), &app).unwrap();

        let mid = build_synthetic_macho64_full(
            MH_DYLIB,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/libMissingLeaf.dylib"],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        fs::write(root.join("usr/lib/priv/libMid.dylib"), &mid).unwrap();

        let rep = check_deps(&DepsCheckArgs {
            root_dir: root,
            scan_paths: vec![PathBuf::from("usr/bin/app")],
            dyld_cache: None,
            cache_mode: CacheCheckMode::Index,
            assume_apple_shared_cache: false,
        })
        .unwrap();
        assert!(!rep.ok);
        assert_eq!(rep.scanned_binaries, 2);
        assert_eq!(rep.missing_required.len(), 1);
        assert_eq!(rep.missing_required[0].binary, "/usr/lib/priv/libMid.dylib");
        assert_eq!(rep.missing_required[0].dylib, "@rpath/libMissingLeaf.dylib");
        assert_eq!(rep.missing_required[0].via_chain, vec!["/usr/bin/app"]);
    }

    #[test]
    fn cyclic_dylib_graph_terminates_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/lib")).unwrap();

        let app = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/libA.dylib"],
            &[],
            &[],
            &["/usr/lib"],
            None,
            Some(15),
        );
        let lib_a = build_synthetic_macho64_full(
            MH_DYLIB,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/libB.dylib"],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        let lib_b = build_synthetic_macho64_full(
            MH_DYLIB,
            CPU_SUBTYPE_ARM64E.0,
            &["@rpath/libA.dylib"],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        fs::write(root.join("usr/bin/app"), &app).unwrap();
        fs::write(root.join("usr/lib/libA.dylib"), &lib_a).unwrap();
        fs::write(root.join("usr/lib/libB.dylib"), &lib_b).unwrap();

        let rep = check_deps(&DepsCheckArgs {
            root_dir: root,
            scan_paths: vec![],
            dyld_cache: None,
            cache_mode: CacheCheckMode::Index,
            assume_apple_shared_cache: false,
        })
        .unwrap();
        assert!(rep.ok);
        assert_eq!(rep.scanned_binaries, 3);
    }

    #[test]
    fn walk_dylibs_trie_decodes_alias_paths_to_image_indices() {
        // Minimal valid trie:
        // node 0: term_len=0, children=1, edge="/usr/lib/libSystem.dylib\0" -> node 28
        // node 28: term_len=2, payload=uleb(170)=[0xaa, 0x01], children=0
        let mut trie = Vec::new();
        trie.push(0u8); // root term_len = 0
        trie.push(1u8); // 1 child
        trie.extend_from_slice(b"/usr/lib/libSystem.dylib\0");
        let child_off = trie.len() + 1; // 1 byte for child_off uleb
        trie.push(child_off as u8);
        assert_eq!(trie.len(), child_off);
        trie.push(2u8); // term_len = 2
        trie.push(0xaa); // uleb128(170) byte 0
        trie.push(0x01); // uleb128(170) byte 1
        trie.push(0u8); // 0 children

        let res = walk_dylibs_trie(&trie, 200).unwrap();
        assert_eq!(res.get(b"/usr/lib/libSystem.dylib".as_slice()), Some(&170));
    }

    #[test]
    fn parse_macho_deps_prefers_arm64e_over_arm64_and_x86_in_fat_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let arm64 = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64_ALL.0,
            &["/usr/lib/libarm64.dylib"],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );
        let arm64e = build_synthetic_macho64_full(
            MH_EXECUTE.0,
            CPU_SUBTYPE_ARM64E.0,
            &["/usr/lib/libarm64e.dylib"],
            &[],
            &[],
            &[],
            None,
            Some(15),
        );

        let off1 = 4096usize;
        let off2 = 8192usize;
        let mut fat = vec![0u8; off2 + arm64e.len()];
        fat[0..4].copy_from_slice(&macho::FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        // Slice 0: arm64
        fat[8..12].copy_from_slice(&CPU_TYPE_ARM64.0.to_be_bytes());
        fat[12..16].copy_from_slice(&CPU_SUBTYPE_ARM64_ALL.0.to_be_bytes());
        fat[16..20].copy_from_slice(&(off1 as u32).to_be_bytes());
        fat[20..24].copy_from_slice(&(arm64.len() as u32).to_be_bytes());
        // Slice 1: arm64e (higher grade!)
        fat[28..32].copy_from_slice(&CPU_TYPE_ARM64.0.to_be_bytes());
        fat[32..36].copy_from_slice(&CPU_SUBTYPE_ARM64E.0.to_be_bytes());
        fat[36..40].copy_from_slice(&(off2 as u32).to_be_bytes());
        fat[40..44].copy_from_slice(&(arm64e.len() as u32).to_be_bytes());
        fat[off1..off1 + arm64.len()].copy_from_slice(&arm64);
        fat[off2..off2 + arm64e.len()].copy_from_slice(&arm64e);

        let p = tmp.path().join("fatbin");
        fs::write(&p, &fat).unwrap();
        let parsed = parse_macho_deps(&p).unwrap().unwrap();
        assert_eq!(parsed.cpusubtype, CPU_SUBTYPE_ARM64E.0);
        assert_eq!(
            parsed.dependencies[0].install_name,
            "/usr/lib/libarm64e.dylib"
        );
    }
}
