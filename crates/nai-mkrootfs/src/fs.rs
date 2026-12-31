//! Native macOS `clonefile` / `fcopyfile`, `globset`-compiled excludes, and `rayon` parallel
//! tree copier with inline Fat Mach-O `x86_64` stripping and ownership/mode/mtime preservation.

use crate::config::KEEP_LPROJ_NAMES;
use crate::macho::try_write_stripped_fat_file;
use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const CLONE_NOFOLLOW: u32 = 0x0001;
const COPYFILE_DATA: u32 = 1 << 3;

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    fn fcopyfile(
        from: libc::c_int,
        to: libc::c_int,
        state: *mut libc::c_void,
        flags: u32,
    ) -> libc::c_int;
}

/// CoW-clone `src` to `dst` via macOS `clonefile(2)` (falling back to regular `fs::copy`).
pub fn cow_clone_file(src: &Path, dst: &Path) -> Result<()> {
    if dst.symlink_metadata().is_ok() {
        let _ = fs::remove_file(dst);
    }
    #[cfg(target_os = "macos")]
    {
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    fs::copy(src, dst)
        .with_context(|| format!("copy '{}' -> '{}'", src.display(), dst.display()))?;
    Ok(())
}

/// Replace any existing file or symlink at `dst` with a symlink pointing to `target`.
pub fn symlink_force(target: &str, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(md) = dst.symlink_metadata() {
        if md.is_dir() && !md.file_type().is_symlink() {
            fs::remove_dir_all(dst)?;
        } else {
            let _ = fs::remove_file(dst);
        }
    }
    symlink(target, dst).with_context(|| format!("symlink '{}' -> '{target}'", dst.display()))?;
    Ok(())
}

/// Copy options controlling exclusions, inline Fat Mach-O stripping, and metadata fidelity.
#[derive(Clone, Debug, Default)]
pub struct CopyOpts<'a> {
    pub is_root: bool,
    pub force_root_owner: bool,
    pub excludes: &'a [&'a str],
    pub strip_lproj: bool,
    pub strip_x86_64: bool,
    pub skip_existing: bool,
    pub no_clobber_symlinks: bool,
    pub try_clone: bool,
}

struct ExcludeMatcher {
    name_set: GlobSet,
    rel_set: GlobSet,
    strip_lproj: bool,
}

impl ExcludeMatcher {
    fn compile(patterns: &[&str], strip_lproj: bool) -> Result<Self> {
        let mut name_b = GlobSetBuilder::new();
        let mut rel_b = GlobSetBuilder::new();
        for &pat in patterns {
            if pat.contains('/') {
                rel_b.add(Glob::new(pat)?);
                rel_b.add(Glob::new(&format!("{pat}/**"))?);
            } else {
                name_b.add(Glob::new(pat)?);
            }
        }
        Ok(Self {
            name_set: name_b.build()?,
            rel_set: rel_b.build()?,
            strip_lproj,
        })
    }

    fn is_excluded(&self, name: &str, rel_path: &str) -> bool {
        if self.strip_lproj && name.ends_with(".lproj") && !KEEP_LPROJ_NAMES.contains(&name) {
            return true;
        }
        if self.name_set.is_match(name) {
            return true;
        }
        if self.rel_set.is_match(rel_path) {
            return true;
        }
        false
    }
}

fn apply_meta(
    path: &Path,
    st: &fs::Metadata,
    is_root: bool,
    is_link: bool,
    force_root_owner: bool,
) {
    if is_root {
        let uid = if force_root_owner { 0 } else { st.uid() };
        let gid = if force_root_owner { 0 } else { st.gid() };
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                libc::lchown(c_path.as_ptr(), uid, gid);
            }
        }
    }
    if !is_link {
        let mode = if is_root {
            st.mode() & 0o7777
        } else {
            st.mode() & 0o777
        };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}

fn copy_regular_file(
    src: &Path,
    dst: &Path,
    st: &fs::Metadata,
    opts: &CopyOpts<'_>,
    stripped_counter: &AtomicUsize,
) -> Result<()> {
    if opts.skip_existing && dst.symlink_metadata().is_ok() {
        return Ok(());
    }
    if opts.no_clobber_symlinks {
        if let Ok(md) = dst.symlink_metadata() {
            if md.file_type().is_symlink() {
                return Ok(());
            }
        }
    }
    if dst.symlink_metadata().is_ok() {
        let _ = fs::remove_file(dst);
    }

    if opts.try_clone && !opts.strip_x86_64 {
        cow_clone_file(src, dst)?;
        apply_meta(dst, st, opts.is_root, false, opts.force_root_owner);
        return Ok(());
    }

    let src_f = File::open(src).with_context(|| format!("open '{}'", src.display()))?;
    let mut dst_f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)
        .with_context(|| format!("create '{}'", dst.display()))?;

    let mut was_stripped = false;
    if opts.strip_x86_64
        && st.len() >= 4096
        && try_write_stripped_fat_file(&src_f, &mut dst_f, src)?
    {
        stripped_counter.fetch_add(1, Ordering::Relaxed);
        was_stripped = true;
    }
    if !was_stripped {
        #[cfg(target_os = "macos")]
        {
            let rc = unsafe {
                fcopyfile(
                    src_f.as_raw_fd(),
                    dst_f.as_raw_fd(),
                    std::ptr::null_mut(),
                    COPYFILE_DATA,
                )
            };
            if rc != 0 {
                drop(dst_f);
                drop(src_f);
                fs::copy(src, dst)?;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            drop(dst_f);
            drop(src_f);
            fs::copy(src, dst)?;
        }
    }
    apply_meta(dst, st, opts.is_root, false, opts.force_root_owner);
    Ok(())
}

/// Recursively copy `src` to `dst` in parallel using `rayon`, honoring exclusions, inline
/// Fat Mach-O stripping, symlinks, and APFS ownership/setuid bits. Returns count of stripped
/// Fat Mach-O binaries.
pub fn copy_tree(src: &Path, dst: &Path, opts: &CopyOpts<'_>) -> Result<usize> {
    let st = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(_) => return Ok(0),
    };
    let stripped = AtomicUsize::new(0);

    if st.file_type().is_symlink() {
        if opts.skip_existing && dst.symlink_metadata().is_ok() {
            return Ok(0);
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let target = fs::read_link(src)?;
        symlink_force(&target.to_string_lossy(), dst)?;
        apply_meta(dst, &st, opts.is_root, true, opts.force_root_owner);
        return Ok(0);
    }

    if !st.is_dir() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_regular_file(src, dst, &st, opts, &stripped)?;
        return Ok(stripped.load(Ordering::Relaxed));
    }

    let matcher = ExcludeMatcher::compile(opts.excludes, opts.strip_lproj)?;
    let mut dirs: Vec<(PathBuf, PathBuf, fs::Metadata)> = Vec::new();
    let mut files: Vec<(PathBuf, PathBuf, fs::Metadata)> = Vec::new();
    let mut links: Vec<(PathBuf, PathBuf, fs::Metadata)> = Vec::new();

    // Iterative DFS directory walk to collect work items, then execute file copies in parallel.
    let mut stack: Vec<(PathBuf, PathBuf, String)> =
        vec![(src.to_path_buf(), dst.to_path_buf(), String::new())];
    dirs.push((src.to_path_buf(), dst.to_path_buf(), st));

    while let Some((cur_src, cur_dst, cur_rel)) = stack.pop() {
        let entries = match fs::read_dir(&cur_src) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            let rel = if cur_rel.is_empty() {
                name.to_string()
            } else {
                format!("{cur_rel}/{name}")
            };
            if matcher.is_excluded(&name, &rel) {
                continue;
            }
            let s_path = entry.path();
            let d_path = cur_dst.join(&name_os);
            let md = match fs::symlink_metadata(&s_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() {
                links.push((s_path, d_path, md));
            } else if md.is_dir() {
                if opts.no_clobber_symlinks {
                    if let Ok(dmd) = d_path.symlink_metadata() {
                        if dmd.file_type().is_symlink() {
                            continue;
                        }
                    }
                }
                dirs.push((s_path.clone(), d_path.clone(), md));
                stack.push((s_path, d_path, rel));
            } else if md.is_file() {
                files.push((s_path, d_path, md));
            }
        }
    }

    // Create directories top-down first so parallel file workers never race on `mkdir`.
    for (_, d_path, _) in &dirs {
        fs::create_dir_all(d_path).with_context(|| format!("create dir '{}'", d_path.display()))?;
    }

    // Symlinks are tiny and fast.
    for (s_path, d_path, md) in &links {
        if opts.skip_existing && d_path.symlink_metadata().is_ok() {
            continue;
        }
        if opts.no_clobber_symlinks {
            if let Ok(dmd) = d_path.symlink_metadata() {
                if dmd.file_type().is_symlink() {
                    continue;
                }
            }
        }
        if let Ok(target) = fs::read_link(s_path) {
            symlink_force(&target.to_string_lossy(), d_path)?;
            apply_meta(d_path, md, opts.is_root, true, opts.force_root_owner);
        }
    }

    // Parallel regular file copy + inline Fat Mach-O stripping via rayon.
    files.par_iter().try_for_each(|(s_path, d_path, md)| {
        copy_regular_file(s_path, d_path, md, opts, &stripped)
    })?;

    // Apply directory metadata bottom-up so read-only dirs (0555) don't block children creation.
    for (_, d_path, md) in dirs.iter().rev() {
        apply_meta(d_path, md, opts.is_root, false, opts.force_root_owner);
    }

    Ok(stripped.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_tree_applies_excludes_and_keeps_en_lproj() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(src.join("en.lproj")).unwrap();
        fs::create_dir_all(src.join("zh_CN.lproj")).unwrap();
        fs::create_dir_all(src.join("share/doc")).unwrap();
        fs::write(src.join("en.lproj/a.strings"), b"ok").unwrap();
        fs::write(src.join("zh_CN.lproj/b.strings"), b"skip").unwrap();
        fs::write(src.join("share/doc/readme.txt"), b"skip").unwrap();
        fs::write(src.join("keep.txt"), b"hello").unwrap();

        let opts = CopyOpts {
            excludes: &["share/doc"],
            strip_lproj: true,
            ..Default::default()
        };
        copy_tree(&src, &dst, &opts).unwrap();
        assert!(dst.join("en.lproj/a.strings").is_file());
        assert!(!dst.join("zh_CN.lproj").exists());
        assert!(!dst.join("share/doc").exists());
        assert_eq!(fs::read(dst.join("keep.txt")).unwrap(), b"hello");
    }
}
