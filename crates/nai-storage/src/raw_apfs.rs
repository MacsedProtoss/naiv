use crate::{apfs_clonefile, full_fsync, BlockBackend};
use anyhow::{bail, ensure, Context, Result};
use nai_protocol::DiskBackendKind;
use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

const DIRTY_BLOCK_SIZE: u64 = 1024 * 1024;

pub struct RawApfsBackend {
    path: PathBuf,
    file: File,
    capacity: u64,
    sector_size: u32,
    dirty_bitmap: Mutex<Vec<u64>>,
    read_only: bool,
}

impl RawApfsBackend {
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        Self::open_inner(path, read_only, false)
    }

    /// Open a raw disk with non-blocking advisory `flock(2)` protection:
    /// `LOCK_EX | LOCK_NB` for direct RW mounts (prevents dual-VM corruption),
    /// `LOCK_SH | LOCK_NB` for RO mounts (allows concurrent RO sharing while blocking RW).
    pub fn open_locked(path: impl AsRef<Path>, read_only: bool) -> Result<Self> {
        Self::open_inner(path, read_only, true)
    }

    fn open_inner(path: impl AsRef<Path>, read_only: bool, lock: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(&path)
            .with_context(|| format!("open raw disk {}", path.display()))?;
        if lock {
            let op = if read_only {
                libc::LOCK_SH | libc::LOCK_NB
            } else {
                libc::LOCK_EX | libc::LOCK_NB
            };
            let ret = unsafe { libc::flock(file.as_raw_fd(), op) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    bail!(
                        "disk image {} is already locked by another running VM; use :ro or :cow to share it safely",
                        path.display()
                    );
                }
                return Err(err).with_context(|| format!("flock({}) failed", path.display()));
            }
        }
        let capacity = file.metadata()?.len();
        let blocks = capacity.div_ceil(DIRTY_BLOCK_SIZE) as usize;
        let words = blocks.div_ceil(64).max(1);
        Ok(Self {
            path,
            file,
            capacity,
            sector_size: 512,
            dirty_bitmap: Mutex::new(vec![0u64; words]),
            read_only,
        })
    }

    pub fn create(path: impl AsRef<Path>, capacity_bytes: u64) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.set_len(capacity_bytes)?;
        full_fsync(&file)?;
        Self::open(path, false)
    }

    pub fn clone_from(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<Self> {
        apfs_clonefile(src.as_ref(), dst.as_ref())?;
        // clonefile preserves the immutable blob's mode. Only the new VM copy is writable.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst.as_ref(), std::fs::Permissions::from_mode(0o600))?;
        Self::open(dst, false)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn mark_dirty(&self, offset: u64, len: usize) {
        if len == 0 {
            return;
        }
        let first = (offset / DIRTY_BLOCK_SIZE) as usize;
        let last = ((offset + len as u64 - 1) / DIRTY_BLOCK_SIZE) as usize;
        let mut bm = self.dirty_bitmap.lock();
        for blk in first..=last {
            if blk / 64 < bm.len() {
                bm[blk / 64] |= 1u64 << (blk % 64);
            }
        }
    }

    pub fn dirty_block_count(&self) -> usize {
        self.dirty_bitmap
            .lock()
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }
}

impl BlockBackend for RawApfsBackend {
    fn kind(&self) -> DiskBackendKind {
        DiskBackendKind::RawApfs
    }
    fn capacity_bytes(&self) -> u64 {
        self.capacity
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        ensure!(
            offset
                .checked_add(buf.len() as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw read out of bounds"
        );
        self.file.read_exact_at(buf, offset)?;
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        ensure!(
            offset
                .checked_add(data.len() as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw write out of bounds"
        );
        self.file.write_all_at(data, offset)?;
        self.mark_dirty(offset, data.len());
        Ok(())
    }

    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        let zeros = vec![0u8; len.min(1024 * 1024)];
        let mut rem = len;
        let mut cur = offset;
        while rem > 0 {
            let chunk = rem.min(zeros.len());
            self.write_at(cur, &zeros[..chunk])?;
            cur += chunk as u64;
            rem -= chunk;
        }
        Ok(())
    }

    fn discard(&self, offset: u64, len: usize) -> Result<()> {
        ensure!(!self.read_only, "disk is read-only");
        ensure!(
            offset
                .checked_add(len as u64)
                .is_some_and(|e| e <= self.capacity),
            "raw discard out of bounds"
        );
        if len == 0 {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            #[repr(C)]
            struct FPunchHole {
                fp_flags: u32,
                reserved: u32,
                fp_offset: libc::off_t,
                fp_length: libc::off_t,
            }
            const F_PUNCHHOLE: libc::c_int = 99;
            let mut ph = FPunchHole {
                fp_flags: 0,
                reserved: 0,
                fp_offset: offset as libc::off_t,
                fp_length: len as libc::off_t,
            };
            let ret = unsafe { libc::fcntl(self.file.as_raw_fd(), F_PUNCHHOLE, &mut ph) };
            if ret == 0 {
                self.mark_dirty(offset, len);
                return Ok(());
            }
        }
        self.write_zeroes(offset, len)
    }

    fn flush(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        full_fsync(&self.file)
    }

    fn export_snapshot_layer(&self, dest_path: &Path) -> Result<()> {
        self.flush()?;
        apfs_clonefile(&self.path, dest_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_apfs_clone_is_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.raw");
        let base = RawApfsBackend::create(&base_path, 4 * 1024 * 1024).unwrap();
        base.write_at(4096, b"hello-macos-base").unwrap();
        base.flush().unwrap();
        assert_eq!(base.dirty_block_count(), 1);

        let mut permissions = std::fs::metadata(&base_path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&base_path, permissions).unwrap();
        let clone_path = dir.path().join("fork1.raw");
        let fork = RawApfsBackend::clone_from(&base_path, &clone_path).unwrap();
        let mut buf = [0u8; 16];
        fork.read_at(4096, &mut buf).unwrap();
        assert_eq!(&buf, b"hello-macos-base");

        fork.write_at(4096, b"fork1-mutated!!!").unwrap();
        fork.flush().unwrap();
        assert!(std::fs::metadata(&base_path)
            .unwrap()
            .permissions()
            .readonly());

        base.read_at(4096, &mut buf).unwrap();
        assert_eq!(&buf, b"hello-macos-base");
    }

    #[test]
    fn raw_apfs_flock_contention_and_discard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vol.raw");
        let _init = RawApfsBackend::create(&path, 1024 * 1024).unwrap();
        drop(_init);

        // Two shared RO locks succeed concurrently
        let ro1 = RawApfsBackend::open_locked(&path, true).unwrap();
        let ro2 = RawApfsBackend::open_locked(&path, true).unwrap();
        assert!(ro1.is_read_only());
        assert!(ro1.write_at(0, &[1; 512]).is_err());
        // Exclusive RW lock fails while RO locks are held
        assert!(RawApfsBackend::open_locked(&path, false).is_err());
        drop(ro1);
        drop(ro2);

        // Exclusive RW lock succeeds once RO locks are dropped; second RW lock fails
        let rw1 = RawApfsBackend::open_locked(&path, false).unwrap();
        assert!(RawApfsBackend::open_locked(&path, false).is_err());
        assert!(RawApfsBackend::open_locked(&path, true).is_err());

        rw1.write_at(0, &[0xAB; 4096]).unwrap();
        rw1.discard(0, 4096).unwrap();
        let mut buf = [0xFFu8; 4096];
        rw1.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }
}
