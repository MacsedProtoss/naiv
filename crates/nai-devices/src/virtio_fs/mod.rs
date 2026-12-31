//! `virtio-fs` Modern VirtIO-PCI device (`0x1af4:0x105a`, subsys `0x001a`, class `0x018000`)
//! compatible with macOS's built-in `AppleVirtIOFS` driver and `/sbin/mount_virtiofs`.

pub mod errno;
pub mod fuse_abi;
pub mod passthrough;

use crate::bus::GuestMemory;
use crate::virtio::{Descriptor, VirtioBackend, PCI_VENDOR_REDHAT, VIRTIO_PCI_DEVICE_FS};
use anyhow::Result;
use nai_protocol::{FsCacheMode, FsXattrMode, MAX_VIRTIO_FS_TAG_LEN};
use passthrough::PassthroughFs;
use std::path::PathBuf;
use std::sync::Arc;

pub use passthrough::{SnapshotInode, VirtioFsSnapshot};

/// Number of request queues advertised in `virtio_fs_config.num_request_queues`.
/// Queue 0 = hiprio, Queues 1..=2 = 2 request queues -> total 3 queues -> `(3+1).next_power_of_two() == 4` MSI-X vectors.
pub const VIRTIO_FS_NUM_REQUEST_QUEUES: u32 = 2;
pub const VIRTIO_FS_TOTAL_QUEUES: usize = 1 + VIRTIO_FS_NUM_REQUEST_QUEUES as usize;
pub const VIRTIO_FS_QUEUE_SIZE: u16 = 1024;

/// Modern VirtIO-PCI backend for `virtio-fs`.
pub struct VirtioFsBackend {
    tag_bytes: [u8; MAX_VIRTIO_FS_TAG_LEN],
    fs: Arc<PassthroughFs>,
}

impl VirtioFsBackend {
    /// Create a `virtio-fs` backend bound to `host_path` (or `None` for an unbound reserved slot).
    pub fn new(
        tag: impl Into<String>,
        host_path: Option<PathBuf>,
        read_only: bool,
        cache_mode: FsCacheMode,
        xattr_mode: FsXattrMode,
    ) -> Result<Self> {
        let tag_str = tag.into();
        let mut tag_bytes = [0u8; MAX_VIRTIO_FS_TAG_LEN];
        let copy_len = tag_str.len().min(MAX_VIRTIO_FS_TAG_LEN);
        tag_bytes[..copy_len].copy_from_slice(&tag_str.as_bytes()[..copy_len]);
        let fs = Arc::new(PassthroughFs::new(
            tag_str, host_path, read_only, cache_mode, xattr_mode,
        )?);
        Ok(Self { tag_bytes, fs })
    }

    pub fn tag(&self) -> &str {
        self.fs.tag()
    }

    pub fn host_path(&self) -> Option<PathBuf> {
        self.fs.host_path()
    }

    pub fn is_read_only(&self) -> bool {
        self.fs.is_read_only()
    }

    pub fn fs(&self) -> &Arc<PassthroughFs> {
        &self.fs
    }

    pub fn rebind(
        &self,
        host_path: Option<PathBuf>,
        read_only: bool,
        cache_mode: FsCacheMode,
        xattr_mode: FsXattrMode,
    ) -> Result<()> {
        self.fs.rebind(host_path, read_only, cache_mode, xattr_mode)
    }

    pub fn snapshot(&self) -> VirtioFsSnapshot {
        self.fs.snapshot()
    }

    pub fn restore_snapshot(&self, snap: &VirtioFsSnapshot) {
        self.fs.restore_snapshot(snap);
    }
}

impl VirtioBackend for VirtioFsBackend {
    fn pci_vendor_id(&self) -> u16 {
        PCI_VENDOR_REDHAT
    }

    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_FS
    }

    fn pci_class_code(&self) -> u32 {
        0x0180_0000 // Mass storage controller - Other
    }

    fn device_features(&self) -> u64 {
        // VirtioPciDevice automatically sets VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC.
        0
    }

    fn num_queues(&self) -> usize {
        VIRTIO_FS_TOTAL_QUEUES
    }

    fn queue_size(&self) -> u16 {
        VIRTIO_FS_QUEUE_SIZE
    }

    fn read_config(&self, offset: u64, size: u8) -> u64 {
        // struct virtio_fs_config { char tag[36]; le32 num_request_queues; } (40 bytes)
        let mut cfg = [0u8; 40];
        cfg[0..36].copy_from_slice(&self.tag_bytes);
        cfg[36..40].copy_from_slice(&VIRTIO_FS_NUM_REQUEST_QUEUES.to_le_bytes());

        let off = offset as usize;
        let mut v = 0u64;
        for i in 0..size as usize {
            if off + i < cfg.len() {
                v |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        v
    }

    fn process_chain(
        &self,
        _q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        let written = self.fs.handle_chain(chain, mem);
        Some(written)
    }

    fn on_reset(&self) {
        self.fs.reset_session();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::NullIrqSink;
    use crate::virtio::{VirtioPciDevice, VRING_DESC_F_WRITE};
    use errno::*;
    use fuse_abi::*;
    use parking_lot::Mutex;

    /// In-memory GuestMemory with real HVA translation to exercise the zero-copy path.
    struct VecMem(Mutex<Vec<u8>>);

    impl VecMem {
        fn new(size: usize) -> Self {
            Self(Mutex::new(vec![0u8; size]))
        }
    }

    impl GuestMemory for VecMem {
        fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> anyhow::Result<()> {
            let g = self.0.lock();
            let s = gpa as usize;
            dst.copy_from_slice(&g[s..s + dst.len()]);
            Ok(())
        }

        fn write_bytes(&self, gpa: u64, src: &[u8]) -> anyhow::Result<()> {
            let mut g = self.0.lock();
            let s = gpa as usize;
            g[s..s + src.len()].copy_from_slice(src);
            Ok(())
        }

        fn translate_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
            let mut g = self.0.lock();
            let s = gpa as usize;
            if s + len <= g.len() {
                Some(unsafe { g.as_mut_ptr().add(s) })
            } else {
                None
            }
        }
    }

    fn send_fuse(
        backend: &VirtioFsBackend,
        mem: &VecMem,
        opcode: u32,
        nodeid: u64,
        req_body: &[u8],
        resp_cap: usize,
    ) -> (FuseOutHeader, Vec<u8>) {
        let in_hdr = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + req_body.len()) as u32,
            opcode,
            unique: 42,
            nodeid,
            uid: 501,
            gid: 20,
            pid: 123,
            padding: 0,
        };
        let mut in_buf = struct_as_bytes(&in_hdr).to_vec();
        in_buf.extend_from_slice(req_body);
        mem.write_bytes(0, &in_buf).unwrap();

        let resp_gpa = 65536u64;
        let chain = [
            Descriptor {
                addr: 0,
                len: in_buf.len() as u32,
                flags: 0,
            },
            Descriptor {
                addr: resp_gpa,
                len: resp_cap as u32,
                flags: VRING_DESC_F_WRITE,
            },
        ];
        let written = backend.process_chain(1, &chain, mem).unwrap() as usize;
        let mut resp = vec![0u8; written];
        mem.read_bytes(resp_gpa, &mut resp).unwrap();
        let out_hdr = read_struct::<FuseOutHeader>(&resp).unwrap();
        let body = resp[std::mem::size_of::<FuseOutHeader>()..].to_vec();
        (out_hdr, body)
    }

    #[test]
    fn virtio_fs_pci_config_and_msix_budget() {
        let dir = std::env::temp_dir();
        let backend = Arc::new(
            VirtioFsBackend::new(
                "workspace",
                Some(dir),
                false,
                FsCacheMode::Auto,
                FsXattrMode::On,
            )
            .unwrap(),
        );
        assert_eq!(backend.pci_vendor_id(), PCI_VENDOR_REDHAT);
        assert_eq!(backend.pci_device_id(), VIRTIO_PCI_DEVICE_FS);
        assert_eq!(backend.pci_subsystem_device_id(), 0x001a);
        assert_eq!(backend.num_queues(), 3);
        assert_eq!(backend.queue_size(), 1024);

        // Verify 40-byte virtio_fs_config tag + num_request_queues
        let mut tag_read = [0u8; 9];
        for (i, b) in tag_read.iter_mut().enumerate() {
            *b = backend.read_config(i as u64, 1) as u8;
        }
        assert_eq!(&tag_read, b"workspace");
        assert_eq!(backend.read_config(36, 4), 2);

        // Verify PCIe device caps strictly ascend and MSI-X stays at 4 vectors
        let mem = Arc::new(VecMem::new(1024));
        let dev = VirtioPciDevice::new(5, 0x5010_0000, backend, mem, Arc::new(NullIrqSink), 60);
        assert_eq!(dev.msix_vectors(), 4);
    }

    #[test]
    fn fuse_full_crud_zero_copy_and_ro_enforcement() {
        let tmp = std::env::temp_dir().join(format!("nai-vfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mem = VecMem::new(256 * 1024);
        let backend = VirtioFsBackend::new(
            "rw-share",
            Some(tmp.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::NoQuarantine,
        )
        .unwrap();

        // 1. FUSE_INIT
        let init_in = FuseInitIn {
            major: 7,
            minor: 36,
            max_readahead: 131072,
            flags: FUSE_DO_READDIRPLUS | FUSE_BIG_WRITES | FUSE_MAX_PAGES,
        };
        let (hdr, body) = send_fuse(&backend, &mem, FUSE_INIT, 0, struct_as_bytes(&init_in), 256);
        assert_eq!(hdr.error, 0);
        let init_out = read_struct::<FuseInitOut>(&body).unwrap();
        assert_eq!(init_out.major, 7);
        assert_eq!(init_out.minor, 31);
        assert_eq!(init_out.max_write, 1024 * 1024);

        // 2. FUSE_CREATE + FUSE_WRITE + FUSE_READ (zero-copy)
        let create_in = FuseCreateIn {
            flags: LINUX_O_RDWR | LINUX_O_CREAT,
            mode: 0o100644,
            umask: 0,
            open_flags: 0,
        };
        let mut create_req = struct_as_bytes(&create_in).to_vec();
        create_req.extend_from_slice(b"hello.txt\0");
        let (hdr, body) = send_fuse(&backend, &mem, FUSE_CREATE, FUSE_ROOT_ID, &create_req, 512);
        assert_eq!(hdr.error, 0);
        let entry = read_struct::<FuseEntryOut>(&body).unwrap();
        let open_out =
            read_struct::<FuseOpenOut>(&body[std::mem::size_of::<FuseEntryOut>()..]).unwrap();
        assert!(entry.nodeid > FUSE_ROOT_ID);

        let payload = b"zero-copy virtio-fs payload!";
        let write_in = FuseWriteIn {
            fh: open_out.fh,
            offset: 0,
            size: payload.len() as u32,
            ..Default::default()
        };
        let mut write_req = struct_as_bytes(&write_in).to_vec();
        write_req.extend_from_slice(payload);
        let (hdr, body) = send_fuse(&backend, &mem, FUSE_WRITE, entry.nodeid, &write_req, 256);
        assert_eq!(hdr.error, 0);
        assert_eq!(
            read_struct::<FuseWriteOut>(&body).unwrap().size as usize,
            payload.len()
        );

        let read_in = FuseReadIn {
            fh: open_out.fh,
            offset: 0,
            size: 64,
            ..Default::default()
        };
        let (hdr, body) = send_fuse(
            &backend,
            &mem,
            FUSE_READ,
            entry.nodeid,
            struct_as_bytes(&read_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        assert_eq!(&body[..], payload);

        // 3. Path traversal rejection (".." and "a/b")
        let (hdr, _) = send_fuse(&backend, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"..\0", 256);
        assert_eq!(hdr.error, -LINUX_EINVAL);
        let (hdr, _) = send_fuse(&backend, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"a/b\0", 256);
        assert_eq!(hdr.error, -LINUX_EINVAL);

        // 4. Snapshot + same-dir restore preserves inodes
        let snap = backend.snapshot();
        assert_eq!(snap.inodes.len(), 1);
        let restored = VirtioFsBackend::new(
            "rw-share",
            Some(tmp.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::NoQuarantine,
        )
        .unwrap();
        restored.restore_snapshot(&snap);
        let (hdr, _) = send_fuse(
            &restored,
            &mem,
            FUSE_GETATTR,
            entry.nodeid,
            struct_as_bytes(&FuseGetattrIn::default()),
            256,
        );
        assert_eq!(hdr.error, 0);

        // 5. Read-only mode blocks mutations with -EROFS and filters com.apple.quarantine
        let ro = VirtioFsBackend::new(
            "ro-app",
            Some(tmp.clone()),
            true,
            FsCacheMode::Always,
            FsXattrMode::NoQuarantine,
        )
        .unwrap();
        let (hdr, _) = send_fuse(&ro, &mem, FUSE_UNLINK, FUSE_ROOT_ID, b"hello.txt\0", 256);
        assert_eq!(hdr.error, -LINUX_EROFS);

        let (hdr, body) = send_fuse(&ro, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"hello.txt\0", 256);
        assert_eq!(hdr.error, 0);
        let ro_entry = read_struct::<FuseEntryOut>(&body).unwrap();
        assert_eq!(ro_entry.entry_valid, 60);
        assert!(
            ro_entry.attr.blksize >= 16 * 1024,
            "blksize must be >= 16 KiB for Apple Silicon AppleVirtIOFS"
        );

        let (hdr, body) = send_fuse(&ro, &mem, FUSE_STATFS, FUSE_ROOT_ID, &[], 256);
        assert_eq!(hdr.error, 0);
        let statfs_out = read_struct::<FuseStatfsOut>(&body).unwrap();
        assert!(
            statfs_out.st.bsize >= 16 * 1024,
            "statfs bsize must be >= 16 KiB for Apple Silicon AppleVirtIOFS"
        );
        assert_eq!(statfs_out.st.frsize, statfs_out.st.bsize);

        // com.apple.quarantine hidden by NoQuarantine
        let mut gx = struct_as_bytes(&FuseGetxattrIn {
            size: 0,
            padding: 0,
        })
        .to_vec();
        gx.extend_from_slice(b"com.apple.quarantine\0");
        let (hdr, _) = send_fuse(&ro, &mem, FUSE_GETXATTR, ro_entry.nodeid, &gx, 256);
        assert_eq!(hdr.error, -LINUX_ENODATA);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn apple_virtiofs_statfs_geometry_clamps_and_scales_blocks() {
        use passthrough::normalize_statfs_geometry;

        // 4 KiB host APFS -> clamped to 16 KiB and block counts scaled by 1/4 preserving capacity.
        let (bsize, blocks, bfree, bavail) =
            normalize_statfs_geometry(4096, 400_000, 120_000, 100_000);
        assert_eq!(bsize, 16 * 1024);
        assert_eq!(blocks, 100_000);
        assert_eq!(bfree, 30_000);
        assert_eq!(bavail, 25_000);
        assert_eq!(blocks * u64::from(bsize), 400_000 * 4096);

        // 512 B host -> clamped to 16 KiB (1/32 scale).
        let (bsize_512, blocks_512, _, _) = normalize_statfs_geometry(512, 3200, 1600, 1600);
        assert_eq!(bsize_512, 16 * 1024);
        assert_eq!(blocks_512, 100);

        // Smaller host block units (e.g. 256 B or 0) scale using the original host_bsize without inflating capacity.
        let (bsize_256, blocks_256, _, _) = normalize_statfs_geometry(256, 6400, 3200, 1600);
        assert_eq!(bsize_256, 16 * 1024);
        assert_eq!(blocks_256, 100);

        let (bsize_0, blocks_0, bfree_0, bavail_0) = normalize_statfs_geometry(0, 1000, 500, 250);
        assert_eq!((bsize_0, blocks_0, bfree_0, bavail_0), (16 * 1024, 0, 0, 0));

        // Host already >= 16 KiB -> preserved verbatim.
        let (bsize_16k, blocks_16k, _, _) = normalize_statfs_geometry(16384, 500, 200, 100);
        assert_eq!((bsize_16k, blocks_16k), (16384, 500));

        let (bsize_64k, blocks_64k, _, _) = normalize_statfs_geometry(65536, 500, 200, 100);
        assert_eq!((bsize_64k, blocks_64k), (65536, 500));
    }

    #[test]
    fn snapshot_restore_rebind_fences_stale_session_and_isolates_siblings_and_gen2() {
        let base =
            std::env::temp_dir().join(format!("nai-virtiofs-fork-rebind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let dir_c = base.join("c");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_c).unwrap();

        std::fs::write(dir_a.join("only-a"), b"old\n").unwrap();
        std::fs::write(dir_b.join("only-b"), b"new\n").unwrap();
        std::fs::write(dir_c.join("only-c"), b"gen2\n").unwrap();
        std::fs::write(dir_a.join("same"), b"AAA\n").unwrap();
        std::fs::write(dir_b.join("same"), b"BBB\n").unwrap();
        std::fs::write(dir_c.join("same"), b"CCC\n").unwrap();

        let mem = VecMem::new(1024 * 1024);
        let init_in = FuseInitIn {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 131072,
            flags: FUSE_ASYNC_READ | FUSE_BIG_WRITES,
        };

        // 1. Parent VM bound to dir_a: lookup files, hold an open handle, write parent file, snapshot.
        let parent = VirtioFsBackend::new(
            "work",
            Some(dir_a.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::On,
        )
        .unwrap();
        let (hdr, _) = send_fuse(&parent, &mem, FUSE_INIT, 0, struct_as_bytes(&init_in), 256);
        assert_eq!(hdr.error, 0);

        let (hdr, body) = send_fuse(&parent, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-a\0", 256);
        assert_eq!(hdr.error, 0);
        let parent_only_a = read_struct::<FuseEntryOut>(&body).unwrap();

        let (hdr, body) = send_fuse(&parent, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"same\0", 256);
        assert_eq!(hdr.error, 0);
        let parent_same = read_struct::<FuseEntryOut>(&body).unwrap();

        let open_ro = FuseOpenIn {
            flags: LINUX_O_RDONLY,
            open_flags: 0,
        };
        let (hdr, body) = send_fuse(
            &parent,
            &mem,
            FUSE_OPEN,
            parent_same.nodeid,
            struct_as_bytes(&open_ro),
            256,
        );
        assert_eq!(hdr.error, 0);
        let parent_fh = read_struct::<FuseOpenOut>(&body).unwrap().fh;

        let read_in = FuseReadIn {
            fh: parent_fh,
            offset: 0,
            size: 64,
            read_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let (hdr, body) = send_fuse(
            &parent,
            &mem,
            FUSE_READ,
            parent_same.nodeid,
            struct_as_bytes(&read_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        assert_eq!(body, b"AAA\n");

        let snap_gen1 = parent.snapshot();

        // 2. Sibling 1 forks onto dir_b at the same slot.
        let sibling1 = VirtioFsBackend::new(
            "work",
            Some(dir_b.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::On,
        )
        .unwrap();
        sibling1.restore_snapshot(&snap_gen1);

        // Before guest unmounts & remounts (FUSE_INIT), stale session ops MUST be fenced with -ESTALE,
        // while teardown/mountpoint resolution ops (GETATTR on root, STATFS, RELEASE, DESTROY) work.
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-a\0", 256);
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-b\0", 256);
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(
            &sibling1,
            &mem,
            FUSE_READ,
            parent_same.nodeid,
            struct_as_bytes(&read_in),
            256,
        );
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_OPENDIR, FUSE_ROOT_ID, &[], 256);
        assert_eq!(hdr.error, -LINUX_ESTALE);

        let ga_in = FuseGetattrIn {
            getattr_flags: 0,
            dummy: 0,
            fh: 0,
        };
        let (hdr, _) = send_fuse(
            &sibling1,
            &mem,
            FUSE_GETATTR,
            parent_only_a.nodeid,
            struct_as_bytes(&ga_in),
            256,
        );
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, body) = send_fuse(
            &sibling1,
            &mem,
            FUSE_GETATTR,
            FUSE_ROOT_ID,
            struct_as_bytes(&ga_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().attr_valid, 0);
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_STATFS, FUSE_ROOT_ID, &[], 256);
        assert_eq!(hdr.error, 0);

        // Guest unmounts (DESTROY) -> stale session MUST remain fenced until FUSE_INIT arrives.
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_DESTROY, 0, &[], 64);
        assert_eq!(hdr.error, 0);
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-b\0", 256);
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(
            &sibling1,
            &mem,
            FUSE_INIT,
            0,
            struct_as_bytes(&init_in),
            256,
        );
        assert_eq!(hdr.error, 0);

        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-a\0", 256);
        assert_eq!(hdr.error, -LINUX_ENOENT);
        let (hdr, body) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-b\0", 256);
        assert_eq!(hdr.error, 0);
        let sib1_only_b = read_struct::<FuseEntryOut>(&body).unwrap();
        assert!(sib1_only_b.nodeid >= snap_gen1.next_inode);
        assert!(sib1_only_b.generation > snap_gen1.generation);

        let (hdr, body) = send_fuse(&sibling1, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"same\0", 256);
        assert_eq!(hdr.error, 0);
        let sib1_same = read_struct::<FuseEntryOut>(&body).unwrap();
        let (hdr, body) = send_fuse(
            &sibling1,
            &mem,
            FUSE_OPEN,
            sib1_same.nodeid,
            struct_as_bytes(&open_ro),
            256,
        );
        assert_eq!(hdr.error, 0);
        let sib1_fh = read_struct::<FuseOpenOut>(&body).unwrap().fh;
        let (hdr, body) = send_fuse(
            &sibling1,
            &mem,
            FUSE_READ,
            sib1_same.nodeid,
            struct_as_bytes(&FuseReadIn {
                fh: sib1_fh,
                ..read_in
            }),
            256,
        );
        assert_eq!(hdr.error, 0);
        assert_eq!(body, b"BBB\n");

        // Write from sibling 1 lands strictly in dir_b (parent dir_a stays untouched).
        let mut create_payload = struct_as_bytes(&FuseCreateIn {
            flags: LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_TRUNC,
            mode: 0o644,
            umask: 0,
            open_flags: 0,
        })
        .to_vec();
        create_payload.extend_from_slice(b"result\0");
        let (hdr, body) = send_fuse(
            &sibling1,
            &mem,
            FUSE_CREATE,
            FUSE_ROOT_ID,
            &create_payload,
            512,
        );
        assert_eq!(hdr.error, 0);
        let create_open =
            read_struct::<FuseOpenOut>(&body[std::mem::size_of::<FuseEntryOut>()..]).unwrap();
        let mut wr_payload = struct_as_bytes(&FuseWriteIn {
            fh: create_open.fh,
            offset: 0,
            size: 6,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        })
        .to_vec();
        wr_payload.extend_from_slice(b"child1");
        let (hdr, _) = send_fuse(&sibling1, &mem, FUSE_WRITE, FUSE_ROOT_ID, &wr_payload, 256);
        assert_eq!(hdr.error, 0);
        assert!(!dir_a.join("result").exists());
        assert_eq!(std::fs::read(dir_b.join("result")).unwrap(), b"child1");

        // 3. Sibling 2 forks from snap_gen1 onto dir_c (isolated from both dir_a and dir_b).
        let sibling2 = VirtioFsBackend::new(
            "work",
            Some(dir_c.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::On,
        )
        .unwrap();
        sibling2.restore_snapshot(&snap_gen1);
        let (hdr, _) = send_fuse(&sibling2, &mem, FUSE_DESTROY, 0, &[], 64);
        assert_eq!(hdr.error, 0);
        let (hdr, _) = send_fuse(
            &sibling2,
            &mem,
            FUSE_INIT,
            0,
            struct_as_bytes(&init_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        let (hdr, _) = send_fuse(&sibling2, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-b\0", 256);
        assert_eq!(hdr.error, -LINUX_ENOENT);
        let (hdr, _) = send_fuse(&sibling2, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-c\0", 256);
        assert_eq!(hdr.error, 0);

        // 4. Second-generation fork from sibling1, rebinding dir_b -> dir_c as read-only.
        let snap_gen2 = sibling1.snapshot();
        let gen2 = VirtioFsBackend::new(
            "work",
            Some(dir_c.clone()),
            true,
            FsCacheMode::Always,
            FsXattrMode::On,
        )
        .unwrap();
        gen2.restore_snapshot(&snap_gen2);
        let (hdr, _) = send_fuse(&gen2, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-c\0", 256);
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(&gen2, &mem, FUSE_INIT, 0, struct_as_bytes(&init_in), 256);
        assert_eq!(hdr.error, 0);
        let (hdr, body) = send_fuse(&gen2, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, b"only-c\0", 256);
        assert_eq!(hdr.error, 0);
        assert!(read_struct::<FuseEntryOut>(&body).unwrap().generation > snap_gen2.generation);
        let (hdr, _) = send_fuse(&gen2, &mem, FUSE_CREATE, FUSE_ROOT_ID, &create_payload, 512);
        assert_eq!(hdr.error, -LINUX_EROFS);

        // 5. Same host_path but access-mode change (RW -> RO) must also fence until remount.
        let ro_same_dir = VirtioFsBackend::new(
            "work",
            Some(dir_a.clone()),
            true,
            FsCacheMode::Auto,
            FsXattrMode::On,
        )
        .unwrap();
        ro_same_dir.restore_snapshot(&snap_gen1);
        let (hdr, _) = send_fuse(
            &ro_same_dir,
            &mem,
            FUSE_LOOKUP,
            FUSE_ROOT_ID,
            b"only-a\0",
            256,
        );
        assert_eq!(hdr.error, -LINUX_ESTALE);
        let (hdr, _) = send_fuse(
            &ro_same_dir,
            &mem,
            FUSE_INIT,
            0,
            struct_as_bytes(&init_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        let (hdr, _) = send_fuse(
            &ro_same_dir,
            &mem,
            FUSE_CREATE,
            FUSE_ROOT_ID,
            &create_payload,
            512,
        );
        assert_eq!(hdr.error, -LINUX_EROFS);

        // 6. Unchanged binding preserves open handles seamlessly (e.g. immutable nai-tools).
        let unchanged = VirtioFsBackend::new(
            "work",
            Some(dir_a.clone()),
            false,
            FsCacheMode::Auto,
            FsXattrMode::On,
        )
        .unwrap();
        unchanged.restore_snapshot(&snap_gen1);
        let (hdr, body) = send_fuse(
            &unchanged,
            &mem,
            FUSE_READ,
            parent_same.nodeid,
            struct_as_bytes(&read_in),
            256,
        );
        assert_eq!(hdr.error, 0);
        assert_eq!(body, b"AAA\n");

        let _ = std::fs::remove_dir_all(&base);
    }
}
