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

        // Host already >= 16 KiB -> preserved verbatim.
        let (bsize_16k, blocks_16k, _, _) = normalize_statfs_geometry(16384, 500, 200, 100);
        assert_eq!((bsize_16k, blocks_16k), (16384, 500));

        let (bsize_64k, blocks_64k, _, _) = normalize_statfs_geometry(65536, 500, 200, 100);
        assert_eq!((bsize_64k, blocks_64k), (65536, 500));
    }

    #[test]
    fn apple_virtiofs_split_descriptor_reads_across_16k_boundary() {
        let tmp = std::env::temp_dir().join(format!("nai-vfs-16k-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let sizes = [13usize, 16383, 16384, 32768];
        for sz in sizes {
            let data: Vec<u8> = (0..sz).map(|i| (i % 251) as u8).collect();
            std::fs::write(tmp.join(format!("f{sz}.bin")), &data).unwrap();
        }

        let mem = VecMem::new(512 * 1024);
        let backend = VirtioFsBackend::new(
            "nai-tools",
            Some(tmp.clone()),
            true,
            FsCacheMode::Always,
            FsXattrMode::NoQuarantine,
        )
        .unwrap();

        // Simulate AppleVirtIOFS FUSE_INIT (minor 36, max_readahead 16384, flags 0x60000000)
        let init_in = FuseInitIn {
            major: 7,
            minor: 36,
            max_readahead: 16384,
            flags: 0x6000_0000,
        };
        let (hdr, _) = send_fuse(&backend, &mem, FUSE_INIT, 0, struct_as_bytes(&init_in), 256);
        assert_eq!(hdr.error, 0);

        for sz in sizes {
            let mut cname = format!("f{sz}.bin").into_bytes();
            cname.push(0);
            let (hdr, body) = send_fuse(&backend, &mem, FUSE_LOOKUP, FUSE_ROOT_ID, &cname, 256);
            assert_eq!(hdr.error, 0);
            let entry = read_struct::<FuseEntryOut>(&body).unwrap();
            assert_eq!(entry.attr.size as usize, sz);
            assert!(entry.attr.blksize >= 16384);

            let open_in = FuseOpenIn {
                flags: 0,
                open_flags: 0,
            };
            let (hdr, body) = send_fuse(
                &backend,
                &mem,
                FUSE_OPEN,
                entry.nodeid,
                struct_as_bytes(&open_in),
                256,
            );
            assert_eq!(hdr.error, 0);
            let fh = read_struct::<FuseOpenOut>(&body).unwrap().fh;

            // Issue FUSE_READ using AppleVirtIOFS's exact 4-descriptor split chain:
            // [40B FuseInHeader, 40B FuseReadIn, 16B FuseOutHeader, sz-byte data buf]
            let in_hdr = FuseInHeader {
                len: (std::mem::size_of::<FuseInHeader>() + std::mem::size_of::<FuseReadIn>())
                    as u32,
                opcode: FUSE_READ,
                unique: 100 + sz as u64,
                nodeid: entry.nodeid,
                uid: 0,
                gid: 0,
                pid: 1,
                padding: 0,
            };
            let read_in = FuseReadIn {
                fh,
                offset: 0,
                size: sz as u32,
                ..Default::default()
            };
            mem.write_bytes(0, struct_as_bytes(&in_hdr)).unwrap();
            mem.write_bytes(1024, struct_as_bytes(&read_in)).unwrap();
            let out_hdr_gpa = 4096u64;
            let data_gpa = 8192u64;
            let chain = [
                Descriptor {
                    addr: 0,
                    len: 40,
                    flags: 0,
                },
                Descriptor {
                    addr: 1024,
                    len: 40,
                    flags: 0,
                },
                Descriptor {
                    addr: out_hdr_gpa,
                    len: 16,
                    flags: VRING_DESC_F_WRITE,
                },
                Descriptor {
                    addr: data_gpa,
                    len: sz as u32,
                    flags: VRING_DESC_F_WRITE,
                },
            ];
            let written = backend.process_chain(0, &chain, &mem).unwrap() as usize;
            assert_eq!(written, 16 + sz);

            let mut out_hdr_raw = [0u8; 16];
            mem.read_bytes(out_hdr_gpa, &mut out_hdr_raw).unwrap();
            let out_hdr = read_struct::<FuseOutHeader>(&out_hdr_raw).unwrap();
            assert_eq!(out_hdr.error, 0);
            assert_eq!(out_hdr.len as usize, 16 + sz);
            assert_eq!(out_hdr.unique, 100 + sz as u64);

            let mut got = vec![0u8; sz];
            mem.read_bytes(data_gpa, &mut got).unwrap();
            let expected: Vec<u8> = (0..sz).map(|i| (i % 251) as u8).collect();
            assert_eq!(got, expected, "content mismatch for {sz}-byte file");
        }

        // Verify reset_session cleanly resets state and allows re-statfs
        backend.on_reset();
        let (hdr, body) = send_fuse(&backend, &mem, FUSE_STATFS, FUSE_ROOT_ID, &[], 256);
        assert_eq!(hdr.error, 0);
        assert!(read_struct::<FuseStatfsOut>(&body).unwrap().st.bsize >= 16384);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
