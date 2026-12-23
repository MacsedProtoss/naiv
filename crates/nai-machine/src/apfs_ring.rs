//! Standalone APFS VMM. A trusted, opt-in guest owns a wired control page
//! and 256 data pages. No path or host fd comes from guest memory.
use crate::MachineMemory;
use anyhow::{bail, ensure, Context, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    fs::File,
    io::{self, BufRead, Write},
    os::fd::AsRawFd,
    ptr,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering::*},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

const PAGE: usize = 16384;
const N: usize = 16;
const BLOCK: usize = 16 * PAGE;
const SQ: usize = 256 + 256 * 8;
const CQ: usize = SQ + 144 * N;
static DOOR: OnceLock<Door> = OnceLock::new();
struct Door {
    state: Mutex<(u32, Option<bool>)>,
    wake: Condvar,
    waits: AtomicU64,
}

pub(crate) fn hvc(
    mem: &Arc<MachineMemory>,
    disk: &Arc<dyn nai_storage::BlockBackend>,
    op: u64,
    arg: u64,
) -> u64 {
    if std::env::var_os("NAI_APFS_SESSION").is_none() {
        return 1;
    }
    if op == 0 {
        let Ok(session) = ApfsSession::attach(mem.clone(), arg) else {
            return 1;
        };
        if DOOR
            .set(Door {
                state: Mutex::new((0, None)),
                wake: Condvar::new(),
                waits: AtomicU64::new(0),
            })
            .is_err()
        {
            return 1;
        }
        let disk = Arc::clone(disk);
        std::thread::spawn(move || {
            let result = serve(session, disk);
            if let Err(e) = &result {
                eprintln!("APFS_FAIL {e:#}");
            }
            let d = DOOR.get().unwrap();
            d.state.lock().1 = Some(result.is_ok());
            d.wake.notify_all();
        });
        return 0;
    }
    let Some(d) = DOOR.get() else { return 1 };
    let mut s = d.state.lock();
    match op {
        1 => {
            d.waits.fetch_add(1, Relaxed);
            if s.0 == arg as u32 && s.1.is_none() {
                d.wake.wait_for(&mut s, Duration::from_millis(10));
            }
            u64::from(s.1 == Some(false))
        }
        2 => {
            if s.1.is_none() {
                d.wake.wait_for(&mut s, Duration::from_secs(1));
            }
            eprintln!(
                "APFS_DONE submitted={arg} idle_exits={}",
                d.waits.load(Relaxed)
            );
            u64::from(s.1 != Some(true) || s.0 != arg as u32)
        }
        _ => 1,
    }
}

pub struct ApfsSession {
    mem: Arc<MachineMemory>,
    ctl: usize,
    pages: [usize; 256],
    producer: u32,
    consumer: u32,
}
impl ApfsSession {
    fn attach(mem: Arc<MachineMemory>, gpa: u64) -> Result<Self> {
        let offset = |addr: u64| -> Result<usize> {
            let off = addr
                .checked_sub(mem.ram.guest_base())
                .context("below RAM")?;
            ensure!(
                off % PAGE as u64 == 0
                    && off
                        .checked_add(PAGE as u64)
                        .is_some_and(|end| end <= mem.ram.size()),
                "invalid guest page"
            );
            Ok(off as usize)
        };
        let ctl = offset(gpa)?;
        let mut pages = [0usize; 256];
        let mut seen = std::collections::HashSet::from([ctl]);
        for (i, p) in pages.iter_mut().enumerate() {
            // Only read fixed, aligned words in the validated control page.
            *p = offset(unsafe {
                ptr::read_volatile(mem.ram.hva_ptr().add(ctl + 256 + i * 8).cast::<u64>())
            })?;
            ensure!(seen.insert(*p), "aliased data page");
        }
        let session = Self {
            mem,
            ctl,
            pages,
            producer: 0,
            consumer: 0,
        };
        ensure!(
            session.index(0).load(Acquire) == 0 && session.index(128).load(Acquire) == 0,
            "dirty ring"
        );
        Ok(session)
    }
    fn address(&self, off: usize) -> *mut u8 {
        self.mem.ram.hva_ptr().wrapping_add(self.ctl + off)
    }
    fn index(&self, off: usize) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.address(off).cast()) }
    }
    fn submit(&mut self, op: u32, len: u32, pos: u64, name: &str) -> Result<()> {
        ensure!(
            self.producer.wrapping_sub(self.consumer) < N as u32
                && name.len() < 128
                && !name.as_bytes().contains(&0),
            "invalid submission"
        );
        let p = self.address(SQ + (self.producer as usize % N) * 144);
        // Producer exclusively owns this slot until release of the new index.
        unsafe {
            ptr::write(p.cast(), op);
            ptr::write(p.add(4).cast(), len);
            ptr::write(p.add(8).cast(), pos);
            ptr::copy_nonoverlapping(name.as_ptr(), p.add(16), name.len());
            ptr::write(p.add(16 + name.len()), 0);
        }
        self.producer = self.producer.wrapping_add(1);
        self.index(0).store(self.producer, Release);
        let d = DOOR.get().unwrap();
        d.state.lock().0 = self.producer;
        d.wake.notify_one();
        Ok(())
    }
    fn complete(&mut self, expected: u32) -> Result<()> {
        let now = Instant::now();
        loop {
            let available = self.index(128).load(Acquire).wrapping_sub(self.consumer);
            ensure!(
                available <= self.producer.wrapping_sub(self.consumer),
                "bad CQ index"
            );
            if available > 0 {
                break;
            }
            ensure!(now.elapsed() < Duration::from_secs(15), "guest timeout");
            if now.elapsed() < Duration::from_micros(30) {
                std::hint::spin_loop()
            } else {
                std::thread::sleep(Duration::from_micros(30))
            }
        }
        let q = self.address(CQ + (self.consumer as usize % N) * 16);
        let (err, n) = unsafe {
            (
                ptr::read_volatile(q.cast::<i32>()),
                ptr::read_volatile(q.add(4).cast::<u32>()),
            )
        };
        self.consumer = self.consumer.wrapping_add(1);
        ensure!(
            err == 0 && n == expected,
            "completion {} errno={err} length={n} expected={expected}",
            self.consumer
        );
        Ok(())
    }
    fn command(&mut self, op: u32, len: u32, off: u64, name: &str) -> Result<()> {
        self.submit(op, len, off, name)?;
        self.complete(0)
    }
    pub fn mount(&mut self, disk: u32, ro: bool) -> Result<()> {
        self.command(1, disk, ro as u64, "")
    }
    pub fn sync(&mut self) -> Result<()> {
        self.command(6, 0, 0, "")
    }
    pub fn unmount(&mut self) -> Result<()> {
        self.command(7, 0, 0, "")
    }
    // Slot offsets are captured from a checked immutable table, never from a CQ entry.
    fn file_io(&self, f: &File, slot: usize, pos: u64, len: usize, into_guest: bool) -> Result<()> {
        let mut done = 0;
        while done < len {
            let mut iov = [libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            }; 16];
            let mut count = 0;
            let mut i = done;
            while i < len {
                let n = (PAGE - i % PAGE).min(len - i);
                iov[count] = libc::iovec {
                    iov_base: self
                        .mem
                        .ram
                        .hva_ptr()
                        .wrapping_add(self.pages[slot * 16 + i / PAGE] + i % PAGE)
                        .cast(),
                    iov_len: n,
                };
                i += n;
                count += 1;
            }
            let io = if into_guest {
                libc::preadv
            } else {
                libc::pwritev
            };
            let n = unsafe {
                io(
                    f.as_raw_fd(),
                    iov.as_ptr(),
                    count as _,
                    (pos + done as u64) as _,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            ensure!(n > 0, "short host file");
            done += n as usize;
        }
        Ok(())
    }
    fn stream(&mut self, name: &str, file: Option<&File>, size: u64, write: bool) -> Result<()> {
        ensure!(size <= i64::MAX as u64, "oversized file");
        self.command(2, write as u32, 0, name)?;
        if file.is_none() {
            ensure!(write, "missing output");
            self.command(9, 0, size, "")?;
        }
        let (mut sent, mut received) = (0u64, 0u64);
        while received < size {
            while sent < size && self.producer.wrapping_sub(self.consumer) < N as u32 {
                let n = (size - sent).min(BLOCK as u64) as u32;
                if let (true, Some(input)) = (write, file) {
                    self.file_io(input, self.producer as usize % N, sent, n as usize, true)?
                }
                self.submit(if write { 3 } else { 4 }, n, sent, "")?;
                sent += u64::from(n);
            }
            let slot = self.consumer as usize % N;
            let n = (size - received).min(BLOCK as u64) as u32;
            self.complete(n)?;
            if !write {
                self.file_io(
                    file.context("no output")?,
                    slot,
                    received,
                    n as usize,
                    false,
                )?
            }
            received += u64::from(n);
        }
        self.command(5, 0, 0, "")
    }
    pub fn write_from(&mut self, name: &str, f: &File) -> Result<()> {
        self.stream(name, Some(f), f.metadata()?.len(), true)
    }
    pub fn read_into(&mut self, name: &str, f: &File, size: u64) -> Result<()> {
        self.stream(name, Some(f), size, false)
    }
}
/// Metadata is only returned after the new upper is ready for the next COPY.
#[derive(Debug)]
pub struct CopyLayer {
    pub path: std::path::PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub mount: Duration,
    pub write: Duration,
    pub sync: Duration,
    pub unmount: Duration,
    pub restack: Duration,
}

impl ApfsSession {
    /// Copy one new file to an exclusive writable root and seal it in place.
    /// Use a fresh upper and private output directory. Abort on any error.
    pub fn copy_layer(
        &mut self,
        disk: &dyn nai_storage::BlockBackend,
        source: &File,
        name: &str,
        dest: &std::path::Path,
    ) -> Result<CopyLayer> {
        ensure!(
            self.producer == self.consumer && !dest.try_exists()?,
            "busy or duplicate destination"
        );
        ensure!(
            disk.kind() == nai_protocol::DiskBackendKind::OverlayBd && !disk.is_read_only(),
            "requires writable OverlayBD"
        );
        ensure!(
            !name.is_empty()
                && !matches!(name, "." | "..")
                && !name.contains(['/', '\0'])
                && name.len() < 128,
            "expected a single APFS filename"
        );
        ensure!(source.metadata()?.is_file(), "COPY source must be a file");
        let t = Instant::now();
        self.mount(1, false)?;
        let mount = t.elapsed();
        self.write_from(name, source)?;
        let write = t.elapsed();
        self.sync()?;
        let sync = t.elapsed();
        self.unmount()?;
        let unmount = t.elapsed();
        ensure!(self.producer == self.consumer, "ring not drained");
        let before = disk.lower_layers().len();
        let layer = disk.seal_layer(dest, Some("none"))?;
        let seal = t.elapsed();
        let nai_storage::SealResult::Sealed {
            path,
            size_bytes,
            sha256,
        } = layer
        else {
            bail!("unexpected empty COPY layer")
        };
        let lowers = disk.lower_layers();
        ensure!(
            lowers.len() == before + 1 && lowers.last() == Some(&path),
            "incorrect layer stack"
        );
        Ok(CopyLayer {
            path,
            size_bytes,
            sha256,
            mount,
            write: write - mount,
            sync: sync - write,
            unmount: unmount - sync,
            restack: seal - unmount,
        })
    }
}
fn serve(mut session: ApfsSession, disk: Arc<dyn nai_storage::BlockBackend>) -> Result<()> {
    let mut next = 0usize;
    let mut manual = false;
    println!("RING_READY");
    io::stdout().flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let now = Instant::now();
        let cmd = line.split('\t').collect::<Vec<_>>();
        match cmd.first().copied() {
            Some("copy-layer") => ensure!(!manual, "COPY requires a dedicated session"),
            Some("stop") => {}
            _ => {
                ensure!(next == 0, "cannot mix manual commands with COPY layers");
                manual = true;
            }
        }
        match cmd.as_slice() {
            ["copy-layer", name, source] => {
                let dir =
                    std::env::var_os("NAI_APFS_LAYER_DIR").context("missing layer directory")?;
                let dest = std::path::PathBuf::from(dir).join(format!("{next:04}.obd"));
                let layer = session.copy_layer(disk.as_ref(), &File::open(source)?, name, &dest)?;
                println!(
                    "LAYER {} {} {} {} {} {} {}",
                    layer.mount.as_micros(),
                    layer.write.as_micros(),
                    layer.sync.as_micros(),
                    layer.unmount.as_micros(),
                    layer.restack.as_micros(),
                    layer.size_bytes,
                    layer.sha256
                );
                next += 1;
            }
            ["mount", disk, mode] if matches!(*mode, "ro" | "rw") => {
                session.mount(disk.parse()?, *mode == "ro")?
            }
            ["block", name, size] => session.stream(name, None, size.parse()?, true)?,
            ["write", name, path] => session.write_from(name, &File::open(path)?)?,
            ["read", name, path, size] => {
                session.read_into(name, &File::create_new(path)?, size.parse()?)?
            }
            ["sync"] => session.sync()?,
            ["unmount"] => session.unmount()?,
            ["stop"] => {
                session.command(8, 0, 0, "")?;
                return Ok(());
            }
            _ => bail!("invalid session command"),
        }
        println!("RING_OK {} {}", cmd[0], now.elapsed().as_micros());
        io::stdout().flush()?;
    }
    bail!("missing stop")
}

#[cfg(test)]
mod tests {
    use super::*;
    use nai_snapshot::CanonicalMemory;
    use std::os::unix::fs::FileExt;
    const BASE: u64 = 0x1_0000_0000;

    fn fixture() -> Result<Arc<MachineMemory>> {
        let ram = CanonicalMemory::allocate(BASE, (257 * PAGE) as u64)?;
        // Reverse the physical page order so a direct contiguous copy fails.
        for i in 0..256 {
            unsafe {
                ptr::write(
                    ram.hva_ptr().add(256 + 8 * i).cast(),
                    BASE + ((256 - i) * PAGE) as u64,
                );
            }
        }
        Ok(Arc::new(MachineMemory::new(ram)?))
    }
    #[test]
    fn copy_rejects_conflicts_before_mount() -> Result<()> {
        let mut session = ApfsSession::attach(fixture()?, BASE)?;
        let dir = tempfile::tempdir()?;
        let disk = nai_storage::OverlayBdBackend::create_and_open(
            &dir.path().join("upper"),
            &[],
            128 << 20,
            512,
            "none",
            None,
        )?;
        let file = tempfile::tempfile()?;
        let dest = dir.path().join("layer.obd");
        for name in ["", "..", "a/b", "a\0b"] {
            assert!(session.copy_layer(&disk, &file, name, &dest).is_err());
        }
        std::fs::write(&dest, b"original")?;
        assert!(session.copy_layer(&disk, &file, "data", &dest).is_err());
        assert_eq!(std::fs::read(&dest)?, b"original");
        assert_eq!(session.producer, 0);
        Ok(())
    }
    #[test]
    fn validates_page_list_and_indices() -> Result<()> {
        let m = fixture()?;
        assert!(ApfsSession::attach(m.clone(), BASE - 1).is_err());
        assert!(ApfsSession::attach(m.clone(), BASE + 8).is_err());
        let mut ring = ApfsSession::attach(m.clone(), BASE)?;
        ring.index(128).store(1, Release);
        assert!(ring.complete(0).is_err());
        ring.index(128).store(0, Release);
        for bad in [BASE, BASE + PAGE as u64, BASE + 257 * PAGE as u64, u64::MAX] {
            unsafe {
                ptr::write(m.ram.hva_ptr().add(256).cast(), bad);
            }
            assert!(ApfsSession::attach(m.clone(), BASE).is_err());
        }
        Ok(())
    }
    #[test]
    fn transfers_fragmented_tail_and_rejects_short_input() -> Result<()> {
        let ring = ApfsSession::attach(fixture()?, BASE)?;
        let input = tempfile::tempfile()?;
        let output = tempfile::tempfile()?;
        let data: Vec<_> = (0..BLOCK - 3).map(|n| (n % 251) as u8).collect();
        input.write_all_at(&data, 0)?;
        ring.file_io(&input, N - 1, 0, data.len(), true)?;
        ring.file_io(&output, N - 1, 0, data.len(), false)?;
        let mut bytes = vec![0; data.len()];
        output.read_exact_at(&mut bytes, 0)?;
        assert_eq!(data, bytes);
        assert!(ring.file_io(&input, 0, 0, BLOCK, true).is_err());
        Ok(())
    }
    #[test]
    fn rejects_invalid_requests_and_full_ring() -> Result<()> {
        let mut ring = ApfsSession::attach(fixture()?, BASE)?;
        assert!(ring.submit(2, 0, 0, "a\0b").is_err());
        assert!(ring.submit(2, 0, 0, &"x".repeat(128)).is_err());
        ring.consumer = u32::MAX - 3;
        ring.producer = ring.consumer.wrapping_add(N as u32);
        assert!(ring.submit(5, 0, 0, "").is_err());
        Ok(())
    }
}
