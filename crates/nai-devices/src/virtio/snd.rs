//! Standard 4-queue Modern VirtIO Sound (`0x1af4:0x1059`, Subsystem `0x0019`)
//! matching Apple macOS `AppleVirtIOSound` (`IOVirtIOPrimaryMatch = 0x00191af4`)
//! and VirtIO 1.2 Sound Device Specification.
//!
//! Enumerate the selected playback and capture directions in that order.
//! Playback writes NAIAUD01. Capture consumes a separate, optional host source.

use super::{
    Descriptor, VirtioBackend, VIRTIO_F_VERSION_1, VIRTIO_PCI_DEVICE_SND,
    VIRTIO_RING_F_INDIRECT_DESC,
};
use crate::bus::GuestMemory;
use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// VirtIO Sound v1.2 command & status codes
const VIRTIO_SND_R_JACK_INFO: u32 = 0x0001;
const VIRTIO_SND_R_JACK_REMAP: u32 = 0x0002;
const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;
const VIRTIO_SND_R_CHMAP_INFO: u32 = 0x0200;

const VIRTIO_SND_S_OK: u32 = 0x8000;
const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;

const VIRTIO_SND_D_OUTPUT: u8 = 0;
const VIRTIO_SND_D_INPUT: u8 = 1;

// Supported PCM formats (VirtIO 1.2 §5.14.6.6.2)
const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
const VIRTIO_SND_PCM_FMT_S32: u8 = 17;
const VIRTIO_SND_PCM_FMT_FLOAT: u8 = 19;

// Supported PCM rates (VirtIO 1.2 §5.14.6.6.2)
const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

// Channel positions (VirtIO 1.2 §5.14.6.7)
const VIRTIO_SND_CHMAP_FL: u8 = 3;
const VIRTIO_SND_CHMAP_FR: u8 = 4;

// Shared memory ring layout (`NAIAUD01`) shared with `nai-gpu::recorder`
pub const AUDIO_SHM_MAGIC: [u8; 8] = *b"NAIAUD01";
pub const AUDIO_SHM_VERSION: u32 = 1;
pub const AUDIO_SHM_HEADER_SIZE: usize = 64;
pub const AUDIO_SHM_SLOT_COUNT: usize = 128;
pub const AUDIO_SHM_SLOT_HEADER_SIZE: usize = 32;
pub const AUDIO_SHM_MAX_PCM_BYTES: usize = 16384; // up to 4096 stereo S16 frames (~85ms @ 48kHz)
pub const AUDIO_SHM_SLOT_STRIDE: usize = AUDIO_SHM_SLOT_HEADER_SIZE + AUDIO_SHM_MAX_PCM_BYTES;

#[repr(C)]
struct AudioShmHeader {
    magic: [u8; 8],
    version: u32,
    sample_rate: u32,
    channels: u32,
    slot_count: u32,
    slot_stride: u32,
    max_pcm_bytes: u32,
    write_seq: AtomicU64,
    total_frames: AtomicU64,
    active_streams: AtomicU32,
    _pad: [u32; 3],
}

const _: () = assert!(std::mem::size_of::<AudioShmHeader>() == AUDIO_SHM_HEADER_SIZE);

#[repr(C)]
struct AudioShmSlotHeader {
    seq: AtomicU64,
    pts_ns: u64,
    sample_rate: u32,
    channels: u16,
    _pad: u16,
    num_frames: u32,
    byte_len: u32,
}

const _: () = assert!(std::mem::size_of::<AudioShmSlotHeader>() == AUDIO_SHM_SLOT_HEADER_SIZE);

fn monotonic_uptime_ns() -> u64 {
    #[cfg(target_os = "macos")]
    unsafe {
        extern "C" {
            fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
        }
        clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }
}

/// Lock-free host shared-memory PCM ring writer (`<run_dir>/audio.shm`).
pub struct AudioShmWriter {
    _file: File,
    ptr: NonNull<u8>,
    map_len: usize,
}

unsafe impl Send for AudioShmWriter {}
unsafe impl Sync for AudioShmWriter {}

impl AudioShmWriter {
    pub fn create(path: &Path) -> Result<Self> {
        let map_len = AUDIO_SHM_HEADER_SIZE + AUDIO_SHM_SLOT_COUNT * AUDIO_SHM_SLOT_STRIDE;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("create audio shm {}", path.display()))?;
        file.set_len(map_len as u64)?;

        use std::os::unix::io::AsRawFd;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            bail!("mmap failed for audio shm {}", path.display());
        }
        let nn = NonNull::new(ptr as *mut u8).unwrap();
        unsafe {
            std::ptr::write_bytes(nn.as_ptr(), 0, map_len);
            let hdr = &mut *(nn.as_ptr() as *mut AudioShmHeader);
            hdr.magic = AUDIO_SHM_MAGIC;
            hdr.version = AUDIO_SHM_VERSION;
            hdr.sample_rate = 48_000;
            hdr.channels = 2;
            hdr.slot_count = AUDIO_SHM_SLOT_COUNT as u32;
            hdr.slot_stride = AUDIO_SHM_SLOT_STRIDE as u32;
            hdr.max_pcm_bytes = AUDIO_SHM_MAX_PCM_BYTES as u32;
            hdr.write_seq = AtomicU64::new(0);
            hdr.total_frames = AtomicU64::new(0);
            hdr.active_streams = AtomicU32::new(0);
        }
        Ok(Self {
            _file: file,
            ptr: nn,
            map_len,
        })
    }

    fn header(&self) -> &AudioShmHeader {
        unsafe { &*(self.ptr.as_ptr() as *const AudioShmHeader) }
    }

    pub fn set_active_streams(&self, count: u32) {
        self.header().active_streams.store(count, Ordering::Release);
    }

    /// Writes canonical 48kHz stereo S16_LE PCM bytes into the next ring slot(s).
    pub fn push_pcm_s16_stereo(&self, sample_rate: u32, pcm_bytes: &[u8], pts_ns: u64) {
        if pcm_bytes.is_empty() {
            return;
        }
        let mut offset = 0usize;
        let frame_bytes = 4usize; // 2 ch * 2 bytes
        let mut cur_pts = pts_ns;
        while offset < pcm_bytes.len() {
            let chunk_len = ((pcm_bytes.len() - offset).min(AUDIO_SHM_MAX_PCM_BYTES) / frame_bytes)
                * frame_bytes;
            if chunk_len == 0 {
                break;
            }
            let num_frames = (chunk_len / frame_bytes) as u32;
            let hdr = self.header();
            let seq = hdr.write_seq.load(Ordering::Relaxed).wrapping_add(1);
            let slot_idx = ((seq - 1) as usize) % AUDIO_SHM_SLOT_COUNT;
            let slot_off = AUDIO_SHM_HEADER_SIZE + slot_idx * AUDIO_SHM_SLOT_STRIDE;
            unsafe {
                let slot_ptr = self.ptr.as_ptr().add(slot_off);
                let sh = &mut *(slot_ptr as *mut AudioShmSlotHeader);
                // Mark in-progress with 0 so readers never see a torn slot.
                sh.seq.store(0, Ordering::Release);
                let data_ptr = slot_ptr.add(AUDIO_SHM_SLOT_HEADER_SIZE);
                std::ptr::copy_nonoverlapping(pcm_bytes.as_ptr().add(offset), data_ptr, chunk_len);
                sh.pts_ns = cur_pts;
                sh.sample_rate = sample_rate;
                sh.channels = 2;
                sh.num_frames = num_frames;
                sh.byte_len = chunk_len as u32;
                sh.seq.store(seq, Ordering::Release);
            }
            hdr.total_frames
                .fetch_add(u64::from(num_frames), Ordering::Relaxed);
            hdr.write_seq.store(seq, Ordering::Release);

            offset += chunk_len;
            if sample_rate > 0 {
                cur_pts = cur_pts.saturating_add(
                    (u64::from(num_frames) * 1_000_000_000u64) / u64::from(sample_rate),
                );
            }
        }
    }
}

impl Drop for AudioShmWriter {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.map_len);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PcmStreamState {
    channels: u8,
    format: u8,
    rate_code: u8,
    sample_rate: u32,
    running: bool,
    #[serde(default)]
    prepared: bool,
    #[serde(default)]
    buffer_bytes: u32,
    #[serde(default)]
    period_bytes: u32,
    #[serde(default)]
    frames_delivered: u64,
    tx_packets: u64,
    tx_bytes: u64,
}

impl Default for PcmStreamState {
    fn default() -> Self {
        Self {
            channels: 2,
            format: VIRTIO_SND_PCM_FMT_S16,
            rate_code: VIRTIO_SND_PCM_RATE_48000,
            sample_rate: 48_000,
            running: false,
            prepared: false,
            buffer_bytes: 0,
            period_bytes: 0,
            frames_delivered: 0,
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}

const MAX_TRANSFER: usize = 1024 * 1024;
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

// Read one committed NAIAUD01 slot at a time. pread also handles producers
// truncating or replacing their backing file without faulting the VMM.
struct InputRing {
    file: File,
    name: String,
    next_seq: u64,
    pcm: Vec<u8>,
    pos: usize,
    phase: u32,
}
impl InputRing {
    fn open(name: &str, path: &str) -> Result<Self> {
        anyhow::ensure!(
            Path::new(path).is_absolute(),
            "expected an absolute input ring path"
        );
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.is_file()
                && meta.len()
                    == (AUDIO_SHM_HEADER_SIZE + AUDIO_SHM_SLOT_COUNT * AUDIO_SHM_SLOT_STRIDE)
                        as u64,
            "invalid audio ring length"
        );
        let mut hdr = [0; AUDIO_SHM_HEADER_SIZE];
        file.read_exact_at(&mut hdr, 0)?;
        anyhow::ensure!(
            hdr[..8] == AUDIO_SHM_MAGIC
                && word(&hdr, 8) == AUDIO_SHM_VERSION
                && word(&hdr, 12) == 48000
                && word(&hdr, 16) == 2
                && word(&hdr, 20) == AUDIO_SHM_SLOT_COUNT as u32
                && word(&hdr, 24) == AUDIO_SHM_SLOT_STRIDE as u32
                && word(&hdr, 28) == AUDIO_SHM_MAX_PCM_BYTES as u32,
            "expected NAIAUD01 48 kHz stereo S16"
        );
        Ok(Self {
            file,
            name: name.to_owned(),
            next_seq: 0,
            pcm: vec![],
            pos: 0,
            phase: 0,
        })
    }
    fn sequence(&self, offset: u64) -> std::io::Result<u64> {
        let mut b = [0; 8];
        self.file.read_exact_at(&mut b, offset)?;
        Ok(u64::from_le_bytes(b))
    }
    fn discard(&mut self) {
        self.next_seq = 0;
        self.phase = 0;
        self.pcm.clear();
        self.pos = 0;
    }
    // Remember the live edge when RX starts waiting. By the deadline several
    // smaller producer slots may have arrived. Starting at the newest slot
    // then would discard the samples accumulated during the first period.
    fn begin_period(&mut self) {
        if self.next_seq == 0 {
            self.next_seq = self.sequence(32).unwrap_or(0).max(1);
        }
    }

    fn refill(&mut self) -> bool {
        let Ok(latest) = self.sequence(32) else {
            return false;
        };
        if latest == 0 || latest.wrapping_add(1) == self.next_seq {
            return false;
        }
        let seq = if self.next_seq == 0
            || latest.wrapping_sub(self.next_seq) >= AUDIO_SHM_SLOT_COUNT as u64
        {
            latest
        } else {
            self.next_seq
        };
        let base = (AUDIO_SHM_HEADER_SIZE
            + ((seq - 1) as usize % AUDIO_SHM_SLOT_COUNT) * AUDIO_SHM_SLOT_STRIDE)
            as u64;
        let mut header = [0; AUDIO_SHM_SLOT_HEADER_SIZE];
        if self.file.read_exact_at(&mut header, base).is_err() || header[..8] != seq.to_le_bytes() {
            return false;
        }
        let n = word(&header, 28) as usize;
        if n == 0
            || n > AUDIO_SHM_MAX_PCM_BYTES
            || word(&header, 24) as usize * 4 != n
            || word(&header, 16) != 48000
            || header[20..22] != 2u16.to_le_bytes()
        {
            return false;
        }
        self.pcm.resize(n, 0);
        self.pos = n;
        if self
            .file
            .read_exact_at(&mut self.pcm, base + AUDIO_SHM_SLOT_HEADER_SIZE as u64)
            .is_err()
            || self.sequence(base).ok() != Some(seq)
        {
            return false;
        }
        self.next_seq = seq.wrapping_add(1);
        self.pos = 0;
        true
    }
}
enum InputSource {
    Tone,
    Ring(InputRing),
}
impl InputSource {
    fn open(name: &str) -> Result<Self> {
        if name == "test-tone" {
            return Ok(Self::Tone);
        }
        let path = name
            .strip_prefix("shm:")
            .context("expected test-tone or shm:/path")?;
        Ok(Self::Ring(InputRing::open(name, path)?))
    }
    fn name(&self) -> &str {
        match self {
            Self::Tone => "test-tone",
            Self::Ring(r) => &r.name,
        }
    }
    fn fill(&mut self, st: &PcmStreamState, out: &mut [u8]) {
        for (i, frame) in out.chunks_exact_mut(st.frame_bytes()).enumerate() {
            let at = st.frames_delivered.wrapping_add(i as u64);
            let samples = match self {
                Self::Tone => {
                    // One 1 kHz cycle train with a 10 ms marker at each second.
                    let phase = at % st.sample_rate as u64;
                    let level = if phase < st.sample_rate as u64 / 100 {
                        12000.0
                    } else {
                        4000.0
                    };
                    let v = (level
                        * (std::f64::consts::TAU * 1000. * phase as f64 / st.sample_rate as f64)
                            .sin()) as i16;
                    [v, v]
                }
                Self::Ring(r) => {
                    if r.pos == r.pcm.len() && !r.refill() {
                        break;
                    }
                    let sample = &r.pcm[r.pos..r.pos + 4];
                    let pair = [
                        i16::from_le_bytes([sample[0], sample[1]]),
                        i16::from_le_bytes([sample[2], sample[3]]),
                    ];
                    r.pos += 4;
                    // The input ring runs at 48 kHz. Skip a frame whenever the
                    // fractional source position crosses a frame boundary.
                    r.phase += 48_000 - st.sample_rate;
                    if r.phase >= st.sample_rate {
                        r.phase -= st.sample_rate;
                        if r.pos < r.pcm.len() || r.refill() {
                            r.pos += 4;
                        }
                    }
                    pair
                }
            };
            for (j, channel) in frame
                .chunks_exact_mut(st.frame_bytes() / st.channels as usize)
                .enumerate()
            {
                let v = samples[j];
                match st.format {
                    VIRTIO_SND_PCM_FMT_S16 => channel.copy_from_slice(&v.to_le_bytes()),
                    VIRTIO_SND_PCM_FMT_S32 => {
                        channel.copy_from_slice(&((v as i32) << 16).to_le_bytes())
                    }
                    _ => channel.copy_from_slice(&(v as f32 / 32768.).to_le_bytes()),
                }
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum SoundSnapshot {
    Current {
        version: u8,
        output: Option<PcmStreamState>,
        input: Option<PcmStreamState>,
    },
    Playback(PcmStreamState),
}

impl PcmStreamState {
    fn frame_bytes(&self) -> usize {
        self.channels as usize
            * if self.format == VIRTIO_SND_PCM_FMT_S16 {
                2
            } else {
                4
            }
    }
    fn valid(&self) -> bool {
        matches!(self.channels, 1 | 2)
            && matches!(
                self.format,
                VIRTIO_SND_PCM_FMT_S16 | VIRTIO_SND_PCM_FMT_S32 | VIRTIO_SND_PCM_FMT_FLOAT
            )
            && matches!(
                self.rate_code,
                VIRTIO_SND_PCM_RATE_44100 | VIRTIO_SND_PCM_RATE_48000
            )
            && self.sample_rate == VirtioSndBackend::rate_code_to_hz(self.rate_code)
    }
}

#[derive(Default)]
struct CaptureClock {
    // A deadline exists only while a descriptor is waiting for its samples.
    deadline: Option<std::time::Instant>,
    next: Option<std::time::Instant>,
}

pub struct VirtioSndBackend {
    directions: Vec<u8>,
    streams: Mutex<Vec<PcmStreamState>>,
    shm: Mutex<Option<AudioShmWriter>>,
    source: Mutex<Option<InputSource>>,
    clock: Mutex<CaptureClock>,
    rx_barrier: Mutex<()>,
    device: std::sync::OnceLock<std::sync::Weak<super::VirtioPciDevice>>,
    worker: std::sync::OnceLock<std::thread::Thread>,
}
impl Drop for VirtioSndBackend {
    fn drop(&mut self) {
        self.wake();
    }
}

impl VirtioSndBackend {
    pub fn new() -> Self {
        Self::with_directions(false, true).unwrap()
    }
    pub fn with_directions(input: bool, output: bool) -> Result<Self> {
        let mut directions = Vec::new();
        if output {
            directions.push(VIRTIO_SND_D_OUTPUT);
        }
        if input {
            directions.push(VIRTIO_SND_D_INPUT);
        }
        anyhow::ensure!(
            !directions.is_empty(),
            "audio requires at least one direction"
        );
        Ok(Self {
            streams: Mutex::new(vec![PcmStreamState::default(); directions.len()]),
            directions,
            shm: Mutex::default(),
            source: Mutex::default(),
            clock: Mutex::default(),
            rx_barrier: Mutex::new(()),
            device: Default::default(),
            worker: Default::default(),
        })
    }
    fn index(&self, dir: u8) -> Option<usize> {
        self.directions.iter().position(|&d| d == dir)
    }
    pub fn has_output(&self) -> bool {
        self.index(VIRTIO_SND_D_OUTPUT).is_some()
    }
    fn wake(&self) {
        if let Some(w) = self.worker.get() {
            w.unpark();
        }
    }
    fn clear_clock(&self) {
        *self.clock.lock() = CaptureClock::default();
        self.wake();
    }
    fn retry(&self, dir: u8) {
        if let Some(dev) = self.device.get().and_then(|d| d.upgrade()) {
            dev.process_queue(if dir == VIRTIO_SND_D_INPUT { 3 } else { 2 });
        }
    }
    // The vCPUs are stopped here. Wait for any in-flight used-ring write before
    // saving memory, then discard the old host time base.
    pub fn pause_capture(&self) {
        let _guard = self.rx_barrier.lock();
        self.clear_clock();
        if let Some(InputSource::Ring(r)) = self.source.lock().as_mut() {
            r.discard();
        }
    }

    pub fn resume_capture(&self) {
        if let Some(idx) = self.index(VIRTIO_SND_D_INPUT) {
            if self.streams.lock()[idx].running {
                self.retry(VIRTIO_SND_D_INPUT);
            }
        }
    }

    pub fn bind(
        self: &std::sync::Arc<Self>,
        dev: &std::sync::Arc<super::VirtioPciDevice>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.device.set(std::sync::Arc::downgrade(dev)).is_ok(),
            "sound device already bound"
        );
        if self.index(VIRTIO_SND_D_INPUT).is_some() {
            let weak = std::sync::Arc::downgrade(self);
            std::thread::Builder::new()
                .name("nai-snd-rx".into())
                .spawn(move || {
                    while let Some(snd) = weak.upgrade() {
                        snd.worker.get_or_init(std::thread::current);
                        let at = snd.clock.lock().deadline;
                        if let Some(t) = at {
                            if t <= std::time::Instant::now() {
                                // Consume before retrying. Only a still-running queue can rearm it.
                                let _guard = snd.rx_barrier.lock();
                                let mut clock = snd.clock.lock();
                                if clock.deadline != at {
                                    continue;
                                }
                                clock.deadline = None;
                                drop(clock);
                                snd.retry(VIRTIO_SND_D_INPUT);
                                continue;
                            }
                        }
                        drop(snd);
                        match at {
                            None => std::thread::park(),
                            Some(t) => std::thread::park_timeout(
                                t.saturating_duration_since(std::time::Instant::now()),
                            ),
                        }
                    }
                })?;
        }
        Ok(())
    }
    pub fn set_input(&self, source: Option<&str>) -> Result<()> {
        anyhow::ensure!(
            self.index(VIRTIO_SND_D_INPUT).is_some(),
            "VM has no audio input"
        );
        let next = source.map(InputSource::open).transpose()?;
        if let Some(InputSource::Ring(ring)) = &next {
            if let Some(writer) = self.shm.lock().as_ref() {
                let input = ring.file.metadata()?;
                let output = writer._file.metadata()?;
                anyhow::ensure!(
                    (input.dev(), input.ino()) != (output.dev(), output.ino()),
                    "audio input and output must use different rings"
                );
            }
        }
        *self.source.lock() = next;
        Ok(())
    }
    pub fn status(&self) -> serde_json::Value {
        use serde_json::json;
        let streams = self.streams.lock();
        let output = self
            .index(VIRTIO_SND_D_OUTPUT)
            .map(|i| json!({"running":streams[i].running}));
        let input = self.index(VIRTIO_SND_D_INPUT).map(|i| {
            let source = self.source.lock();
            json!({
                "running":streams[i].running,
                "source":source.as_ref().map(InputSource::name),
                "frames_delivered":streams[i].frames_delivered
            })
        });
        json!({"input":input,"output":output})
    }
    pub fn save_state(&self) -> SoundSnapshot {
        let streams = self.streams.lock();
        let get = |dir| self.index(dir).map(|i| streams[i].clone());
        SoundSnapshot::Current {
            version: 1,
            output: get(VIRTIO_SND_D_OUTPUT),
            input: get(VIRTIO_SND_D_INPUT),
        }
    }
    pub fn restore_state(&self, snapshot: &SoundSnapshot) -> Result<()> {
        let (output, input) = match snapshot {
            SoundSnapshot::Current {
                version: 1,
                output,
                input,
            } => (output.clone(), input.clone()),
            SoundSnapshot::Playback(st) => {
                let mut st = st.clone();
                st.prepared = st.running;
                (Some(st), None)
            }
            _ => bail!("unsupported audio snapshot version"),
        };
        anyhow::ensure!(
            output.is_some() == self.has_output()
                && input.is_some() == self.index(VIRTIO_SND_D_INPUT).is_some(),
            "incompatible audio directions"
        );
        let active = output.as_ref().is_some_and(|s| s.running);
        let states: Vec<_> = output.into_iter().chain(input).collect();
        anyhow::ensure!(
            states
                .iter()
                .all(|s| s.valid() && (!s.running || s.prepared)),
            "invalid PCM snapshot"
        );
        {
            let mut streams = self.streams.lock();
            *streams = states;
            *self.source.lock() = None;
            self.clear_clock();
            if let Some(w) = self.shm.lock().as_ref() {
                w.set_active_streams(active as u32);
            }
        }
        for (i, &dir) in self.directions.iter().enumerate() {
            if self.streams.lock()[i].running {
                self.retry(dir);
            }
        }
        Ok(())
    }
    pub fn attach_audio_shm(&self, path: &Path) -> Result<()> {
        let i = self
            .index(VIRTIO_SND_D_OUTPUT)
            .context("VM has no audio output")?;
        let writer = AudioShmWriter::create(path)?;
        writer.set_active_streams(self.streams.lock()[i].running as u32);
        *self.shm.lock() = Some(writer);
        Ok(())
    }
    fn read_chain_in(chain: &[Descriptor], mem: &dyn GuestMemory) -> Vec<u8> {
        let mut out = Vec::new();
        for d in chain {
            if !d.is_write_only() && d.len > 0 {
                let from = out.len();
                if from + d.len as usize > MAX_TRANSFER + 4 {
                    return Vec::new();
                }
                out.resize(from + d.len as usize, 0);
                if mem.read_bytes(d.addr, &mut out[from..]).is_err() {
                    return Vec::new();
                }
            }
        }
        out
    }

    fn write_chain_out(chain: &[Descriptor], mem: &dyn GuestMemory, data: &[u8]) -> u32 {
        let mut written = 0usize;
        for d in chain {
            if d.is_write_only() && d.len > 0 && written < data.len() {
                let n = (d.len as usize).min(data.len() - written);
                if mem.write_bytes(d.addr, &data[written..written + n]).is_ok() {
                    written += n;
                }
            }
        }
        written as u32
    }

    fn rate_code_to_hz(code: u8) -> u32 {
        match code {
            VIRTIO_SND_PCM_RATE_44100 => 44_100,
            VIRTIO_SND_PCM_RATE_48000 => 48_000,
            _ => 48_000,
        }
    }

    fn normalize_to_s16_stereo(raw: &[u8], format: u8, channels: u8) -> Vec<u8> {
        let ch = channels.max(1) as usize;
        match format {
            VIRTIO_SND_PCM_FMT_S16 => {
                if ch == 2 {
                    return raw.to_vec();
                }
                let mut out = Vec::with_capacity(raw.len() * 2);
                for chunk in raw.chunks_exact(2 * ch) {
                    out.extend_from_slice(&chunk[0..2]);
                    out.extend_from_slice(&chunk[0..2]);
                }
                out
            }
            VIRTIO_SND_PCM_FMT_S32 => {
                let mut out = Vec::with_capacity((raw.len() / (4 * ch)) * 4);
                for frame in raw.chunks_exact(4 * ch) {
                    let l =
                        (i32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) >> 16) as i16;
                    let r = if ch >= 2 {
                        (i32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) >> 16) as i16
                    } else {
                        l
                    };
                    out.extend_from_slice(&l.to_le_bytes());
                    out.extend_from_slice(&r.to_le_bytes());
                }
                out
            }
            VIRTIO_SND_PCM_FMT_FLOAT => {
                let mut out = Vec::with_capacity((raw.len() / (4 * ch)) * 4);
                for frame in raw.chunks_exact(4 * ch) {
                    let fl = f32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]])
                        .clamp(-1.0, 1.0);
                    let fr = if ch >= 2 {
                        f32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]])
                            .clamp(-1.0, 1.0)
                    } else {
                        fl
                    };
                    let l = (fl * 32767.0) as i16;
                    let r = (fr * 32767.0) as i16;
                    out.extend_from_slice(&l.to_le_bytes());
                    out.extend_from_slice(&r.to_le_bytes());
                }
                out
            }
            _ => raw.to_vec(),
        }
    }

    fn handle_control(&self, chain: &[Descriptor], mem: &dyn GuestMemory) -> u32 {
        let req = Self::read_chain_in(chain, mem);
        let cap = Self::writable(chain);
        let reply = |code: u32| Self::write_chain_out(chain, mem, &code.to_le_bytes());
        if cap < 4 {
            return 0;
        }
        if req.len() < 8 {
            return reply(VIRTIO_SND_S_BAD_MSG);
        }
        let code = word(&req, 0);
        let id = word(&req, 4) as usize;
        let size = match code {
            VIRTIO_SND_R_JACK_INFO => 20,
            VIRTIO_SND_R_PCM_INFO => 32,
            VIRTIO_SND_R_CHMAP_INFO => 24,
            VIRTIO_SND_R_JACK_REMAP => return reply(VIRTIO_SND_S_NOT_SUPP),
            _ => 0,
        };
        if size != 0 {
            if req.len() < 16 {
                return reply(VIRTIO_SND_S_BAD_MSG);
            }
            let count = word(&req, 8) as usize;
            if count == 0
                || id + count > self.directions.len()
                || word(&req, 12) as usize != size
                || cap < 4 + count * size
            {
                return reply(VIRTIO_SND_S_BAD_MSG);
            }
            let mut resp = VIRTIO_SND_S_OK.to_le_bytes().to_vec();
            for i in id..id + count {
                let dir = self.directions[i];
                let mut info = [0u8; 32];
                info[..4].copy_from_slice(&(i as u32).to_le_bytes());
                match code {
                    VIRTIO_SND_R_JACK_INFO => {
                        let conf: u32 = if dir == VIRTIO_SND_D_OUTPUT {
                            0x0101_4010
                        } else {
                            0x01A1_9020
                        };
                        info[8..12].copy_from_slice(&conf.to_le_bytes());
                        info[16] = 1;
                    }
                    VIRTIO_SND_R_PCM_INFO => {
                        let formats = (1u64 << VIRTIO_SND_PCM_FMT_S16)
                            | (1u64 << VIRTIO_SND_PCM_FMT_S32)
                            | (1u64 << VIRTIO_SND_PCM_FMT_FLOAT);
                        let rates = (1u64 << VIRTIO_SND_PCM_RATE_48000)
                            | (1u64 << VIRTIO_SND_PCM_RATE_44100);
                        info[8..16].copy_from_slice(&formats.to_le_bytes());
                        info[16..24].copy_from_slice(&rates.to_le_bytes());
                        info[24..27].copy_from_slice(&[dir, 1, 2]);
                    }
                    _ => info[4..8].copy_from_slice(&[
                        dir,
                        2,
                        VIRTIO_SND_CHMAP_FL,
                        VIRTIO_SND_CHMAP_FR,
                    ]),
                }
                resp.extend_from_slice(&info[..size]);
            }
            return Self::write_chain_out(chain, mem, &resp);
        }
        let Some(&dir) = self.directions.get(id) else {
            return reply(VIRTIO_SND_S_BAD_MSG);
        };
        let mut streams = self.streams.lock();
        let st = &mut streams[id];
        match code {
            VIRTIO_SND_R_PCM_SET_PARAMS => {
                if req.len() < 24 || st.running {
                    return reply(VIRTIO_SND_S_BAD_MSG);
                }
                let next = PcmStreamState {
                    channels: req[20],
                    format: req[21],
                    rate_code: req[22],
                    sample_rate: Self::rate_code_to_hz(req[22]),
                    buffer_bytes: word(&req, 8),
                    period_bytes: word(&req, 12),
                    ..Default::default()
                };
                if !next.valid()
                    || word(&req, 16) != 0
                    || next.period_bytes == 0
                    || next.buffer_bytes == 0
                    || next.buffer_bytes % next.period_bytes != 0
                    || next.period_bytes as usize % next.frame_bytes() != 0
                    || next.period_bytes > MAX_TRANSFER as u32
                {
                    return reply(VIRTIO_SND_S_BAD_MSG);
                }
                *st = next;
            }
            VIRTIO_SND_R_PCM_PREPARE if st.period_bytes > 0 && !st.running => st.prepared = true,
            VIRTIO_SND_R_PCM_START if st.prepared => st.running = true,
            VIRTIO_SND_R_PCM_STOP if st.prepared => st.running = false,
            VIRTIO_SND_R_PCM_RELEASE => {
                st.prepared = false;
                st.running = false;
            }
            VIRTIO_SND_R_PCM_PREPARE | VIRTIO_SND_R_PCM_START | VIRTIO_SND_R_PCM_STOP => {
                return reply(VIRTIO_SND_S_BAD_MSG)
            }
            _ => return reply(VIRTIO_SND_S_NOT_SUPP),
        }
        if dir == VIRTIO_SND_D_OUTPUT {
            if let Some(w) = self.shm.lock().as_ref() {
                w.set_active_streams(st.running as u32);
            }
        } else if !st.running {
            self.clear_clock();
            if let Some(InputSource::Ring(r)) = self.source.lock().as_mut() {
                r.discard();
            }
        }
        drop(streams);
        // START consumes preposted buffers. RELEASE returns any outstanding chains.
        if matches!(code, VIRTIO_SND_R_PCM_START | VIRTIO_SND_R_PCM_RELEASE) {
            self.retry(dir);
        }
        reply(VIRTIO_SND_S_OK)
    }
    fn writable(chain: &[Descriptor]) -> usize {
        chain
            .iter()
            .filter(|d| d.is_write_only())
            .map(|d| d.len as usize)
            .sum()
    }
    fn transfer(&self, dir: u8, chain: &[Descriptor], mem: &dyn GuestMemory) -> Option<u32> {
        let input = dir == VIRTIO_SND_D_INPUT;
        let cap = Self::writable(chain);
        if cap < 8 || cap > MAX_TRANSFER + 8 {
            return Some(0);
        }
        let data = Self::read_chain_in(chain, mem);
        let fail = || {
            let mut out = vec![0; cap];
            out[cap - 8..cap - 4].copy_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
            Some(Self::write_chain_out(chain, mem, &out))
        };
        if data.len() < 4 || (input && data.len() != 4) || (!input && cap != 8) {
            return fail();
        }
        let id = word(&data, 0) as usize;
        if self.directions.get(id) != Some(&dir) {
            return fail();
        }
        let len = if input { cap - 8 } else { data.len() - 4 };
        let mut streams = self.streams.lock();
        let st = &mut streams[id];
        if !st.prepared
            || len == 0
            || len % st.frame_bytes() != 0
            || (st.buffer_bytes != 0 && len > st.buffer_bytes as usize)
        {
            return fail();
        }
        if !st.running {
            return None;
        }
        let frames = (len / st.frame_bytes()) as u64;
        if input {
            let mut clock = self.clock.lock();
            let now = std::time::Instant::now();
            let duration =
                std::time::Duration::from_nanos(frames * 1_000_000_000 / st.sample_rate as u64);
            let at = *clock.next.get_or_insert(now) + duration;
            if now < at {
                if clock.deadline != Some(at) {
                    if let Some(InputSource::Ring(r)) = self.source.lock().as_mut() {
                        r.begin_period();
                    }
                    clock.deadline = Some(at);
                    self.wake();
                }
                return None;
            }
            clock.deadline = None;
            // After starvation rebase rather than replaying a backlog of missed periods.
            clock.next = Some(if now.duration_since(at) >= duration {
                now
            } else {
                at
            });
        }
        let mut out = vec![0; cap];
        if input {
            if let Some(src) = self.source.lock().as_mut() {
                src.fill(st, &mut out[..len]);
            }
            st.frames_delivered = st.frames_delivered.wrapping_add(frames);
        } else {
            st.tx_packets = st.tx_packets.wrapping_add(1);
            st.tx_bytes = st.tx_bytes.saturating_add(len as u64);
            if let Some(w) = self.shm.lock().as_ref() {
                let pcm = Self::normalize_to_s16_stereo(&data[4..], st.format, st.channels);
                w.push_pcm_s16_stereo(st.sample_rate, &pcm, monotonic_uptime_ns());
            }
        }
        out[cap - 8..cap - 4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
        Some(Self::write_chain_out(chain, mem, &out))
    }
}

impl Default for VirtioSndBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioBackend for VirtioSndBackend {
    fn pci_device_id(&self) -> u16 {
        VIRTIO_PCI_DEVICE_SND
    }

    fn pci_class_code(&self) -> u32 {
        0x04_01_00_00 // Multimedia audio controller
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn num_queues(&self) -> usize {
        4 // controlq, eventq, txq, rxq
    }

    fn queue_size(&self) -> u16 {
        64
    }

    fn read_config(&self, offset: u64, size: u8) -> u64 {
        // struct virtio_snd_config { le32 jacks; le32 streams; le32 chmaps; }
        let mut cfg = [0u8; 12];
        for field in cfg.chunks_exact_mut(4) {
            field.copy_from_slice(&(self.directions.len() as u32).to_le_bytes());
        }
        let off = offset as usize;
        if off >= cfg.len() {
            return 0;
        }
        let mut val = 0u64;
        for i in 0..(size as usize).min(8) {
            if off + i < cfg.len() {
                val |= (cfg[off + i] as u64) << (i * 8);
            }
        }
        val
    }

    fn process_chain(
        &self,
        q_idx: usize,
        chain: &[Descriptor],
        mem: &dyn GuestMemory,
    ) -> Option<u32> {
        match q_idx {
            0 => Some(self.handle_control(chain, mem)),
            1 => None, // eventq: keep descriptors queued asynchronously
            2 => self.transfer(VIRTIO_SND_D_OUTPUT, chain, mem),
            3 => self.transfer(VIRTIO_SND_D_INPUT, chain, mem),
            _ => Some(0),
        }
    }

    fn on_reset(&self) {
        self.pause_capture();
        self.streams.lock().fill(PcmStreamState::default());
        if let Some(ref w) = *self.shm.lock() {
            w.set_active_streams(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct VecMem(StdMutex<Vec<u8>>);
    impl GuestMemory for VecMem {
        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> anyhow::Result<()> {
            let g = self.0.lock().unwrap();
            buf.copy_from_slice(&g[addr as usize..addr as usize + buf.len()]);
            Ok(())
        }
        fn write_bytes(&self, addr: u64, buf: &[u8]) -> anyhow::Result<()> {
            let mut g = self.0.lock().unwrap();
            g[addr as usize..addr as usize + buf.len()].copy_from_slice(buf);
            Ok(())
        }
    }

    #[test]
    fn restore_running_pcm_on_a_new_host_ring() {
        let snd = VirtioSndBackend::new();
        let mem = VecMem(StdMutex::new(vec![0; 512]));
        let chain = [
            Descriptor {
                addr: 0,
                len: 24,
                flags: 0,
            },
            Descriptor {
                addr: 256,
                len: 64,
                flags: super::super::VRING_DESC_F_WRITE,
            },
        ];
        mem.write_u32(0, VIRTIO_SND_R_PCM_SET_PARAMS).unwrap();
        mem.write_u32(8, 16384).unwrap();
        mem.write_u32(12, 4096).unwrap();
        mem.write_bytes(20, &[2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_44100])
            .unwrap();
        snd.process_chain(0, &chain, &mem).unwrap();
        mem.write_u32(0, VIRTIO_SND_R_PCM_PREPARE).unwrap();
        snd.process_chain(0, &chain, &mem).unwrap();
        mem.write_u32(0, VIRTIO_SND_R_PCM_START).unwrap();
        snd.process_chain(0, &chain, &mem).unwrap();
        let saved = snd.save_state();
        assert!(snd.streams.lock()[0].running);
        assert_eq!(snd.streams.lock()[0].sample_rate, 44100);
        let fork = VirtioSndBackend::new();
        let path = std::env::temp_dir().join(format!("nai-snd-fork-{}.shm", std::process::id()));
        fork.attach_audio_shm(&path).unwrap();
        fork.restore_state(&saved).unwrap();
        assert_eq!(fork.save_state(), saved);
        assert_eq!(
            fork.shm
                .lock()
                .as_ref()
                .unwrap()
                .header()
                .active_streams
                .load(Ordering::Acquire),
            1
        );
        fork.on_reset();
        assert_eq!(fork.save_state(), VirtioSndBackend::new().save_state());
        assert_eq!(snd.save_state(), saved);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn virtio_snd_matches_apple_pci_id_and_writes_pcm_to_shm() {
        let snd = VirtioSndBackend::with_directions(true, true).unwrap();
        assert_eq!(snd.pci_vendor_id(), 0x1af4);
        assert_eq!(snd.pci_device_id(), 0x1059);
        assert_eq!(snd.pci_subsystem_device_id(), 0x0019);
        assert_eq!(snd.read_config(0, 4), 2); // jacks (line-out + mic-in)
        assert_eq!(snd.read_config(4, 4), 2); // streams (playback + capture)
        assert_eq!(snd.read_config(8, 4), 2); // chmaps

        let tmp = std::env::temp_dir().join(format!("nai-snd-test-{}.shm", std::process::id()));
        snd.attach_audio_shm(&tmp).unwrap();
        assert!(snd
            .set_input(Some(&format!("shm:{}", tmp.display())))
            .is_err());

        let mem = VecMem(StdMutex::new(vec![0u8; 4096]));
        // PCM_INFO request
        let mut req = [0u8; 16];
        req[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_INFO.to_le_bytes());
        req[4..8].copy_from_slice(&0u32.to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        req[12..16].copy_from_slice(&32u32.to_le_bytes());
        mem.write_bytes(0, &req).unwrap();
        let chain = [
            Descriptor {
                addr: 0,
                len: 16,
                flags: 0,
            },
            Descriptor {
                addr: 256,
                len: 64,
                flags: super::super::VRING_DESC_F_WRITE,
            },
        ];
        let written = snd.process_chain(0, &chain, &mem).unwrap();
        assert_eq!(written, 36);
        let mut resp = [0u8; 36];
        mem.read_bytes(256, &mut resp).unwrap();
        assert_eq!(
            u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]),
            VIRTIO_SND_S_OK
        );

        snd.streams.lock()[0].prepared = true;
        snd.streams.lock()[0].running = true;
        // TX PCM packet (4-byte stream ID + 16 bytes stereo S16 = 4 frames)
        let mut tx = [0u8; 20];
        tx[4..6].copy_from_slice(&1000i16.to_le_bytes());
        tx[6..8].copy_from_slice(&(-1000i16).to_le_bytes());
        mem.write_bytes(512, &tx).unwrap();
        let tx_chain = [
            Descriptor {
                addr: 512,
                len: 20,
                flags: 0,
            },
            Descriptor {
                addr: 1024,
                len: 8,
                flags: super::super::VRING_DESC_F_WRITE,
            },
        ];
        assert_eq!(snd.process_chain(2, &tx_chain, &mem), Some(8));
        let ring = std::fs::read(&tmp).unwrap();
        let start = AUDIO_SHM_HEADER_SIZE + AUDIO_SHM_SLOT_HEADER_SIZE;
        assert_eq!(&ring[start..start + 16], &tx[4..]);
        assert_eq!(snd.streams.lock()[0].tx_bytes, 16);
        let _ = std::fs::remove_file(&tmp);
    }
    fn control(snd: &VirtioSndBackend, mem: &VecMem, id: u32, code: u32) -> u32 {
        let chain = [
            Descriptor {
                addr: 0,
                len: 24,
                flags: 0,
            },
            Descriptor {
                addr: 256,
                len: 72,
                flags: 2,
            },
        ];
        mem.write_u32(0, code).unwrap();
        mem.write_u32(4, id).unwrap();
        snd.process_chain(0, &chain, mem).unwrap();
        mem.read_u32(256).unwrap()
    }
    fn prepare(snd: &VirtioSndBackend, mem: &VecMem, id: u32) {
        mem.write_u32(8, 65536).unwrap();
        mem.write_u32(12, 4096).unwrap();
        mem.write_bytes(20, &[2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000])
            .unwrap();
        for code in [VIRTIO_SND_R_PCM_SET_PARAMS, VIRTIO_SND_R_PCM_PREPARE] {
            assert_eq!(control(snd, mem, id, code), VIRTIO_SND_S_OK);
        }
    }
    #[test]
    fn directions_drive_enumeration_control_and_data() {
        assert!(VirtioSndBackend::with_directions(false, false).is_err());
        for (input, output, dirs) in [
            (true, true, vec![0, 1]),
            (true, false, vec![1]),
            (false, true, vec![0]),
        ] {
            let snd = VirtioSndBackend::with_directions(input, output).unwrap();
            let mem = VecMem(StdMutex::new(vec![0; 8192]));
            for offset in [0, 4, 8] {
                assert_eq!(snd.read_config(offset, 4), dirs.len() as u64);
            }
            assert_eq!(snd.status()["input"].is_null(), !input);
            assert_eq!(snd.status()["output"].is_null(), !output);
            assert_eq!(snd.set_input(Some("test-tone")).is_ok(), input);
            assert_eq!(
                control(&snd, &mem, 77, VIRTIO_SND_R_PCM_START),
                VIRTIO_SND_S_BAD_MSG
            );
            for (id, dir) in dirs.iter().enumerate() {
                for (cmd, size) in [
                    (VIRTIO_SND_R_PCM_INFO, 32),
                    (VIRTIO_SND_R_CHMAP_INFO, 24),
                    (VIRTIO_SND_R_JACK_INFO, 20),
                ] {
                    mem.write_u32(8, 1).unwrap();
                    mem.write_u32(12, size).unwrap();
                    assert_eq!(control(&snd, &mem, id as u32, cmd), VIRTIO_SND_S_OK);
                    let mut buf = [0; 32];
                    mem.read_bytes(260, &mut buf).unwrap();
                    match size {
                        32 => assert_eq!(buf[24], *dir),
                        24 => assert_eq!(buf[4], *dir),
                        _ => assert_eq!(word(&buf, 8) == 0x01A1_9020, *dir == 1),
                    }
                }
                prepare(&snd, &mem, id as u32);
                mem.write_u32(0, id as u32).unwrap();
                let chain = [
                    Descriptor {
                        addr: 0,
                        len: 4,
                        flags: 0,
                    },
                    Descriptor {
                        addr: 256,
                        len: 4104,
                        flags: 2,
                    },
                ];
                assert_eq!(
                    snd.process_chain(3, &chain, &mem),
                    if *dir == 1 { None } else { Some(4104) }
                );
                assert!(snd.clock.lock().deadline.is_none());
            }
            mem.write_bytes(20, &[3, 5, 7]).unwrap();
            assert_eq!(
                control(&snd, &mem, 0, VIRTIO_SND_R_PCM_SET_PARAMS),
                VIRTIO_SND_S_BAD_MSG
            );
            if !output {
                assert!(snd
                    .attach_audio_shm(Path::new("/dev/null/not-created"))
                    .is_err());
            }
        }
    }

    #[test]
    fn capture_pci_retry_stop_detach_and_fork() {
        use crate::bus::{MmioDevice, NullIrqSink};
        use std::sync::Arc;
        let snd = Arc::new(VirtioSndBackend::with_directions(true, false).unwrap());
        let mem = Arc::new(VecMem(StdMutex::new(vec![0; 65536])));
        let dev = Arc::new(super::super::VirtioPciDevice::new(
            0,
            0x50000000,
            snd.clone(),
            mem.clone(),
            Arc::new(NullIrqSink),
            40,
        ));
        snd.bind(&dev).unwrap();
        dev.write(0x16, 2, 3);
        dev.write(0x18, 2, 16);
        dev.write(0x20, 8, 0x1000);
        dev.write(0x28, 8, 0x2000);
        dev.write(0x30, 8, 0x3000);
        dev.write(0x1c, 2, 1);
        for (off, addr, len, flags, next) in [
            (0x1000, 0x4000u64, 4u32, 1u16, 1u16),
            (0x1010, 0x5000, 4104, 2, 0),
        ] {
            mem.write_bytes(off, &addr.to_le_bytes()).unwrap();
            mem.write_u32(off + 8, len).unwrap();
            mem.write_bytes(off + 12, &flags.to_le_bytes()).unwrap();
            mem.write_bytes(off + 14, &next.to_le_bytes()).unwrap();
        }
        let post = |idx: u16| {
            mem.write_bytes(0x2002, &idx.to_le_bytes()).unwrap();
            assert_eq!(dev.process_queue(3), 0);
        };
        let wait = |idx| {
            let start = std::time::Instant::now();
            while mem.read_u16(0x3002).unwrap() != idx {
                assert!(start.elapsed().as_secs() < 2);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        prepare(&snd, &mem, 0);
        snd.set_input(Some("test-tone")).unwrap();
        assert!(snd.set_input(Some("shm:/dev/null/missing")).is_err());
        post(1);
        assert_eq!(mem.read_u16(0x3002).unwrap(), 0);
        let start = std::time::Instant::now();
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_START),
            VIRTIO_SND_S_OK
        );
        wait(1);
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
        assert_ne!(mem.read_u32(0x5004).unwrap(), 0);
        assert_eq!(snd.status()["input"]["frames_delivered"], 1024);
        assert!(snd.clock.lock().deadline.is_none());
        let snapshot = snd.save_state();
        let fork = VirtioSndBackend::with_directions(true, false).unwrap();
        fork.restore_state(&snapshot).unwrap();
        assert!(fork.status()["input"]["source"].is_null());
        assert_eq!(fork.status()["input"]["running"], true);
        assert!(VirtioSndBackend::new().restore_state(&snapshot).is_err());
        snd.set_input(None).unwrap();
        snd.set_input(None).unwrap();
        post(2);
        snd.pause_capture();
        std::thread::sleep(std::time::Duration::from_millis(35));
        assert_eq!(mem.read_u16(0x3002).unwrap(), 1);
        snd.resume_capture();
        wait(2);
        assert_eq!(mem.read_u32(0x5004).unwrap(), 0);
        post(3);
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_STOP),
            VIRTIO_SND_S_OK
        );
        std::thread::sleep(std::time::Duration::from_millis(35));
        assert!(snd.clock.lock().deadline.is_none());
        assert_eq!(mem.read_u16(0x3002).unwrap(), 2);
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_START),
            VIRTIO_SND_S_OK
        );
        wait(3);
        post(4);
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_STOP),
            VIRTIO_SND_S_OK
        );
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_RELEASE),
            VIRTIO_SND_S_OK
        );
        wait(4);
        assert_ne!(mem.read_u32(0x6000).unwrap(), VIRTIO_SND_S_OK);
        prepare(&snd, &mem, 0);
        assert_eq!(
            control(&snd, &mem, 0, VIRTIO_SND_R_PCM_START),
            VIRTIO_SND_S_OK
        );
        post(5);
        dev.write(0x14, 1, 0);
        std::thread::sleep(std::time::Duration::from_millis(35));
        assert_eq!(mem.read_u16(0x3002).unwrap(), 4);
        assert!(!snd.streams.lock()[0].running);
        assert!(snd.clock.lock().deadline.is_none());
    }

    #[test]
    fn first_rx_period_keeps_slots_written_while_waiting() {
        let path = std::env::temp_dir().join(format!("nai-rx-period-{}.shm", std::process::id()));
        let writer = AudioShmWriter::create(&path).unwrap();
        let snd = VirtioSndBackend::with_directions(true, false).unwrap();
        snd.set_input(Some(&format!("shm:{}", path.display())))
            .unwrap();
        std::fs::remove_file(path).unwrap();
        let mem = VecMem(StdMutex::new(vec![0; 32768]));
        let chain = [
            Descriptor {
                addr: 0,
                len: 4,
                flags: 0,
            },
            Descriptor {
                addr: 256,
                len: 16392,
                flags: 2,
            },
        ];
        for slot in [480, 3840, 4096] {
            prepare(&snd, &mem, 0);
            assert_eq!(
                control(&snd, &mem, 0, VIRTIO_SND_R_PCM_START),
                VIRTIO_SND_S_OK
            );
            mem.write_u32(0, 0).unwrap();
            writer.push_pcm_s16_stereo(48000, &vec![99; slot * 4], 0);
            writer.push_pcm_s16_stereo(48000, &vec![1; slot * 4], 0);
            assert_eq!(snd.process_chain(3, &chain, &mem), None);
            let mut expected = vec![1; slot * 4];
            for i in 2..=1 + 4096 / slot {
                let block = vec![i as u8; slot * 4];
                writer.push_pcm_s16_stereo(48000, &block, 0);
                expected.extend(block);
            }
            // Advance the virtual deadline without relying on a wall-clock sleep.
            snd.clock.lock().next =
                Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
            assert_eq!(snd.process_chain(3, &chain, &mem), Some(16392));
            let mut out = vec![0; 4096 * 4];
            mem.read_bytes(256, &mut out).unwrap();
            assert!(
                out == expected[..out.len()],
                "lost samples for {slot}-frame slots"
            );
            assert_eq!(
                control(&snd, &mem, 0, VIRTIO_SND_R_PCM_STOP),
                VIRTIO_SND_S_OK
            );
        }
    }

    #[test]
    fn input_ring_short_read_pads_silence_and_legacy_is_playback_only() {
        let path = std::env::temp_dir().join(format!("nai-mic-{}.shm", std::process::id()));
        let writer = AudioShmWriter::create(&path).unwrap();
        let mut source = InputSource::open(&format!("shm:{}", path.display())).unwrap();
        writer.push_pcm_s16_stereo(48000, &[1, 2, 3, 4, 5, 6, 7, 8], 0);
        let mut buf = [0; 12];
        source.fill(&PcmStreamState::default(), &mut buf);
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0]);
        std::fs::remove_file(path).unwrap();
        let legacy: SoundSnapshot = serde_json::from_value(serde_json::json!({
            "channels":2,"format":5,"rate_code":7,"sample_rate":48000,
            "running":true,"tx_packets":0,"tx_bytes":0
        }))
        .unwrap();
        VirtioSndBackend::new().restore_state(&legacy).unwrap();
        assert!(VirtioSndBackend::with_directions(true, true)
            .unwrap()
            .restore_state(&legacy)
            .is_err());
    }
}
