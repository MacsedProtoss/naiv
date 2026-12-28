//! Standard 4-queue Modern VirtIO Sound (`0x1af4:0x1059`, Subsystem `0x0019`)
//! matching Apple macOS `AppleVirtIOSound` (`IOVirtIOPrimaryMatch = 0x00191af4`)
//! and VirtIO 1.2 Sound Device Specification.
//!
//! Exposes 1 stereo output jack + 1 stereo PCM playback stream (`stream_id = 0`,
//! 48 kHz / 44.1 kHz, S16_LE / S32_LE / F32_LE) and tees all guest PCM playback
//! frames into a lock-free host shared-memory ring buffer (`<run_dir>/audio.shm`,
//! magic `NAIAUD01`) consumed by `nai-vmm --recorder-for` for synchronized
//! hardware HEVC/H.264 + AAC MP4 recording.

use super::{
    Descriptor, VirtioBackend, VIRTIO_F_VERSION_1, VIRTIO_PCI_DEVICE_SND,
    VIRTIO_RING_F_INDIRECT_DESC,
};
use crate::bus::GuestMemory;
use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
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
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}

/// 4-queue VirtIO Sound v1.2 backend capturing guest playback PCM into `audio.shm`.
pub struct VirtioSndBackend {
    stream: Mutex<PcmStreamState>,
    rx_stream: Mutex<PcmStreamState>,
    shm: Mutex<Option<AudioShmWriter>>,
}

impl VirtioSndBackend {
    pub fn new() -> Self {
        Self {
            stream: Mutex::new(PcmStreamState::default()),
            rx_stream: Mutex::new(PcmStreamState::default()),
            shm: Mutex::new(None),
        }
    }

    pub fn save_state(&self) -> PcmStreamState {
        self.stream.lock().clone()
    }

    // The host ring belongs to this process. Only resume the guest's negotiated stream.
    pub fn restore_state(&self, snapshot: &PcmStreamState) {
        *self.stream.lock() = snapshot.clone();
        if let Some(w) = self.shm.lock().as_ref() {
            w.set_active_streams(u32::from(snapshot.running));
        }
    }

    pub fn attach_audio_shm(&self, path: &Path) -> Result<()> {
        let writer = AudioShmWriter::create(path)?;
        writer.set_active_streams(u32::from(self.stream.lock().running));
        *self.shm.lock() = Some(writer);
        Ok(())
    }

    fn read_chain_in(chain: &[Descriptor], mem: &dyn GuestMemory) -> Vec<u8> {
        let mut out = Vec::new();
        for d in chain {
            if !d.is_write_only() && d.len > 0 {
                let mut buf = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut buf).is_ok() {
                    out.extend_from_slice(&buf);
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
        if req.len() < 4 {
            return Self::write_chain_out(chain, mem, &VIRTIO_SND_S_BAD_MSG.to_le_bytes());
        }
        let code = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        let mut resp = Vec::new();
        match code {
            VIRTIO_SND_R_JACK_INFO => {
                // virtio_snd_query_info: code(4) start_id(4) count(4) size(4)
                let start_id = if req.len() >= 8 {
                    u32::from_le_bytes([req[4], req[5], req[6], req[7]])
                } else {
                    0
                };
                let count = if req.len() >= 12 {
                    u32::from_le_bytes([req[8], req[9], req[10], req[11]])
                } else {
                    0
                };
                if start_id.saturating_add(count) > 2 {
                    resp.extend_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                } else {
                    resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                    for id in start_id..start_id + count {
                        let defconf: u32 = if id == 0 {
                            0x0101_4010 // Line Out / Speaker
                        } else {
                            0x01A1_9020 // Microphone In
                        };
                        resp.extend_from_slice(&id.to_le_bytes());
                        resp.extend_from_slice(&0u32.to_le_bytes());
                        resp.extend_from_slice(&defconf.to_le_bytes());
                        resp.extend_from_slice(&0u32.to_le_bytes());
                        resp.push(1u8); // connected
                        resp.extend_from_slice(&[0u8; 3]);
                    }
                }
            }
            VIRTIO_SND_R_JACK_REMAP => {
                resp.extend_from_slice(&VIRTIO_SND_S_NOT_SUPP.to_le_bytes());
            }
            VIRTIO_SND_R_PCM_INFO => {
                let start_id = if req.len() >= 8 {
                    u32::from_le_bytes([req[4], req[5], req[6], req[7]])
                } else {
                    0
                };
                let count = if req.len() >= 12 {
                    u32::from_le_bytes([req[8], req[9], req[10], req[11]])
                } else {
                    0
                };
                if start_id.saturating_add(count) > 2 {
                    resp.extend_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                } else {
                    resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                    let formats: u64 = (1u64 << VIRTIO_SND_PCM_FMT_S16)
                        | (1u64 << VIRTIO_SND_PCM_FMT_S32)
                        | (1u64 << VIRTIO_SND_PCM_FMT_FLOAT);
                    let rates: u64 =
                        (1u64 << VIRTIO_SND_PCM_RATE_48000) | (1u64 << VIRTIO_SND_PCM_RATE_44100);
                    for id in start_id..start_id + count {
                        let dir = if id == 0 {
                            VIRTIO_SND_D_OUTPUT
                        } else {
                            VIRTIO_SND_D_INPUT
                        };
                        resp.extend_from_slice(&id.to_le_bytes());
                        resp.extend_from_slice(&0u32.to_le_bytes());
                        resp.extend_from_slice(&formats.to_le_bytes());
                        resp.extend_from_slice(&rates.to_le_bytes());
                        resp.push(dir);
                        resp.push(1u8); // channels_min (mono or stereo)
                        resp.push(2u8); // channels_max
                        resp.extend_from_slice(&[0u8; 5]);
                    }
                }
            }
            VIRTIO_SND_R_PCM_SET_PARAMS => {
                // code(4) stream_id(4) buffer_bytes(4) period_bytes(4) features(4) channels(1) format(1) rate(1) pad(1)
                if req.len() < 24 {
                    resp.extend_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                } else {
                    let stream_id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                    let channels = req[20];
                    let format = req[21];
                    let rate_code = req[22];
                    if stream_id > 1 {
                        resp.extend_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                    } else {
                        let mut st = if stream_id == 0 {
                            self.stream.lock()
                        } else {
                            self.rx_stream.lock()
                        };
                        st.channels = channels.clamp(1, 2);
                        st.format = format;
                        st.rate_code = rate_code;
                        st.sample_rate = Self::rate_code_to_hz(rate_code);
                        tracing::info!(
                            stream_id,
                            channels = st.channels,
                            format = st.format,
                            sample_rate = st.sample_rate,
                            "virtio-snd PCM_SET_PARAMS"
                        );
                        resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                    }
                }
            }
            VIRTIO_SND_R_PCM_PREPARE | VIRTIO_SND_R_PCM_RELEASE => {
                resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
            }
            VIRTIO_SND_R_PCM_START => {
                let stream_id = if req.len() >= 8 {
                    u32::from_le_bytes([req[4], req[5], req[6], req[7]])
                } else {
                    0
                };
                if stream_id == 0 {
                    self.stream.lock().running = true;
                    if let Some(ref w) = *self.shm.lock() {
                        w.set_active_streams(1);
                    }
                } else if stream_id == 1 {
                    self.rx_stream.lock().running = true;
                }
                tracing::info!(stream_id, "virtio-snd PCM_START");
                resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
            }
            VIRTIO_SND_R_PCM_STOP => {
                let stream_id = if req.len() >= 8 {
                    u32::from_le_bytes([req[4], req[5], req[6], req[7]])
                } else {
                    0
                };
                if stream_id == 0 {
                    self.stream.lock().running = false;
                    if let Some(ref w) = *self.shm.lock() {
                        w.set_active_streams(0);
                    }
                } else if stream_id == 1 {
                    self.rx_stream.lock().running = false;
                }
                tracing::info!(stream_id, "virtio-snd PCM_STOP");
                resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
            }
            VIRTIO_SND_R_CHMAP_INFO => {
                let start_id = if req.len() >= 8 {
                    u32::from_le_bytes([req[4], req[5], req[6], req[7]])
                } else {
                    0
                };
                let count = if req.len() >= 12 {
                    u32::from_le_bytes([req[8], req[9], req[10], req[11]])
                } else {
                    0
                };
                if start_id.saturating_add(count) > 2 {
                    resp.extend_from_slice(&VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                } else {
                    resp.extend_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
                    for id in start_id..start_id + count {
                        let dir = if id == 0 {
                            VIRTIO_SND_D_OUTPUT
                        } else {
                            VIRTIO_SND_D_INPUT
                        };
                        resp.extend_from_slice(&id.to_le_bytes());
                        resp.push(dir);
                        resp.push(2u8);
                        let mut pos = [0u8; 18];
                        pos[0] = VIRTIO_SND_CHMAP_FL;
                        pos[1] = VIRTIO_SND_CHMAP_FR;
                        resp.extend_from_slice(&pos);
                    }
                }
            }
            _ => {
                resp.extend_from_slice(&VIRTIO_SND_S_NOT_SUPP.to_le_bytes());
            }
        }
        Self::write_chain_out(chain, mem, &resp)
    }

    fn handle_tx(&self, chain: &[Descriptor], mem: &dyn GuestMemory) -> u32 {
        let data = Self::read_chain_in(chain, mem);
        // virtio_snd_pcm_xfer contains only the little-endian stream ID.
        const HEADER_LEN: usize = std::mem::size_of::<u32>();
        if data.len() > HEADER_LEN {
            let pcm_raw = &data[HEADER_LEN..];
            let (format, channels, sample_rate) = {
                let mut st = self.stream.lock();
                st.tx_packets = st.tx_packets.wrapping_add(1);
                st.tx_bytes = st.tx_bytes.saturating_add(pcm_raw.len() as u64);
                (st.format, st.channels, st.sample_rate)
            };
            let s16_stereo = Self::normalize_to_s16_stereo(pcm_raw, format, channels);
            if let Some(ref w) = *self.shm.lock() {
                w.push_pcm_s16_stereo(sample_rate, &s16_stereo, monotonic_uptime_ns());
            }
        }
        let mut status = [0u8; 8];
        status[0..4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
        status[4..8].copy_from_slice(&0u32.to_le_bytes()); // latency_bytes = 0
        Self::write_chain_out(chain, mem, &status)
    }

    fn handle_rx(&self, chain: &[Descriptor], mem: &dyn GuestMemory) -> u32 {
        // VirtIO 1.2 §5.14.6.8.2: writable chain holds [pcm_data..., virtio_snd_pcm_status(8)].
        let total_w: usize = chain
            .iter()
            .filter(|d| d.is_write_only())
            .map(|d| d.len as usize)
            .sum();
        if total_w < 8 {
            return 0;
        }
        let pcm_len = total_w - 8;
        let mut out = vec![0u8; total_w];
        out[pcm_len..pcm_len + 4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
        out[pcm_len + 4..pcm_len + 8].copy_from_slice(&0u32.to_le_bytes());
        {
            let mut st = self.rx_stream.lock();
            st.tx_packets = st.tx_packets.wrapping_add(1);
            st.tx_bytes = st.tx_bytes.saturating_add(pcm_len as u64);
        }
        Self::write_chain_out(chain, mem, &out)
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
        cfg[0..4].copy_from_slice(&2u32.to_le_bytes()); // jacks = 2 (line-out + mic-in)
        cfg[4..8].copy_from_slice(&2u32.to_le_bytes()); // streams = 2 (playback + capture)
        cfg[8..12].copy_from_slice(&2u32.to_le_bytes()); // chmaps = 2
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
            2 => Some(self.handle_tx(chain, mem)),
            3 => Some(self.handle_rx(chain, mem)),
            _ => Some(0),
        }
    }

    fn on_reset(&self) {
        *self.stream.lock() = PcmStreamState::default();
        *self.rx_stream.lock() = PcmStreamState::default();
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
        mem.write_bytes(20, &[2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_44100])
            .unwrap();
        snd.process_chain(0, &chain, &mem).unwrap();
        mem.write_u32(0, VIRTIO_SND_R_PCM_START).unwrap();
        snd.process_chain(0, &chain, &mem).unwrap();
        let saved = snd.save_state();
        assert!(saved.running);
        assert_eq!(saved.sample_rate, 44100);
        let fork = VirtioSndBackend::new();
        let path = std::env::temp_dir().join(format!("nai-snd-fork-{}.shm", std::process::id()));
        fork.attach_audio_shm(&path).unwrap();
        fork.restore_state(&saved);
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
        assert_eq!(fork.save_state(), PcmStreamState::default());
        assert_eq!(snd.save_state(), saved);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn virtio_snd_matches_apple_pci_id_and_writes_pcm_to_shm() {
        let snd = VirtioSndBackend::new();
        assert_eq!(snd.pci_vendor_id(), 0x1af4);
        assert_eq!(snd.pci_device_id(), 0x1059);
        assert_eq!(snd.pci_subsystem_device_id(), 0x0019);
        assert_eq!(snd.read_config(0, 4), 2); // jacks (line-out + mic-in)
        assert_eq!(snd.read_config(4, 4), 2); // streams (playback + capture)
        assert_eq!(snd.read_config(8, 4), 2); // chmaps

        let tmp = std::env::temp_dir().join(format!("nai-snd-test-{}.shm", std::process::id()));
        snd.attach_audio_shm(&tmp).unwrap();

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
        assert_eq!(snd.save_state().tx_bytes, 16);
        let _ = std::fs::remove_file(&tmp);
    }
}
