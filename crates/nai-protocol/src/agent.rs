//! Shared wire protocol types and binary framing helpers for host <-> `nai-agent` communication.

use serde::{Deserialize, Serialize};

/// Default TCP port listened on by `nai-agent` inside the guest VM.
pub const NAI_AGENT_GUEST_PORT: u16 = 9900;

/// Current guest agent wire protocol version reported by `Ping`.
pub const NAI_AGENT_PROTOCOL_VERSION: u32 = 1;

/// Maximum binary frame payload length for `ExecStream` (4 MiB).
pub const AGENT_FRAME_MAX_LEN: usize = 4 * 1024 * 1024;

/// Fixed 5-byte binary frame header length (`[tag: u8][len: u32 BE]`).
pub const AGENT_FRAME_HEADER_LEN: usize = 5;

/// Binary stream frame tags used after `ExecStream` upgrades a TCP connection.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentStreamTag {
    /// Client -> Agent: raw bytes for child stdin or PTY master.
    Stdin = 0x01,
    /// Client -> Agent: close child stdin (EOF).
    StdinEof = 0x02,
    /// Client -> Agent: resize PTY (`[cols: u16 BE][rows: u16 BE]`).
    Resize = 0x03,
    /// Client -> Agent: deliver POSIX signal (`[sig: i32 BE]`).
    Signal = 0x04,
    /// Agent -> Client: raw stdout bytes (or combined PTY output when `tty == true`).
    Stdout = 0x11,
    /// Agent -> Client: raw stderr bytes (when `tty == false`).
    Stderr = 0x12,
    /// Agent -> Client: process terminated (`[exit_code: i32 BE][signal: i32 BE]`).
    Exit = 0x13,
    /// Agent -> Client: UTF-8 error message from the agent stream loop.
    Error = 0x14,
}

impl AgentStreamTag {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Stdin),
            0x02 => Some(Self::StdinEof),
            0x03 => Some(Self::Resize),
            0x04 => Some(Self::Signal),
            0x11 => Some(Self::Stdout),
            0x12 => Some(Self::Stderr),
            0x13 => Some(Self::Exit),
            0x14 => Some(Self::Error),
            _ => None,
        }
    }
}

pub fn encode_agent_frame_header(
    tag: AgentStreamTag,
    payload_len: usize,
) -> [u8; AGENT_FRAME_HEADER_LEN] {
    let mut hdr = [0u8; AGENT_FRAME_HEADER_LEN];
    hdr[0] = tag as u8;
    hdr[1..5].copy_from_slice(&(payload_len as u32).to_be_bytes());
    hdr
}

pub fn decode_agent_frame_header(
    hdr: [u8; AGENT_FRAME_HEADER_LEN],
) -> Option<(AgentStreamTag, usize)> {
    let tag = AgentStreamTag::from_u8(hdr[0])?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > AGENT_FRAME_MAX_LEN {
        return None;
    }
    Some((tag, len))
}

pub fn encode_resize_payload(cols: u16, rows: u16) -> [u8; 4] {
    let mut buf = [0u8; 4];
    buf[0..2].copy_from_slice(&cols.to_be_bytes());
    buf[2..4].copy_from_slice(&rows.to_be_bytes());
    buf
}

pub fn decode_resize_payload(buf: &[u8]) -> Option<(u16, u16)> {
    if buf.len() != 4 {
        return None;
    }
    let cols = u16::from_be_bytes([buf[0], buf[1]]);
    let rows = u16::from_be_bytes([buf[2], buf[3]]);
    Some((cols, rows))
}

pub fn encode_signal_payload(sig: i32) -> [u8; 4] {
    sig.to_be_bytes()
}

pub fn decode_signal_payload(buf: &[u8]) -> Option<i32> {
    if buf.len() != 4 {
        return None;
    }
    Some(i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

pub fn encode_exit_payload(exit_code: i32, signal: i32) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&exit_code.to_be_bytes());
    buf[4..8].copy_from_slice(&signal.to_be_bytes());
    buf
}

pub fn decode_exit_payload(buf: &[u8]) -> Option<(i32, i32)> {
    if buf.len() != 8 {
        return None;
    }
    let code = i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let sig = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    Some((code, sig))
}

/// Convert `(exit_code, signal)` into a POSIX shell exit code (`128 + signal` if signaled).
pub fn posix_exit_code(exit_code: i32, signal: i32) -> i32 {
    if signal > 0 {
        128 + signal
    } else {
        exit_code
    }
}

/// Parameters for `op: "exec_stream"` on `nai-agent`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentExecStreamParams {
    pub cmd: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub stdin: bool,
    #[serde(default)]
    pub tty: bool,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub detach: bool,
    /// Optional command timeout in seconds. On expiry, sends `SIGTERM` to the child process group
    /// followed by `SIGKILL` after a 3-second grace period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// When true, closing the control/stream TCP connection cancels the child process group
    /// (`SIGTERM` -> 3s grace -> `SIGKILL`). Used by `naiv build` for instant build cancellation.
    #[serde(default)]
    pub cancel_on_disconnect: bool,
    /// Reserved execution isolation mode (`None` or `"none"` today; future `"sandbox-exec"` / `"chroot"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Parameters for `op: "copy_from_path"` on `nai-agent` (fast in-guest copy from mounted `virtio-fs`
/// build context or stage directory to guest rootfs, with optional tar auto-extraction for `ADD`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentCopyFromPathParams {
    pub src: String,
    pub dst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chmod: Option<String>,
    #[serde(default)]
    pub unpack_archive: bool,
    /// Strip `com.apple.quarantine` xattr on copied targets (macOS default: true).
    #[serde(default = "default_true")]
    pub strip_quarantine: bool,
}

/// Parameters for `op: "quiesce_fs"` on `nai-agent` (flush APFS buffers & journal prior to `seal_layer`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentQuiesceFsParams {
    #[serde(default)]
    pub paths: Vec<String>,
    /// When true (typically right before final clean seal), remove transient files inside
    /// `/tmp` and `/Library/Caches` (preserving `/tmp/nai-resume-context.json`).
    #[serde(default)]
    pub clean_caches: bool,
    /// Reserved hint to request free-space trim before sealing.
    #[serde(default)]
    pub trim: bool,
    /// When true, proactively evict clean UBC file cache (`sysctl vm.naios_reclaim_now=1`
    /// on custom XNU, or `purge` on Stock macOS) before live snapshot pause.
    #[serde(default)]
    pub trim_ubc: bool,
}

/// 64-bit guest memory & pressure telemetry returned by `op: "mem_stats"` on `nai-agent`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMemStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub external_bytes: u64,
    pub inactive_bytes: u64,
    pub active_bytes: u64,
    pub wire_bytes: u64,
    pub compressor_bytes: u64,
    pub swapouts: u64,
    /// `kern.memorystatus_level` (0..=100, percentage of boot `max_mem` available).
    pub memorystatus_level: u32,
    /// `kern.memorystatus_vm_pressure_level` (1=normal, 2=warn, 4=critical).
    pub vm_pressure_level: u32,
}

/// Metadata returned by `op: "stat_path"`, `op: "cp_download"`, and `op: "cp_get_file"` on `nai-agent`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AgentPathStat {
    pub exists: bool,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basename: Option<String>,
    /// Whether the parent directory of the queried path exists (saves a 2nd `stat_path` RPC on upload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exists: Option<bool>,
    /// Whether the parent directory of the queried path is a directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_is_dir: Option<bool>,
    /// True when the guest `nai-agent` supports zero-tar raw single-file streaming (`cp_put_file` / `cp_get_file`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_file_cp: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_and_payloads_roundtrip() {
        let hdr = encode_agent_frame_header(AgentStreamTag::Stdout, 1234);
        assert_eq!(
            decode_agent_frame_header(hdr),
            Some((AgentStreamTag::Stdout, 1234))
        );
        assert!(decode_agent_frame_header([0xFF, 0, 0, 0, 1]).is_none());

        let r = encode_resize_payload(120, 40);
        assert_eq!(decode_resize_payload(&r), Some((120, 40)));

        let s = encode_signal_payload(15);
        assert_eq!(decode_signal_payload(&s), Some(15));

        let e = encode_exit_payload(0, 9);
        assert_eq!(decode_exit_payload(&e), Some((0, 9)));
        assert_eq!(posix_exit_code(0, 9), 137);
        assert_eq!(posix_exit_code(42, 0), 42);
    }
}
