//! Apple `vmapple` AES engine (`0x3022_0000` and `0x3023_0000`, 16 KiB each, IRQ SPI `0x12`).
//!
//! Bit-exact implementation of QEMU `hw/vmapple/aes.c`:
//! - `AesDevice` (`0x3022_0000`): FIFO command queue (`CMD_KEY=1`, `CMD_IV=2`, `CMD_DATA=5`,
//!   `CMD_STORE_IV=6`, `CMD_FLAG=8`), built-in keys `1..3`, custom 128/192/256-bit keys,
//!   ECB/CBC modes backed by macOS native `CommonCrypto` (`CCCrypt`), and IRQ signaling.
//! - `Aes2Device` (`0x3023_0000`): secondary MMIO stub returning 0.

use crate::bus::{GuestMemory, IrqSink, MmioDevice};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::sync::Arc;

const MAX_FIFO_SIZE: usize = 9;

const CMD_SHIFT: u32 = 28;
const CMD_KEY: u32 = 0x1;
const CMD_KEY_CONTEXT_SHIFT: u32 = 27;
const CMD_KEY_CONTEXT_MASK: u32 = 0x1 << CMD_KEY_CONTEXT_SHIFT;
const CMD_KEY_SELECT_SHIFT: u32 = 24;
const CMD_KEY_SELECT_MASK: u32 = 0x7 << CMD_KEY_SELECT_SHIFT;
const CMD_KEY_KEY_LEN_SHIFT: u32 = 22;
const CMD_KEY_KEY_LEN_MASK: u32 = 0x3 << CMD_KEY_KEY_LEN_SHIFT;
const CMD_KEY_ENCRYPT_MASK: u32 = 0x1 << 20;
const CMD_KEY_BLOCK_MODE_SHIFT: u32 = 16;
const CMD_KEY_BLOCK_MODE_MASK: u32 = 0x3 << CMD_KEY_BLOCK_MODE_SHIFT;

const CMD_IV: u32 = 0x2;
const CMD_IV_CONTEXT_SHIFT: u32 = 26;
const CMD_IV_CONTEXT_MASK: u32 = 0x3 << 27; // Matches QEMU aes.c

const CMD_DATA: u32 = 0x5;
const CMD_DATA_KEY_CTX_SHIFT: u32 = 27;
const CMD_DATA_KEY_CTX_MASK: u32 = 0x1 << CMD_DATA_KEY_CTX_SHIFT;
const CMD_DATA_LEN_MASK: u32 = 0x00ff_ffff;

const CMD_STORE_IV: u32 = 0x6;
const CMD_FLAG: u32 = 0x8;
const CMD_FLAG_RAISE_IRQ_MASK: u32 = 1 << 27;
const CMD_FLAG_INFO_MASK: u32 = 0xff;

const REG_STATUS: u64 = 0x0c;
const REG_IRQ_STATUS: u64 = 0x18;
const REG_IRQ_STATUS_INVALID_CMD: u32 = 1 << 2;
const REG_IRQ_STATUS_FLAG: u32 = 1 << 5;
const REG_IRQ_ENABLE: u64 = 0x1c;
const REG_WATERMARK: u64 = 0x20;
const REG_Q_STATUS: u64 = 0x24;
const REG_FLAG_INFO: u64 = 0x30;
const REG_FIFO: u64 = 0x200;

const KEY_LENS: [usize; 4] = [16, 24, 32, 64];

// macOS CommonCrypto FFI (always present in libSystem.B.dylib)
const K_CC_ENCRYPT: u32 = 0;
const K_CC_DECRYPT: u32 = 1;
const K_CC_ALGORITHM_AES: u32 = 0;
const K_CC_OPTION_ECB_MODE: u32 = 0x0002;

unsafe extern "C" {
    fn CCCrypt(
        op: u32,
        alg: u32,
        options: u32,
        key: *const c_void,
        key_length: usize,
        iv: *const c_void,
        data_in: *const c_void,
        data_in_length: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;
}

fn cc_aes_crypt(
    is_encrypt: bool,
    is_ecb: bool,
    key: &[u8],
    iv: &[u8; 16],
    src: &[u8],
    dst: &mut [u8],
) -> bool {
    if src.is_empty() {
        return true;
    }
    let op = if is_encrypt {
        K_CC_ENCRYPT
    } else {
        K_CC_DECRYPT
    };
    let opts = if is_ecb { K_CC_OPTION_ECB_MODE } else { 0 };
    let iv_ptr = if is_ecb {
        std::ptr::null()
    } else {
        iv.as_ptr() as *const c_void
    };
    let mut moved: usize = 0;
    let status = unsafe {
        CCCrypt(
            op,
            K_CC_ALGORITHM_AES,
            opts,
            key.as_ptr() as *const c_void,
            key.len(),
            iv_ptr,
            src.as_ptr() as *const c_void,
            src.len(),
            dst.as_mut_ptr() as *mut c_void,
            dst.len(),
            &mut moved,
        )
    };
    status == 0 && moved == dst.len()
}

/// Convenience AES-256 wrapper retained for unit tests & direct callers.
pub struct Aes256 {
    key: [u8; 32],
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        Self { key: *key }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        let _ = cc_aes_crypt(true, true, &self.key, &[0u8; 16], block, &mut out);
        out
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        let _ = cc_aes_crypt(false, true, &self.key, &[0u8; 16], block, &mut out);
        out
    }

    pub fn encrypt_cbc(&self, iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; plaintext.len()];
        let _ = cc_aes_crypt(true, false, &self.key, iv, plaintext, &mut out);
        out
    }

    pub fn decrypt_cbc(&self, iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; ciphertext.len()];
        let _ = cc_aes_crypt(false, false, &self.key, iv, ciphertext, &mut out);
        out
    }
}

#[derive(Clone, Copy, Default)]
struct KeySlot {
    key_len: usize,
    key: [u8; 32],
}

fn builtin_key(select: u32) -> KeySlot {
    let mut k = KeySlot::default();
    match select {
        1 => {
            k.key_len = 32;
            k.key[0] = 0x01;
        }
        2 => {
            k.key_len = 32;
            k.key[0] = 0x02;
        }
        3 => {
            k.key_len = 32;
            k.key[0] = 0x03;
        }
        _ => {}
    }
    k
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    Ecb,
    Cbc,
}

struct AesInner {
    status: u32,
    q_status: u32,
    irq_status: u32,
    irq_enable: u32,
    watermark: u32,
    flag_info: u32,
    fifo: [u32; MAX_FIFO_SIZE],
    fifo_idx: usize,
    keys: [KeySlot; 2],
    ivs: [[u32; 4]; 4],
    is_encrypt: bool,
    block_mode: BlockMode,
}

impl AesInner {
    fn new() -> Self {
        Self {
            status: 0x3f80,
            q_status: 2,
            irq_status: 0,
            irq_enable: 0,
            watermark: 0,
            flag_info: 0,
            fifo: [0u32; MAX_FIFO_SIZE],
            fifo_idx: 0,
            keys: [KeySlot::default(); 2],
            ivs: [[0u32; 4]; 4],
            is_encrypt: false,
            block_mode: BlockMode::Cbc,
        }
    }

    fn has_payload(&self, elems: usize) -> bool {
        self.fifo_idx > elems
    }

    fn iv_bytes(&self, ctxt: usize) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, w) in self.ivs[ctxt].iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn cmd_key(&mut self) -> bool {
        let cmd = self.fifo[0];
        let key_select = (cmd & CMD_KEY_SELECT_MASK) >> CMD_KEY_SELECT_SHIFT;
        let ctxt = ((cmd & CMD_KEY_CONTEXT_MASK) >> CMD_KEY_CONTEXT_SHIFT) as usize;
        match (cmd & CMD_KEY_BLOCK_MODE_MASK) >> CMD_KEY_BLOCK_MODE_SHIFT {
            0 => self.block_mode = BlockMode::Ecb,
            1 => self.block_mode = BlockMode::Cbc,
            _ => return false,
        }
        self.is_encrypt = (cmd & CMD_KEY_ENCRYPT_MASK) != 0;
        let key_len = KEY_LENS[((cmd & CMD_KEY_KEY_LEN_MASK) >> CMD_KEY_KEY_LEN_SHIFT) as usize];

        if key_select != 0 {
            self.keys[ctxt] = builtin_key(key_select);
            true
        } else {
            if key_len > 32 {
                return false;
            }
            let words = key_len / 4;
            if !self.has_payload(words) {
                return false;
            }
            let mut key = [0u8; 32];
            for i in 0..words {
                key[i * 4..(i + 1) * 4].copy_from_slice(&self.fifo[1 + i].to_le_bytes());
            }
            self.keys[ctxt] = KeySlot { key_len, key };
            true
        }
    }

    fn cmd_iv(&mut self) -> bool {
        let cmd = self.fifo[0];
        let ctxt = (((cmd & CMD_IV_CONTEXT_MASK) >> CMD_IV_CONTEXT_SHIFT) as usize).min(3);
        if !self.has_payload(4) {
            return false;
        }
        self.ivs[ctxt] = [self.fifo[1], self.fifo[2], self.fifo[3], self.fifo[4]];
        true
    }

    fn cmd_data(&mut self, mem: &dyn GuestMemory) -> bool {
        if !self.has_payload(3) {
            return false;
        }
        let cmd = self.fifo[0];
        let ctxt_iv = 0usize;
        let ctxt_key = ((cmd & CMD_DATA_KEY_CTX_MASK) >> CMD_DATA_KEY_CTX_SHIFT) as usize;
        let len = (cmd & CMD_DATA_LEN_MASK) as usize;
        let mut src_addr = self.fifo[2] as u64;
        let mut dst_addr = self.fifo[3] as u64;
        src_addr |= ((self.fifo[1] as u64) << 16) & 0xffff_0000_0000;
        dst_addr |= ((self.fifo[1] as u64) << 32) & 0xffff_0000_0000;

        if ctxt_key >= self.keys.len() || ctxt_iv >= self.ivs.len() {
            return false;
        }
        let key_slot = self.keys[ctxt_key];
        if !matches!(key_slot.key_len, 16 | 24 | 32) {
            return false;
        }

        let mut src = vec![0u8; len];
        if mem.read_bytes(src_addr, &mut src).is_err() {
            tracing::warn!(
                src_addr = format_args!("{src_addr:#x}"),
                len,
                "vmapple-aes: DMA read failed"
            );
            return false;
        }
        let mut dst = vec![0u8; len];
        let iv = self.iv_bytes(ctxt_iv);
        let ok = cc_aes_crypt(
            self.is_encrypt,
            self.block_mode == BlockMode::Ecb,
            &key_slot.key[..key_slot.key_len],
            &iv,
            &src,
            &mut dst,
        );
        if !ok {
            tracing::warn!("vmapple-aes: CCCrypt failed");
            return false;
        }
        if mem.write_bytes(dst_addr, &dst).is_err() {
            tracing::warn!(
                dst_addr = format_args!("{dst_addr:#x}"),
                len,
                "vmapple-aes: DMA write failed"
            );
            return false;
        }
        // Update CBC chaining IV with the last ciphertext block so subsequent
        // CMD_DATA / CMD_STORE_IV calls see the exact chained IV.
        if self.block_mode == BlockMode::Cbc && len >= 16 {
            let last_ct = if self.is_encrypt {
                &dst[len - 16..]
            } else {
                &src[len - 16..]
            };
            for i in 0..4 {
                self.ivs[ctxt_iv][i] =
                    u32::from_le_bytes(last_ct[i * 4..(i + 1) * 4].try_into().unwrap());
            }
        }
        true
    }

    fn cmd_store_iv(&mut self, mem: &dyn GuestMemory) -> bool {
        if !self.has_payload(1) {
            return false;
        }
        let cmd = self.fifo[0];
        let ctxt = (((cmd & CMD_IV_CONTEXT_MASK) >> CMD_IV_CONTEXT_SHIFT) as usize).min(3);
        let mut addr = self.fifo[1] as u64;
        addr |= ((cmd as u64) << 32) & 0xff_0000_0000;
        let iv = self.iv_bytes(ctxt);
        mem.write_bytes(addr, &iv).is_ok()
    }

    fn cmd_flag(&mut self) -> bool {
        let cmd = self.fifo[0];
        if (cmd & CMD_FLAG_RAISE_IRQ_MASK) != 0 {
            self.irq_status |= REG_IRQ_STATUS_FLAG;
        }
        self.flag_info = cmd & CMD_FLAG_INFO_MASK;
        true
    }

    fn fifo_push_and_process(&mut self, val: u32, mem: &dyn GuestMemory) {
        if self.fifo_idx >= MAX_FIFO_SIZE {
            return;
        }
        self.fifo[self.fifo_idx] = val;
        self.fifo_idx += 1;

        let cmd = self.fifo[0] >> CMD_SHIFT;
        let done = match cmd {
            CMD_KEY => self.cmd_key(),
            CMD_IV => self.cmd_iv(),
            CMD_DATA => self.cmd_data(mem),
            CMD_STORE_IV => self.cmd_store_iv(mem),
            CMD_FLAG => self.cmd_flag(),
            _ => {
                self.irq_status |= REG_IRQ_STATUS_INVALID_CMD;
                true
            }
        };
        if done {
            self.fifo_idx = 0;
        }
    }
}

/// Primary `vmapple-aes` MMIO device (`0x3022_0000`, 16 KiB, IRQ SPI `32 + 0x12`).
pub struct AesDevice {
    mem: Arc<dyn GuestMemory>,
    irq: Arc<dyn IrqSink>,
    spi_intid: u32,
    inner: Mutex<AesInner>,
}

/// Serializable snapshot of `AesDevice` state (`irq_enable`, keys, IVs, mode).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AesState {
    pub status: u32,
    pub q_status: u32,
    pub irq_status: u32,
    pub irq_enable: u32,
    pub watermark: u32,
    pub flag_info: u32,
    pub key0_len: usize,
    pub key0: [u8; 32],
    pub key1_len: usize,
    pub key1: [u8; 32],
    pub ivs: [[u32; 4]; 4],
    pub is_encrypt: bool,
    pub is_cbc: bool,
}

impl AesDevice {
    pub fn new(mem: Arc<dyn GuestMemory>, irq: Arc<dyn IrqSink>, spi_intid: u32) -> Self {
        Self {
            mem,
            irq,
            spi_intid,
            inner: Mutex::new(AesInner::new()),
        }
    }

    pub fn save_state(&self) -> AesState {
        let g = self.inner.lock();
        AesState {
            status: g.status,
            q_status: g.q_status,
            irq_status: g.irq_status,
            irq_enable: g.irq_enable,
            watermark: g.watermark,
            flag_info: g.flag_info,
            key0_len: g.keys[0].key_len,
            key0: g.keys[0].key,
            key1_len: g.keys[1].key_len,
            key1: g.keys[1].key,
            ivs: g.ivs,
            is_encrypt: g.is_encrypt,
            is_cbc: g.block_mode == BlockMode::Cbc,
        }
    }

    pub fn restore_state(&self, st: &AesState) {
        let mut g = self.inner.lock();
        g.status = st.status;
        g.q_status = st.q_status;
        g.irq_status = st.irq_status;
        g.irq_enable = st.irq_enable;
        g.watermark = st.watermark;
        g.flag_info = st.flag_info;
        g.keys[0] = KeySlot {
            key_len: st.key0_len,
            key: st.key0,
        };
        g.keys[1] = KeySlot {
            key_len: st.key1_len,
            key: st.key1,
        };
        g.ivs = st.ivs;
        g.is_encrypt = st.is_encrypt;
        g.block_mode = if st.is_cbc {
            BlockMode::Cbc
        } else {
            BlockMode::Ecb
        };
        g.fifo_idx = 0;
    }
}

impl MmioDevice for AesDevice {
    fn name(&self) -> &'static str {
        "vmapple-aes1"
    }

    fn read(&self, offset: u64, _size: u8) -> u64 {
        let g = self.inner.lock();
        match offset {
            REG_STATUS => g.status as u64,
            REG_IRQ_STATUS => g.irq_status as u64,
            REG_IRQ_ENABLE => g.irq_enable as u64,
            REG_WATERMARK => g.watermark as u64,
            REG_Q_STATUS => g.q_status as u64,
            REG_FLAG_INFO => g.flag_info as u64,
            _ => 0,
        }
    }

    fn write(&self, offset: u64, _size: u8, value: u64) {
        let level = {
            let mut g = self.inner.lock();
            match offset {
                REG_IRQ_STATUS => g.irq_status &= !(value as u32),
                REG_IRQ_ENABLE => g.irq_enable = value as u32,
                REG_WATERMARK => g.watermark = value as u32,
                REG_FIFO => g.fifo_push_and_process(value as u32, self.mem.as_ref()),
                _ => return,
            }
            (g.irq_status & g.irq_enable) != 0
        };
        self.irq.set_spi(self.spi_intid, level);
    }
}

/// Secondary `vmapple-aes` MMIO device (`0x3023_0000`, 16 KiB).
pub struct Aes2Device;

impl MmioDevice for Aes2Device {
    fn name(&self) -> &'static str {
        "vmapple-aes2"
    }

    fn read(&self, _offset: u64, _size: u8) -> u64 {
        0
    }

    fn write(&self, _offset: u64, _size: u8, _value: u64) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_cbc_roundtrip() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let pt = b"hello nai macOS vmapple aes-256!";
        let aes = Aes256::new(&key);
        let ct = aes.encrypt_cbc(&iv, pt);
        assert_ne!(&ct[..], &pt[..]);
        let dec = aes.decrypt_cbc(&iv, &ct);
        assert_eq!(&dec[..], &pt[..]);
    }
}
