//! Zero-copy scatter-gather VirtIO descriptor streams for FUSE replies and DMA I/O.

use crate::bus::GuestMemory;
use crate::virtio::Descriptor;
use crate::virtio_fs::errno::{last_os_error_fuse, LINUX_EFAULT};
use crate::virtio_fs::fuse_abi::{read_struct, struct_as_bytes, FuseOutHeader};
use std::os::fd::RawFd;

pub(super) struct DescReader<'a> {
    chain: &'a [Descriptor],
    mem: &'a dyn GuestMemory,
    idx: usize,
    off: usize,
}

impl<'a> DescReader<'a> {
    pub(super) fn new(chain: &'a [Descriptor], mem: &'a dyn GuestMemory) -> Self {
        let mut r = Self {
            chain,
            mem,
            idx: 0,
            off: 0,
        };
        r.advance_to_readable();
        r
    }

    fn advance_to_readable(&mut self) {
        while self.idx < self.chain.len() {
            let d = &self.chain[self.idx];
            if d.is_write_only() {
                self.idx = self.chain.len();
                return;
            }
            if self.off < d.len as usize {
                return;
            }
            self.idx += 1;
            self.off = 0;
        }
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> bool {
        while !dst.is_empty() {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                return false;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(dst.len());
            if self
                .mem
                .read_bytes(d.addr + self.off as u64, &mut dst[..take])
                .is_err()
            {
                return false;
            }
            self.off += take;
            dst = &mut dst[take..];
        }
        true
    }

    pub(super) fn read_struct<T: Copy + Default>(&mut self) -> Option<T> {
        let mut buf = vec![0u8; std::mem::size_of::<T>()];
        if !self.read_exact(&mut buf) {
            return None;
        }
        read_struct::<T>(&buf)
    }

    pub(super) fn read_vec(&mut self, max_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(max_len.min(4096));
        let mut rem = max_len;
        while rem > 0 {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let old = out.len();
            out.resize(old + take, 0);
            if self
                .mem
                .read_bytes(d.addr + self.off as u64, &mut out[old..])
                .is_err()
            {
                out.truncate(old);
                break;
            }
            self.off += take;
            rem -= take;
        }
        out
    }

    /// Zero-copy `pwrite` directly from readable descriptors (falls back to scratch buffer if HVA unavailable).
    pub(super) fn read_into_pwrite(
        &mut self,
        fd: RawFd,
        mut file_off: libc::off_t,
        mut rem: usize,
    ) -> std::result::Result<usize, i32> {
        let mut total = 0usize;
        let mut scratch = Vec::new();
        while rem > 0 {
            self.advance_to_readable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let gpa = d.addr + self.off as u64;

            let n = if let Some(ptr) = self.mem.translate_hva(gpa, take) {
                unsafe { libc::pwrite(fd, ptr as *const libc::c_void, take, file_off) }
            } else {
                scratch.resize(take, 0);
                if self.mem.read_bytes(gpa, &mut scratch[..take]).is_err() {
                    return Err(-LINUX_EFAULT);
                }
                unsafe { libc::pwrite(fd, scratch.as_ptr() as *const libc::c_void, take, file_off) }
            };
            if n < 0 {
                return Err(last_os_error_fuse());
            }
            let n = n as usize;
            self.off += n;
            file_off += n as libc::off_t;
            total += n;
            rem -= n;
            if n == 0 {
                break;
            }
        }
        Ok(total)
    }
}

pub(super) struct HeaderMark {
    idx: usize,
    off: usize,
}

pub(super) struct DescWriter<'a> {
    chain: &'a [Descriptor],
    mem: &'a dyn GuestMemory,
    idx: usize,
    off: usize,
    written: usize,
}

impl<'a> DescWriter<'a> {
    pub(super) fn new(chain: &'a [Descriptor], mem: &'a dyn GuestMemory) -> Self {
        let first_write = chain
            .iter()
            .position(|d| d.is_write_only())
            .unwrap_or(chain.len());
        Self {
            chain,
            mem,
            idx: first_write,
            off: 0,
            written: 0,
        }
    }

    fn advance_to_writable(&mut self) {
        while self.idx < self.chain.len() {
            let d = &self.chain[self.idx];
            if !d.is_write_only() {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            if self.off < d.len as usize {
                return;
            }
            self.idx += 1;
            self.off = 0;
        }
    }

    pub(super) fn remaining(&self) -> usize {
        let mut rem = 0usize;
        for (i, d) in self.chain.iter().enumerate().skip(self.idx) {
            if !d.is_write_only() {
                continue;
            }
            let start = if i == self.idx { self.off } else { 0 };
            rem += (d.len as usize).saturating_sub(start);
        }
        rem
    }

    fn write_all(&mut self, mut src: &[u8]) -> usize {
        let mut total = 0usize;
        while !src.is_empty() {
            self.advance_to_writable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(src.len());
            if self
                .mem
                .write_bytes(d.addr + self.off as u64, &src[..take])
                .is_err()
            {
                break;
            }
            self.off += take;
            self.written += take;
            total += take;
            src = &src[take..];
        }
        total
    }

    pub(super) fn reserve_header(&mut self) -> HeaderMark {
        self.advance_to_writable();
        let mark = HeaderMark {
            idx: self.idx,
            off: self.off,
        };
        let zero = [0u8; std::mem::size_of::<FuseOutHeader>()];
        self.write_all(&zero);
        mark
    }

    pub(super) fn patch_header(&self, mark: HeaderMark, hdr: &FuseOutHeader) {
        let mut src = struct_as_bytes(hdr);
        let mut idx = mark.idx;
        let mut off = mark.off;
        while !src.is_empty() && idx < self.chain.len() {
            let d = &self.chain[idx];
            if !d.is_write_only() {
                idx += 1;
                off = 0;
                continue;
            }
            let avail = (d.len as usize).saturating_sub(off);
            if avail == 0 {
                idx += 1;
                off = 0;
                continue;
            }
            let take = avail.min(src.len());
            let _ = self.mem.write_bytes(d.addr + off as u64, &src[..take]);
            off += take;
            src = &src[take..];
        }
    }

    /// Zero-copy `pread` directly into writable descriptors (falls back to scratch buffer if HVA unavailable).
    pub(super) fn write_from_pread(
        &mut self,
        fd: RawFd,
        mut file_off: libc::off_t,
        mut rem: usize,
    ) -> std::result::Result<usize, i32> {
        let mut total = 0usize;
        let mut scratch = Vec::new();
        while rem > 0 {
            self.advance_to_writable();
            if self.idx >= self.chain.len() {
                break;
            }
            let d = &self.chain[self.idx];
            let avail = (d.len as usize) - self.off;
            let take = avail.min(rem);
            let gpa = d.addr + self.off as u64;

            let n = if let Some(ptr) = self.mem.translate_hva(gpa, take) {
                unsafe { libc::pread(fd, ptr as *mut libc::c_void, take, file_off) }
            } else {
                scratch.resize(take, 0);
                let r = unsafe {
                    libc::pread(
                        fd,
                        scratch.as_mut_ptr() as *mut libc::c_void,
                        take,
                        file_off,
                    )
                };
                if r > 0 && self.mem.write_bytes(gpa, &scratch[..r as usize]).is_err() {
                    return Err(-LINUX_EFAULT);
                }
                r
            };
            if n < 0 {
                return Err(last_os_error_fuse());
            }
            let n = n as usize;
            if n == 0 {
                break; // EOF
            }
            self.off += n;
            self.written += n;
            file_off += n as libc::off_t;
            total += n;
            rem -= n;
            if n < take {
                break; // Short read / EOF
            }
        }
        Ok(total)
    }
}

pub(super) fn write_fuse_reply(
    writer: &mut DescWriter<'_>,
    unique: u64,
    error: i32,
    body: &[u8],
) -> u32 {
    let hdr = FuseOutHeader {
        len: (std::mem::size_of::<FuseOutHeader>() + body.len()) as u32,
        error,
        unique,
    };
    let mut n = writer.write_all(struct_as_bytes(&hdr));
    if !body.is_empty() {
        n += writer.write_all(body);
    }
    n as u32
}
