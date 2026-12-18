"""Pure-Python parallel Fat Mach-O x86_64 slice remover (byte-identical to lipo)."""

from __future__ import annotations

import os
import stat
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Sequence

from .fs import _apply_meta

CPU_TYPE_X86_64 = 0x01000007
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF


def try_write_stripped_fat_fd(src_fd: int, dst_fd: int, src_path: str) -> bool:
    """Check open `src_fd` via pread; if Fat Mach-O with x86_64, write thinned binary to `dst_fd` and return True."""
    if src_path.endswith("/usr/lib/dyld") or src_path.endswith("/sbin/launchd"):
        return False
    try:
        hdr = os.pread(src_fd, 8, 0)
        if len(hdr) < 8:
            return False
        magic, nfat = struct.unpack(">II", hdr)
        if magic == FAT_MAGIC:
            is64 = False
            entry_fmt, entry_size = ">IIIII", 20
        elif magic == FAT_MAGIC_64:
            is64 = True
            entry_fmt, entry_size = ">IIQQII", 32
        else:
            return False
        if nfat < 2 or nfat > 20:
            return False
        table = os.pread(src_fd, nfat * entry_size, 8)
        if len(table) < nfat * entry_size:
            return False
        entries = []
        for idx in range(nfat):
            raw = table[idx * entry_size : (idx + 1) * entry_size]
            if is64:
                ct, sub, off, sz, align, res = struct.unpack(entry_fmt, raw)
                entries.append((ct, sub, off, sz, align, res))
            else:
                ct, sub, off, sz, align = struct.unpack(entry_fmt, raw)
                entries.append((ct, sub, off, sz, align, 0))
        kept = [e for e in entries if e[0] != CPU_TYPE_X86_64]
        if len(kept) == len(entries) or not kept:
            return False

        hdr_len = 8 + len(kept) * entry_size
        pos = hdr_len
        new_entries = []
        slices_data = []
        for ct, sub, off, sz, align, res in kept:
            alignment = (1 << align) if align < 30 else 4096
            aligned_pos = (pos + alignment - 1) & ~(alignment - 1)
            blob = os.pread(src_fd, sz, off)
            if len(blob) != sz:
                return False
            new_entries.append((ct, sub, aligned_pos, sz, align, res))
            slices_data.append((aligned_pos, blob))
            pos = aligned_pos + sz

        out_parts = [struct.pack(">II", magic, len(kept))]
        for ct, sub, off, sz, align, res in new_entries:
            if is64:
                out_parts.append(struct.pack(entry_fmt, ct, sub, off, sz, align, res))
            else:
                out_parts.append(struct.pack(entry_fmt, ct, sub, off, sz, align))
        cur_pos = hdr_len
        for aligned_pos, blob in slices_data:
            if cur_pos < aligned_pos:
                out_parts.append(b"\x00" * (aligned_pos - cur_pos))
                cur_pos = aligned_pos
            out_parts.append(blob)
            cur_pos += len(blob)

        payload = b"".join(out_parts)
        mv = memoryview(payload)
        written = 0
        total = len(payload)
        while written < total:
            n = os.write(dst_fd, mv[written:])
            if n <= 0:
                raise OSError("short write to dst_fd")
            written += n
        return True
    except OSError:
        return False


def try_write_stripped_fat_binary(src: str, dst: str) -> bool:
    """If `src` is a Fat Mach-O containing an x86_64 slice, write the x86_64-free binary to `dst` and return True."""
    try:
        with open(src, "rb") as f:
            hdr = f.read(8)
            if len(hdr) < 8:
                return False
            magic, nfat = struct.unpack(">II", hdr)
            if magic == FAT_MAGIC:
                is64 = False
                entry_fmt, entry_size = ">IIIII", 20
            elif magic == FAT_MAGIC_64:
                is64 = True
                entry_fmt, entry_size = ">IIQQII", 32
            else:
                return False
            if nfat < 2 or nfat > 20:
                return False
            entries = []
            for _ in range(nfat):
                raw = f.read(entry_size)
                if len(raw) < entry_size:
                    return False
                if is64:
                    ct, sub, off, sz, align, res = struct.unpack(entry_fmt, raw)
                    entries.append((ct, sub, off, sz, align, res))
                else:
                    ct, sub, off, sz, align = struct.unpack(entry_fmt, raw)
                    entries.append((ct, sub, off, sz, align, 0))
            kept = [e for e in entries if e[0] != CPU_TYPE_X86_64]
            if len(kept) == len(entries) or not kept:
                return False

            hdr_len = 8 + len(kept) * entry_size
            pos = hdr_len
            new_entries = []
            slices_data = []
            for ct, sub, off, sz, align, res in kept:
                alignment = (1 << align) if align < 30 else 4096
                aligned_pos = (pos + alignment - 1) & ~(alignment - 1)
                f.seek(off)
                blob = f.read(sz)
                if len(blob) != sz:
                    return False
                new_entries.append((ct, sub, aligned_pos, sz, align, res))
                slices_data.append((aligned_pos, blob))
                pos = aligned_pos + sz

        with open(dst, "wb") as out_f:
            out_f.write(struct.pack(">II", magic, len(kept)))
            for ct, sub, off, sz, align, res in new_entries:
                if is64:
                    out_f.write(struct.pack(entry_fmt, ct, sub, off, sz, align, res))
                else:
                    out_f.write(struct.pack(entry_fmt, ct, sub, off, sz, align))
            cur_pos = hdr_len
            for aligned_pos, blob in slices_data:
                if cur_pos < aligned_pos:
                    out_f.write(b"\x00" * (aligned_pos - cur_pos))
                    cur_pos = aligned_pos
                out_f.write(blob)
                cur_pos += len(blob)
        return True
    except OSError:
        try:
            if os.path.lexists(dst):
                os.unlink(dst)
        except OSError:
            pass
        return False


def _strip_one_fat_binary(path: str, is_root: bool) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size < 48:
        return False

    try:
        with open(path, "rb") as f:
            hdr = f.read(8)
            if len(hdr) < 8:
                return False
            magic, nfat = struct.unpack(">II", hdr)
            if magic == FAT_MAGIC:
                is64 = False
                entry_fmt, entry_size = ">IIIII", 20
            elif magic == FAT_MAGIC_64:
                is64 = True
                entry_fmt, entry_size = ">IIQQII", 32
            else:
                return False
            if nfat < 2 or nfat > 20:
                return False
            entries = []
            for _ in range(nfat):
                raw = f.read(entry_size)
                if len(raw) < entry_size:
                    return False
                if is64:
                    ct, sub, off, sz, align, res = struct.unpack(entry_fmt, raw)
                    entries.append((ct, sub, off, sz, align, res))
                else:
                    ct, sub, off, sz, align = struct.unpack(entry_fmt, raw)
                    entries.append((ct, sub, off, sz, align, 0))
            kept = [e for e in entries if e[0] != CPU_TYPE_X86_64]
            if len(kept) == len(entries) or not kept:
                return False

            hdr_len = 8 + len(kept) * entry_size
            pos = hdr_len
            new_entries = []
            slices_data = []
            for ct, sub, off, sz, align, res in kept:
                alignment = (1 << align) if align < 30 else 4096
                aligned_pos = (pos + alignment - 1) & ~(alignment - 1)
                f.seek(off)
                blob = f.read(sz)
                if len(blob) != sz:
                    return False
                new_entries.append((ct, sub, aligned_pos, sz, align, res))
                slices_data.append((aligned_pos, blob))
                pos = aligned_pos + sz

        tmp = f"{path}.thin"
        try:
            with open(tmp, "wb") as out_f:
                out_f.write(struct.pack(">II", magic, len(kept)))
                for ct, sub, off, sz, align, res in new_entries:
                    if is64:
                        out_f.write(struct.pack(entry_fmt, ct, sub, off, sz, align, res))
                    else:
                        out_f.write(struct.pack(entry_fmt, ct, sub, off, sz, align))
                cur_pos = hdr_len
                for aligned_pos, blob in slices_data:
                    if cur_pos < aligned_pos:
                        out_f.write(b"\x00" * (aligned_pos - cur_pos))
                        cur_pos = aligned_pos
                    out_f.write(blob)
                    cur_pos += len(blob)
            _apply_meta(tmp, st, is_root=is_root, is_link=False)
            os.replace(tmp, path)
            return True
        except OSError:
            try:
                if os.path.lexists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
            return False
    except OSError:
        return False


def strip_x86_64_parallel(roots: Sequence[Path], *, is_root: bool, workers: int) -> int:
    candidates: list[str] = []
    for root in roots:
        if not root.exists():
            continue
        stack = [str(root)]
        while stack:
            cur = stack.pop()
            try:
                it = os.scandir(cur)
            except OSError:
                continue
            with it:
                for entry in it:
                    p = entry.path
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(p)
                    elif stat.S_ISREG(st.st_mode):
                        if p.endswith("/usr/lib/dyld") or p.endswith("/sbin/launchd"):
                            continue
                        if (st.st_mode & 0o111) or entry.name.endswith(".dylib"):
                            candidates.append(p)

    if not candidates:
        return 0

    thinned = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for res in pool.map(lambda p: _strip_one_fat_binary(p, is_root), candidates, chunksize=16):
            if res:
                thinned += 1
    return thinned
