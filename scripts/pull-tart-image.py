#!/usr/bin/env python3
"""Pull a Cirrus Labs Tart OCI macOS VM image (e.g. ghcr.io/cirruslabs/macos-sonoma-base:latest)
into a local directory containing:
  - config.json         (original Tart config + extracted decimal/hex ECID in ecid.txt)
  - aux.img             (32 MiB Virtualization.framework NVRAM / auxiliary storage)
  - aux.img.trimmed     (aux.img without first 16 KiB header, ready for vmapple / Ambrosia)
  - disk.img            (50 GB sparse raw disk image, LZ4-decompressed via native macOS libcompression)

Zero external Python packages required (uses stdlib + macOS /usr/lib/libcompression.dylib).
Supports parallel downloads and automatic resume across runs.
"""
import argparse
import base64
import concurrent.futures
import ctypes
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

COMPRESSION_LZ4 = 0x100
COMPRESSION_STREAM_DECODE = 1
COMPRESSION_STREAM_FINALIZE = 0x0001
COMPRESSION_STATUS_OK = 0
COMPRESSION_STATUS_END = 1
COMPRESSION_STATUS_ERROR = -1


class CompressionStream(ctypes.Structure):
    _fields_ = [
        ("dst_ptr", ctypes.c_void_p),
        ("dst_size", ctypes.c_size_t),
        ("src_ptr", ctypes.c_void_p),
        ("src_size", ctypes.c_size_t),
        ("state", ctypes.c_void_p),
    ]


_libcomp = ctypes.CDLL("/usr/lib/libcompression.dylib")
_libcomp.compression_stream_init.argtypes = [
    ctypes.POINTER(CompressionStream),
    ctypes.c_int,
    ctypes.c_int,
]
_libcomp.compression_stream_init.restype = ctypes.c_int
_libcomp.compression_stream_process.argtypes = [
    ctypes.POINTER(CompressionStream),
    ctypes.c_int,
]
_libcomp.compression_stream_process.restype = ctypes.c_int
_libcomp.compression_stream_destroy.argtypes = [ctypes.POINTER(CompressionStream)]
_libcomp.compression_stream_destroy.restype = ctypes.c_int


def lz4_decompress_apple(data: bytes, expected_size: int) -> bytes:
    """Decompress Apple libcompression LZ4 (bv41) buffer into exact byte buffer."""
    out = bytearray(expected_size)
    stream = CompressionStream()
    rc = _libcomp.compression_stream_init(
        ctypes.byref(stream), COMPRESSION_STREAM_DECODE, COMPRESSION_LZ4
    )
    if rc != COMPRESSION_STATUS_OK:
        raise RuntimeError(f"compression_stream_init failed: {rc}")
    try:
        src_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        dst_buf = (ctypes.c_ubyte * expected_size).from_buffer(out)
        stream.src_ptr = ctypes.addressof(src_buf)
        stream.src_size = len(data)
        stream.dst_ptr = ctypes.addressof(dst_buf)
        stream.dst_size = expected_size
        status = _libcomp.compression_stream_process(
            ctypes.byref(stream), COMPRESSION_STREAM_FINALIZE
        )
        if status != COMPRESSION_STATUS_END:
            raise RuntimeError(
                f"compression_stream_process returned {status} "
                f"(src_rem={stream.src_size}, dst_rem={stream.dst_size})"
            )
        written = expected_size - stream.dst_size
        if written != expected_size:
            return bytes(out[:written])
        return bytes(out)
    finally:
        _libcomp.compression_stream_destroy(ctypes.byref(stream))


class RegistryClient:
    def __init__(self, registry: str, repo: str):
        self.registry = registry
        self.repo = repo
        self._lock = threading.Lock()
        self._token = ""
        self._token_ts = 0.0

    def token(self, force: bool = False) -> str:
        with self._lock:
            now = time.time()
            if not force and self._token and (now - self._token_ts) < 240:
                return self._token
            url = f"https://{self.registry}/token?service={self.registry}&scope=repository:{self.repo}:pull"
            with urllib.request.urlopen(url, timeout=30) as resp:
                self._token = json.loads(resp.read())["token"]
                self._token_ts = now
            return self._token

    def fetch_manifest(self, tag: str) -> dict:
        url = f"https://{self.registry}/v2/{self.repo}/manifests/{tag}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self.token()}",
                "Accept": "application/vnd.oci.image.manifest.v1+json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())

    def fetch_blob(self, digest: str, expected_size: int) -> bytes:
        url = f"https://{self.registry}/v2/{self.repo}/blobs/{digest}"
        for attempt in range(6):
            try:
                tok = self.token(force=(attempt > 0))
                req = urllib.request.Request(
                    url, headers={"Authorization": f"Bearer {tok}"}
                )
                with urllib.request.urlopen(req, timeout=180) as resp:
                    buf = resp.read()
                if len(buf) != expected_size:
                    raise IOError(f"short read {len(buf)} != {expected_size}")
                return buf
            except Exception as e:
                if attempt == 5:
                    raise
                time.sleep(min(2**attempt, 15))
        raise RuntimeError("unreachable")


def write_sparse_chunk(fd: int, offset: int, data: bytes) -> None:
    """Write non-zero 1 MiB sub-blocks via pwrite so all-zero regions stay sparse holes."""
    step = 1024 * 1024
    zero_block = b"\x00" * step
    n = len(data)
    pos = 0
    while pos < n:
        end = min(pos + step, n)
        blk = data[pos:end]
        if len(blk) == step and blk == zero_block:
            pos = end
            continue
        if len(blk) < step and not any(blk):
            pos = end
            continue
        written = 0
        while written < len(blk):
            w = os.pwrite(fd, blk[written:], offset + pos + written)
            written += w
        pos = end


def parse_ref(ref: str):
    # e.g. ghcr.io/cirruslabs/macos-sonoma-base:latest
    if ":" in ref.split("/")[-1]:
        repo_part, tag = ref.rsplit(":", 1)
    else:
        repo_part, tag = ref, "latest"
    parts = repo_part.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0]):
        return parts[0], parts[1], tag
    return "ghcr.io", repo_part, tag


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ref", help="OCI image ref, e.g. ghcr.io/cirruslabs/macos-sonoma-base:latest")
    ap.add_argument("out_dir", help="Destination directory")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--verify-first-only", action="store_true")
    ap.add_argument(
        "--remove-asif",
        action="store_true",
        help="Remove intermediate disk.asif after converting to raw disk.img",
    )
    ap.add_argument(
        "--import-overlaybd",
        action="store_true",
        help="Also import disk.img into OverlayBD disk.obd via nai-vmm --import-raw",
    )
    ap.add_argument(
        "--vmm-bin",
        default="",
        help="Path to nai-vmm binary for --import-overlaybd (default: <repo>/target/release/nai-vmm)",
    )
    args = ap.parse_args()

    registry, repo, tag = parse_ref(args.ref)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    done_dir = out_dir / ".done-chunks"
    done_dir.mkdir(exist_ok=True)

    client = RegistryClient(registry, repo)
    manifest = client.fetch_manifest(tag)
    layers = manifest["layers"]
    uncompressed_total = int(
        manifest.get("annotations", {}).get(
            "org.cirruslabs.tart.uncompressed-disk-size", "0"
        )
    )

    config_layers = [l for l in layers if "tart.config" in l["mediaType"]]
    nvram_layers = [l for l in layers if "tart.nvram" in l["mediaType"]]
    disk_layers = [l for l in layers if "tart.disk" in l["mediaType"]]

    # 1. Config + ECID
    cfg_bytes = client.fetch_blob(config_layers[0]["digest"], config_layers[0]["size"])
    (out_dir / "config.json").write_bytes(cfg_bytes)
    cfg = json.loads(cfg_bytes)
    ecid_plist = plistlib.loads(base64.b64decode(cfg["ecid"]))
    ecid_val = int(ecid_plist["ECID"])
    (out_dir / "ecid.txt").write_text(f"0x{ecid_val:x}\n")
    disk_format = str(cfg.get("diskFormat", "raw")).lower()
    print(
        f"config.json saved: ECID=0x{ecid_val:x} ({ecid_val}), "
        f"os={cfg.get('os')}, arch={cfg.get('arch')}, diskFormat={disk_format}",
        flush=True,
    )

    # 2. NVRAM / aux.img + aux.img.trimmed
    aux_path = out_dir / "aux.img"
    aux_trimmed = out_dir / "aux.img.trimmed"
    if not aux_path.exists() or aux_path.stat().st_size != nvram_layers[0]["size"]:
        nv_bytes = client.fetch_blob(nvram_layers[0]["digest"], nvram_layers[0]["size"])
        aux_path.write_bytes(nv_bytes)
    if not aux_trimmed.exists() or aux_trimmed.stat().st_size != 32 * 1024 * 1024:
        raw_aux = aux_path.read_bytes()
        if len(raw_aux) >= 16384 + 32 * 1024 * 1024 and raw_aux[16384:16388] == b"HUFA":
            # VZ v1 (16 KiB header) and VZ v2 (16 KiB header + trailing TCES/KNAB metadata):
            # extract exact 32 MiB raw AFUH/HUFA auxiliary partition.
            aux_trimmed.write_bytes(raw_aux[16384 : 16384 + 32 * 1024 * 1024])
        elif len(raw_aux) > 32 * 1024 * 1024:
            aux_trimmed.write_bytes(raw_aux[16384:])
        else:
            aux_trimmed.write_bytes(raw_aux)
    print(f"aux.img ({aux_path.stat().st_size}B) + aux.img.trimmed ({aux_trimmed.stat().st_size}B) ready", flush=True)

    # 3. Disk chunks
    # Compute byte offset for each chunk
    offsets = []
    cur = 0
    for l in disk_layers:
        usz = int(l.get("annotations", {}).get("org.cirruslabs.tart.uncompressed-size", 536870912))
        offsets.append((cur, usz, l))
        cur += usz
    total_disk_size = max(uncompressed_total, cur)

    if args.verify_first_only:
        off, usz, l = offsets[0]
        comp = client.fetch_blob(l["digest"], l["size"])
        raw = lz4_decompress_apple(comp, usz)
        got_sha = "sha256:" + hashlib.sha256(raw).hexdigest()
        want_sha = l.get("annotations", {}).get("org.cirruslabs.tart.uncompressed-content-digest", "")
        assert got_sha == want_sha, f"SHA mismatch: {got_sha} != {want_sha}"
        print(f"VERIFY_FIRST_OK: chunk 0 ({len(comp)}B -> {len(raw)}B) sha256 verified: {got_sha}", flush=True)
        return

    is_asif = disk_format == "asif"
    disk_path = out_dir / "disk.img"
    dl_path = (out_dir / "disk.asif") if is_asif else disk_path

    if is_asif and disk_path.exists() and not dl_path.exists() and (out_dir / "READY").exists():
        print(f"Raw disk already converted at {disk_path}", flush=True)
    else:
        fd = os.open(str(dl_path), os.O_RDWR | os.O_CREAT, 0o644)
        os.ftruncate(fd, total_disk_size)

        total_comp = sum(l["size"] for _, _, l in offsets)
        done_comp = 0
        done_count = 0
        progress_lock = threading.Lock()
        t0 = time.time()

        pending = []
        for idx, (off, usz, l) in enumerate(offsets):
            marker = done_dir / f"{idx:04d}.ok"
            if marker.exists():
                done_comp += l["size"]
                done_count += 1
            else:
                pending.append((idx, off, usz, l))

        print(
            f"Pulling {len(pending)}/{len(offsets)} disk chunks into {dl_path.name} "
            f"({(total_comp - done_comp)/1024/1024/1024:.2f} GiB remaining, "
            f"uncompressed={total_disk_size/1024/1024/1024:.2f} GiB, workers={args.workers})",
            flush=True,
        )

        def process_chunk(item):
            nonlocal done_comp, done_count
            idx, off, usz, l = item
            comp = client.fetch_blob(l["digest"], l["size"])
            raw = lz4_decompress_apple(comp, usz)
            want_sha = l.get("annotations", {}).get("org.cirruslabs.tart.uncompressed-content-digest", "")
            if want_sha:
                got_sha = "sha256:" + hashlib.sha256(raw).hexdigest()
                if got_sha != want_sha:
                    raise RuntimeError(f"chunk {idx} sha mismatch: {got_sha} != {want_sha}")
            write_sparse_chunk(fd, off, raw)
            (done_dir / f"{idx:04d}.ok").write_text(want_sha + "\n")
            with progress_lock:
                done_comp += l["size"]
                done_count += 1
                elapsed = max(time.time() - t0, 0.1)
                pct = 100.0 * done_comp / total_comp
                rate = done_comp / 1024 / 1024 / elapsed
                if done_count % 5 == 0 or done_count == len(offsets):
                    print(
                        f"[{done_count}/{len(offsets)}] {pct:.1f}% "
                        f"({done_comp/1024/1024/1024:.2f}/{total_comp/1024/1024/1024:.2f} GiB, "
                        f"avg {rate:.1f} MiB/s)",
                        flush=True,
                    )

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
                futs = [pool.submit(process_chunk, item) for item in pending]
                for f in concurrent.futures.as_completed(futs):
                    f.result()
            os.fsync(fd)
        finally:
            os.close(fd)

        if is_asif:
            if disk_path.exists():
                disk_path.unlink()
            print(f"Converting ASIF ({dl_path}) -> RAW ({disk_path}) via diskutil image create from...", flush=True)
            t_conv = time.time()
            subprocess.run(
                ["diskutil", "image", "create", "from", "--format", "RAW", str(dl_path), str(disk_path)],
                check=True,
            )
            print(
                f"ASIF -> RAW complete in {time.time() - t_conv:.1f}s: "
                f"{disk_path.stat().st_size} bytes ({disk_path.stat().st_size/1024/1024/1024:.2f} GiB)",
                flush=True,
            )
            if args.remove_asif and dl_path.exists():
                dl_path.unlink()
                print(f"Removed intermediate {dl_path.name}", flush=True)

    if args.import_overlaybd:
        obd_path = out_dir / "disk.obd"
        vmm_bin = Path(args.vmm_bin) if args.vmm_bin else (Path(__file__).resolve().parent.parent / "target/release/nai-vmm")
        if not vmm_bin.exists():
            raise RuntimeError(f"nai-vmm binary not found at {vmm_bin}; build it first or pass --vmm-bin")
        print(f"Importing {disk_path} -> {obd_path} via {vmm_bin}...", flush=True)
        t_imp = time.time()
        subprocess.run(
            [str(vmm_bin), "--import-raw", str(disk_path), "--import-out", str(obd_path)],
            check=True,
        )
        print(
            f"OverlayBD import complete in {time.time() - t_imp:.1f}s: "
            f"{obd_path.stat().st_size/1024/1024/1024:.2f} GiB",
            flush=True,
        )

    (out_dir / "READY").write_text(f"ref={args.ref}\necid=0x{ecid_val:x}\ndiskFormat={disk_format}\n")
    print(f"TART_PULL_COMPLETE: {out_dir} (ECID=0x{ecid_val:x})", flush=True)


if __name__ == "__main__":
    main()
