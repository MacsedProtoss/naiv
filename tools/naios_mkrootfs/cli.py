"""Command-line interface and signal/cleanup entrypoint."""

from __future__ import annotations

import argparse
import atexit
import os
import signal
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from .builders import (
    build_core_unsealed,
    build_layered,
    build_preboot_base,
    build_ssv_intact,
)
from .config import DEFAULT_NAI_VMM, DEFAULT_SOURCE_IMG
from .runtime import CleanupManager

def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    default_workers = min(12, os.cpu_count() or 8)
    p = argparse.ArgumentParser(description="Fast parallel macOS OverlayBD rootfs builder")
    p.add_argument("--source", type=Path, default=DEFAULT_SOURCE_IMG, help="Source raw macOS disk image")
    p.add_argument("--out-dir", type=Path, default=Path("/tmp/naios-build"), help="Output directory")
    p.add_argument("--os-tag", default="27", help="OS version tag for output artifact names (e.g. 26.5 or 27)")
    p.add_argument(
        "--mode",
        default="ssv-intact",
        choices=("ssv-intact", "core-unsealed", "gui-unsealed", "preboot-base", "layered"),
        help="Build mode",
    )
    p.add_argument("--compression", default="zstd", choices=("zstd", "lz4", "none"), help="OverlayBD zfile compression")
    p.add_argument("--virtual-size-gib", type=int, default=64, help="Virtual disk size in GiB")
    p.add_argument("--nai-vmm", type=Path, default=DEFAULT_NAI_VMM, help="Path to nai-vmm binary")
    p.add_argument("--base-raw", type=Path, default=None, help="Base raw image for incremental OverlayBD layer")
    p.add_argument("--kernelcache", type=Path, default=None, help="Custom IM4P kernelcache to install into Preboot")
    p.add_argument("--keep-homebrew", action="store_true", help="Keep /opt/homebrew on Data volume")
    p.add_argument("--keep-developer", action="store_true", help="Keep /Library/Developer on Data volume")
    p.add_argument("--no-dyld-cache", action="store_true", help="Skip exporting standalone A1.3 dyld-cache.obd")
    p.add_argument("--with-os-cryptex", action="store_true", help="Include os.dmg in Preboot for standalone core-unsealed")
    p.add_argument("--strip-rosetta", action="store_true", help="Unpack arm64e-only os.dmg + app.dmg into Preboot/Cryptexes")
    p.add_argument("--keep-raw", action="store_true", help="Keep intermediate raw disk image(s) in --out-dir")
    p.add_argument("--workers", type=int, default=default_workers, help=f"Parallel worker threads (default: {default_workers})")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    args.source = args.source.expanduser()
    args.out_dir = args.out_dir.expanduser()
    args.nai_vmm = args.nai_vmm.expanduser()
    if args.base_raw is not None:
        args.base_raw = args.base_raw.expanduser()
    if args.kernelcache is not None:
        args.kernelcache = args.kernelcache.expanduser()

    if not args.source.is_file():
        print(f"ERROR: source image not found: {args.source}", file=sys.stderr)
        return 1
    if args.kernelcache is not None and not args.kernelcache.is_file():
        print(f"ERROR: custom kernelcache not found: {args.kernelcache}", file=sys.stderr)
        return 1
    if not (args.nai_vmm.is_file() and os.access(args.nai_vmm, os.X_OK)):
        print(f"ERROR: nai-vmm binary not executable: {args.nai_vmm}", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    work_mnt = Path(tempfile.mkdtemp(prefix="naios-mkrootfs.", dir="/private/tmp"))
    os.chmod(work_mnt, 0o755)
    cm = CleanupManager(work_mnt)
    atexit.register(cm.cleanup)

    def _on_signal(signum: int, _frame: object) -> None:
        cm.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        if args.mode == "ssv-intact":
            build_ssv_intact(args, work_mnt, cm)
        elif args.mode in ("core-unsealed", "gui-unsealed"):
            build_core_unsealed(args, work_mnt, cm)
        elif args.mode == "preboot-base":
            build_preboot_base(args, work_mnt, cm)
        elif args.mode == "layered":
            build_layered(args, work_mnt, cm)
        else:
            print(f"ERROR: unknown mode '{args.mode}'", file=sys.stderr)
            return 1
        return 0
    finally:
        cm.cleanup()
