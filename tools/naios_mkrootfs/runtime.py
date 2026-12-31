"""Logging, phase timing, subprocess runner, and cleanup manager."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Sequence

def log(msg: str) -> None:
    print(f"[naios-mkrootfs] {msg}", flush=True)


def format_duration(seconds: float) -> str:
    if seconds < 0:
        seconds = 0.0
    total_tenths = int(round(seconds * 10.0))
    secs = total_tenths // 10
    tenths = total_tenths % 10
    if secs >= 60:
        return f"{secs // 60}m{secs % 60:02d}.{tenths}s"
    return f"{secs}.{tenths}s"


class PhaseTimer:
    def __init__(self, scope: str, global_records: Optional[list[tuple[str, str, float]]] = None) -> None:
        self.scope = scope
        self.t0 = time.monotonic()
        self.records: list[tuple[str, float]] = []
        self.global_records = global_records

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed = max(0.0, time.monotonic() - start)
            self.records.append((name, elapsed))
            if self.global_records is not None:
                self.global_records.append((self.scope, name, elapsed))
            print(f"[naios-mkrootfs] [timing] {name}: {format_duration(elapsed)}", flush=True)

    def print_summary(self, title: Optional[str] = None, *, use_sum: bool = False) -> float:
        total = max(1e-6, sum(e for _, e in self.records) if use_sum else (time.monotonic() - self.t0))
        label = title or self.scope
        print("----------------------------------------------------------------", flush=True)
        print(f"[naios-mkrootfs] Timing summary ({label}) — total {format_duration(total)}", flush=True)
        for name, elapsed in self.records:
            pct = (elapsed / total) * 100.0
            print(f"  {name:<34s} {format_duration(elapsed):>9s}  ({pct:4.1f}%)", flush=True)
        print("----------------------------------------------------------------", flush=True)
        return total


# ---------------------------------------------------------------------------
# Subprocess & Cleanup helpers
# ---------------------------------------------------------------------------

def run_cmd(
    cmd: Sequence[str],
    *,
    check: bool = True,
    capture: bool = False,
    quiet: bool = False,
) -> subprocess.CompletedProcess:
    stdout = subprocess.PIPE if capture else (subprocess.DEVNULL if quiet else None)
    stderr = subprocess.PIPE if capture else (subprocess.DEVNULL if quiet else None)
    return subprocess.run(cmd, check=check, stdout=stdout, stderr=stderr)


class CleanupManager:
    def __init__(self, work_mnt: Path) -> None:
        self.work_mnt = work_mnt
        self.attached_devs: list[str] = []
        self.mounted_paths: list[Path] = []
        self._mount_pins: dict[Path, int] = {}
        self._lock = threading.Lock()
        self._cleaned = False

    def register_dev(self, dev: str) -> None:
        with self._lock:
            if dev and dev not in self.attached_devs:
                self.attached_devs.append(dev)

    def unregister_dev(self, dev: str) -> None:
        with self._lock:
            if dev in self.attached_devs:
                self.attached_devs.remove(dev)

    def register_mount(self, mp: Path) -> None:
        with self._lock:
            if mp not in self.mounted_paths:
                self.mounted_paths.append(mp)
            if mp not in self._mount_pins:
                try:
                    # Hold an open O_CLOEXEC dir fd so diskarbitrationd cannot asynchronously
                    # unmount Preboot/APFS volumes out from under us (~2s after hdiutil attach).
                    self._mount_pins[mp] = os.open(str(mp), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                except OSError:
                    pass

    def release_mount_pin(self, mp: Path) -> None:
        with self._lock:
            fd = self._mount_pins.pop(mp, None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def unregister_mount(self, mp: Path) -> None:
        self.release_mount_pin(mp)
        with self._lock:
            if mp in self.mounted_paths:
                self.mounted_paths.remove(mp)

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        for mp in list(self._mount_pins.keys()):
            self.release_mount_pin(mp)
        for mp in reversed(list(self.mounted_paths)):
            run_cmd(["umount", "-f", str(mp)], check=False, quiet=True)
        for dev in reversed(list(self.attached_devs)):
            run_cmd(["hdiutil", "detach", "-force", dev], check=False, quiet=True)
        if self.work_mnt.exists():
            shutil.rmtree(self.work_mnt, ignore_errors=True)


def chown_to_sudo_user(path: Path, is_root: bool) -> None:
    if not is_root or not path.exists():
        return
    suid = os.environ.get("SUDO_UID")
    sgid = os.environ.get("SUDO_GID")
    if suid and sgid:
        try:
            os.chown(path, int(suid), int(sgid))
        except OSError:
            pass


def print_du(paths: Sequence[Path]) -> None:
    run_cmd(["du", "-sh", *[str(p) for p in paths]], check=False)


def print_ls_lh(paths: Sequence[Path]) -> None:
    run_cmd(["ls", "-lh", *[str(p) for p in paths]], check=False)

