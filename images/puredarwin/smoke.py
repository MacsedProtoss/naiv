"""Boot an unmodified PureDarwin minimal disk and its stock EFI/BOOT/kernel on HVF."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def rpc(path, method, **params):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(path))
        request = dict(id=1, method=method, params=params)
        sock.sendall((json.dumps(request) + "\n").encode())
        response = json.loads(sock.makefile("rb").readline())
        if "error" in response:
            raise RuntimeError(response["error"])
        return response["result"]


def wait_for(vm, log, marker):
    deadline = time.monotonic() + 45
    while vm.poll() is None and time.monotonic() < deadline:
        if log.exists() and marker in log.read_bytes():
            return
        time.sleep(0.2)
    raise RuntimeError(f"Missing guest marker {marker!r} in {log}")


def boot(args, work):
    serial = work / "serial.log"
    ctrl = work / "ctrl.sock"
    mib = 1024
    boot_args = ("-v debug=0x218 -nogzalloc_mode keepsyms=1 serial=3 "
                 "no_interrupt_masked_debug=1 slto_us=10000000 tlto_us=10000000")
    config = dict(vm_id="pd-smoke", name="pd-smoke", cpus=2, memory_mib=mib,
                  root_disk=str(args.img.resolve()), disk_backend="raw-apfs",
                  machine=dict(kind="nai-virt-arm64-v1", kernel_path=str(args.kernel.resolve()),
                               boot_args=boot_args),
                  serial_log=str(serial), control_sock=str(ctrl), dial_sock=str(work / "dial.sock"))

    def send(cmd):
        rpc(ctrl, "uart_input", text=cmd + "\n")

    path = work / "vm.json"
    path.write_text(json.dumps(config))
    with (work / "vmm.log").open("wb") as log:
        vm = subprocess.Popen([args.vmm, "--config", path, "--run-dir", work / "run"],
                              env=dict(os.environ, RUST_LOG="info"), stdout=log,
                              stderr=subprocess.STDOUT)
        try:
            wait_for(vm, serial, b"Darwin/arm64")
            time.sleep(1.5)  # login banner precedes the interactive shell
            send("/bin/uname -a; /sbin/mount; /usr/sbin/sysctl hw.memsize; printf 'NV_%s\\n' READY")
            for marker in (b"NV_READY", b"Darwin Kernel Version", b"on / (ext4",
                           f"hw.memsize: {mib << 20}".encode()):
                wait_for(vm, serial, marker)
            send("sync; /bin/poweroff")
            if vm.wait(timeout=20) != 0:
                raise RuntimeError(f"VMM exited with {vm.returncode}")
        finally:
            if vm.poll() is None:
                vm.terminate()
                vm.wait(timeout=10)
    (work / "run/root.raw").unlink()
    print("Passed", mib, "MiB", work)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--img", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--vmm", default="nai-vmm")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="naivirt-", dir="/tmp"))
    print("Logs in", work, flush=True)
    boot(args, work)
