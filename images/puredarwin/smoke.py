"""Boot an unmodified PureDarwin minimal disk and its stock EFI/BOOT/kernel on HVF."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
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


def boot(args, work, display):
    serial = work / "serial.log"
    ctrl = work / "ctrl.sock"
    mib = 4096 if display else 1024
    boot_args = ("-v debug=0x218 -nogzalloc_mode keepsyms=1 serial=3 "
                 "no_interrupt_masked_debug=1 slto_us=10000000 tlto_us=10000000")
    config = dict(vm_id="pd-smoke", name="pd-smoke", cpus=2, memory_mib=mib,
                  root_disk=str(args.img.resolve()), disk_backend="raw-apfs",
                  machine=dict(kind="nai-virt-arm64-v1", kernel_path=str(args.kernel.resolve()),
                               boot_args=boot_args + (" vgpu_debug=1" if display else "")),
                  serial_log=str(serial), control_sock=str(ctrl), dial_sock=str(work / "dial.sock"))
    virtio = display == "virtio-gpu"
    if display:
        config["devices"] = [dict(type="display", width=1024, height=768, virtio_gpu_2d=virtio)]
    if virtio:
        probe = work / "scanout"
        subprocess.run(["clang", "-arch", "arm64", "-mmacosx-version-min=14.0", "-Os",
                        Path(__file__).with_name("scanout.c"), "-o", probe], check=True)
        disk = work / "probe.raw"
        with tarfile.open(disk, "w", format=tarfile.USTAR_FORMAT) as tar:
            tar.add(probe, arcname="scanout")
        os.truncate(disk, 64 << 20)
        config["mounts"] = [dict(type="disk", id="probe", source_path=str(disk),
                                 backend="raw-apfs", mode="read-only")]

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
            if display:
                # Concurrent vCPU logging interleaves characters on the UART.
                # Check the ordered marker in a bounded window, then verify actual pixels below.
                marker = b"published framebuffer nub, 1024x768"
                log = serial.read_bytes()
                def published(pos):
                    stream = iter(log[pos:pos + 256])
                    return all(byte in stream for byte in marker)
                if not any(published(i) for i, byte in enumerate(log) if byte == marker[0]):
                    raise RuntimeError(f"Missing framebuffer publication in {serial}")
            if virtio:
                send("cd /tmp; (tar xf /dev/disk1 scanout || tar xf /dev/disk0 scanout) && ./scanout")
                wait_for(vm, serial, b"NAIVIRT_SCANOUT_READY")
                time.sleep(0.5)
                try:
                    rpc(ctrl, "snapshot", snapshot_id="unsupported-2d")
                except RuntimeError as exc:
                    if "cannot snapshot virtio-gpu" not in str(exc):
                        raise
                else:
                    raise RuntimeError("VirtIO GPU snapshot unexpectedly succeeded")
                if rpc(ctrl, "status")["paused"]:
                    raise RuntimeError("failed snapshot left guest paused")
            if display:
                result = rpc(ctrl, "screenshot")
                if not result["guest_present_count"] or (result["width"], result["height"]) != (1024, 768):
                    raise RuntimeError(result)
                print(display, "screenshot", result["path"])
            send("sync; /bin/poweroff")
            if vm.wait(timeout=20) != 0:
                raise RuntimeError(f"VMM exited with {vm.returncode}")
        finally:
            if vm.poll() is None:
                vm.terminate()
                vm.wait(timeout=10)
    if virtio:
        # A black frame can increment the present counter. Check the guest gradient too.
        subprocess.run(["swift", "-e", """
            import AppKit
            let url = URL(fileURLWithPath: CommandLine.arguments[1])
            let image = NSBitmapImageRep(data: try Data(contentsOf: url))!
            for (x,y) in [(100,120), (900,660), (225,650), (850,145)] {
                let c = image.colorAt(x: x, y: y)!.usingColorSpace(.deviceRGB)!
                guard abs(c.redComponent - CGFloat(x)/1024) < 0.18,
                      abs(c.greenComponent - CGFloat(y)/768) < 0.18 else { exit(1) }
            }
        """, result["path"]], check=True)
        disk.unlink()
    (work / "run/root.raw").unlink()
    print("Passed", mib, "MiB", work)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--img", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--vmm", default="nai-vmm")
    args = parser.parse_args()
    for display in (None, "framebuffer", "virtio-gpu"):
        work = Path(tempfile.mkdtemp(prefix="naivirt-", dir="/tmp"))
        print("Logs in", work, flush=True)
        boot(args, work, display)
