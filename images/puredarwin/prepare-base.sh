#!/usr/bin/env bash
# Prepare a zero-macOS-dependency PureDarwin arm64 build context (`puredarwin-base.raw` + `kernel`)
# for `naiv build -f images/puredarwin/Dockerfile`.
#
# Usage:
#   images/puredarwin/prepare-base.sh \
#     --img <puredarwin-arm64-virt-minimal.img> \
#     --vmm <path/to/signed/nai-vmm> \
#     --agent <path/to/arm64/nai-agent> \
#     --out-dir <context-out-dir> \
#     [--kernel <override-kernel-macho>] \
#     [--netinit <prebuilt-arm64-nai-netinit>]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
IMG=""
VMM=""
AGENT=""
OUT_DIR=""
KERNEL_OVERRIDE=""
NETINIT_BIN=""

while [ $# -gt 0 ]; do
  case "$1" in
    --img) IMG="$2"; shift 2 ;;
    --vmm) VMM="$2"; shift 2 ;;
    --agent) AGENT="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --kernel) KERNEL_OVERRIDE="$2"; shift 2 ;;
    --netinit) NETINIT_BIN="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$IMG" ] || [ -z "$VMM" ] || [ -z "$AGENT" ] || [ -z "$OUT_DIR" ]; then
  echo "Usage: $0 --img <img.raw> --vmm <nai-vmm> --agent <nai-agent> --out-dir <dir>" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nai-pd-prep.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# 1. Extract MH_FILESET kernel from ESP p1 unless overridden.
if [ -n "$KERNEL_OVERRIDE" ]; then
  cp "$KERNEL_OVERRIDE" "$OUT_DIR/kernel"
else
  WHOLE="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -readonly -nomount "$IMG" | awk 'NR==1{print $1}')"
  mkdir -p "$WORK/esp"
  mount_msdos -o rdonly "${WHOLE}s1" "$WORK/esp"
  cp "$WORK/esp/EFI/BOOT/kernel" "$OUT_DIR/kernel"
  umount "$WORK/esp"
  hdiutil detach "$WHOLE" >/dev/null
fi

# 2. Prepare plain arm64 `nai-netinit` and `nai-agent` (rewrite any /nix/store libiconv path
#    to PureDarwin's open-source `/usr/lib/libiconv.2.dylib`).
mkdir -p "$WORK/stage"
if [ -n "$NETINIT_BIN" ]; then
  cp "$NETINIT_BIN" "$WORK/stage/nai-netinit"
else
  clang -arch arm64 -mmacosx-version-min=14.0 -O2 \
    "$SCRIPT_DIR/nai-netinit.c" -o "$WORK/stage/nai-netinit" \
    -framework IOKit -framework CoreFoundation
fi

cp "$AGENT" "$WORK/stage/nai-agent"
NIX_ICONV="$(otool -L "$WORK/stage/nai-agent" | awk '/\/nix\/store\/.*libiconv/{print $1; exit}')"
if [ -n "$NIX_ICONV" ]; then
  install_name_tool -change "$NIX_ICONV" /usr/lib/libiconv.2.dylib "$WORK/stage/nai-agent"
  codesign --sign - --force "$WORK/stage/nai-agent" 2>/dev/null || true
fi
cp "$SCRIPT_DIR/nai-init.sh" "$WORK/stage/nai-init.sh"
cp "$SCRIPT_DIR/org.nai.agent.plist" "$WORK/stage/org.nai.agent.plist"
chmod 0755 "$WORK/stage/nai-netinit" "$WORK/stage/nai-agent" "$WORK/stage/nai-init.sh"
chmod 0644 "$WORK/stage/org.nai.agent.plist"

tar -cf "$WORK/xfer.raw" -C "$WORK/stage" nai-netinit nai-agent nai-init.sh org.nai.agent.plist
truncate -s 64M "$WORK/xfer.raw"

# 3. Clone raw PureDarwin disk image and inject nai-agent via one-shot headless PureDarwin boot!
cp -c "$IMG" "$OUT_DIR/puredarwin-base.raw" 2>/dev/null || cp "$IMG" "$OUT_DIR/puredarwin-base.raw"

mkdir -p "$WORK/run"
cat > "$WORK/vm.json" <<EOF
{
  "vm_id": "pd-prep",
  "name": "pd-prep",
  "machine": {
    "kind": "nai-virt-arm64-v1",
    "kernel_path": "$OUT_DIR/kernel",
    "boot_args": "-v debug=0x218 -nogzalloc_mode keepsyms=1 serial=3 no_interrupt_masked_debug=1 slto_us=10000000 tlto_us=10000000"
  },
  "cpus": 2,
  "memory_mib": 1024,
  "disk_backend": "raw-apfs",
  "root_disk": "$OUT_DIR/puredarwin-base.raw",
  "mounts": [
    {
      "type": "disk",
      "id": "xfer",
      "source_path": "$WORK/xfer.raw",
      "backend": "raw-apfs",
      "mode": "read-only"
    }
  ],
  "serial_log": "$WORK/serial.log",
  "control_sock": "$WORK/ctrl.sock",
  "dial_sock": "$WORK/dial.sock"
}
EOF

"$VMM" --config "$WORK/vm.json" --run-dir "$WORK/run" > "$WORK/vmm.log" 2>&1 &
VMM_PID=$!

# Wait for control socket + PureDarwin root prompt
for _ in $(seq 1 60); do
  if [ -S "$WORK/ctrl.sock" ] && grep -aq "Darwin/arm64" "$WORK/serial.log" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
sleep 1.5

python3 - "$WORK/ctrl.sock" <<'PYEOF'
import socket, json, sys, time
sock_path = sys.argv[1]
def send(cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall((json.dumps({"id":1,"method":"uart_input","params":{"text": cmd + "\n"}}) + "\n").encode())
    s.recv(4096)
    s.close()

# Run everything in a single atomic `sh -eu -c` invocation and print the completion token via
# printf formatting so the echoed command line cannot false-match the readiness check!
script = (
    "set -eu; "
    "mount -u -w / 2>/dev/null || true; "
    "mkdir -p /usr/local/bin /usr/local/libexec /var/log /tmp/pdprep; "
    "(tar xf /dev/disk0 -C /tmp/pdprep 2>/dev/null || tar xf /dev/disk1 -C /tmp/pdprep); "
    "cp /tmp/pdprep/nai-netinit /usr/local/bin/nai-netinit; "
    "cp /tmp/pdprep/nai-agent /usr/local/bin/nai-agent; "
    "cp /tmp/pdprep/nai-init.sh /usr/local/libexec/nai-init.sh; "
    "cp /tmp/pdprep/org.nai.agent.plist /System/Library/LaunchDaemons/org.nai.agent.plist; "
    "chmod 0755 /usr/local/bin/nai-netinit /usr/local/bin/nai-agent /usr/local/libexec/nai-init.sh; "
    "chmod 0644 /System/Library/LaunchDaemons/org.nai.agent.plist; "
    "rm -rf /tmp/pdprep; "
    "test -x /usr/local/bin/nai-agent; "
    "test -f /System/Library/LaunchDaemons/org.nai.agent.plist; "
    "sync; sync; "
    "printf 'PD_PREP_%s\\n' 'VERIFIED'; "
    "/bin/poweroff"
)
send(f"/bin/sh -c {script!r}")
PYEOF

# Wait for clean PSCI SYSTEM_OFF exit (up to 45s)
for _ in $(seq 1 90); do
  if ! kill -0 "$VMM_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
if kill -0 "$VMM_PID" 2>/dev/null; then
  kill -TERM "$VMM_PID" 2>/dev/null || true
  echo "ERROR: guest did not power off within 45 seconds" >&2
  exit 1
fi
wait "$VMM_PID"

if ! grep -aq "PD_PREP_VERIFIED" "$WORK/serial.log"; then
  echo "ERROR: PureDarwin provisioning did not complete! Serial tail:" >&2
  tail -n 60 "$WORK/serial.log" >&2
  exit 1
fi

# `nai-vmm` in `raw-apfs` mode clones `root_disk` to `$WORK/run/root.raw` before writing.
if [ ! -f "$WORK/run/root.raw" ]; then
  echo "ERROR: expected $WORK/run/root.raw after provisioning" >&2
  exit 1
fi
mv -f "$WORK/run/root.raw" "$OUT_DIR/puredarwin-base.raw"

echo "[prepare-base] Ready: $OUT_DIR/puredarwin-base.raw + $OUT_DIR/kernel"
ls -lh "$OUT_DIR/puredarwin-base.raw" "$OUT_DIR/kernel"
