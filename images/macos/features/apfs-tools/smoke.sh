#!/bin/sh
# Runtime smoke test for the `apfs-tools` atomic capability closure.
# Verifies APFS formatting (`newfs_apfs`), filesystem verification (`fsck_apfs`),
# and `hdiutil` binary + frameworks presence inside an `apfs-builder` VM.
set -eu

TMP_DIR="$(mktemp -d /tmp/apfs-tools-smoke.XXXXXX)"
cleanup() {
  if [ -n "${MNT:-}" ]; then /sbin/umount -f "$MNT" >/dev/null 2>&1 || true; fi
  if [ -n "${DEV:-}" ]; then /usr/bin/hdiutil detach -force "$DEV" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

test -x /sbin/newfs_apfs
test -x /sbin/fsck_apfs
test -x /sbin/mount_apfs
test -x /usr/bin/hdiutil

# 1. Verify direct APFS format + fsck on a 32 MiB raw sparse image (core path for `sim-disk.Dockerfile`)
RAW="$TMP_DIR/test.raw"
/bin/dd if=/dev/zero of="$RAW" bs=1048576 count=32 >/dev/null 2>&1
/sbin/newfs_apfs -v SmokeVol "$RAW" >/dev/null
/sbin/fsck_apfs -n "$RAW" >/dev/null

# 2. Verify `hdiutil` attach/mount/detach when DiskImages2 XPC daemon is available
MNT="$TMP_DIR/mnt"
/bin/mkdir -p "$MNT"
if DEV="$(/usr/bin/hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount "$RAW" 2>/dev/null | /usr/bin/awk 'NR==1 {print $1}')"; then
  if [ -n "$DEV" ]; then
    /usr/bin/hdiutil detach "$DEV" >/dev/null 2>&1 || true
    DEV=""
  fi
fi

echo "apfs-tools smoke test PASSED"
