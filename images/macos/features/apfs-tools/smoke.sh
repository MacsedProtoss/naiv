#!/bin/sh
# Runtime smoke test for the `apfs-tools` atomic capability pack.
# Verifies sparse disk creation, hdiutil attach, newfs_apfs, mount -t apfs, umount, and fsck_apfs.
set -eu

WORK="$(mktemp -d /tmp/apfs-tools-smoke.XXXXXX)"
IMG="$WORK/test.raw"
MNT="$WORK/mnt"
DEV=""

cleanup() {
  /sbin/umount -f "$MNT" >/dev/null 2>&1 || true
  if [ -n "$DEV" ]; then
    /usr/bin/hdiutil detach -force "$DEV" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$MNT"
truncate -s 64M "$IMG" 2>/dev/null || dd if=/dev/zero of="$IMG" bs=1m count=0 seek=64 2>/dev/null
DEV="$(/usr/bin/hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount "$IMG" | awk 'NR==1 {print $1}')"
/sbin/newfs_apfs -v SmokeVol "$DEV"
/sbin/mount -t apfs -o nobrowse "$DEV" "$MNT"
echo "ok" > "$MNT/probe.txt"
test "$(cat "$MNT/probe.txt")" = "ok"
/sbin/umount "$MNT"
/sbin/fsck_apfs -n "$DEV"
echo "apfs-tools smoke test PASSED"
