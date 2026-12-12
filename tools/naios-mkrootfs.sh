#!/usr/bin/env bash
# naios-mkrootfs.sh — Track A2: Stripped macOS 27 (Golden Gate) OverlayBD Rootfs Builder
#
# Modes:
#   ssv-intact    : Keeps System volume APFS SSV seal 100% intact (boots directly on stock
#                   aux-prepared.img without Recovery/NVRAM edits). Strips Recovery, Rosetta
#                   cryptex (6 GB), AssetsV2 (3.6 GB), CI runner/Homebrew/Developer/caches,
#                   zero-fills freed APFS extents, and imports via native OverlayBD zfile.
#   core-unsealed : Additionally builds a fresh unsealed 3-volume APFS container (System +
#                   Data + minimal Preboot) with System stripped to naios/core whitelist,
#                   universal binaries thinned via `lipo -thin arm64e`, and `os.dmg`
#                   (`dyld_shared_cache`) separated into an A1.3 RO OverlayBD zfile volume.
#
# Uses ONLY upstream OverlayBD native `zfile` compression (`nai-vmm --import-raw`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAI_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SOURCE_IMG="${HOME}/.nai/cache/macos-golden-gate-base/disk-prepared.img"
OUT_DIR="/tmp/naios-build"
MODE="ssv-intact"
COMPRESSION="zstd"
VIRTUAL_SIZE_GIB=64
NAI_VMM="${NAI_ROOT}/target/release/nai-vmm"
KEEP_HOMEBREW=0
KEEP_DEVELOPER=0
EXTRACT_DYLD_CACHE=1
WITH_OS_CRYPTEX=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]
  --source <path>         Source raw macOS 27 disk image (default: $SOURCE_IMG)
  --out-dir <dir>         Output directory (default: $OUT_DIR)
  --mode <mode>           ssv-intact | core-unsealed (default: $MODE)
  --compression <algo>    zstd | lz4 | none (default: $COMPRESSION)
  --virtual-size-gib <N>  Virtual disk size in GiB for core-unsealed (default: $VIRTUAL_SIZE_GIB)
  --nai-vmm <path>        Path to nai-vmm binary (default: $NAI_VMM)
  --keep-homebrew         Keep /opt/homebrew on Data volume
  --keep-developer        Keep /Library/Developer on Data volume
  --no-dyld-cache         Skip exporting standalone A1.3 dyld-cache.obd
  --with-os-cryptex       Include os.dmg (dyld_shared_cache) in Preboot for standalone core-unsealed boot
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) SOURCE_IMG="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --compression) COMPRESSION="$2"; shift 2 ;;
    --virtual-size-gib) VIRTUAL_SIZE_GIB="$2"; shift 2 ;;
    --nai-vmm) NAI_VMM="$2"; shift 2 ;;
    --keep-homebrew) KEEP_HOMEBREW=1; shift ;;
    --keep-developer) KEEP_DEVELOPER=1; shift ;;
    --no-dyld-cache) EXTRACT_DYLD_CACHE=0; shift ;;
    --with-os-cryptex) WITH_OS_CRYPTEX=1; shift ;;
    --keep-raw) KEEP_RAW=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ ! -f "$SOURCE_IMG" ]]; then
  echo "ERROR: source image not found: $SOURCE_IMG" >&2
  exit 1
fi
if [[ ! -x "$NAI_VMM" ]]; then
  echo "ERROR: nai-vmm binary not executable: $NAI_VMM" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
WORK_MNT="$(mktemp -d /tmp/naios-mkrootfs.XXXXXX)"
ATTACHED_DEV=""
SRC_DEV=""

cleanup() {
  set +e
  for mp in "$WORK_MNT"/*; do
    [[ -d "$mp" ]] && umount -f "$mp" >/dev/null 2>&1 || true
  done
  [[ -n "$ATTACHED_DEV" ]] && hdiutil detach -force "$ATTACHED_DEV" >/dev/null 2>&1 || true
  [[ -n "$SRC_DEV" ]] && hdiutil detach -force "$SRC_DEV" >/dev/null 2>&1 || true
  rm -rf "$WORK_MNT"
}
trap cleanup EXIT

zero_free_space() {
  local mp="$1"
  local label="$2"
  echo "[naios-mkrootfs] zeroing freed extents on $label ($mp)..."
  # Fill remaining APFS container free space with pure zeros so OverlayBD import skips
  # every freed block (non-zero stale extents would otherwise bloat the .obd layer).
  dd if=/dev/zero of="$mp/.naios-zero-fill" bs=16m 2>/dev/null || true
  sync
  rm -f "$mp/.naios-zero-fill"
  sync
}

find_volume_by_role() {
  local container="$1"
  local role="$2"
  diskutil apfs list "/dev/$container" | awk -v r="($role)" '
    /APFS Volume Disk \(Role\):/ && index($0, r) > 0 {
      if (match($0, /disk[0-9]+s[0-9]+/)) {
        print substr($0, RSTART, RLENGTH)
        exit
      }
    }
  '
}

build_ssv_intact() {
  local work_img="$OUT_DIR/work-ssv-intact.raw"
  local out_obd="$OUT_DIR/naios-27-ssv-intact.${COMPRESSION}.obd"
  rm -f "$work_img"

  echo "[naios-mkrootfs] APFS COW-cloning $SOURCE_IMG -> $work_img"
  cp -c "$SOURCE_IMG" "$work_img"

  ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"
  echo "[naios-mkrootfs] attached working image at $ATTACHED_DEV"

  # 1. Identify main APFS container and optional Recovery partition
  local main_cont
  main_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  local rec_part
  rec_part="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS_Recovery/{print $NF; exit}')"

  local preboot_vol data_vol recovery_vol
  preboot_vol="$(find_volume_by_role "$main_cont" "Preboot")"
  data_vol="$(find_volume_by_role "$main_cont" "Data")"
  recovery_vol="$(find_volume_by_role "$main_cont" "Recovery")"

  echo "[naios-mkrootfs] container=$main_cont preboot=$preboot_vol data=$data_vol recovery=$recovery_vol rec_part=${rec_part:-none}"

  # 2. Delete APFS Recovery volume inside main container (~1.5 GB)
  if [[ -n "$recovery_vol" ]]; then
    echo "[naios-mkrootfs] deleting APFS Recovery volume /dev/$recovery_vol"
    diskutil apfs deleteVolume "/dev/$recovery_vol" >/dev/null || true
  fi

  # 3. Export standalone A1.3 dyld-cache.obd (os.dmg) and strip rosetta.dmg (6.0 GB) from Preboot
  mkdir -p "$WORK_MNT/preboot" "$WORK_MNT/data"
  mount -t apfs -o nobrowse "/dev/$preboot_vol" "$WORK_MNT/preboot"

  if [[ "$EXTRACT_DYLD_CACHE" -eq 1 && ! -f "$OUT_DIR/dyld-cache-27.${COMPRESSION}.obd" ]]; then
    local os_dmg
    os_dmg="$(find "$WORK_MNT/preboot" -maxdepth 4 -name 'os.dmg' -print -quit 2>/dev/null || true)"
    if [[ -n "$os_dmg" ]]; then
      echo "[naios-mkrootfs] exporting A1.3 dyld-cache from $os_dmg"
      "$NAI_VMM" \
        --import-raw "$os_dmg" \
        --import-out "$OUT_DIR/dyld-cache-27.${COMPRESSION}.obd" \
        --import-compression "$COMPRESSION"
    fi
  fi

  echo "[naios-mkrootfs] stripping Rosetta 2 cryptex (rosetta.dmg*) from Preboot"
  find "$WORK_MNT/preboot" -maxdepth 4 -name 'rosetta.dmg*' -exec rm -f {} + 2>/dev/null || true

  # 4. Strip bloat from Data volume (System volume stays 100% untouched & SSV-sealed!)
  mount -t apfs -o nobrowse "/dev/$data_vol" "$WORK_MNT/data"

  echo "[naios-mkrootfs] stripping Data bloat (AssetsV2, CI runner, caches, logs)"
  rm -rf "$WORK_MNT/data/System/Library/AssetsV2"/* 2>/dev/null || true
  rm -rf "$WORK_MNT/data/System/Library/PreinstalledAssetsV2"/* 2>/dev/null || true
  rm -rf "$WORK_MNT/data/System/Library/Caches"/* 2>/dev/null || true
  rm -rf "$WORK_MNT/data/Users/admin/actions-runner" \
         "$WORK_MNT/data/Users/admin/.rbenv" \
         "$WORK_MNT/data/Users/admin/.npm" \
         "$WORK_MNT/data/Users/admin/Library/Caches"/* \
         "$WORK_MNT/data/Users/admin/Library/Logs"/* \
         "$WORK_MNT/data/Users/admin/Library/Developer"/* \
         "$WORK_MNT/data/Users/admin/Library/Application Support/MobileSync" 2>/dev/null || true
  rm -rf "$WORK_MNT/data/Library/Caches"/* \
         "$WORK_MNT/data/Library/Logs"/* 2>/dev/null || true
  rm -rf "$WORK_MNT/data/private/var/log"/* \
         "$WORK_MNT/data/private/var/folders"/* \
         "$WORK_MNT/data/private/var/db/diagnostics"/* \
         "$WORK_MNT/data/private/var/db/uuidtext"/* \
         "$WORK_MNT/data/private/var/vm"/* \
         "$WORK_MNT/data/private/tmp"/* 2>/dev/null || true

  if [[ "$KEEP_HOMEBREW" -eq 0 ]]; then
    echo "[naios-mkrootfs] stripping /opt/homebrew (pass --keep-homebrew to retain)"
    rm -rf "$WORK_MNT/data/opt/homebrew" 2>/dev/null || true
  fi
  if [[ "$KEEP_DEVELOPER" -eq 0 ]]; then
    echo "[naios-mkrootfs] stripping /Library/Developer (pass --keep-developer to retain)"
    rm -rf "$WORK_MNT/data/Library/Developer" 2>/dev/null || true
  fi

  # 5. Zero all freed APFS extents across the container (filling once on Data fills the shared APFS space manager!)
  zero_free_space "$WORK_MNT/data" "APFS container ($main_cont)"

  echo "[naios-mkrootfs] post-strip APFS container usage:"
  diskutil apfs list "/dev/$main_cont" | grep -E "APFS Volume Disk|Name:|Capacity"

  umount "$WORK_MNT/preboot"
  umount "$WORK_MNT/data"

  # 6. Zero out the unused Apple_APFS_Recovery partition (5.4 GB) so OverlayBD skips it cleanly
  if [[ -n "$rec_part" ]]; then
    echo "[naios-mkrootfs] zeroing Apple_APFS_Recovery partition /dev/$rec_part"
    diskutil unmountDisk force "/dev/$rec_part" >/dev/null 2>&1 || true
    # Detach recovery APFS synthesized container first if present
    local rec_cont
    rec_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS_Recovery/{print $4; exit}')"
    if [[ -n "$rec_cont" && "$rec_cont" == disk* ]]; then
      diskutil unmountDisk force "/dev/$rec_cont" >/dev/null 2>&1 || true
    fi
    dd if=/dev/zero of="/dev/r$rec_part" bs=16m 2>/dev/null || true
  fi

  hdiutil detach "$ATTACHED_DEV" >/dev/null
  ATTACHED_DEV=""

  echo "[naios-mkrootfs] importing stripped image -> $out_obd (compression=$COMPRESSION)"
  rm -f "$out_obd"
  "$NAI_VMM" \
    --import-raw "$work_img" \
    --import-out "$out_obd" \
    --import-compression "$COMPRESSION"

  if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
    rm -f "$work_img"
  fi
  echo "[naios-mkrootfs] DONE:"
  ls -lh "$out_obd"
}

build_core_unsealed() {
  # Builds a fresh 8 GiB sparse APFS image containing:
  #   - Stripped System volume (naios/core whitelist + lipo -thin arm64e)
  #   - Clean Data volume (minimal /private/etc, /private/var, Firmlink targets)
  #   - Minimal Preboot (< 35 MiB: kernelcache + boot objects only; os.dmg lives in A1.3 RO volume)
  local work_img="$OUT_DIR/work-core-unsealed.raw"
  local out_obd="$OUT_DIR/naios-27-core.${COMPRESSION}.obd"
  rm -f "$work_img"

  echo "[naios-mkrootfs] attaching source image read-only: $SOURCE_IMG"
  SRC_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -readonly -nobrowse -noverify -nomount "$SOURCE_IMG" | head -n 1 | awk '{print $1}')"
  local src_cont
  src_cont="$(diskutil list "$SRC_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  local src_sys src_preboot src_data
  src_sys="$(find_volume_by_role "$src_cont" "System")"
  src_preboot="$(find_volume_by_role "$src_cont" "Preboot")"
  src_data="$(find_volume_by_role "$src_cont" "Data")"

  mkdir -p "$WORK_MNT/src_sys" "$WORK_MNT/src_preboot" "$WORK_MNT/src_data"
  mount -t apfs -o rdonly,nobrowse "/dev/$src_sys" "$WORK_MNT/src_sys"
  mount -t apfs -o rdonly,nobrowse "/dev/$src_preboot" "$WORK_MNT/src_preboot"
  mount -t apfs -o rdonly,nobrowse "/dev/$src_data" "$WORK_MNT/src_data"

  # Export standalone A1.3 dyld-cache if not already exported
  if [[ "$EXTRACT_DYLD_CACHE" -eq 1 && ! -f "$OUT_DIR/dyld-cache-27.${COMPRESSION}.obd" ]]; then
    local os_dmg
    os_dmg="$(find "$WORK_MNT/src_preboot" -maxdepth 4 -name 'os.dmg' -print -quit 2>/dev/null || true)"
    if [[ -n "$os_dmg" ]]; then
      echo "[naios-mkrootfs] exporting A1.3 dyld-cache from $os_dmg"
      "$NAI_VMM" \
        --import-raw "$os_dmg" \
        --import-out "$OUT_DIR/dyld-cache-27.${COMPRESSION}.obd" \
        --import-compression "$COMPRESSION"
    fi
  fi

  # Stage + lipo-thin on the host FIRST, then copy once into a brand-new sparse APFS image.
  # Doing lipo in-place on the target APFS volume leaves ~500 MB of unzeroed freed extents
  # that OverlayBD import would otherwise pack into the .obd layer.
  local stage="$WORK_MNT/stage"
  mkdir -p "$stage/sys/usr/libexec" "$stage/sys/System/Library/Filesystems" \
           "$stage/sys/System/Cryptexes" \
           "$stage/sys/System/Volumes/BaseSystem" \
           "$stage/sys/System/Volumes/Data" \
           "$stage/sys/System/Volumes/Hardware" \
           "$stage/sys/System/Volumes/Preboot" \
           "$stage/sys/System/Volumes/Recovery" \
           "$stage/sys/System/Volumes/Update" \
           "$stage/sys/System/Volumes/VM" \
           "$stage/sys/System/Volumes/iSCPreboot" \
           "$stage/sys/System/Volumes/xarts" \
           "$stage/data" "$stage/preboot"

  # Helper: copy directory trees without aborting on setuid/setgid fchmodat or unreadable 04111 files
  # (macOS openrsync aborts the entire transfer on `fchmodat: Operation not permitted` for setgid binaries
  # like /usr/bin/write, silently truncating the rest of /usr including /usr/lib/dyld!).
  copy_tree_safe() {
    local src="$1" dst="$2"
    shift 2
    python3 - "$src" "$dst" "$@" <<'PYCOPY'
import fnmatch, os, shutil, stat, sys

src, dst = sys.argv[1], sys.argv[2]
excludes = sys.argv[3:]

def is_excluded(rel, name):
    for pat in excludes:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) or rel == pat or rel.startswith(pat + '/'):
            return True
    return False

def copy_one(s, d):
    try:
        st = os.lstat(s)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(s)
            if os.path.lexists(d):
                os.unlink(d)
            os.symlink(target, d)
        except OSError:
            pass
    elif stat.S_ISREG(st.st_mode):
        try:
            shutil.copyfile(s, d)
            os.chmod(d, st.st_mode & 0o777)
        except OSError:
            try:
                if os.path.lexists(d):
                    os.unlink(d)
            except OSError:
                pass

if os.path.islink(src) or os.path.isfile(src):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    copy_one(src, dst)
else:
    os.makedirs(dst, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel_root = os.path.relpath(root, src)
        if rel_root == '.':
            rel_root = ''
        kept_dirs = []
        for dn in dirs:
            rel = f"{rel_root}/{dn}" if rel_root else dn
            if is_excluded(rel, dn):
                continue
            s_dir = os.path.join(root, dn)
            d_dir = os.path.join(dst, rel)
            if os.path.islink(s_dir):
                copy_one(s_dir, d_dir)
            else:
                try:
                    os.makedirs(d_dir, exist_ok=True)
                    kept_dirs.append(dn)
                except OSError:
                    pass
        dirs[:] = kept_dirs
        for fn in files:
            rel = f"{rel_root}/{fn}" if rel_root else fn
            if is_excluded(rel, fn):
                continue
            copy_one(os.path.join(root, fn), os.path.join(dst, rel))
PYCOPY
  }

  # Preserve System/Cryptexes symlinks (OS -> ../../System/Volumes/Preboot/Cryptexes/OS, etc.)
  copy_tree_safe "$WORK_MNT/src_sys/System/Cryptexes" "$stage/sys/System/Cryptexes"

  echo "[naios-mkrootfs] staging stripped naios/core System whitelist on host..."
  for d in bin sbin; do
    copy_tree_safe "$WORK_MNT/src_sys/$d" "$stage/sys/$d"
  done

  # /usr (excluding standalone 154M, libexec which uses a tight headless allowlist below,
  # and hardware firmware / NLP models / docs in share)
  copy_tree_safe "$WORK_MNT/src_sys/usr" "$stage/sys/usr" \
    standalone libexec \
    share/doc share/man share/emacs share/vim \
    share/tokenizer share/firmware share/morphun \
    share/langid share/cups share/germantok \
    share/i18n share/locale 'share/icu/icudt*.dat' \
    'lib/python*' 'lib/ruby*' 'lib/perl*' lib/usd \
    'bin/parl*' bin/vim bin/assetutil \
    bin/layerutil bin/kmutil

  # Tier 2: Tight headless allowlist for /usr/libexec (replaces 331 MB consumer/hardware daemons
  # with ~25 MB of essential Darwin bootstrap, XPC, SSH, APFS, Security, and networking daemons).
  local libexec_allow=(
    xpcproxy cc_fips_test dirs_cleaner dirhelper init_data_protection init_featureflags
    prng_seedctl rootless-init tzinit xpcroleaccountd
    launchd_startx sshd sshd-keygen-wrapper sshd-session sftp-server ssh-keysign
    ssh-pkcs11-helper ssh-sk-helper
    opendirectoryd dspluginhostd configd UserEventAgent logd notifyd
    amfid syspolicyd taskgated trustd secinitd secd SecurityAgent
    apfs_boot_util apfsd diskmanagementd storagekitd mount_apfs
    sandboxd sandbox-compilerd
    mDNSResponder mDNSResponderHelper networkserviceproxy
    periodic-wrapper cron atrun
    PlistBuddy path_helper java_home
    getconf makewhatis
  )
  for item in "${libexec_allow[@]}"; do
    if [[ -e "$WORK_MNT/src_sys/usr/libexec/$item" || -L "$WORK_MNT/src_sys/usr/libexec/$item" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/usr/libexec/$item" "$stage/sys/usr/libexec/$item"
    fi
  done

  # Core System/Library subset for headless naios/core
  for sub in LaunchDaemons LaunchAgents Sandbox Security DirectoryServices OpenDirectory \
             CoreServices/SystemVersion.plist; do
    if [[ -e "$WORK_MNT/src_sys/System/Library/$sub" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/Library/$sub" "$stage/sys/System/Library/$sub" \
        '*.lproj' 'Resources/*.car' 'Resources/*.icns' \
        'Resources/*.tiff' 'Resources/*.png' 'Resources/*.mov'
    fi
  done
  for fs in apfs.fs lifs.fs virtiofs.fs devfs.fs; do
    if [[ -e "$WORK_MNT/src_sys/System/Library/Filesystems/$fs" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/Library/Filesystems/$fs" \
        "$stage/sys/System/Library/Filesystems/$fs"
    fi
  done

  # Install nai-agent + nai-netinit + /etc/rc.server bootstrap hook so the VM is immediately
  # reachable via `dial.sock` (`DIAL tcp 9900`) for `exec` / mounts in ~2s with ONLY 2 resident
  # processes (launchd + nai-agent) — zero configd, zero LaunchDaemons bloat.
  local agent_bin="$(dirname "$NAI_VMM")/nai-agent"
  if [[ -x "$agent_bin" ]]; then
    echo "[naios-mkrootfs] installing nai-agent + nai-netinit + /etc/rc.server bootstrap..."
    cp "$agent_bin" "$stage/sys/usr/bin/nai-agent"
    chmod 755 "$stage/sys/usr/bin/nai-agent"

    # Build tiny arm64 helper that calls IONetworkStack::setProperties(RegisterInterfaceAll)
    # so AppleVirtIONetwork gets BSD name `en0` in <1ms without running configd.
    cat > "$stage/nai-netinit.c" <<'NAI_NETINIT_C'
#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkStack.h>

int main(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IONetworkStack"));
    if (!svc) {
        fprintf(stderr, "nai-netinit: IONetworkStack not found\n");
        return 1;
    }
    int cmd = kIONetworkStackRegisterInterfaceAll;
    CFNumberRef num = CFNumberCreate(NULL, kCFNumberIntType, &cmd);
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        NULL, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(dict, CFSTR(kIONetworkStackUserCommandKey), num);
    kern_return_t kr = IORegistryEntrySetCFProperties(svc, dict);
    CFRelease(dict);
    CFRelease(num);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "nai-netinit: IORegistryEntrySetCFProperties failed: 0x%x\n", kr);
        return 2;
    }
    return 0;
}
NAI_NETINIT_C
    cat > "$stage/nai-netinit.entitlements" <<'NAI_NETINIT_ENT'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.networking.ionetworkstack.user-client</key>
  <true/>
</dict>
</plist>
NAI_NETINIT_ENT
    clang -O2 -arch arm64 "$stage/nai-netinit.c" \
      -framework IOKit -framework CoreFoundation \
      -o "$stage/sys/usr/bin/nai-netinit"
    codesign -f -s - --entitlements "$stage/nai-netinit.entitlements" "$stage/sys/usr/bin/nai-netinit" >/dev/null 2>&1
    chmod 755 "$stage/sys/usr/bin/nai-netinit"

    cat > "$stage/sys/usr/bin/nai-init.sh" <<'NAI_INIT_EOF'
#!/bin/sh
exec >/dev/console 2>&1
echo "[naios] nai-init starting (pid=$$)"
/sbin/ifconfig lo0 127.0.0.1 up 2>/dev/null || true
/usr/bin/nai-netinit || true
for i in 1 2 3 4 5 6 7 8 9 10; do
  if /sbin/ifconfig en0 >/dev/null 2>&1; then
    /sbin/ifconfig en0 10.0.2.15 netmask 255.255.255.0 up
    /sbin/route -n add default 10.0.2.2 >/dev/null 2>&1 || true
    echo "[naios] en0 UP: $(/sbin/ifconfig en0 | grep 'inet ')"
    break
  fi
  /bin/sleep 0.1
done
echo "[naios] launching /usr/bin/nai-agent --listen 0.0.0.0:9900"
exec /usr/bin/nai-agent --listen 0.0.0.0:9900
NAI_INIT_EOF
    chmod 755 "$stage/sys/usr/bin/nai-init.sh"

    # launchd's built-in `rc.server` early-boot task runs `/etc/rc.server` directly without
    # needing /System/Library/xpc/launchd.plist or root-owned LaunchDaemons plists.
    mkdir -p "$stage/data/private/etc"
    cat > "$stage/data/private/etc/rc.server" <<'NAI_RC_EOF'
#!/bin/sh
echo "[naios] /etc/rc.server invoked (pid=$$)" >/dev/console 2>&1
(/bin/sh /usr/bin/nai-init.sh </dev/null >/dev/console 2>&1 &)
exit 0
NAI_RC_EOF
    chmod 755 "$stage/data/private/etc/rc.server"
  fi

  # Hard sanity assertions: /sbin/launchd and /usr/lib/dyld must both be present in staging!
  for req in sbin/launchd usr/lib/dyld; do
    if [[ ! -f "$stage/sys/$req" ]]; then
      echo "[naios-mkrootfs] FATAL: required binary missing from staging: $req" >&2
      exit 1
    fi
  done

  # Preserve top-level symlinks and bridge writable Data volume paths via symlinks
  # (APFS firmlinks require Apple-internal APFS_FIRMLINK inodes, whereas symlinks to
  # /System/Volumes/Data/<path> work cleanly on unsealed System volumes as soon as
  # launchd mount-phase-1 mounts Data).
  for link in etc tmp var; do
    if [[ -L "$WORK_MNT/src_sys/$link" ]]; then
      ln -sfn "$(readlink "$WORK_MNT/src_sys/$link")" "$stage/sys/$link"
    fi
  done
  mkdir -p "$stage/sys/cores" "$stage/sys/dev" "$stage/sys/pkg" "$stage/sys/private" \
           "$stage/sys/System/Volumes/Data" "$stage/sys/System/Volumes/Preboot" \
           "$stage/sys/System/Volumes/VM" "$stage/sys/System/Volumes/Hardware" \
           "$stage/sys/System/Volumes/xarts" "$stage/sys/System/Volumes/iSCPreboot"
  ln -sfn "/System/Volumes/Data/private/var" "$stage/sys/private/var"
  ln -sfn "/System/Volumes/Data/private/etc" "$stage/sys/private/etc"
  ln -sfn "/System/Volumes/Data/private/tmp" "$stage/sys/private/tmp"
  ln -sfn "/System/Volumes/Data/Applications" "$stage/sys/Applications"
  ln -sfn "/System/Volumes/Data/Library" "$stage/sys/Library"
  ln -sfn "/System/Volumes/Data/Users" "$stage/sys/Users"
  ln -sfn "/System/Volumes/Data/Volumes" "$stage/sys/Volumes"
  ln -sfn "/System/Volumes/Data/opt" "$stage/sys/opt"
  ln -sfn "/System/Volumes/Data/usr/local" "$stage/sys/usr/local"

  echo "[naios-mkrootfs] stripping x86_64 slices from universal Mach-O binaries in host staging..."
  local thinned=0
  while IFS= read -r -d '' bin; do
    # Never touch /usr/lib/dyld or /sbin/launchd
    case "$bin" in
      */usr/lib/dyld|*/sbin/launchd) continue ;;
    esac
    local archs
    archs="$(lipo -archs "$bin" 2>/dev/null || true)"
    if [[ "$archs" == *"x86_64"* && "$archs" == *" "* ]]; then
      if lipo -remove x86_64 "$bin" -output "${bin}.thin" 2>/dev/null; then
        mv -f "${bin}.thin" "$bin"
        thinned=$((thinned + 1))
      else
        rm -f "${bin}.thin"
      fi
    fi
  done < <(find "$stage/sys/bin" "$stage/sys/sbin" "$stage/sys/usr/bin" \
                "$stage/sys/usr/sbin" "$stage/sys/usr/libexec" "$stage/sys/usr/lib" \
                -type f \( -perm +0111 -o -name '*.dylib' \) -print0 2>/dev/null)
  echo "[naios-mkrootfs] stripped x86_64 from $thinned universal binaries (preserving arm64e/arm64 slices)"

  # Stage minimal Preboot: ONLY <UUID>/boot/ (kernelcache + devicetree + trustcache + active = ~23 MB)
  echo "[naios-mkrootfs] staging minimal Preboot (boot objects only)..."
  local uuid_dir
  uuid_dir="$(find "$WORK_MNT/src_preboot" -mindepth 1 -maxdepth 1 -type d -name '*-*-*-*-*' -print -quit 2>/dev/null || true)"
  if [[ -n "$uuid_dir" ]]; then
    local uuid_name
    uuid_name="$(basename "$uuid_dir")"
    mkdir -p "$stage/preboot/$uuid_name"
    rsync -a --no-owner --no-group "$uuid_dir/boot" "$stage/preboot/$uuid_name/" 2>/dev/null || true
    [[ -d "$uuid_dir/System" ]] && rsync -a --no-owner --no-group "$uuid_dir/System" "$stage/preboot/$uuid_name/" 2>/dev/null || true
    if [[ "$WITH_OS_CRYPTEX" -eq 1 && -d "$uuid_dir/cryptex1/current" ]]; then
      echo "[naios-mkrootfs] staging os.dmg (dyld_shared_cache) cryptex + Cryptexes mount roots into Preboot..."
      mkdir -p "$stage/preboot/Cryptexes/OS" \
               "$stage/preboot/Cryptexes/App" \
               "$stage/preboot/Cryptexes/ExclaveOS" \
               "$stage/preboot/Cryptexes/Rosetta" \
               "$stage/preboot/Cryptexes/Incoming/OS" \
               "$stage/preboot/Cryptexes/Incoming/App" \
               "$stage/preboot/com.apple.security.cryptexd"
      mkdir -p "$stage/preboot/$uuid_name/cryptex1/current"
      for f in os.dmg os.dmg.root_hash os.dmg.trustcache BuildManifest.plist RestoreVersion.plist SystemVersion.plist; do
        [[ -e "$uuid_dir/cryptex1/current/$f" ]] && cp -c "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || \
          cp "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || true
      done
      for f in "$uuid_dir/cryptex1/current"/apticket*.im4m; do
        [[ -e "$f" ]] && cp "$f" "$stage/preboot/$uuid_name/cryptex1/current/" 2>/dev/null || true
      done
    fi
  fi

  # Stage minimal Data volume
  mkdir -p "$stage/data/private/etc" "$stage/data/private/var/db/timezone" \
           "$stage/data/private/var/run" "$stage/data/private/var/tmp" \
           "$stage/data/private/var/log/com.apple.xpc.launchd" \
           "$stage/data/private/tmp" "$stage/data/Library/LaunchDaemons" \
           "$stage/data/Library/Preferences" "$stage/data/Users/admin" \
           "$stage/data/Volumes" "$stage/data/Applications" \
           "$stage/data/opt" "$stage/data/usr/local"
  rsync -a --no-owner --no-group "$WORK_MNT/src_data/private/etc/" "$stage/data/private/etc/" 2>/dev/null || true
  rsync -a --no-owner --no-group "$WORK_MNT/src_data/private/var/db/dslocal/" "$stage/data/private/var/db/dslocal/" 2>/dev/null || true
  rsync -a --no-owner --no-group "$WORK_MNT/src_data/Users/admin/.ssh/" "$stage/data/Users/admin/.ssh/" 2>/dev/null || true

  # Now create a clean sparse raw disk image (default 64 GiB virtual capacity) with the exact
  # Apple Silicon vmapple GPT layout required by Ambrosia:
  #   p1 = Apple_APFS_ISC (LBA 40..1024040, byte-copied from source — only ~5.4 MB non-zero)
  #   p2 = Apple_APFS     (LBA 1024040..end-34, freshly formatted 3-volume APFS container)
  echo "[naios-mkrootfs] creating fresh ${VIRTUAL_SIZE_GIB} GiB sparse disk with Apple_APFS_ISC + APFS..."
  local total_bytes=$((VIRTUAL_SIZE_GIB * 1024 * 1024 * 1024))
  truncate -s "$total_bytes" "$work_img"

  # Copy p1 (Apple_APFS_ISC, 524,288,000 bytes at offset 40*512) from source image
  dd if="$SOURCE_IMG" of="$work_img" bs=4096 skip=5 seek=5 count=128000 conv=notrunc,sparse status=none

  # Write clean Protective MBR + Primary/Backup GPT with p1=Apple_APFS_ISC and p2=Apple_APFS
  python3 - "$work_img" "$total_bytes" <<'PYEOF'
import struct, sys, uuid, zlib

path, total_bytes = sys.argv[1], int(sys.argv[2])
sectors = total_bytes // 512
p1_start, p1_end = 40, 40 + 1024000 - 1
p2_start, p2_end = 1024040, sectors - 34

def guid_le(s):
    return uuid.UUID(s).bytes_le

# Protective MBR
mbr = bytearray(512)
mbr[446:462] = struct.pack('<B3sB3sII', 0x00, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1, min(sectors - 1, 0xFFFFFFFF))
mbr[510:512] = b'\x55\xaa'

# Partition entries (128 * 128 bytes)
entries = bytearray(128 * 128)
def put_entry(idx, type_guid, start_lba, end_lba, name):
    e = bytearray(128)
    e[0:16] = guid_le(type_guid)
    e[16:32] = uuid.uuid4().bytes_le
    struct.pack_into('<QQQ', e, 32, start_lba, end_lba, 0)
    enc = name.encode('utf-16le')[:72]
    e[56:56+len(enc)] = enc
    entries[idx*128:(idx+1)*128] = e

put_entry(0, '69646961-6700-11AA-AA11-00306543ECAC', p1_start, p1_end, 'iBootSystemContainer')
put_entry(1, '7C3457EF-0000-11AA-AA11-00306543ECAC', p2_start, p2_end, 'Container')
entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
disk_guid = uuid.uuid4().bytes_le

def make_hdr(my_lba, alt_lba, entries_lba):
    h = bytearray(92)
    struct.pack_into('<8sIIIIQQQQ16sQIII', h, 0,
        b'EFI PART', 0x00010000, 92, 0, 0,
        my_lba, alt_lba, 34, sectors - 34,
        disk_guid, entries_lba, 128, 128, entries_crc)
    crc = zlib.crc32(h) & 0xFFFFFFFF
    struct.pack_into('<I', h, 16, crc)
    return h + bytes(512 - 92)

pri_hdr = make_hdr(1, sectors - 1, 2)
sec_hdr = make_hdr(sectors - 1, 1, sectors - 33)

with open(path, 'r+b') as f:
    f.seek(0)
    f.write(mbr)
    f.write(pri_hdr)
    f.write(entries)
    f.seek((sectors - 33) * 512)
    f.write(entries)
    f.write(sec_hdr)
PYEOF

  # Detach source image BEFORE attaching work_img so p1 (Apple_APFS_ISC) never collides
  # with the source container's APFS UUID on the host!
  diskutil unmount force "/dev/$src_sys" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_sys" || true
  diskutil unmount force "/dev/$src_preboot" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_preboot" || true
  diskutil unmount force "/dev/$src_data" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_data" || true
  hdiutil detach "$SRC_DEV" >/dev/null 2>&1 || true
  SRC_DEV=""

  ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"
  # Format p2 as an empty APFS container (-C), then add System (role S) + Data (role D, grouped) + Preboot (role B)
  local raw_p2="/dev/r${ATTACHED_DEV#/dev/}s2"
  newfs_apfs -C "$raw_p2" >/dev/null
  # Re-attach so diskutil discovers the freshly formatted APFS container on p2
  hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1 || true
  ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"
  local dst_isc_cont dst_cont
  dst_isc_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS_ISC/{print $4; exit}')"
  dst_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  # In Apple APFS, the Volume Group UUID is the Data volume's UUID: create Data FIRST,
  # then add System with -groupWith Data so Ambrosia sees a genuine APFS Volume Group.
  diskutil apfs addVolume "$dst_cont" APFS "Data" -role D -nomount >/dev/null
  local dst_data
  dst_data="$(find_volume_by_role "$dst_cont" "Data")"
  diskutil apfs addVolume "$dst_cont" APFS "naiOS-System" -role S -groupWith "$dst_data" -nomount >/dev/null
  diskutil apfs addVolume "$dst_cont" APFS "Preboot" -role B -nomount >/dev/null
  diskutil apfs addVolume "$dst_cont" APFS "VM" -role V -nomount >/dev/null
  local dst_sys dst_preboot dst_vg_uuid
  dst_sys="$(find_volume_by_role "$dst_cont" "System")"
  dst_preboot="$(find_volume_by_role "$dst_cont" "Preboot")"
  dst_vg_uuid="$(diskutil info "/dev/$dst_data" | awk '/Volume UUID:/{print $NF; exit}')"
  echo "[naios-mkrootfs] target Volume Group (Data) UUID: $dst_vg_uuid"

  mkdir -p "$WORK_MNT/dst_sys" "$WORK_MNT/dst_data" "$WORK_MNT/dst_preboot" "$WORK_MNT/dst_isc"
  diskutil unmount "/dev/$dst_sys" >/dev/null 2>&1 || true
  diskutil unmount "/dev/$dst_data" >/dev/null 2>&1 || true
  diskutil unmount "/dev/$dst_preboot" >/dev/null 2>&1 || true
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_sys" "/dev/$dst_sys" >/dev/null
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_data" "/dev/$dst_data" >/dev/null
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_preboot" "/dev/$dst_preboot" >/dev/null
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_isc" "/dev/${dst_isc_cont}s1" >/dev/null

  echo "[naios-mkrootfs] writing staged volumes cleanly into fresh APFS container..."
  rsync -a --no-owner --no-group "$stage/sys/" "$WORK_MNT/dst_sys/"
  rsync -a --no-owner --no-group "$stage/data/" "$WORK_MNT/dst_data/"

  # Map Preboot & iSCPreboot LocalPolicy to the new APFS Volume Group UUID
  local src_uuid_dir
  src_uuid_dir="$(find "$stage/preboot" -mindepth 1 -maxdepth 1 -type d -name '*-*-*-*-*' -print -quit 2>/dev/null || true)"
  if [[ -n "$src_uuid_dir" && -n "$dst_vg_uuid" ]]; then
    local src_uuid_name
    src_uuid_name="$(basename "$src_uuid_dir")"
    mkdir -p "$WORK_MNT/dst_preboot/$dst_vg_uuid"
    rsync -a --no-owner --no-group "$src_uuid_dir/" "$WORK_MNT/dst_preboot/$dst_vg_uuid/"
    if [[ -d "$stage/preboot/Cryptexes" ]]; then
      rsync -a --no-owner --no-group "$stage/preboot/Cryptexes" "$WORK_MNT/dst_preboot/"
    fi
    if [[ -d "$stage/preboot/com.apple.security.cryptexd" ]]; then
      rsync -a --no-owner --no-group "$stage/preboot/com.apple.security.cryptexd" "$WORK_MNT/dst_preboot/"
    fi
    if [[ -d "$WORK_MNT/dst_isc/$src_uuid_name/LocalPolicy" && "$src_uuid_name" != "$dst_vg_uuid" ]]; then
      mkdir -p "$WORK_MNT/dst_isc/$dst_vg_uuid"
      rsync -a --no-owner --no-group "$WORK_MNT/dst_isc/$src_uuid_name/" "$WORK_MNT/dst_isc/$dst_vg_uuid/"
    fi
  else
    rsync -a --no-owner --no-group "$stage/preboot/" "$WORK_MNT/dst_preboot/"
  fi

  echo "[naios-mkrootfs] core-unsealed APFS usage:"
  du -sh "$WORK_MNT/dst_sys" "$WORK_MNT/dst_data" "$WORK_MNT/dst_preboot" "$WORK_MNT/dst_isc"
  # Flush all dirty APFS buffers cleanly before unmounting (never force-unmount first!)
  sync
  diskutil unmount "/dev/${dst_isc_cont}s1" >/dev/null 2>&1 || diskutil unmount force "/dev/${dst_isc_cont}s1" >/dev/null 2>&1 || true
  diskutil unmount "/dev/$dst_sys" >/dev/null 2>&1 || diskutil unmount force "/dev/$dst_sys" >/dev/null 2>&1 || true
  diskutil unmount "/dev/$dst_data" >/dev/null 2>&1 || diskutil unmount force "/dev/$dst_data" >/dev/null 2>&1 || true
  diskutil unmount "/dev/$dst_preboot" >/dev/null 2>&1 || diskutil unmount force "/dev/$dst_preboot" >/dev/null 2>&1 || true
  sync
  hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1 || { sleep 1; hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1; } || hdiutil detach -force "$ATTACHED_DEV" >/dev/null 2>&1 || true
  ATTACHED_DEV=""

  echo "[naios-mkrootfs] importing core-unsealed image -> $out_obd (compression=$COMPRESSION)"
  rm -f "$out_obd"
  "$NAI_VMM" \
    --import-raw "$work_img" \
    --import-out "$out_obd" \
    --import-compression "$COMPRESSION"

  if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
    rm -f "$work_img"
  fi
  echo "[naios-mkrootfs] DONE:"
  ls -lh "$out_obd"
}

case "$MODE" in
  ssv-intact) build_ssv_intact ;;
  core-unsealed) build_core_unsealed ;;
  *) echo "ERROR: unknown mode '$MODE' (expected ssv-intact or core-unsealed)" >&2; exit 1 ;;
esac
