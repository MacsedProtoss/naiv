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
#   gui-unsealed  : Unsealed 3-volume APFS container with pruned macOS 27 GUI userland
#                   (WindowServer + Metal ParavirtGPU + AppKit/SkyLight/CoreUI + minimal
#                   launchd.plist whitelist + auto-login admin + Terminal.app + nai-agent).
#   preboot-base  : Layer 0 shared base containing GPT + Apple_APFS_ISC + empty APFS container
#                   with Preboot (kernelcache + 2.7 GiB os.dmg dyld_shared_cache).
#   layered       : Builds the full 3-layer OverlayBD stack in one pass:
#                     Layer 0: naios-27-preboot.<comp>.obd (Preboot + os.dmg)
#                     Layer 1: naios-27-core.<comp>.obd    (delta over Layer 0: headless core)
#                     Layer 2: naios-27-gui.<comp>.obd     (delta over Layer 1: GUI desktop)
#
# Uses ONLY upstream OverlayBD native `zfile` compression (`nai-vmm --import-raw`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAI_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SOURCE_IMG="${HOME}/.nai/cache/macos-golden-gate-base/disk-prepared.img"
OUT_DIR="/tmp/naios-build"
OS_TAG="27"
MODE="ssv-intact"
COMPRESSION="zstd"
VIRTUAL_SIZE_GIB=64
NAI_VMM="${NAI_ROOT}/target/release/nai-vmm"
KEEP_HOMEBREW=0
KEEP_DEVELOPER=0
EXTRACT_DYLD_CACHE=1
WITH_OS_CRYPTEX=0
BASE_RAW=""
KERNELCACHE_IMG=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]
  --source <path>         Source raw macOS disk image (default: $SOURCE_IMG)
  --out-dir <dir>         Output directory (default: $OUT_DIR)
  --os-tag <tag>          OS version tag for output artifact names (default: $OS_TAG, e.g. 26.5 or 27)
  --mode <mode>           ssv-intact | core-unsealed | gui-unsealed | preboot-base | layered (default: $MODE)
  --compression <algo>    zstd | lz4 | none (default: $COMPRESSION)
  --virtual-size-gib <N>  Virtual disk size in GiB for unsealed/layered modes (default: $VIRTUAL_SIZE_GIB)
  --nai-vmm <path>        Path to nai-vmm binary (default: $NAI_VMM)
  --base-raw <path>       Base raw image to CoW-clone and diff against (produces incremental OverlayBD layer)
  --kernelcache <path>    Custom IM4P kernelcache to install into Preboot (default: source image's stock kernelcache)
  --keep-homebrew         Keep /opt/homebrew on Data volume
  --keep-developer        Keep /Library/Developer on Data volume
  --no-dyld-cache         Skip exporting standalone A1.3 dyld-cache.obd
  --with-os-cryptex       Include os.dmg (dyld_shared_cache) in Preboot for standalone core-unsealed boot
  --keep-raw              Keep intermediate raw disk image(s) in --out-dir
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) SOURCE_IMG="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --os-tag) OS_TAG="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --compression) COMPRESSION="$2"; shift 2 ;;
    --virtual-size-gib) VIRTUAL_SIZE_GIB="$2"; shift 2 ;;
    --nai-vmm) NAI_VMM="$2"; shift 2 ;;
    --base-raw) BASE_RAW="$2"; shift 2 ;;
    --kernelcache) KERNELCACHE_IMG="$2"; shift 2 ;;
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
if [[ -n "$KERNELCACHE_IMG" && ! -f "$KERNELCACHE_IMG" ]]; then
  echo "ERROR: custom kernelcache not found: $KERNELCACHE_IMG" >&2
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

mount_apfs_ro() {
  local dev="$1"
  local mp="$2"
  local _try
  for _try in 1 2 3 4 5 6; do
    # macOS diskarbitrationd / DiskUtility may temporarily auto-mount APFS Preboot/System
    # volumes right after hdiutil attach, causing mount_apfs errno 75 (EALREADY/EBUSY).
    diskutil unmount force "$dev" >/dev/null 2>&1 || true
    if mount -t apfs -o rdonly,nobrowse "$dev" "$mp" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  diskutil unmount force "$dev" >/dev/null 2>&1 || true
  mount -t apfs -o rdonly,nobrowse "$dev" "$mp"
}

build_ssv_intact() {
  local work_img="$OUT_DIR/work-ssv-intact.raw"
  local out_obd="$OUT_DIR/naios-${OS_TAG}-ssv-intact.${COMPRESSION}.obd"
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

  if [[ "$EXTRACT_DYLD_CACHE" -eq 1 && ! -f "$OUT_DIR/dyld-cache-${OS_TAG}.${COMPRESSION}.obd" ]]; then
    local os_dmg
    os_dmg="$(find "$WORK_MNT/preboot" -maxdepth 4 -name 'os.dmg' -print -quit 2>/dev/null || true)"
    if [[ -n "$os_dmg" ]]; then
      echo "[naios-mkrootfs] exporting A1.3 dyld-cache from $os_dmg"
      "$NAI_VMM" \
        --import-raw "$os_dmg" \
        --import-out "$OUT_DIR/dyld-cache-${OS_TAG}.${COMPRESSION}.obd" \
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
  # Builds a fresh sparse APFS image containing:
  #   - Stripped System volume (naios/core or naios/gui whitelist + lipo -thin arm64e)
  #   - Clean Data volume (minimal /private/etc, /private/var, Firmlink targets; auto-login for gui)
  #   - Minimal Preboot (< 35 MiB: kernelcache + boot objects; + os.dmg when --with-os-cryptex)
  local is_gui=0
  local flavor="core"
  if [[ "$MODE" == "gui-unsealed" ]]; then
    is_gui=1
    flavor="gui"
    WITH_OS_CRYPTEX=1
  fi
  local work_img="$OUT_DIR/work-${flavor}-unsealed.raw"
  local out_obd="$OUT_DIR/naios-${OS_TAG}-${flavor}.${COMPRESSION}.obd"
  rm -f "$work_img"

  local is_root=0
  local rsync_owner_flags=(--no-owner --no-group)
  if [[ "$(id -u)" -eq 0 ]]; then
    is_root=1
    rsync_owner_flags=()
    echo "[naios-mkrootfs] running as root: preserving native APFS uid/gid, setuid/setgid modes, and 04511/0440 system files (sudo, sudoers, security_authtrampoline)"
  else
    echo "[naios-mkrootfs] WARNING: running without sudo — APFS ownership will be 99:99 until first-boot fixup and root-only files (sudo, sudoers, security_authtrampoline) will be skipped. Re-run with sudo for full native fidelity." >&2
  fi

  echo "[naios-mkrootfs] attaching source image read-only: $SOURCE_IMG"
  SRC_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -readonly -nobrowse -noverify -nomount "$SOURCE_IMG" | head -n 1 | awk '{print $1}')"
  local src_cont
  src_cont="$(diskutil list "$SRC_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  local src_sys src_preboot src_data
  src_sys="$(find_volume_by_role "$src_cont" "System")"
  src_preboot="$(find_volume_by_role "$src_cont" "Preboot")"
  src_data="$(find_volume_by_role "$src_cont" "Data")"

  mkdir -p "$WORK_MNT/src_sys" "$WORK_MNT/src_preboot" "$WORK_MNT/src_data"
  mount_apfs_ro "/dev/$src_sys" "$WORK_MNT/src_sys"
  mount_apfs_ro "/dev/$src_preboot" "$WORK_MNT/src_preboot"
  mount_apfs_ro "/dev/$src_data" "$WORK_MNT/src_data"

  # Export standalone A1.3 dyld-cache if not already exported
  if [[ "$EXTRACT_DYLD_CACHE" -eq 1 && ! -f "$OUT_DIR/dyld-cache-${OS_TAG}.${COMPRESSION}.obd" ]]; then
    local os_dmg
    os_dmg="$(find "$WORK_MNT/src_preboot" -maxdepth 4 -name 'os.dmg' -print -quit 2>/dev/null || true)"
    if [[ -n "$os_dmg" ]]; then
      echo "[naios-mkrootfs] exporting A1.3 dyld-cache from $os_dmg"
      "$NAI_VMM" \
        --import-raw "$os_dmg" \
        --import-out "$OUT_DIR/dyld-cache-${OS_TAG}.${COMPRESSION}.obd" \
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
  # When running as root (sudo), preserves full uid/gid ownership and 0o7777 mode bits (including
  # setuid/setgid/sticky and directory permissions) and copies root-only 04511/04711/0440 files.
  copy_tree_safe() {
    local src="$1" dst="$2"
    shift 2
    python3 - "$src" "$dst" "$@" <<'PYCOPY'
import fnmatch, os, shutil, stat, sys

src, dst = sys.argv[1], sys.argv[2]
excludes = sys.argv[3:]
is_root = (os.geteuid() == 0)

def is_excluded(rel, name):
    for pat in excludes:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) or rel == pat or rel.startswith(pat + '/'):
            return True
    return False

def apply_meta(d, st, is_link=False):
    if is_root:
        try:
            os.lchown(d, st.st_uid, st.st_gid)
        except OSError:
            pass
    if not is_link:
        mode = (st.st_mode & 0o7777) if is_root else (st.st_mode & 0o777)
        try:
            os.chmod(d, mode)
        except OSError:
            pass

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
            apply_meta(d, st, is_link=True)
        except OSError:
            pass
    elif stat.S_ISREG(st.st_mode):
        try:
            if os.path.lexists(d):
                os.unlink(d)
            shutil.copyfile(s, d)
            apply_meta(d, st, is_link=False)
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
    dir_meta = []
    try:
        dir_meta.append((dst, os.lstat(src)))
    except OSError:
        pass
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
                    dir_meta.append((d_dir, os.lstat(s_dir)))
                    kept_dirs.append(dn)
                except OSError:
                    pass
        dirs[:] = kept_dirs
        for fn in files:
            rel = f"{rel_root}/{fn}" if rel_root else fn
            if is_excluded(rel, fn):
                continue
            copy_one(os.path.join(root, fn), os.path.join(dst, rel))
    # Apply directory ownership & permissions bottom-up so read-only dirs (e.g. 0555)
    # do not block populating their children.
    for d_dir, st in reversed(dir_meta):
        apply_meta(d_dir, st, is_link=False)
PYCOPY
  }

  # Preserve System/Cryptexes symlinks (OS -> ../../System/Volumes/Preboot/Cryptexes/OS, etc.)
  copy_tree_safe "$WORK_MNT/src_sys/System/Cryptexes" "$stage/sys/System/Cryptexes"

  echo "[naios-mkrootfs] staging stripped naios/core System whitelist on host..."
  for d in bin sbin; do
    copy_tree_safe "$WORK_MNT/src_sys/$d" "$stage/sys/$d"
  done

  # /usr (excluding standalone 154M, libexec which uses a tight headless allowlist below,
  # and hardware firmware / NLP models / docs in share).
  # In gui-unsealed mode, keep share/icu/icudt*.dat and share/locale because opendirectoryd
  # (PlistFile.bundle SQLite ICU collation) and AppKit require icudt78l.dat.
  local usr_extra_excludes=()
  if [[ "$is_gui" -eq 0 ]]; then
    usr_extra_excludes=(share/i18n share/locale 'share/icu/icudt*.dat')
  fi
  copy_tree_safe "$WORK_MNT/src_sys/usr" "$stage/sys/usr" \
    standalone libexec \
    share/doc share/man share/emacs share/vim \
    share/tokenizer share/firmware share/morphun \
    share/langid share/cups share/germantok \
    ${usr_extra_excludes[@]+"${usr_extra_excludes[@]}"} \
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
    amfid syspolicyd taskgated trustd secinitd secd SecurityAgent authopen security_authtrampoline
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
             LifecyclePolicy RunningBoard \
             CoreServices/SystemVersion.plist CoreServices/SystemVersionCompat.plist; do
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

  if [[ "$is_gui" -eq 1 ]]; then
    echo "[naios-mkrootfs] staging pruned macOS 27 GUI userland (WindowServer + ParavirtGPU + AppKit)..."
    local gui_libexec=(
      hidd lsd runningboardd displaypolicyd colorsync.displayservices pboard
      securityd_system trustdFileHelper coreauthd containermanagerd_system
      containermanagerd usermanagerd diskarbitrationd pkd swcd
      ApplicationFirewall AirPlayXPCHelper
      nehelper colorsyncd corebrightnessd logd_helper storagekitd
    )
    for item in "${gui_libexec[@]}"; do
      if [[ -e "$WORK_MNT/src_sys/usr/libexec/$item" || -L "$WORK_MNT/src_sys/usr/libexec/$item" ]]; then
        copy_tree_safe "$WORK_MNT/src_sys/usr/libexec/$item" "$stage/sys/usr/libexec/$item"
      fi
    done

    # Language ID tables required by configd / NetworkExtension (27 MiB)
    if [[ -d "$WORK_MNT/src_sys/usr/share/langid" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/usr/share/langid" "$stage/sys/usr/share/langid"
    fi

    # VM Metal / OpenGL userspace bundles ONLY (1+2 MiB vs 337 MiB of bare-metal AGX bundles)
    mkdir -p "$stage/sys/System/Library/Extensions"
    for ext in AppleParavirtGPUMetalIOGPUFamily.bundle AppleMetalOpenGLRenderer.bundle; do
      if [[ -e "$WORK_MNT/src_sys/System/Library/Extensions/$ext" ]]; then
        copy_tree_safe "$WORK_MNT/src_sys/System/Library/Extensions/$ext" \
          "$stage/sys/System/Library/Extensions/$ext"
      fi
    done

    # Core GUI support trees (ColorSync, Keyboard Layouts, Input Methods, CoreImage, SystemConfiguration, UserEventPlugins)
    for sub in ColorSync "Keyboard Layouts" "Input Methods" CoreImage SystemConfiguration \
               UserEventPlugins "User Template" ImageIO; do
      if [[ -e "$WORK_MNT/src_sys/System/Library/$sub" ]]; then
        copy_tree_safe "$WORK_MNT/src_sys/System/Library/$sub" "$stage/sys/System/Library/$sub"
      fi
    done

    # Pruned CoreServices (keep loginwindow, SystemAppearance, Dock, WindowManager, SystemUIServer, Finder, coreservicesd, etc.)
    copy_tree_safe "$WORK_MNT/src_sys/System/Library/CoreServices" "$stage/sys/System/Library/CoreServices" \
      'RawCamera.bundle' 'RawCameraSupport.bundle' 'BluetoothUIService.app' \
      'Setup Assistant.app' 'RemoteManagement' 'ManagedClient.app' \
      'Certificate Assistant.app' 'Software Update.app' 'Siri.app' 'Spotlight.app' \
      'Feedback Assistant.app' 'Diagnostics Reporter.app' 'Problem Reporter.app' \
      'ReportPanic.app' 'CoreLocationAgent.app' 'AirPlayUIAgent.app' \
      'Photo Library Migration Utility.app' 'Install in Progress.app'

    # Pruned Frameworks (drop heavy ML/Vision/Audio/Maps/Photos/Ruby/CreateML/Store/Virtualization resources)
    copy_tree_safe "$WORK_MNT/src_sys/System/Library/Frameworks" "$stage/sys/System/Library/Frameworks" \
      'Vision.framework' 'Ruby.framework' 'CreateML.framework' 'CreateMLComponents.framework' \
      'MetalPerformancePrimitives.framework' \
      'PHASE.framework' 'SoundAnalysis.framework' 'OpenCL.framework' 'CoreTelephony.framework' \
      'FinanceKit.framework' 'MusicUnderstanding.framework' 'RealityKit.framework' \
      'MapKit.framework' 'Photos.framework' 'PhotosUI.framework' 'Speech.framework' \
      'StoreKit.framework' 'GameController.framework' 'WidgetKit.framework' \
      'Intents.framework' 'HomeKit.framework' 'HealthKit.framework' 'PassKit.framework' \
      'ManagedAppDistribution.framework' 'Virtualization.framework' \
      'CompositorServices.framework' 'CoreLocation.framework'

    # Pruned PrivateFrameworks (drop ~4.5 GiB of ML/Vision/AR/Speech/TTS/Emoji/Siri/Media/Photos/Maps/3D bloat)
    copy_tree_safe "$WORK_MNT/src_sys/System/Library/PrivateFrameworks" "$stage/sys/System/Library/PrivateFrameworks" \
      'MediaAnalysis*' 'CoreRE*' 'VisualLookUp*' 'CoreEmoji*' 'EmbeddingCore*' 'CoreFP*' \
      'CVNLP*' 'CoreSceneUnderstanding*' 'TextToSpeech*' 'VisionCore*' 'CoreHandwriting*' \
      'TextRecognition*' 'VoiceServices*' 'Siri*' 'Assistant*' 'Intelligence*' 'Generative*' \
      'Photos*' 'Photo*' 'Biome*' 'Spotlight*' 'Trial*' 'Tips*' 'Weather*' 'Stocks*' 'News*' \
      'HomeKit*' 'Music*' 'Podcasts*' 'TV*' 'Maps*' 'GeoServices*' 'PassKit*' 'Finance*' \
      'Health*' 'Fitness*' 'GameCenter*' 'ScreenTime*' 'FamilyCircle*' 'CloudPhoto*' \
      'CoreSpeech*' 'Speech*' 'Translation*' 'NaturalLanguage*' 'Proactive*' 'Personalization*' \
      'Suggestions*' 'CoreSuggestions*' 'Relevance*' 'CoreKnowledge*' 'Knowledge*' 'Search*' \
      'Parsec*' 'Mail*' 'Messages*' 'IMCore*' 'IMShared*' 'ChatKit*' 'FaceTime*' 'Telephony*' \
      'CallHistory*' 'Contacts*' 'Calendar*' 'Reminder*' 'Notes*' 'Books*' 'Safari*' \
      'AppleMediaServices*' 'StoreServices*' 'CommerceKit*' 'SoftwareUpdate*' \
      'MobileSoftwareUpdate*' 'SetupAssistant*' 'BridgeOS*' 'Biometric*' 'AppleID*' \
      'CloudKit*' 'iCloud*' 'FindMy*' 'FMF*' 'AOS*' 'AppleAccount*' 'CoreDuet*' 'Duet*' \
      'Powerlog*' 'PerfPower*' 'Signpost*' 'Diagnostic*' 'CrashReporter*' 'Analytics*' \
      'DifferentialPrivacy*' 'CoreML*' 'Espresso*' 'ANE*' 'Monarch*' 'Morphun*' 'CoreNLP*' \
      'Linguistic*' 'Lexicon*' 'ProofReader*' 'DataDetectors*' 'Aerial*' \
      'ScreenSaver*' 'QuickLook*' 'FileProvider*' 'CloudDocs*' 'MediaRemote*' \
      'MediaExperience*' 'Celestial*' 'Bluetooth*' 'CoreBluetooth*' \
      'IOBluetooth*' 'WiFi*' 'CoreWiFi*' 'CoreLocation*' 'Location*' 'AirPlay*' \
      'Rapport*' 'Sharing*' 'Continuity*' 'Sidecar*' 'UniversalControl*' 'Pencil*' \
      'Matter*' \
      'FRC.framework' 'GESS.framework' 'AMPDevices.framework' 'AMPLibrary.framework' \
      'Vista.framework' 'AvatarKitContent.framework' 'CoreUSDEdit.framework' \
      'AppleDepth.framework' 'SystemMigration.framework' 'Slideshows.framework' \
      'CoreLSKD.framework' 'CoreKE.framework' 'GeoKit.framework' 'ToneLibrary.framework' \
      'ScreenReader.framework' 'AppleISPEmulator.framework' 'MXI.framework' \
      'TuriCore.framework' 'ANSTKit.framework' 'AccessibilitySharedSupport.framework' \
      'RemoteCompositorServices.framework' 'GameStoreKit.framework' \
      'HeadphoneSettingsUI.framework' 'IDS.framework' 'AppStoreDaemon.framework'

    # Restore tiny PrivateFrameworks required by Finder / FileProvider on macOS 26.5+:
    # - ContactsPersistence.framework: prevents Finder SIGABRT in +[CNPersistentStoreDescription bundleForName:]
    # - FileProvider.framework (symlink -> Frameworks/FileProvider.framework): prevents fileproviderd/containermanagerd spin
    for keep_pfw in ContactsPersistence.framework FileProvider.framework; do
      if [[ -e "$WORK_MNT/src_sys/System/Library/PrivateFrameworks/$keep_pfw" || -L "$WORK_MNT/src_sys/System/Library/PrivateFrameworks/$keep_pfw" ]]; then
        copy_tree_safe "$WORK_MNT/src_sys/System/Library/PrivateFrameworks/$keep_pfw" \
                       "$stage/sys/System/Library/PrivateFrameworks/$keep_pfw"
      fi
    done

    # Strip non-English .lproj localization bundles across System/Library (~140+ MiB, tens of thousands of files)
    echo "[naios-mkrootfs] pruning non-English .lproj bundles in GUI staging..."
    find "$stage/sys/System/Library" -type d -name '*.lproj' \
      ! -name 'en.lproj' ! -name 'English.lproj' ! -name 'Base.lproj' \
      -prune -exec rm -rf {} + 2>/dev/null || true

    # Neutralize Dock first-run app-injection template so stripped default apps never appear as '?' icons
    local dock_fixup="$stage/sys/System/Library/CoreServices/Dock.app/Contents/Resources/com.apple.dockfixup.plist"
    if [[ -f "$dock_fixup" ]]; then
      python3 - "$dock_fixup" <<'PYEOF'
import plistlib, sys
p = sys.argv[1]
with open(p, "rb") as f:
    doc = plistlib.load(f)
doc["add-app"] = []
doc["add-doc"] = []
with open(p, "wb") as f:
    plistlib.dump(doc, f, fmt=plistlib.FMT_BINARY)
PYEOF
    fi

    # Pruned Fonts (keep core UI/system/monospace + login clock fonts: ~80 MiB instead of 565 MiB)
    mkdir -p "$stage/sys/System/Library/Fonts"
    for fpat in 'SF*' 'Helvetica*' 'Menlo*' 'Monaco*' 'Times*' 'Courier*' 'Geneva*' \
                'LucidaGrande*' 'LastResort*' 'Symbol*' 'ZapfDingbats*' 'AppleSymbols*' \
                'NewYork*' 'Keyboard*' 'MarkerFelt*' 'ADTNumeric*'; do
      for f in "$WORK_MNT/src_sys/System/Library/Fonts"/$fpat; do
        [[ -e "$f" ]] && copy_tree_safe "$f" "$stage/sys/System/Library/Fonts/$(basename "$f")" || true
      done
    done

    # Native Terminal.app for quick interactive GUI verification (~3 MiB)
    if [[ -d "$WORK_MNT/src_sys/System/Applications/Utilities/Terminal.app" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/Applications/Utilities/Terminal.app" \
        "$stage/sys/System/Applications/Utilities/Terminal.app"
    fi

    # Interactive HID + DriverKit stack for virtio-input mouse/tablet + avp-hid keyboard/trackpad:
    # - AppleUserHIDDrivers.dext + /System/DriverKit + kernelmanagerd/kernelmanager_helper bind IOHIDInterface
    # - AppleVirtualPlatformHIDBridge binds AppleVirtualPlatformHIDInterface (keyboard + virtual trackpad)
    # - HIDPlugins + IOHIDLib.plugin/IOHIDNXEventRouter.plugin let hidd route pointer/keyboard events to WindowServer
    echo "[naios-mkrootfs] copying HIDPlugins, DriverKit, AppleUserHIDDrivers.dext, and AVP HID bridge..."
    copy_tree_safe "$WORK_MNT/src_sys/System/Library/HIDPlugins" "$stage/sys/System/Library/HIDPlugins"
    mkdir -p "$stage/sys/System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns" \
             "$stage/sys/System/Library/DriverExtensions" \
             "$stage/sys/usr/libexec"
    for p in IOHIDLib.plugin IOHIDNXEventRouter.plugin; do
      if [[ -d "$WORK_MNT/src_sys/System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns/$p" ]]; then
        copy_tree_safe "$WORK_MNT/src_sys/System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns/$p" \
          "$stage/sys/System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns/$p"
      fi
    done
    if [[ -d "$WORK_MNT/src_sys/System/Library/DriverExtensions/com.apple.AppleUserHIDDrivers.dext" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/Library/DriverExtensions/com.apple.AppleUserHIDDrivers.dext" \
        "$stage/sys/System/Library/DriverExtensions/com.apple.AppleUserHIDDrivers.dext"
    fi
    if [[ -d "$WORK_MNT/src_sys/System/Library/DriverExtensions/com.apple.DriverKit-UVCUserService.dext" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/Library/DriverExtensions/com.apple.DriverKit-UVCUserService.dext" \
        "$stage/sys/System/Library/DriverExtensions/com.apple.DriverKit-UVCUserService.dext"
    fi
    if [[ -d "$WORK_MNT/src_sys/System/DriverKit" ]]; then
      copy_tree_safe "$WORK_MNT/src_sys/System/DriverKit" "$stage/sys/System/DriverKit"
    fi
    for bin in AppleVirtualPlatformHIDBridge kernelmanagerd kernelmanager_helper; do
      if [[ -f "$WORK_MNT/src_sys/usr/libexec/$bin" ]]; then
        cp "$WORK_MNT/src_sys/usr/libexec/$bin" "$stage/sys/usr/libexec/$bin"
        chmod 755 "$stage/sys/usr/libexec/$bin"
      fi
    done

    # Copy Apple-signed /System/Library/xpc/ intact (launchd.plist + launchd.plist.sig) so launchd
    # passes signature verification, and disable non-whitelisted services via Data-volume
    # /private/var/db/com.apple.xpc.launchd/disabled.plist + disabled.501.plist.
    echo "[naios-mkrootfs] copying signed /System/Library/xpc/ and generating launchd disabled.plist whitelist..."
    mkdir -p "$stage/sys/System/Library/xpc" \
             "$stage/data/private/var/db/com.apple.xpc.launchd" \
             "$stage/data/private/var/log/com.apple.xpc.launchd"
    copy_tree_safe "$WORK_MNT/src_sys/System/Library/xpc" "$stage/sys/System/Library/xpc"
    python3 - "$WORK_MNT/src_sys/System/Library/xpc/launchd.plist" \
      "$stage/data/private/var/db/com.apple.xpc.launchd/disabled.plist" \
      "$stage/data/private/var/db/com.apple.xpc.launchd/disabled.501.plist" <<'PYEOF'
import plistlib, sys

src_path, sys_dis_path, u501_dis_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src_path, "rb") as f:
    doc = plistlib.load(f)

allow_exact = {
    # Core Darwin / XPC / Directory / Security daemons
    "/System/Library/LaunchDaemons/com.apple.opendirectoryd.plist",
    "/System/Library/LaunchDaemons/com.apple.notifyd.plist",
    "/System/Library/LaunchDaemons/com.apple.cfprefsd.xpc.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.distnoted.xpc.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.logd.plist",
    "/System/Library/LaunchDaemons/com.apple.logd_helper.plist",
    "/System/Library/LaunchDaemons/com.apple.syslogd.plist",
    "/System/Library/LaunchDaemons/com.apple.diskarbitrationd.plist",
    "/System/Library/LaunchDaemons/com.apple.securityd.plist",
    "/System/Library/LaunchDaemons/com.apple.securityd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.trustd.plist",
    "/System/Library/LaunchDaemons/com.apple.trustdFileHelper.plist",
    "/System/Library/LaunchDaemons/com.apple.tccd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.security.syspolicy.plist",
    "/System/Library/LaunchDaemons/com.apple.syspolicyd.plist",
    "/System/Library/LaunchDaemons/com.apple.amfid.plist",
    "/System/Library/LaunchDaemons/com.apple.sandboxd.plist",
    "/System/Library/LaunchDaemons/com.apple.taskgated.plist",
    "/System/Library/LaunchDaemons/com.apple.taskgated-helper.plist",
    "/System/Library/LaunchDaemons/com.apple.containermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.containermanagerd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.mobile.usermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.usermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.UserEventAgent-System.plist",
    "/System/Library/LaunchDaemons/com.apple.runningboardd.plist",
    # CoreMediaIO USB UVC virtual camera services (on-demand when xHCI UVC camera attaches)
    "/System/Library/LaunchDaemons/com.apple.cmio.registerassistantservice.plist",
    "/System/Library/LaunchDaemons/com.apple.cmio.uvcassistantextension.plist",
    "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist",
    "/System/Library/LaunchDaemons/com.apple.mDNSResponderHelper.plist",
    "/System/Library/LaunchDaemons/com.apple.configd.plist",
    "/System/Library/LaunchDaemons/com.apple.bsd.dirhelper.plist",
    "/System/Library/LaunchDaemons/com.apple.xpc.roleaccountd.plist",
    "/System/Library/LaunchDaemons/com.apple.rootless.init.plist",
    "/System/Library/LaunchDaemons/com.apple.tzinit.plist",
    "/System/Library/LaunchDaemons/com.apple.init_data_protection.plist",
    "/System/Library/LaunchDaemons/com.apple.init_featureflags.plist",
    "/System/Library/LaunchDaemons/com.apple.apfsd.plist",
    "/System/Library/LaunchDaemons/com.apple.lsd.plist",
    "/System/Library/LaunchDaemons/com.apple.nehelper.plist",
    "/System/Library/LaunchDaemons/com.apple.storagekitd.plist",
    # WindowServer / HID / CoreServices / LoginWindow
    "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
    "/System/Library/LaunchDaemons/com.apple.loginwindow.plist",
    "/System/Library/LaunchDaemons/com.apple.logind.plist",
    "/System/Library/LaunchDaemons/com.apple.authd.plist",
    "/System/Library/LaunchDaemons/com.apple.security.agent.login.plist",
    "/System/Library/LaunchDaemons/com.apple.security.authhost.plist",
    "/System/Library/LaunchDaemons/com.apple.security.authtrampoline.plist",
    "/System/Library/LaunchDaemons/com.apple.wallpaper.export.plist",
    "/System/Library/LaunchDaemons/com.apple.corebrightnessd.plist",
    "/System/Library/LaunchDaemons/com.apple.hidd.plist",
    "/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.kernelmanager_helper.plist",
    "/System/Library/LaunchDaemons/com.apple.Virtualization.AppleVirtualPlatformHIDBridge.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.launchservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.appleevents.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.sharedfilelistd.plist",
    "/System/Library/LaunchDaemons/com.apple.colorsync.displayservices.plist",
    "/System/Library/LaunchDaemons/com.apple.colorsyncd.plist",
    "/System/Library/LaunchDaemons/com.apple.displaypolicyd.plist",
    "/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist",
    "/System/Library/LaunchDaemons/com.apple.CoreAuthentication.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.secinitd.plist",
    "/System/Library/LaunchDaemons/com.apple.powerd.plist",
    "/System/Library/LaunchDaemons/com.apple.fseventsd.plist",
    "/System/Library/LaunchDaemons/com.apple.KernelEventAgent.plist",
    "/System/Library/LaunchDaemons/com.apple.DesktopServicesHelper.plist",
    # Minimal Aqua LaunchAgents
    "/System/Library/LaunchAgents/com.apple.cfprefsd.xpc.agent.plist",
    "/System/Library/LaunchAgents/com.apple.distnoted.xpc.agent.plist",
    "/System/Library/LaunchAgents/com.apple.lsd.plist",
    "/System/Library/LaunchAgents/com.apple.tccd.plist",
    "/System/Library/LaunchAgents/com.apple.pboard.plist",
    "/System/Library/LaunchAgents/com.apple.fontd.plist",
    "/System/Library/LaunchAgents/com.apple.Dock.plist",
    "/System/Library/LaunchAgents/com.apple.WindowManager.plist",
    "/System/Library/LaunchAgents/com.apple.SystemUIServer.plist",
    "/System/Library/LaunchAgents/com.apple.Finder.plist",
    "/System/Library/LaunchAgents/com.apple.talagent.plist",
    "/System/Library/LaunchAgents/com.apple.UserEventAgent-Aqua.plist",
    "/System/Library/LaunchAgents/com.apple.UserEventAgent-LoginWindow.plist",
    "/System/Library/LaunchAgents/com.apple.coreservices.uiagent.plist",
    "/System/Library/LaunchAgents/com.apple.coreservices.sharedfilelistd.plist",
    "/System/Library/LaunchAgents/com.apple.iconservices.iconservicesagent.plist",
    "/System/Library/LaunchAgents/com.apple.colorsync.useragent.plist",
    "/System/Library/LaunchAgents/com.apple.containermanagerd.plist",
    "/System/Library/LaunchAgents/com.apple.pluginkit.pkd.plist",
    "/System/Library/LaunchAgents/com.apple.CoreAuthentication.agent.plist",
    "/System/Library/LaunchAgents/com.apple.secinitd.plist",
    "/System/Library/LaunchAgents/com.apple.secd.plist",
    "/System/Library/LaunchAgents/com.apple.trustd.agent.plist",
    "/System/Library/LaunchAgents/com.apple.ViewBridgeAuxiliary.plist",
    "/System/Library/LaunchAgents/com.apple.TextInputMenuAgent.plist",
    "/System/Library/LaunchAgents/com.apple.TextInputSwitcher.plist",
    "/System/Library/LaunchAgents/com.apple.universalaccessd.plist",
    "/System/Library/LaunchAgents/com.apple.wallpaper.plist",
    "/System/Library/LaunchAgents/com.apple.FileProvider.plist",
    "/System/Library/LaunchAgents/com.apple.fileproviderd.plist",
}

ld = doc.get("LaunchDaemons", {})
sys_disabled = {}
u501_disabled = {}
kept_sys = 0
kept_agent = 0
for path, entry in ld.items():
    label = entry.get("Label")
    if not label:
        continue
    is_daemon = "/LaunchDaemons/" in path
    if path in allow_exact:
        if is_daemon:
            kept_sys += 1
        else:
            kept_agent += 1
    else:
        if is_daemon:
            sys_disabled[label] = True
        else:
            u501_disabled[label] = True

with open(sys_dis_path, "wb") as f:
    plistlib.dump(sys_disabled, f, fmt=plistlib.FMT_XML)
with open(u501_dis_path, "wb") as f:
    plistlib.dump(u501_disabled, f, fmt=plistlib.FMT_XML)
print(f"[naios-mkrootfs] launchd whitelist: kept {kept_sys} daemons + {kept_agent} agents; disabled {len(sys_disabled)} daemons + {len(u501_disabled)} agents")
PYEOF
  fi

  # Install nai-agent + nai-netinit + /etc/rc.server bootstrap hook so the VM is immediately
  # reachable via `dial.sock` (`DIAL tcp 9900`) for `exec` / mounts in ~2s with ONLY 2 resident
  # processes (launchd + nai-agent) — zero configd, zero LaunchDaemons bloat.
  local agent_bin="$(dirname "$NAI_VMM")/nai-agent"
  if [[ -x "$agent_bin" ]]; then
    echo "[naios-mkrootfs] installing nai-agent + nai-netinit + /etc/rc.server bootstrap..."
    cp "$agent_bin" "$stage/sys/usr/bin/nai-agent"
    chmod 755 "$stage/sys/usr/bin/nai-agent"
    # If nai-agent was built under `nix develop`, it may reference a /nix/store libiconv.2.dylib
    # that does not exist inside Guest macOS. Rewrite it to the system dylib and re-sign ad-hoc.
    local nix_iconv
    nix_iconv="$(otool -L "$stage/sys/usr/bin/nai-agent" 2>/dev/null | awk '/\/nix\/store\/.*libiconv\.2\.dylib/{print $1; exit}')"
    if [[ -n "$nix_iconv" ]]; then
      echo "[naios-mkrootfs] relinking nai-agent libiconv: $nix_iconv -> /usr/lib/libiconv.2.dylib"
      install_name_tool -change "$nix_iconv" /usr/lib/libiconv.2.dylib "$stage/sys/usr/bin/nai-agent"
      codesign --force --sign - "$stage/sys/usr/bin/nai-agent" 2>/dev/null || true
    fi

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
    if [[ "$is_gui" -eq 1 ]]; then
      cat > "$stage/data/private/etc/rc.server" <<'NAI_RC_GUI_EOF'
#!/bin/sh
echo "[naios] /etc/rc.server (gui) invoked (pid=$$)" >/dev/console 2>&1
# Remount unsealed System volume read-write so real /Library, /Users, /private directories
# are writable without APFS firmlinks (satisfying Seatbelt sandbox path rules natively).
/sbin/mount -uw / 2>/dev/null || true
# First-boot ownership fixup (only runs when built without sudo; sudo builds pre-populate
# native APFS ownership/setuid bits and pre-create .naios-chown-done).
if [ ! -f /private/var/db/.naios-chown-done ]; then
  echo "[naios] running one-time first-boot ownership & setuid fixup..." >/dev/console 2>&1
  /usr/sbin/chown -Rh 0:0 \
    /bin /sbin /usr /System /Library /private 2>/dev/null || true
  /usr/sbin/chown -R 501:20 /Users/admin 2>/dev/null || true
  /bin/chmod 1777 /private/tmp /private/var/tmp /Users/Shared 2>/dev/null || true
  /bin/chmod 555 /private/var/empty 2>/dev/null || true
  /bin/chmod 750 /private/var/root 2>/dev/null || true
  /bin/chmod 600 /private/etc/kcpassword /private/etc/master.passwd 2>/dev/null || true
  /bin/chmod 440 /private/etc/sudoers 2>/dev/null || true
  /bin/chmod 700 /private/var/db/dslocal/nodes/Default 2>/dev/null || true
  # Restore setuid/setgid bits (chown clears suid/sgid on Darwin).
  /bin/chmod 4555 /usr/bin/login /usr/bin/top /usr/bin/newgrp /usr/bin/quota \
    /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch \
    /usr/sbin/traceroute /usr/sbin/traceroute6 /usr/libexec/authopen 2>/dev/null || true
  /bin/chmod 4755 /bin/ps /usr/bin/su /usr/bin/crontab 2>/dev/null || true
  /bin/chmod 4511 /usr/bin/sudo 2>/dev/null || true
  /bin/chmod 4711 /usr/libexec/security_authtrampoline 2>/dev/null || true
  /usr/sbin/chown 0:4 /usr/bin/write 2>/dev/null || true
  /bin/chmod 2555 /usr/bin/write 2>/dev/null || true
  /usr/bin/touch /private/var/db/.naios-chown-done
  /bin/sync
fi
# Clean stale per-boot markers/sockets from previous runs (launchd hits EROFS before mount -uw /).
/bin/rm -rf /private/var/run/* /private/tmp/* 2>/dev/null || true
exit 0
NAI_RC_GUI_EOF
      # Remove stripped/unneeded LaunchDaemons & LaunchAgents whose presence causes synchronous
      # XPC deadlocks on warm reboots (logd stalls authorizationhost -> loginwindow; BiomeAgent/
      # biomed stalls pboard -> NSPasteboard -> +[NSApplication initialize] and delays gui/501
      # on-demand exit by 60s).
      rm -f \
        "$stage/sys/System/Library/LaunchDaemons/com.apple.logd.plist" \
        "$stage/sys/System/Library/LaunchDaemons/com.apple.analyticsd.plist" \
        "$stage/sys/System/Library/LaunchDaemons/com.apple.biomed.plist" \
        "$stage/sys/System/Library/LaunchDaemons/com.apple.biometrickitd.plist" \
        "$stage/sys/System/Library/LaunchAgents/com.apple.BiomeAgent.plist" \
        "$stage/sys/System/Library/LaunchAgents/com.apple.biomesyncd.plist" 2>/dev/null || true
      # Run nai-agent as a proper System LaunchDaemon in GUI mode so it inherits the full
      # `system` Mach bootstrap (working `dscl`/`id`/`sudo` and direct `launchctl asuser 501`
      # into Aqua without any polling helper daemon).
      mkdir -p "$stage/sys/System/Library/LaunchDaemons"
      cat > "$stage/sys/System/Library/LaunchDaemons/com.naios.agent.plist" <<'NAI_AGENT_PLIST_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.naios.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/usr/bin/nai-init.sh</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/dev/console</string>
  <key>StandardErrorPath</key>
  <string>/dev/console</string>
</dict>
</plist>
NAI_AGENT_PLIST_EOF
      chmod 644 "$stage/sys/System/Library/LaunchDaemons/com.naios.agent.plist"
    else
      cat > "$stage/data/private/etc/rc.server" <<'NAI_RC_EOF'
#!/bin/sh
echo "[naios] /etc/rc.server invoked (pid=$$)" >/dev/console 2>&1
(/bin/sh /usr/bin/nai-init.sh </dev/null >/dev/console 2>&1 &)
exit 0
NAI_RC_EOF
    fi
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
  if [[ "$is_gui" -eq 0 ]]; then
    ln -sfn "/System/Volumes/Data/private/var" "$stage/sys/private/var"
    ln -sfn "/System/Volumes/Data/private/etc" "$stage/sys/private/etc"
    ln -sfn "/System/Volumes/Data/private/tmp" "$stage/sys/private/tmp"
    ln -sfn "/System/Volumes/Data/Applications" "$stage/sys/Applications"
    ln -sfn "/System/Volumes/Data/Library" "$stage/sys/Library"
    ln -sfn "/System/Volumes/Data/Users" "$stage/sys/Users"
  fi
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
      local orig_owner orig_mode
      orig_owner="$(stat -f '%u:%g' "$bin")"
      orig_mode="$(stat -f '%Mp%Lp' "$bin")"
      if lipo -remove x86_64 "$bin" -output "${bin}.thin" 2>/dev/null; then
        if [[ "$is_root" -eq 1 ]]; then
          chown "$orig_owner" "${bin}.thin" 2>/dev/null || true
        fi
        chmod "$orig_mode" "${bin}.thin" 2>/dev/null || true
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

  # Stage minimal Preboot ONLY when building a standalone image (layered builds inherit Preboot from --base-raw).
  if [[ -z "$BASE_RAW" ]]; then
    echo "[naios-mkrootfs] staging minimal Preboot (boot objects only)..."
    local uuid_dir
    uuid_dir="$(find "$WORK_MNT/src_preboot" -mindepth 1 -maxdepth 1 -type d -name '*-*-*-*-*' -print -quit 2>/dev/null || true)"
    if [[ -n "$uuid_dir" ]]; then
      local uuid_name
      uuid_name="$(basename "$uuid_dir")"
      mkdir -p "$stage/preboot/$uuid_name"
      rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$uuid_dir/boot" "$stage/preboot/$uuid_name/" 2>/dev/null || true
      [[ -d "$uuid_dir/System" ]] && rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$uuid_dir/System" "$stage/preboot/$uuid_name/" 2>/dev/null || true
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
        for f in os.dmg os.dmg.root_hash os.dmg.trustcache app.dmg app.dmg.root_hash app.dmg.trustcache BuildManifest.plist RestoreVersion.plist SystemVersion.plist; do
          [[ -e "$uuid_dir/cryptex1/current/$f" ]] && cp -c "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || \
            cp "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || true
        done
        for f in "$uuid_dir/cryptex1/current"/apticket*.im4m; do
          [[ -e "$f" ]] && cp "$f" "$stage/preboot/$uuid_name/cryptex1/current/" 2>/dev/null || true
        done
      fi
    fi
  else
    echo "[naios-mkrootfs] incremental layer mode (--base-raw=$BASE_RAW): inheriting Preboot + os.dmg untouched"
  fi

  # Stage minimal Data volume
  mkdir -p "$stage/data/private/etc" "$stage/data/private/var/db/timezone" \
           "$stage/data/private/var/run" "$stage/data/private/var/tmp" \
           "$stage/data/private/var/log/com.apple.xpc.launchd" \
           "$stage/data/private/tmp" "$stage/data/Library/LaunchDaemons" \
           "$stage/data/Library/Preferences" "$stage/data/Users/admin" \
           "$stage/data/Volumes" "$stage/data/Applications" \
           "$stage/data/opt" "$stage/data/usr/local"
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$WORK_MNT/src_data/private/etc/" "$stage/data/private/etc/" 2>/dev/null || true
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$WORK_MNT/src_data/private/var/db/dslocal/" "$stage/data/private/var/db/dslocal/" 2>/dev/null || true
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$WORK_MNT/src_data/Users/admin/.ssh/" "$stage/data/Users/admin/.ssh/" 2>/dev/null || true

  if [[ "$is_gui" -eq 1 ]]; then
    echo "[naios-mkrootfs] provisioning GUI auto-login (admin), dslocal, SetupAssistant bypass, and display prefs..."
    chmod -R u+rwX "$stage/data/private/var/db/dslocal" 2>/dev/null || true
    mkdir -p "$stage/data/private/var/db/dslocal/nodes/Default/users" \
             "$stage/data/private/var/db/dslocal/nodes/Default/groups" \
             "$stage/data/private/var/db/ConfigurationProfiles" \
             "$stage/data/private/var/folders" \
             "$stage/data/Library/Caches" \
             "$stage/data/Library/Application Support" \
             "$stage/data/Library/ColorSync" \
             "$stage/data/Users/Shared" \
             "$stage/data/Users/admin/Library/Containers" \
             "$stage/data/Users/admin/Library/Group Containers" \
             "$stage/data/Users/admin/Desktop" \
             "$stage/data/Users/admin/Documents" \
             "$stage/data/Users/admin/Downloads"
    chmod 1777 "$stage/data/Users/Shared" "$stage/data/private/tmp" "$stage/data/private/var/tmp"
    python3 - "$stage/data" "$stage/sys" <<'PYEOF'
import hashlib, os, plistlib, shutil, uuid, sys

data_root, sys_root = sys.argv[1], sys.argv[2]
ds_root = os.path.join(data_root, "private/var/db/dslocal/nodes/Default")
users_dir = os.path.join(ds_root, "users")
groups_dir = os.path.join(ds_root, "groups")
os.makedirs(users_dir, exist_ok=True)
os.makedirs(groups_dir, exist_ok=True)

def dump_plist(path, obj, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        plistlib.dump(obj, f, fmt=plistlib.FMT_BINARY)
    os.chmod(path, mode)

# 1. Populate system users/groups from /etc/passwd and /etc/group into dslocal
passwd_path = os.path.join(data_root, "private/etc/passwd")
if os.path.exists(passwd_path):
    with open(passwd_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            uname, _, uid_s, gid_s, gecos, home, shell = parts[:7]
            upath = os.path.join(users_dir, f"{uname}.plist")
            if not os.path.exists(upath):
                uguid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.sysuser.{uname}")).upper()
                dump_plist(upath, {
                    "name": [uname],
                    "uid": [uid_s],
                    "gid": [gid_s],
                    "realname": [gecos or uname],
                    "home": [home or "/var/empty"],
                    "shell": [shell or "/usr/bin/false"],
                    "passwd": ["*"],
                    "generateduid": [uguid],
                })

group_path = os.path.join(data_root, "private/etc/group")
if os.path.exists(group_path):
    with open(group_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            gname, _, gid_s, members_s = parts[:4]
            gpath = os.path.join(groups_dir, f"{gname}.plist")
            if not os.path.exists(gpath):
                gguid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.sysgroup.{gname}")).upper()
                rec = {
                    "name": [gname],
                    "gid": [gid_s],
                    "passwd": ["*"],
                    "generateduid": [gguid],
                }
                members = [m for m in members_s.split(",") if m]
                if members:
                    rec["users"] = members
                dump_plist(gpath, rec)

# 2. Provision local admin user (uid 501, password "admin") + auto-login
name, pw, uid = "admin", "admin", 501
salt, iters = os.urandom(32), 45000
shadow = plistlib.dumps({
    "SALTED-SHA512-PBKDF2": {
        "entropy": hashlib.pbkdf2_hmac("sha512", pw.encode(), salt, iters, 128),
        "iterations": iters,
        "salt": salt,
    }
}, fmt=plistlib.FMT_BINARY)
admin_guid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.user.{name}")).upper()
dump_plist(os.path.join(users_dir, f"{name}.plist"), {
    "name": [name],
    "uid": [str(uid)],
    "gid": ["20"],
    "home": [f"/Users/{name}"],
    "shell": ["/bin/zsh"],
    "realname": ["naiOS Admin"],
    "generateduid": [admin_guid],
    "passwd": ["********"],
    "authentication_authority": [";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"],
    "ShadowHashData": [shadow],
})

for gname, gid, gguid in [
    ("admin", 80, "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"),
    ("staff", 20, "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"),
]:
    gp = os.path.join(groups_dir, f"{gname}.plist")
    g = plistlib.load(open(gp, "rb")) if os.path.exists(gp) else {
        "name": [gname], "gid": [str(gid)], "generateduid": [gguid]
    }
    g["users"] = sorted(set(g.get("users", [])) | {name})
    g["groupmembers"] = sorted(set(g.get("groupmembers", [])) | {admin_guid})
    dump_plist(gp, g)

# /private/etc/kcpassword (loginwindow XOR key)
key = bytes([0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F])
buf = pw.encode() + b"\0"
buf += b"\0" * (-len(buf) % 12)
kcp = os.path.join(data_root, "private/etc/kcpassword")
with open(kcp, "wb") as f:
    f.write(bytes(c ^ key[i % len(key)] for i, c in enumerate(buf)))
os.chmod(kcp, 0o600)

# /Library/Preferences/com.apple.loginwindow.plist
loginwindow_sys_prefs = {
    "autoLoginUser": name,
    "autoLoginUserUID": uid,
    "GuestEnabled": False,
    "lastUser": "loggedIn",
    "lastUserName": name,
    "DisableScreenLock": True,
    "DisableScreenLockImmediate": True,
    "TALLogoutSavesState": False,
    "LoginwindowLaunchesRelaunchApps": False,
}
dump_plist(os.path.join(data_root, "Library/Preferences/com.apple.loginwindow.plist"), loginwindow_sys_prefs, mode=0o644)

# Disable screensaver, idle screen lock, and display/system sleep system-wide
# (including Managed Preferences so ByHost HardwareUUID never falls back to 10-min defaults)
screensaver_prefs = {
    "idleTime": 0,
    "loginWindowIdleTime": 0,
    "askForPassword": 0,
    "askForPasswordDelay": 0,
}
dump_plist(os.path.join(data_root, "Library/Preferences/com.apple.screensaver.plist"), screensaver_prefs, mode=0o644)
for mp_dir in (
    os.path.join(data_root, "Library/Managed Preferences"),
    os.path.join(data_root, "Library/Managed Preferences", name),
):
    os.makedirs(mp_dir, exist_ok=True)
    dump_plist(os.path.join(mp_dir, "com.apple.screensaver.plist"), screensaver_prefs, mode=0o644)
    dump_plist(os.path.join(mp_dir, "com.apple.loginwindow.plist"), {
        "DisableScreenLock": True,
        "DisableScreenLockImmediate": True,
        "TALLogoutSavesState": False,
        "LoginwindowLaunchesRelaunchApps": False,
    }, mode=0o644)

pm_dir = os.path.join(data_root, "Library/Preferences/SystemConfiguration")
os.makedirs(pm_dir, exist_ok=True)
dump_plist(os.path.join(pm_dir, "com.apple.PowerManagement.plist"), {
    "ActivePowerProfiles": {"AC Power": -1},
    "Custom Profile": {
        "AC Power": {
            "Disk Sleep Timer": 0,
            "Display Sleep Timer": 0,
            "System Sleep Timer": 0,
            "Hibernatemode": 0,
            "Standby Enabled": 0,
            "Sleep On Power Button": 0,
            "PowerNap": 0,
            "TTYSKEEPALIVE": 1,
        }
    },
}, mode=0o644)

# Skip Keyboard Setup Assistant
dump_plist(os.path.join(data_root, "Library/Preferences/com.apple.keyboardtype.plist"), {
    "keyboardtype": {"0-0-0": 40},
}, mode=0o644)

# Mark Setup Assistant done system-wide & per-user
open(os.path.join(data_root, "private/var/db/.AppleSetupDone"), "w").close()
home = os.path.join(data_root, "Users", name)
for sub in ("Desktop", "Documents", "Downloads", "Library/Preferences", "Library/Caches", "Library/Application Support"):
    os.makedirs(os.path.join(home, sub), exist_ok=True)
open(os.path.join(home, ".skipbuddy"), "w").close()

sv_path = os.path.join(sys_root, "System/Library/CoreServices/SystemVersion.plist")
ver, build = "27.0", "26B123"
if os.path.exists(sv_path):
    sv = plistlib.load(open(sv_path, "rb"))
    ver = sv.get("ProductVersion", ver)
    build = sv.get("ProductBuildVersion", build)

seen = {k: True for k in [
    "DidSeeCloudSetup", "DidSeePrivacy", "DidSeeSiriSetup", "DidSeeTouchIDSetup",
    "DidSeeScreenTime", "DidSeeAppearanceSetup", "DidSeeAccessibility",
    "DidSeeActivationLock", "DidSeeTermsOfAddress", "DidSeeIntelligence",
    "DidSeeApplePaySetup", "DidSeeAvatarSetup", "DidSeeiCloudLoginForStorageServices",
    "DidSeeSyncSetup", "DidSeeSyncSetup2", "DidSeeTrueTonePrivacy",
    "DidSeeWalletSetup", "SkipFirstLoginOptimization",
]}
for k in [
    "LastSeenCloudProductVersion", "LastSeenDiagnosticsProductVersion",
    "LastSeenSiriProductVersion", "LastSeenGlassTintUpsellProductVersion",
    "LastSeenIntelligenceProductVersion", "LastSeenSyncProductVersion",
    "LastSeeniCloudStorageServicesProductVersion",
    "LastSeenAgeRangeSelectionProductVersion",
    "LastPreLoginTasksPerformedVersion", "PreviousSystemVersion",
    "InitialSetupProductVersion", "LastLaunchedMiniBuddyForStorageServicesVersion",
]:
    seen[k] = ver
for k in [
    "LastSeenBuddyBuildVersion", "LastPreLoginTasksPerformedBuild",
    "PreviousBuildVersion", "InitialSetupBuildVersion",
]:
    seen[k] = build
seen.update({
    "MiniBuddyLaunchReason": 0,
    "MiniBuddyShouldLaunchToResumeSetup": False,
    "LastPrivacyBundleVersion": "2",
    "selectedFDEEscrowType": "DeclinedFDE",
    "InitialAccountOnMac": False,
})
dump_plist(os.path.join(home, "Library/Preferences/com.apple.SetupAssistant.plist"), seen, mode=0o644)
dump_plist(os.path.join(home, "Library/Preferences/com.apple.loginwindow.plist"), {
    "MiniBuddyLaunch": False,
    "DisableScreenLock": True,
    "TALLogoutSavesState": False,
    "LoginwindowLaunchesRelaunchApps": False,
}, mode=0o600)
dump_plist(os.path.join(home, "Library/Preferences/com.apple.screensaver.plist"), {
    "idleTime": 0,
    "askForPassword": 0,
    "askForPasswordDelay": 0,
}, mode=0o644)

# Clean minimalist Dock plist (only Terminal.app pinned; avoids '?' icons for stripped apps)
dump_plist(os.path.join(home, "Library/Preferences/com.apple.dock.plist"), {
    "version": 1,
    "loc": "en_US:US",
    "persistent-apps": [
        {
            "tile-data": {
                "file-data": {
                    "_CFURLString": "file:///System/Applications/Utilities/Terminal.app/",
                    "_CFURLStringType": 15,
                },
                "file-label": "Terminal",
                "file-type": 41,
            },
            "tile-type": "file-tile",
        }
    ],
    "persistent-others": [],
    "recent-apps": [],
    "show-recents": False,
    "mod-count": 99,
}, mode=0o644)

# System directories required by WindowServer, runningboardd, and diagnostic logs
os.makedirs(os.path.join(data_root, "private/var/empty"), exist_ok=True)
os.chmod(os.path.join(data_root, "private/var/empty"), 0o555)
for sub in ("Library/Caches", "Library/Preferences", "Library/Logs"):
    os.makedirs(os.path.join(data_root, "private/var/root", sub), exist_ok=True)
os.chmod(os.path.join(data_root, "private/var/root"), 0o750)
os.makedirs(os.path.join(data_root, "private/var/db/diagnostics"), exist_ok=True)
os.makedirs(os.path.join(data_root, "Library/Logs/DiagnosticReports"), exist_ok=True)

# Ensure admin + _windowserver exist in /private/etc/passwd and generate /private/etc/master.passwd (0600)
pw_file = os.path.join(data_root, "private/etc/passwd")
pw_lines = []
if os.path.exists(pw_file):
    with open(pw_file, "r", encoding="utf-8", errors="ignore") as f:
        pw_lines = [l.rstrip("\n") for l in f]
existing_users = {l.split(":")[0] for l in pw_lines if l and not l.startswith("#") and ":" in l}
if "_windowserver" not in existing_users:
    pw_lines.append("_windowserver:*:88:88:WindowServer:/var/empty:/usr/bin/false")
if name not in existing_users:
    pw_lines.append(f"{name}:*:{uid}:20:naiOS Admin:/Users/{name}:/bin/zsh")
with open(pw_file, "w", encoding="utf-8") as f:
    f.write("\n".join(pw_lines) + "\n")
os.chmod(pw_file, 0o644)

mpw_lines = []
for l in pw_lines:
    if not l or l.startswith("#"):
        mpw_lines.append(l)
        continue
    parts = l.split(":")
    if len(parts) == 7:
        u, p, ui, gi, gecos, hm, sh = parts
        mpw_lines.append(f"{u}:{p}:{ui}:{gi}::0:0:{gecos}:{hm}:{sh}")
mpw_file = os.path.join(data_root, "private/etc/master.passwd")
with open(mpw_file, "w", encoding="utf-8") as f:
    f.write("\n".join(mpw_lines) + "\n")
os.chmod(mpw_file, 0o600)

# Relax jetsam highwater for GUI processes
sysctl_path = os.path.join(data_root, "private/etc/sysctl.conf")
with open(sysctl_path, "a", encoding="utf-8") as f:
    f.write("\nkern.memorystatus_highwater_enabled=0\n")

print(f"[naios-mkrootfs] provisioned GUI auto-login user '{name}' (uid={uid}, macOS {ver} {build})")
PYEOF

    # When running as root, normalize provisioned Data ownership/modes now so the APFS
    # image boots with 100% native ownership (zero 99:99 files) and skips first-boot chown.
    if [[ "$is_root" -eq 1 ]]; then
      chown -R 501:20 "$stage/data/Users/admin" 2>/dev/null || true
      chmod 1777 "$stage/data/Users/Shared" "$stage/data/private/tmp" "$stage/data/private/var/tmp" 2>/dev/null || true
      chmod 700 "$stage/data/private/var/db/dslocal/nodes/Default" 2>/dev/null || true
      chmod 600 "$stage/data/private/etc/kcpassword" "$stage/data/private/etc/master.passwd" 2>/dev/null || true
      chmod 440 "$stage/data/private/etc/sudoers" 2>/dev/null || true
      chmod 555 "$stage/data/private/var/empty" 2>/dev/null || true
      chmod 750 "$stage/data/private/var/root" 2>/dev/null || true
      mkdir -p "$stage/data/private/var/db"
      touch "$stage/data/private/var/db/.naios-chown-done"
    fi

    # Place /Library, /Users, /Applications, /private/{etc,var,tmp} directly as real directories
    # on the unsealed System volume (mounted RW by /etc/rc.server) so Seatbelt sandbox profiles
    # match literal paths like /Library/Preferences/... without needing APFS firmlinks.
    echo "[naios-mkrootfs] materializing real /Library, /Users, /Applications, /private on unsealed System..."
    for d in Library Users Applications private/etc private/var private/tmp; do
      mkdir -p "$stage/sys/$d"
      if [[ -d "$stage/data/$d" ]]; then
        rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/data/$d/" "$stage/sys/$d/"
      fi
    done
    if [[ "$is_root" -eq 1 ]]; then
      chmod 1777 "$stage/sys/Users/Shared" "$stage/sys/private/tmp" "$stage/sys/private/var/tmp" 2>/dev/null || true
    fi
  fi

  if [[ -n "$BASE_RAW" ]]; then
    if [[ ! -f "$BASE_RAW" ]]; then
      echo "ERROR: --base-raw file not found: $BASE_RAW" >&2
      exit 1
    fi
    # Detach source image BEFORE attaching cloned work_img so p1 (Apple_APFS_ISC) never collides
    # with the source container's APFS UUID on the host.
    diskutil unmount force "/dev/$src_sys" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_sys" || true
    diskutil unmount force "/dev/$src_preboot" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_preboot" || true
    diskutil unmount force "/dev/$src_data" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_data" || true
    hdiutil detach "$SRC_DEV" >/dev/null 2>&1 || true
    SRC_DEV=""

    echo "[naios-mkrootfs] CoW-cloning base raw image $BASE_RAW -> $work_img..."
    cp -c "$BASE_RAW" "$work_img" 2>/dev/null || cp "$BASE_RAW" "$work_img"

    ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"
    local dst_cont dst_sys dst_data
    dst_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
    dst_sys="$(find_volume_by_role "$dst_cont" "System")"
    dst_data="$(find_volume_by_role "$dst_cont" "Data")"

    mkdir -p "$WORK_MNT/dst_sys" "$WORK_MNT/dst_data"
    diskutil unmount "/dev/$dst_sys" >/dev/null 2>&1 || true
    diskutil unmount "/dev/$dst_data" >/dev/null 2>&1 || true
    diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_sys" "/dev/$dst_sys" >/dev/null
    diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_data" "/dev/$dst_data" >/dev/null
    if [[ "$is_root" -eq 1 ]]; then
      diskutil enableOwnership "/dev/$dst_sys" >/dev/null
      diskutil enableOwnership "/dev/$dst_data" >/dev/null
    fi
    touch "$WORK_MNT/dst_sys/.metadata_never_index" "$WORK_MNT/dst_data/.metadata_never_index" 2>/dev/null || true

    # When layering gui-unsealed over core-unsealed, replace the 6 core Data-volume symlinks
    # on naiOS-System with real directories before rsync so Seatbelt literal paths work.
    if [[ "$is_gui" -eq 1 ]]; then
      for d in Library Users Applications private/etc private/var private/tmp; do
        if [[ -L "$WORK_MNT/dst_sys/$d" ]]; then
          rm -f "$WORK_MNT/dst_sys/$d"
        fi
      done
    fi

    echo "[naios-mkrootfs] applying incremental checksum rsync into naiOS-System + Data (Preboot untouched)..."
    rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} --checksum "$stage/sys/" "$WORK_MNT/dst_sys/"
    rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} --checksum "$stage/data/" "$WORK_MNT/dst_data/"

    echo "[naios-mkrootfs] layered APFS usage ($flavor):"
    du -sh "$WORK_MNT/dst_sys" "$WORK_MNT/dst_data"

    sync
    for dev in "/dev/$dst_sys" "/dev/$dst_data"; do
      local unmounted=0
      for _try in 1 2 3 4 5 6 7 8; do
        if diskutil unmount "$dev" >/dev/null 2>&1; then
          unmounted=1
          break
        fi
        sleep 1
      done
      if [[ "$unmounted" -eq 0 ]]; then
        echo "[naios-mkrootfs] WARNING: clean unmount timed out for $dev; forcing unmount" >&2
        diskutil unmount force "$dev" >/dev/null 2>&1 || true
      fi
    done
    sync
    echo "[naios-mkrootfs] verifying APFS container integrity (fsck_apfs -n /dev/$dst_cont)..."
    fsck_apfs -n "/dev/$dst_cont" >/dev/null || { echo "ERROR: fsck_apfs failed on /dev/$dst_cont" >&2; exit 1; }
    sync
    local detached=0
    for _try in 1 2 3 4 5; do
      if hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1; then
        detached=1
        break
      fi
      sleep 1
    done
    if [[ "$detached" -eq 0 ]]; then
      echo "ERROR: clean hdiutil detach failed for $ATTACHED_DEV" >&2
      exit 1
    fi
    ATTACHED_DEV=""

    echo "[naios-mkrootfs] importing incremental delta layer -> $out_obd (base=$BASE_RAW, compression=$COMPRESSION)"
    rm -f "$out_obd"
    "$NAI_VMM" \
      --import-raw "$work_img" \
      --import-base "$BASE_RAW" \
      --import-out "$out_obd" \
      --import-compression "$COMPRESSION"

    if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
      rm -f "$work_img"
    elif [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
      chown "$SUDO_UID:$SUDO_GID" "$work_img" 2>/dev/null || true
    fi
    if [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
      chown "$SUDO_UID:$SUDO_GID" "$out_obd" 2>/dev/null || true
    fi
    echo "[naios-mkrootfs] DONE:"
    ls -lh "$out_obd"
    return 0
  fi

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
  if [[ "$is_root" -eq 1 ]]; then
    diskutil enableOwnership "/dev/$dst_sys" >/dev/null
    diskutil enableOwnership "/dev/$dst_data" >/dev/null
    diskutil enableOwnership "/dev/$dst_preboot" >/dev/null
  fi
  # Prevent host Spotlight (mds) from indexing mounted staging volumes and blocking clean unmount
  touch "$WORK_MNT/dst_sys/.metadata_never_index" "$WORK_MNT/dst_data/.metadata_never_index" "$WORK_MNT/dst_preboot/.metadata_never_index" 2>/dev/null || true

  echo "[naios-mkrootfs] writing staged volumes cleanly into fresh APFS container..."
  # Write Preboot & iSCPreboot FIRST on the fresh container so os.dmg (2.7 GiB) is allocated
  # contiguously and Preboot's FSTREE stays a single compact B-tree (Ambrosia APFS reader).
  local src_uuid_dir
  src_uuid_dir="$(find "$stage/preboot" -mindepth 1 -maxdepth 1 -type d -name '*-*-*-*-*' -print -quit 2>/dev/null || true)"
  if [[ -n "$src_uuid_dir" && -n "$dst_vg_uuid" ]]; then
    local src_uuid_name
    src_uuid_name="$(basename "$src_uuid_dir")"
    mkdir -p "$WORK_MNT/dst_preboot/$dst_vg_uuid"
    rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$src_uuid_dir/" "$WORK_MNT/dst_preboot/$dst_vg_uuid/"
    if [[ -f "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.dmg" && ! -e "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.clone.dmg" ]]; then
      cp -c "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.dmg" \
            "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.clone.dmg"
    fi
    if [[ -d "$stage/preboot/Cryptexes" ]]; then
      rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/Cryptexes" "$WORK_MNT/dst_preboot/"
    fi
    if [[ -d "$stage/preboot/com.apple.security.cryptexd" ]]; then
      rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/com.apple.security.cryptexd" "$WORK_MNT/dst_preboot/"
    fi
    if [[ -d "$WORK_MNT/dst_isc/$src_uuid_name/LocalPolicy" && "$src_uuid_name" != "$dst_vg_uuid" ]]; then
      mkdir -p "$WORK_MNT/dst_isc/$dst_vg_uuid"
      rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$WORK_MNT/dst_isc/$src_uuid_name/" "$WORK_MNT/dst_isc/$dst_vg_uuid/"
    fi
  else
    rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/" "$WORK_MNT/dst_preboot/"
  fi

  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/sys/" "$WORK_MNT/dst_sys/"
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/data/" "$WORK_MNT/dst_data/"

  echo "[naios-mkrootfs] core-unsealed APFS usage:"
  du -sh "$WORK_MNT/dst_sys" "$WORK_MNT/dst_data" "$WORK_MNT/dst_preboot" "$WORK_MNT/dst_isc"
  # Flush all dirty APFS buffers cleanly before unmounting; retry clean unmount (never force-detach)
  sync
  for dev in "/dev/${dst_isc_cont}s1" "/dev/$dst_sys" "/dev/$dst_data" "/dev/$dst_preboot"; do
    local unmounted=0
    for _try in 1 2 3 4 5 6 7 8; do
      if diskutil unmount "$dev" >/dev/null 2>&1; then
        unmounted=1
        break
      fi
      sleep 1
    done
    if [[ "$unmounted" -eq 0 ]]; then
      echo "[naios-mkrootfs] WARNING: clean unmount timed out for $dev; forcing unmount" >&2
      diskutil unmount force "$dev" >/dev/null 2>&1 || true
    fi
  done
  sync
  echo "[naios-mkrootfs] verifying APFS container integrity (fsck_apfs -n /dev/$dst_cont)..."
  fsck_apfs -n "/dev/$dst_cont" >/dev/null || { echo "ERROR: fsck_apfs failed on /dev/$dst_cont" >&2; exit 1; }
  sync
  local detached=0
  for _try in 1 2 3 4 5; do
    if hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1; then
      detached=1
      break
    fi
    sleep 1
  done
  if [[ "$detached" -eq 0 ]]; then
    echo "ERROR: clean hdiutil detach failed for $ATTACHED_DEV" >&2
    exit 1
  fi
  ATTACHED_DEV=""

  echo "[naios-mkrootfs] importing core-unsealed image -> $out_obd (compression=$COMPRESSION)"
  rm -f "$out_obd"
  "$NAI_VMM" \
    --import-raw "$work_img" \
    --import-out "$out_obd" \
    --import-compression "$COMPRESSION"

  if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
    rm -f "$work_img"
  elif [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$work_img" 2>/dev/null || true
  fi
  if [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$out_obd" 2>/dev/null || true
  fi
  echo "[naios-mkrootfs] DONE:"
  ls -lh "$out_obd"
}

build_preboot_base() {
  # Layer 0 shared base: GPT + Apple_APFS_ISC + empty APFS container (Data + naiOS-System + Preboot + VM)
  # populated ONLY with Preboot (kernelcache + boot objects + 2.7 GiB os.dmg dyld_shared_cache).
  local work_img="$OUT_DIR/work-preboot-base.raw"
  local out_obd="$OUT_DIR/naios-${OS_TAG}-preboot.${COMPRESSION}.obd"
  rm -f "$work_img"

  echo "[naios-mkrootfs] [Layer 0] attaching source image read-only: $SOURCE_IMG"
  SRC_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -readonly -nobrowse -noverify -nomount "$SOURCE_IMG" | head -n 1 | awk '{print $1}')"
  local src_cont src_preboot
  src_cont="$(diskutil list "$SRC_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  src_preboot="$(find_volume_by_role "$src_cont" "Preboot")"
  mkdir -p "$WORK_MNT/src_preboot"
  mount_apfs_ro "/dev/$src_preboot" "$WORK_MNT/src_preboot"

  local stage="$WORK_MNT/stage_preboot"
  mkdir -p "$stage/preboot"
  echo "[naios-mkrootfs] [Layer 0] staging Preboot + os.dmg (dyld_shared_cache)..."
  local uuid_dir
  uuid_dir="$(find "$WORK_MNT/src_preboot" -mindepth 1 -maxdepth 1 -type d -name '*-*-*-*-*' -print -quit 2>/dev/null || true)"
  if [[ -z "$uuid_dir" ]]; then
    echo "ERROR: source Preboot UUID directory not found" >&2
    exit 1
  fi
  local uuid_name
  uuid_name="$(basename "$uuid_dir")"
  mkdir -p "$stage/preboot/$uuid_name" \
           "$stage/preboot/Cryptexes/OS" \
           "$stage/preboot/Cryptexes/App" \
           "$stage/preboot/Cryptexes/ExclaveOS" \
           "$stage/preboot/Cryptexes/Rosetta" \
           "$stage/preboot/Cryptexes/Incoming/OS" \
           "$stage/preboot/Cryptexes/Incoming/App" \
           "$stage/preboot/com.apple.security.cryptexd" \
           "$stage/preboot/$uuid_name/cryptex1/current"
  local is_root=0
  local rsync_owner_flags=(--no-owner --no-group)
  if [[ "$(id -u)" -eq 0 ]]; then
    is_root=1
    rsync_owner_flags=()
  fi
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$uuid_dir/boot" "$stage/preboot/$uuid_name/" 2>/dev/null || true
  [[ -d "$uuid_dir/System" ]] && rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$uuid_dir/System" "$stage/preboot/$uuid_name/" 2>/dev/null || true
  if [[ -n "$KERNELCACHE_IMG" ]]; then
    local kc_count=0
    while IFS= read -r kc_dst; do
      cp -f "$KERNELCACHE_IMG" "$kc_dst"
      chmod 644 "$kc_dst"
      [[ "$is_root" -eq 1 ]] && chown 0:0 "$kc_dst"
      echo "[naios-mkrootfs] [Layer 0] installed custom kernelcache -> ${kc_dst#$stage/preboot/}"
      kc_count=$((kc_count + 1))
    done < <(find "$stage/preboot/$uuid_name/boot" -type f -name 'kernelcache' 2>/dev/null)
    if [[ "$kc_count" -eq 0 ]]; then
      echo "ERROR: --kernelcache specified but no kernelcache found under $stage/preboot/$uuid_name/boot" >&2
      exit 1
    fi
  fi
  for f in os.dmg os.dmg.root_hash os.dmg.trustcache app.dmg app.dmg.root_hash app.dmg.trustcache BuildManifest.plist RestoreVersion.plist SystemVersion.plist; do
    [[ -e "$uuid_dir/cryptex1/current/$f" ]] && cp -c "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || \
      cp "$uuid_dir/cryptex1/current/$f" "$stage/preboot/$uuid_name/cryptex1/current/$f" 2>/dev/null || true
  done
  for f in "$uuid_dir/cryptex1/current"/apticket*.im4m; do
    [[ -e "$f" ]] && cp "$f" "$stage/preboot/$uuid_name/cryptex1/current/" 2>/dev/null || true
  done

  echo "[naios-mkrootfs] [Layer 0] creating fresh ${VIRTUAL_SIZE_GIB} GiB sparse disk with Apple_APFS_ISC + APFS..."
  local total_bytes=$((VIRTUAL_SIZE_GIB * 1024 * 1024 * 1024))
  truncate -s "$total_bytes" "$work_img"
  dd if="$SOURCE_IMG" of="$work_img" bs=4096 skip=5 seek=5 count=128000 conv=notrunc,sparse status=none

  python3 - "$work_img" "$total_bytes" <<'PYEOF'
import struct, sys, uuid, zlib

path, total_bytes = sys.argv[1], int(sys.argv[2])
sectors = total_bytes // 512
p1_start, p1_end = 40, 40 + 1024000 - 1
p2_start, p2_end = 1024040, sectors - 34

def guid_le(s):
    return uuid.UUID(s).bytes_le

mbr = bytearray(512)
mbr[446:462] = struct.pack('<B3sB3sII', 0x00, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1, min(sectors - 1, 0xFFFFFFFF))
mbr[510:512] = b'\x55\xaa'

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

  diskutil unmount force "/dev/$src_preboot" >/dev/null 2>&1 || umount -f "$WORK_MNT/src_preboot" || true
  hdiutil detach "$SRC_DEV" >/dev/null 2>&1 || true
  SRC_DEV=""

  ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"
  local raw_p2="/dev/r${ATTACHED_DEV#/dev/}s2"
  newfs_apfs -C "$raw_p2" >/dev/null
  hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1 || true
  ATTACHED_DEV="$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse -noverify -nomount "$work_img" | head -n 1 | awk '{print $1}')"

  local dst_isc_cont dst_cont dst_data dst_sys dst_preboot dst_vg_uuid
  dst_isc_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS_ISC/{print $4; exit}')"
  dst_cont="$(diskutil list "$ATTACHED_DEV" | awk '/Apple_APFS Container/{print $4; exit}')"
  diskutil apfs addVolume "$dst_cont" APFS "Data" -role D -nomount >/dev/null
  dst_data="$(find_volume_by_role "$dst_cont" "Data")"
  diskutil apfs addVolume "$dst_cont" APFS "naiOS-System" -role S -groupWith "$dst_data" -nomount >/dev/null
  diskutil apfs addVolume "$dst_cont" APFS "Preboot" -role B -nomount >/dev/null
  diskutil apfs addVolume "$dst_cont" APFS "VM" -role V -nomount >/dev/null
  dst_sys="$(find_volume_by_role "$dst_cont" "System")"
  dst_preboot="$(find_volume_by_role "$dst_cont" "Preboot")"
  dst_vg_uuid="$(diskutil info "/dev/$dst_data" | awk '/Volume UUID:/{print $NF; exit}')"
  echo "[naios-mkrootfs] [Layer 0] Volume Group (Data) UUID: $dst_vg_uuid"

  mkdir -p "$WORK_MNT/dst_preboot" "$WORK_MNT/dst_isc"
  diskutil unmount "/dev/$dst_preboot" >/dev/null 2>&1 || true
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_preboot" "/dev/$dst_preboot" >/dev/null
  diskutil mount -nobrowse -mountPoint "$WORK_MNT/dst_isc" "/dev/${dst_isc_cont}s1" >/dev/null
  if [[ "$is_root" -eq 1 ]]; then
    diskutil enableOwnership "/dev/$dst_preboot" >/dev/null
  fi
  touch "$WORK_MNT/dst_preboot/.metadata_never_index" 2>/dev/null || true

  echo "[naios-mkrootfs] [Layer 0] writing Preboot + os.dmg into fresh APFS container..."
  mkdir -p "$WORK_MNT/dst_preboot/$dst_vg_uuid"
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/$uuid_name/" "$WORK_MNT/dst_preboot/$dst_vg_uuid/"
  if [[ -f "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.dmg" && ! -e "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.clone.dmg" ]]; then
    cp -c "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.dmg" \
          "$WORK_MNT/dst_preboot/$dst_vg_uuid/cryptex1/current/os.clone.dmg"
  fi
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/Cryptexes" "$WORK_MNT/dst_preboot/"
  rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$stage/preboot/com.apple.security.cryptexd" "$WORK_MNT/dst_preboot/"
  if [[ -d "$WORK_MNT/dst_isc/$uuid_name/LocalPolicy" && "$uuid_name" != "$dst_vg_uuid" ]]; then
    mkdir -p "$WORK_MNT/dst_isc/$dst_vg_uuid"
    rsync -a ${rsync_owner_flags[@]+"${rsync_owner_flags[@]}"} "$WORK_MNT/dst_isc/$uuid_name/" "$WORK_MNT/dst_isc/$dst_vg_uuid/"
  fi

  du -sh "$WORK_MNT/dst_preboot" "$WORK_MNT/dst_isc"
  sync
  for dev in "/dev/${dst_isc_cont}s1" "/dev/$dst_preboot"; do
    local unmounted=0
    for _try in 1 2 3 4 5 6 7 8; do
      if diskutil unmount "$dev" >/dev/null 2>&1; then
        unmounted=1
        break
      fi
      sleep 1
    done
    if [[ "$unmounted" -eq 0 ]]; then
      diskutil unmount force "$dev" >/dev/null 2>&1 || true
    fi
  done
  sync
  echo "[naios-mkrootfs] [Layer 0] verifying APFS container integrity (fsck_apfs -n /dev/$dst_cont)..."
  fsck_apfs -n "/dev/$dst_cont" >/dev/null || { echo "ERROR: fsck_apfs failed on /dev/$dst_cont" >&2; exit 1; }
  sync
  local detached=0
  for _try in 1 2 3 4 5; do
    if hdiutil detach "$ATTACHED_DEV" >/dev/null 2>&1; then
      detached=1
      break
    fi
    sleep 1
  done
  if [[ "$detached" -eq 0 ]]; then
    echo "ERROR: clean hdiutil detach failed for $ATTACHED_DEV" >&2
    exit 1
  fi
  ATTACHED_DEV=""

  echo "[naios-mkrootfs] [Layer 0] importing base layer -> $out_obd (compression=$COMPRESSION)"
  rm -f "$out_obd"
  "$NAI_VMM" \
    --import-raw "$work_img" \
    --import-out "$out_obd" \
    --import-compression "$COMPRESSION"

  if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
    rm -f "$work_img"
  elif [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$work_img" 2>/dev/null || true
  fi
  if [[ "$is_root" -eq 1 && -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$out_obd" 2>/dev/null || true
  fi
  echo "[naios-mkrootfs] [Layer 0] DONE:"
  ls -lh "$out_obd"
}

build_layered() {
  local self="${BASH_SOURCE[0]}"
  local preboot_raw="$OUT_DIR/work-preboot-base.raw"
  local core_raw="$OUT_DIR/work-core-unsealed.raw"
  local gui_raw="$OUT_DIR/work-gui-unsealed.raw"

  echo "================================================================"
  echo "[naios-mkrootfs] Building 3-layer OverlayBD stack (os-tag=${OS_TAG}) in $OUT_DIR"
  echo "  Layer 0: naios-${OS_TAG}-preboot.${COMPRESSION}.obd (shared Preboot + os.dmg)"
  echo "  Layer 1: naios-${OS_TAG}-core.${COMPRESSION}.obd    (headless core delta)"
  echo "  Layer 2: naios-${OS_TAG}-gui.${COMPRESSION}.obd     (GUI desktop delta)"
  echo "================================================================"

  local preboot_extra=()
  [[ -n "$KERNELCACHE_IMG" ]] && preboot_extra=(--kernelcache "$KERNELCACHE_IMG")

  "$self" --mode preboot-base \
    --os-tag "$OS_TAG" \
    --source "$SOURCE_IMG" \
    --out-dir "$OUT_DIR" \
    --compression "$COMPRESSION" \
    --virtual-size-gib "$VIRTUAL_SIZE_GIB" \
    --nai-vmm "$NAI_VMM" \
    --no-dyld-cache \
    --keep-raw \
    "${preboot_extra[@]}"

  "$self" --mode core-unsealed \
    --os-tag "$OS_TAG" \
    --source "$SOURCE_IMG" \
    --out-dir "$OUT_DIR" \
    --compression "$COMPRESSION" \
    --virtual-size-gib "$VIRTUAL_SIZE_GIB" \
    --nai-vmm "$NAI_VMM" \
    --base-raw "$preboot_raw" \
    --no-dyld-cache \
    --keep-raw

  "$self" --mode gui-unsealed \
    --os-tag "$OS_TAG" \
    --source "$SOURCE_IMG" \
    --out-dir "$OUT_DIR" \
    --compression "$COMPRESSION" \
    --virtual-size-gib "$VIRTUAL_SIZE_GIB" \
    --nai-vmm "$NAI_VMM" \
    --base-raw "$core_raw" \
    --no-dyld-cache \
    $([[ "${KEEP_RAW:-0}" -eq 1 ]] && echo "--keep-raw")

  if [[ "${KEEP_RAW:-0}" -eq 0 ]]; then
    rm -f "$preboot_raw" "$core_raw" "$gui_raw"
  fi

  echo "================================================================"
  echo "[naios-mkrootfs] 3-layer OverlayBD stack COMPLETE:"
  ls -lh \
    "$OUT_DIR/naios-${OS_TAG}-preboot.${COMPRESSION}.obd" \
    "$OUT_DIR/naios-${OS_TAG}-core.${COMPRESSION}.obd" \
    "$OUT_DIR/naios-${OS_TAG}-gui.${COMPRESSION}.obd"
  echo "================================================================"
}

case "$MODE" in
  ssv-intact) build_ssv_intact ;;
  core-unsealed|gui-unsealed) build_core_unsealed ;;
  preboot-base) build_preboot_base ;;
  layered) build_layered ;;
  *) echo "ERROR: unknown mode '$MODE' (expected ssv-intact, core-unsealed, gui-unsealed, preboot-base, or layered)" >&2; exit 1 ;;
esac
