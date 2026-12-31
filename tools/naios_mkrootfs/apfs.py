"""macOS APFS, GPT, hdiutil, diskutil -plist, and OverlayBD import helpers."""

from __future__ import annotations

import ctypes
import os
import plistlib
import re
import struct
import sys
import time
import uuid
import zlib
from pathlib import Path
from typing import Optional, Sequence

from .runtime import CleanupManager, log, run_cmd

_WHOLE_DISK_RE = re.compile(r"^/dev/disk\d+$")


def _pick_whole_disk_dev(entities: Sequence[dict]) -> str:
    for ent in entities:
        dev = ent.get("dev-entry", "")
        hint = ent.get("content-hint", "")
        if _WHOLE_DISK_RE.match(dev) and "partition_scheme" in hint:
            return dev
    all_devs = [ent.get("dev-entry", "") for ent in entities]
    whole_devs = [d for d in all_devs if _WHOLE_DISK_RE.match(d)]
    if whole_devs:
        for d in whole_devs:
            if any(x.startswith(d + "s") for x in all_devs):
                return d
        return whole_devs[0]
    first = all_devs[0]
    return re.sub(r"s\d+$", "", first)


def hdiutil_attach_raw(img: Path, *, readonly: bool = False, cm: Optional[CleanupManager] = None) -> str:
    ro_flags = ["-readonly"] if readonly else []
    out = None
    if img.suffix.lower() == ".img":
        res = run_cmd(
            ["hdiutil", "attach", "-nobrowse", "-noverify", "-nomount", "-plist", *ro_flags, str(img)],
            check=False,
            capture=True,
        )
        if res.returncode == 0 and res.stdout:
            out = res.stdout
    if out is None:
        cmd = ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nobrowse", "-noverify", "-nomount", "-plist", *ro_flags, str(img)]
        out = run_cmd(cmd, capture=True).stdout
    doc = plistlib.loads(out)
    entities = doc.get("system-entities", [])
    if not entities:
        raise RuntimeError(f"hdiutil attach returned no entities for {img}")
    dev = _pick_whole_disk_dev(entities)
    if cm is not None:
        cm.register_dev(dev)
    return dev


def hdiutil_attach_dmg(dmg: Path, *, cm: Optional[CleanupManager] = None) -> tuple[str, str]:
    out = run_cmd(["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify", "-nomount", "-plist", str(dmg)], capture=True).stdout
    doc = plistlib.loads(out)
    entities = doc.get("system-entities", [])
    if not entities:
        raise RuntimeError(f"hdiutil attach returned no entities for {dmg}")
    base_dev = _pick_whole_disk_dev(entities)
    if cm is not None:
        cm.register_dev(base_dev)
    apfs_vol = ""
    for ent in entities:
        dev_entry = ent.get("dev-entry", "")
        hint = ent.get("content-hint", "")
        if ("Apple_APFS" in hint or "41504653-0000-11AA-AA11-0030654" in hint) and "s" in dev_entry.rsplit("/", 1)[-1]:
            apfs_vol = dev_entry
            break
    if not apfs_vol:
        # Fallback: inspect synthesized APFS container on base_dev
        conts = diskutil_find_containers(base_dev)
        if conts:
            vols = conts[0].get("Volumes", [])
            if vols:
                apfs_vol = f"/dev/{vols[0]['DeviceIdentifier']}"
    if not apfs_vol:
        raise RuntimeError(f"could not locate APFS volume in {dmg}")
    return base_dev, apfs_vol


_GUID_TO_CONTENT_NAME = {
    "69646961-6700-11AA-AA11-00306543ECAC": "Apple_APFS_ISC",
    "7C3457EF-0000-11AA-AA11-00306543ECAC": "Apple_APFS",
    "52637672-7900-11AA-AA11-00306543ECAC": "Apple_APFS_Recovery",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft Basic Data",
}


def _ioreg_iomedia_roots() -> list[dict]:
    out = run_cmd(["ioreg", "-a", "-r", "-c", "IOMedia", "-l"], capture=True).stdout
    docs = plistlib.loads(out)
    return docs if isinstance(docs, list) else []


def _ioreg_find_bsd_node(nodes: Sequence[dict], bsd_name: str) -> Optional[dict]:
    stack = list(nodes)
    while stack:
        node = stack.pop()
        if node.get("BSD Name") == bsd_name:
            return node
        children = node.get("IORegistryEntryChildren")
        if children:
            stack.extend(children)
    return None


def _ioreg_collect_apfs_volumes(container_node: dict) -> list[dict]:
    vols: list[dict] = []
    stack = list(container_node.get("IORegistryEntryChildren") or [])
    while stack:
        node = stack.pop()
        if node.get("IOObjectClass") == "AppleAPFSVolume":
            bsd = node.get("BSD Name", "")
            roles = node.get("Role") or []
            if isinstance(roles, str):
                roles = [roles]
            vols.append({
                "DeviceIdentifier": bsd,
                "Roles": list(roles),
                "VolumeUUID": node.get("UUID", ""),
                "Name": node.get("IORegistryEntryName", ""),
            })
        else:
            children = node.get("IORegistryEntryChildren")
            if children:
                stack.extend(children)
    vols.sort(key=lambda v: v["DeviceIdentifier"])
    return vols


def _ioreg_collect_containers_under(node: dict, store_bsd: str, store_content: str, out: list[dict]) -> None:
    stack = list(node.get("IORegistryEntryChildren") or [])
    while stack:
        cur = stack.pop()
        if cur.get("IOObjectClass") == "AppleAPFSMedia":
            cont_bsd = cur.get("BSD Name", "")
            if cont_bsd:
                out.append({
                    "ContainerReference": cont_bsd,
                    "DesignatedPhysicalStore": store_bsd,
                    "_store_content": store_content,
                    "Volumes": _ioreg_collect_apfs_volumes(cur),
                })
        else:
            children = cur.get("IORegistryEntryChildren")
            if children:
                stack.extend(children)


def hdiutil_detach(dev: str, *, force: bool = False, retries: int = 8, cm: Optional[CleanupManager] = None) -> None:
    if not dev:
        return
    if force:
        run_cmd(["hdiutil", "detach", "-force", dev], check=False, quiet=True)
        if cm is not None:
            cm.unregister_dev(dev)
        return
    for _ in range(retries):
        res = run_cmd(["hdiutil", "detach", dev], check=False, quiet=True)
        if res.returncode == 0:
            if cm is not None:
                cm.unregister_dev(dev)
            return
        time.sleep(0.3)
    raise RuntimeError(f"clean hdiutil detach failed for {dev}")


def diskutil_list_partitions(dev: str) -> list[dict]:
    """List GPT partitions of `dev` via IORegistry (bypasses slow storagekitd/diskutil)."""
    dev_id = dev.replace("/dev/", "")
    root = _ioreg_find_bsd_node(_ioreg_iomedia_roots(), dev_id)
    if root is None:
        return []
    parts: list[dict] = []
    stack = list(root.get("IORegistryEntryChildren") or [])
    while stack:
        cur = stack.pop()
        bsd = cur.get("BSD Name", "")
        if cur.get("IOObjectClass") == "IOMedia" and bsd.startswith(dev_id + "s"):
            raw_content = cur.get("Content", "")
            parts.append({
                "DeviceIdentifier": bsd,
                "Content": _GUID_TO_CONTENT_NAME.get(raw_content, raw_content),
                "PartitionUUID": cur.get("UUID", ""),
            })
        else:
            children = cur.get("IORegistryEntryChildren")
            if children:
                stack.extend(children)
    parts.sort(key=lambda p: p["DeviceIdentifier"])
    return parts


def diskutil_find_containers(dev: str) -> list[dict]:
    """Return APFS container dicts backed by `dev` via IORegistry (~35ms, zero storagekitd)."""
    dev_id = dev.replace("/dev/", "")
    root = _ioreg_find_bsd_node(_ioreg_iomedia_roots(), dev_id)
    if root is None:
        return []
    matched: list[dict] = []
    stack = list(root.get("IORegistryEntryChildren") or [])
    while stack:
        cur = stack.pop()
        cls = cur.get("IOObjectClass", "")
        bsd = cur.get("BSD Name", "")
        if cls == "IOMedia" and bsd.startswith(dev_id + "s"):
            raw_content = cur.get("Content", "")
            mapped = _GUID_TO_CONTENT_NAME.get(raw_content, raw_content)
            _ioreg_collect_containers_under(cur, bsd, mapped, matched)
        elif cls == "AppleAPFSMedia" and bsd:
            matched.append({
                "ContainerReference": bsd,
                "DesignatedPhysicalStore": dev_id,
                "_store_content": "Apple_APFS",
                "Volumes": _ioreg_collect_apfs_volumes(cur),
            })
        else:
            children = cur.get("IORegistryEntryChildren")
            if children:
                stack.extend(children)
    return matched


def find_container_and_volumes(dev: str, content_type: str = "Apple_APFS") -> tuple[Optional[str], dict[str, str], dict[str, str]]:
    """Single-shot IORegistry lookup returning (container_bsd, {role: vol_bsd}, {vol_bsd: uuid})."""
    for c in diskutil_find_containers(dev):
        if c.get("_store_content") == content_type:
            roles: dict[str, str] = {}
            uuids: dict[str, str] = {}
            for v in c.get("Volumes", []):
                vid = v.get("DeviceIdentifier", "")
                if vid:
                    uuids[vid] = v.get("VolumeUUID", "")
                    for r in v.get("Roles") or []:
                        roles.setdefault(r, vid)
            return c.get("ContainerReference"), roles, uuids
    return None, {}, {}


def find_container_by_content(dev: str, content_type: str) -> Optional[str]:
    for c in diskutil_find_containers(dev):
        if c.get("_store_content") == content_type:
            return c.get("ContainerReference")
    return None


def find_volume_by_role(container: str, role: str) -> Optional[str]:
    cont_id = container.replace("/dev/", "")
    node = _ioreg_find_bsd_node(_ioreg_iomedia_roots(), cont_id)
    if node is None:
        return None
    for v in _ioreg_collect_apfs_volumes(node):
        if role in (v.get("Roles") or []):
            return v.get("DeviceIdentifier")
    return None


def get_volume_uuid(vol_dev: str) -> str:
    vol_id = vol_dev.replace("/dev/", "")
    node = _ioreg_find_bsd_node(_ioreg_iomedia_roots(), vol_id)
    if node is not None:
        uid = node.get("UUID", "")
        if uid:
            return uid
    out = run_cmd(["diskutil", "info", "-plist", f"/dev/{vol_id}"], capture=True).stdout
    doc = plistlib.loads(out)
    return doc.get("VolumeUUID") or doc.get("APFSVolumeUUID") or ""


def mount_apfs_ro(dev: str, mp: Path, cm: Optional[CleanupManager] = None) -> None:
    mp.mkdir(parents=True, exist_ok=True)
    for attempt in range(6):
        res = run_cmd(["mount", "-t", "apfs", "-o", "rdonly,nobrowse,noatime", dev, str(mp)], check=False, quiet=True)
        if res.returncode == 0:
            if cm is not None:
                cm.register_mount(mp)
            return
        run_cmd(["umount", "-f", dev], check=False, quiet=True)
        time.sleep(0.25 if attempt < 3 else 0.5)
    run_cmd(["mount", "-t", "apfs", "-o", "rdonly,nobrowse,noatime", dev, str(mp)], check=True)
    if cm is not None:
        cm.register_mount(mp)


def mount_apfs_rw(vol_dev: str, mp: Path, *, is_root: bool, cm: Optional[CleanupManager] = None) -> None:
    mp.mkdir(parents=True, exist_ok=True)
    dev_path = f"/dev/{vol_dev}"
    if os.geteuid() == 0:
        # Direct mount_apfs bypasses diskarbitrationd/storagekitd (12-36s stalls)
        # and mounts with native APFS ownership enabled by default (no noowners).
        for attempt in range(6):
            res = run_cmd(["mount", "-t", "apfs", "-o", "nobrowse,noatime", dev_path, str(mp)], check=False, quiet=True)
            if res.returncode == 0:
                if cm is not None:
                    cm.register_mount(mp)
                break
            run_cmd(["umount", "-f", dev_path], check=False, quiet=True)
            time.sleep(0.25 if attempt < 3 else 0.5)
        else:
            run_cmd(["mount", "-t", "apfs", "-o", "nobrowse,noatime", dev_path, str(mp)], check=True)
            if cm is not None:
                cm.register_mount(mp)
    else:
        run_cmd(["diskutil", "unmount", dev_path], check=False, quiet=True)
        run_cmd(["diskutil", "mount", "-nobrowse", "-mountPoint", str(mp), dev_path], quiet=True)
        if cm is not None:
            cm.register_mount(mp)
        if is_root:
            run_cmd(["diskutil", "enableOwnership", dev_path], quiet=True)
    try:
        (mp / ".metadata_never_index").touch()
    except OSError:
        pass


def unmount_volumes_fsck_detach(
    devs: Sequence[str],
    mps: Sequence[Path],
    container: str,
    attached_dev: str,
    cm: CleanupManager,
) -> None:
    # Release directory pin fds before unmounting so clean umount(2) succeeds immediately.
    for mp in mps:
        cm.release_mount_pin(mp)
    # Unmount directly via BSD umount(8) to bypass storagekitd CacheDelete stalls (12-36s).
    # umount(2) synchronously flushes all dirty pages/metadata for the volume before returning.
    targets = list(reversed(mps)) if mps else list(reversed(devs))
    for target in targets:
        target_s = str(target)
        unmounted = False
        for _ in range(12):
            res = run_cmd(["umount", target_s], check=False, quiet=True)
            if res.returncode == 0 or (isinstance(target, Path) and not os.path.ismount(target_s)):
                unmounted = True
                break
            time.sleep(0.2)
        if not unmounted:
            print(f"[naios-mkrootfs] WARNING: clean umount timed out for {target_s}; forcing unmount", file=sys.stderr, flush=True)
            run_cmd(["umount", "-f", target_s], check=False, quiet=True)
    for mp in mps:
        cm.unregister_mount(mp)
    log(f"verifying APFS container integrity (fsck_apfs -n /dev/{container})...")
    run_cmd(["fsck_apfs", "-n", f"/dev/{container}"], quiet=True)
    hdiutil_detach(attached_dev, force=False, retries=8, cm=cm)


GPT_TYPE_APPLE_APFS_ISC = "69646961-6700-11AA-AA11-00306543ECAC"
GPT_TYPE_APPLE_APFS = "7C3457EF-0000-11AA-AA11-00306543ECAC"
GPT_TYPE_BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
ISC_P1_OFF = 40 * 512
ISC_P1_LEN = 1024000 * 512


def _sparse_copy_range(src: Path, dst: Path, offset: int, length: int) -> None:
    zero_blk = b"\x00" * (1024 * 1024)
    with open(src, "rb") as fs, open(dst, "r+b") as fd:
        fs.seek(offset)
        rem = length
        cur = offset
        while rem > 0:
            chunk = min(rem, len(zero_blk))
            data = fs.read(chunk)
            if not data:
                break
            if data != zero_blk[:len(data)]:
                fd.seek(cur)
                fd.write(data)
            cur += len(data)
            rem -= len(data)


def set_gpt_p1_type_guid(raw_img: Path, type_guid: str) -> None:
    """Update GPT partition 0 type GUID and recompute primary & backup GPT CRCs in place."""
    total_bytes = raw_img.stat().st_size
    sectors = total_bytes // 512
    guid_bytes = uuid.UUID(type_guid).bytes_le
    with open(raw_img, "r+b") as f:
        f.seek(512)
        pri_hdr = bytearray(f.read(512))
        entries = bytearray(f.read(128 * 128))
        entries[0:16] = guid_bytes
        entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

        # Update primary header CRC
        struct.pack_into("<I", pri_hdr, 88, entries_crc)
        struct.pack_into("<I", pri_hdr, 16, 0)
        pri_crc = zlib.crc32(pri_hdr[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", pri_hdr, 16, pri_crc)

        # Update backup header CRC
        f.seek((sectors - 1) * 512)
        sec_hdr = bytearray(f.read(512))
        struct.pack_into("<I", sec_hdr, 88, entries_crc)
        struct.pack_into("<I", sec_hdr, 16, 0)
        sec_crc = zlib.crc32(sec_hdr[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", sec_hdr, 16, sec_crc)

        f.seek(512)
        f.write(pri_hdr)
        f.write(entries)
        f.seek((sectors - 33) * 512)
        f.write(entries)
        f.write(sec_hdr)


def copy_gpt_and_isc(src_raw: Path, dst_raw: Path) -> None:
    """Copy finalized primary/backup GPT and sparse p1 (Apple_APFS_ISC) from src_raw to dst_raw."""
    total_bytes = src_raw.stat().st_size
    sectors = total_bytes // 512
    with open(src_raw, "rb") as fs, open(dst_raw, "r+b") as fd:
        # Primary MBR + GPT header + entries (LBA 0..33)
        fs.seek(0)
        pri = fs.read(34 * 512)
        fd.seek(0)
        fd.write(pri)
        # Backup GPT entries + header (last 33 sectors)
        bak_off = (sectors - 33) * 512
        fs.seek(bak_off)
        bak = fs.read(33 * 512)
        fd.seek(bak_off)
        fd.write(bak)
    _sparse_copy_range(src_raw, dst_raw, ISC_P1_OFF, ISC_P1_LEN)


def create_sparse_gpt_disk(
    work_img: Path,
    source_img: Path,
    virtual_size_gib: int,
    *,
    defer_isc: bool = False,
) -> None:
    total_bytes = virtual_size_gib * 1024 * 1024 * 1024
    if work_img.exists():
        work_img.unlink()
    with open(work_img, "wb") as f:
        f.truncate(total_bytes)

    if not defer_isc:
        _sparse_copy_range(source_img, work_img, ISC_P1_OFF, ISC_P1_LEN)

    sectors = total_bytes // 512
    p1_start, p1_end = 40, 40 + 1024000 - 1
    p2_start, p2_end = 1024040, sectors - 34

    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, min(sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"

    entries = bytearray(128 * 128)

    def put_entry(idx: int, type_guid: str, start_lba: int, end_lba: int, name: str) -> None:
        e = bytearray(128)
        e[0:16] = uuid.UUID(type_guid).bytes_le
        e[16:32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQQ", e, 32, start_lba, end_lba, 0)
        enc = name.encode("utf-16le")[:72]
        e[56:56 + len(enc)] = enc
        entries[idx * 128:(idx + 1) * 128] = e

    p1_guid = GPT_TYPE_BASIC_DATA if defer_isc else GPT_TYPE_APPLE_APFS_ISC
    put_entry(0, p1_guid, p1_start, p1_end, "iBootSystemContainer")
    put_entry(1, GPT_TYPE_APPLE_APFS, p2_start, p2_end, "Container")
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = uuid.uuid4().bytes_le

    def make_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        h = bytearray(92)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII", h, 0,
            b"EFI PART", 0x00010000, 92, 0, 0,
            my_lba, alt_lba, 34, sectors - 34,
            disk_guid, entries_lba, 128, 128, entries_crc,
        )
        crc = zlib.crc32(h) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, crc)
        return bytes(h) + bytes(512 - 92)

    pri_hdr = make_hdr(1, sectors - 1, 2)
    sec_hdr = make_hdr(sectors - 1, 1, sectors - 33)

    with open(work_img, "r+b") as f:
        f.seek(0)
        f.write(mbr)
        f.write(pri_hdr)
        f.write(entries)
        f.seek((sectors - 33) * 512)
        f.write(entries)
        f.write(sec_hdr)



def _apfs_create_volumes_fast(dst_cont: str) -> Optional[tuple[str, str, str, str]]:
    """Create Data + naiOS-System (grouped) + Preboot + VM directly via APFS.framework (~0.18s, zero storagekitd)."""
    try:
        apfs = ctypes.CDLL("/System/Library/PrivateFrameworks/APFS.framework/APFS")
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")

        cf.CFDictionaryCreateMutable.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        cf.CFDictionaryCreateMutable.restype = ctypes.c_void_p
        cf.CFDictionarySetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cf.CFDictionaryGetValue.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFNumberCreate.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
        cf.CFNumberCreate.restype = ctypes.c_void_p
        cf.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
        cf.CFNumberGetValue.restype = ctypes.c_bool
        cf.CFArrayCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p]
        cf.CFArrayCreate.restype = ctypes.c_void_p
        cf.CFRelease.argtypes = [ctypes.c_void_p]

        key_cb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
        val_cb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
        arr_cb = ctypes.c_void_p.in_dll(cf, "kCFTypeArrayCallBacks")
        cf_true = ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue")

        k_name = ctypes.c_void_p.in_dll(apfs, "kAPFSVolumeNameKey")
        k_role = ctypes.c_void_p.in_dll(apfs, "kAPFSVolumeRoleKey")
        k_noauto = ctypes.c_void_p.in_dll(apfs, "kAPFSVolumeNoAutomountAtCreateKey")
        k_sync = ctypes.c_void_p.in_dll(apfs, "kAPFSVolumeCreateSynchronousKey")
        k_fsidx = ctypes.c_void_p.in_dll(apfs, "kAPFSVolumeFSIndexKey")

        apfs.APFSVolumeCreate.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        apfs.APFSVolumeCreate.restype = ctypes.c_int
        apfs.APFSContainerVolumeGroupAdd.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p]
        apfs.APFSContainerVolumeGroupAdd.restype = ctypes.c_int

        cont_bytes = dst_cont.replace("/dev/", "").encode()

        def _create(name: str, role: int) -> int:
            d = cf.CFDictionaryCreateMutable(None, 0, ctypes.byref(key_cb), ctypes.byref(val_cb))
            cf_name = cf.CFStringCreateWithCString(None, name.encode(), 0x08000100)
            rv = ctypes.c_int32(role)
            cf_role = cf.CFNumberCreate(None, 3, ctypes.byref(rv))
            cf.CFDictionarySetValue(d, k_name, cf_name)
            cf.CFDictionarySetValue(d, k_role, cf_role)
            cf.CFDictionarySetValue(d, k_noauto, cf_true)
            cf.CFDictionarySetValue(d, k_sync, cf_true)
            rc = apfs.APFSVolumeCreate(cont_bytes, d)
            out_idx = ctypes.c_int32(-1)
            idx_ptr = cf.CFDictionaryGetValue(d, k_fsidx)
            if idx_ptr:
                cf.CFNumberGetValue(idx_ptr, 3, ctypes.byref(out_idx))
            cf.CFRelease(cf_name)
            cf.CFRelease(cf_role)
            cf.CFRelease(d)
            if rc != 0 or out_idx.value < 0:
                raise RuntimeError(f"APFSVolumeCreate({name}) rc={rc}")
            return out_idx.value

        # APFS roles: Data=0x40, System=0x01, Preboot=0x10, VM=0x08
        data_idx = _create("Data", 0x0040)
        sys_idx = _create("naiOS-System", 0x0001)
        nums = []
        for idx in (data_idx, sys_idx):
            v = ctypes.c_int8(idx + 1)
            nums.append(cf.CFNumberCreate(None, 1, ctypes.byref(v)))
        arr = cf.CFArrayCreate(None, (ctypes.c_void_p * 2)(*nums), 2, ctypes.byref(arr_cb))
        vg_buf = ctypes.create_string_buffer(16)
        rc = apfs.APFSContainerVolumeGroupAdd(cont_bytes, arr, vg_buf)
        cf.CFRelease(arr)
        for n in nums:
            cf.CFRelease(n)
        if rc != 0:
            raise RuntimeError(f"APFSContainerVolumeGroupAdd rc={rc}")
        vg_uuid = str(uuid.UUID(bytes=vg_buf.raw)).upper()

        pb_idx = _create("Preboot", 0x0010)
        _create("VM", 0x0008)
        cont_id = dst_cont.replace("/dev/", "")
        return (
            f"{cont_id}s{data_idx + 1}",
            f"{cont_id}s{sys_idx + 1}",
            f"{cont_id}s{pb_idx + 1}",
            vg_uuid,
        )
    except Exception:
        return None


def format_fresh_apfs_volumes(
    work_img: Path,
    cm: CleanupManager,
    *,
    expect_isc: bool = True,
) -> tuple[str, str, str, str, str, str, str]:
    """Attach work_img, format p2 APFS container, add Data/System/Preboot/VM, return IDs."""
    attached = hdiutil_attach_raw(work_img, readonly=False, cm=cm)
    raw_p2 = f"/dev/r{attached.replace('/dev/', '')}s2"
    run_cmd(["newfs_apfs", "-C", raw_p2], quiet=True)
    hdiutil_detach(attached, force=False, retries=5, cm=cm)

    attached = hdiutil_attach_raw(work_img, readonly=False, cm=cm)
    dst_isc_cont = None
    dst_cont = None
    for _ in range(25):
        if expect_isc:
            dst_isc_cont = find_container_by_content(attached, "Apple_APFS_ISC")
        dst_cont = find_container_by_content(attached, "Apple_APFS")
        if dst_cont and (not expect_isc or dst_isc_cont):
            break
        # An empty freshly formatted container may appear in hdiutil info before IOMedia finishes probing
        if not expect_isc and not dst_cont:
            info_out = run_cmd(["hdiutil", "info", "-plist"], capture=True).stdout
            for img_ent in plistlib.loads(info_out).get("images", []):
                ents = img_ent.get("system-entities", [])
                if any(e.get("dev-entry") == attached for e in ents):
                    for e in ents:
                        if e.get("content-hint") == "EF57347C-0000-11AA-AA11-00306543ECAC":
                            dst_cont = e.get("dev-entry", "").replace("/dev/", "")
                            break
                    break
            if dst_cont:
                break
        time.sleep(0.15)
    if not dst_cont or (expect_isc and not dst_isc_cont):
        raise RuntimeError(f"failed to discover APFS containers on {attached}: isc={dst_isc_cont} main={dst_cont}")

    fast = _apfs_create_volumes_fast(dst_cont)
    if fast is not None:
        dst_data, dst_sys, dst_preboot, dst_vg_uuid = fast
        return attached, dst_isc_cont or "", dst_cont, dst_data, dst_sys, dst_preboot, dst_vg_uuid

    run_cmd(["diskutil", "apfs", "addVolume", dst_cont, "APFS", "Data", "-role", "D", "-nomount"], quiet=True)
    dst_data = find_volume_by_role(dst_cont, "Data")
    if not dst_data:
        raise RuntimeError(f"Data volume not found on {dst_cont}")
    run_cmd(["diskutil", "apfs", "addVolume", dst_cont, "APFS", "naiOS-System", "-role", "S", "-groupWith", dst_data, "-nomount"], quiet=True)
    run_cmd(["diskutil", "apfs", "addVolume", dst_cont, "APFS", "Preboot", "-role", "B", "-nomount"], quiet=True)
    run_cmd(["diskutil", "apfs", "addVolume", dst_cont, "APFS", "VM", "-role", "V", "-nomount"], quiet=True)

    dst_sys = find_volume_by_role(dst_cont, "System") or ""
    dst_preboot = find_volume_by_role(dst_cont, "Preboot") or ""
    dst_vg_uuid = get_volume_uuid(dst_data)
    return attached, dst_isc_cont or "", dst_cont, dst_data, dst_sys, dst_preboot, dst_vg_uuid


def finalize_isc_partition(
    preboot_raw: Path,
    source_img: Path,
    uuid_name: str,
    dst_vg_uuid: str,
    peer_raws: Sequence[Path],
    *,
    work_mnt: Path,
    is_root: bool,
    workers: int,
    cm: CleanupManager,
) -> None:
    """Install p1 (Apple_APFS_ISC) into preboot_raw after source_img detaches, update LocalPolicy, and sync to peers."""
    from .fs import copy_tree

    _sparse_copy_range(source_img, preboot_raw, ISC_P1_OFF, ISC_P1_LEN)
    set_gpt_p1_type_guid(preboot_raw, GPT_TYPE_APPLE_APFS_ISC)

    attached = hdiutil_attach_raw(preboot_raw, readonly=False, cm=cm)
    dst_isc_cont = None
    for _ in range(15):
        dst_isc_cont = find_container_by_content(attached, "Apple_APFS_ISC")
        if dst_isc_cont:
            break
        time.sleep(0.3)
    if not dst_isc_cont:
        raise RuntimeError(f"failed to discover Apple_APFS_ISC container on {attached}")

    dst_isc_mp = work_mnt / "dst_isc_final"
    mount_apfs_rw(f"{dst_isc_cont}s1", dst_isc_mp, is_root=False, cm=cm)
    if (dst_isc_mp / uuid_name / "LocalPolicy").is_dir() and uuid_name != dst_vg_uuid:
        copy_tree(dst_isc_mp / uuid_name, dst_isc_mp / dst_vg_uuid, is_root=is_root, workers=workers)
    unmount_volumes_fsck_detach(
        [f"/dev/{dst_isc_cont}s1"],
        [dst_isc_mp],
        dst_isc_cont,
        attached,
        cm,
    )

    for peer in peer_raws:
        copy_gpt_and_isc(preboot_raw, peer)



def import_obd(
    nai_vmm: Path,
    raw_img: Path,
    out_obd: Path,
    compression: str,
    base_raw: Optional[Path] = None,
    *,
    low_priority: bool = False,
) -> None:
    if out_obd.exists():
        out_obd.unlink()
    cmd = [str(nai_vmm), "--import-raw", str(raw_img), "--import-out", str(out_obd), "--import-compression", compression]
    if base_raw is not None:
        cmd.extend(["--import-base", str(base_raw)])
    if low_priority:
        cmd = ["nice", "-n", "10", *cmd]
    run_cmd(cmd, check=True)
