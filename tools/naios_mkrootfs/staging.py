"""Host staging helpers for core, GUI, cryptexes, Preboot, Data, and agent bootstrap."""

from __future__ import annotations

import fnmatch
import os
import plistlib
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional, Sequence

from .apfs import hdiutil_attach_dmg, hdiutil_detach, mount_apfs_ro
from .config import (
    CORE_FILESYSTEMS,
    CORE_SYSLIB_EXCLUDES,
    CORE_SYSLIB_SUBS,
    CRYPTEX_CURRENT_FILES,
    GUI_CORESERVICES_EXCLUDES,
    GUI_DRIVER_EXTENSIONS,
    GUI_EXTRA_LIBEXEC_BINS,
    GUI_FONT_PATTERNS,
    GUI_FRAMEWORKS_EXCLUDES,
    GUI_HID_PLUGINS,
    GUI_LIBEXEC_ALLOW,
    GUI_METAL_EXTENSIONS,
    GUI_PRIVATEFRAMEWORKS_EXCLUDES,
    GUI_REMOVE_LAUNCHD_PLISTS,
    GUI_RESTORE_PRIVATEFRAMEWORKS,
    GUI_SUPPORT_SUBS,
    LAUNCHD_ALLOW_EXACT,
    LIBEXEC_ALLOW,
    USR_CORE_EXCLUDES,
    USR_CORE_ONLY_EXCLUDES,
)
from .fs import _symlink_force, copy_tree, copy_trees_shared, cow_clone_file
from .runtime import CleanupManager, log, run_cmd
from .templates import (
    COM_NAIOS_AGENT_PLIST,
    NAI_INIT_SH,
    NAI_NETINIT_C,
    NAI_NETINIT_ENTITLEMENTS,
    RC_SERVER_CORE,
    RC_SERVER_GUI,
)

def find_uuid_dir(preboot_root: Path) -> Optional[Path]:
    try:
        for entry in os.scandir(preboot_root):
            if entry.is_dir(follow_symlinks=False) and fnmatch.fnmatchcase(entry.name, "*-*-*-*-*"):
                return Path(entry.path)
    except OSError:
        pass
    return None


def find_os_dmg(preboot_root: Path) -> Optional[Path]:
    for root, dirs, files in os.walk(preboot_root):
        rel = os.path.relpath(root, preboot_root)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        if "os.dmg" in files:
            return Path(root) / "os.dmg"
        if depth >= 3:
            dirs[:] = []
    return None


def unpack_cryptexes_no_rosetta(
    src_cx_dir: Path,
    dst_preboot: Path,
    work_mnt: Path,
    *,
    is_root: bool,
    workers: int,
    cm: CleanupManager,
    keep_os_mounted: bool = False,
    os_mount_out: Optional[list[tuple[str, Path]]] = None,
    os_cache_dir: Optional[Path] = None,
) -> None:
    os_dmg = src_cx_dir / "os.dmg"
    if not os_dmg.is_file():
        raise RuntimeError(f"--strip-rosetta expected os.dmg at {os_dmg}, but it was not found")

    app_dmg = src_cx_dir / "app.dmg"
    has_app = app_dmg.is_file()
    os_workers = max(2, workers - 4) if has_app else workers
    app_workers = min(4, max(1, workers // 3))

    def _unpack_os() -> None:
        log("unpacking os.dmg (arm64e only, stripping Rosetta x86_64/aot & x86 GPU drivers) -> Preboot/Cryptexes/OS...")
        src_osdmg_mp = work_mnt / "src_osdmg"
        os_dev, os_vol = hdiutil_attach_dmg(os_dmg, cm=cm)
        detach_os = True
        try:
            mount_apfs_ro(os_vol, src_osdmg_mp, cm=cm)
            os_dst = dst_preboot / "Cryptexes/OS"
            (os_dst / "System/Library/dyld").mkdir(parents=True, exist_ok=True)
            for d in ("usr", "System/Library/CoreServices", "System/Library/Frameworks", "System/Library/PrivateFrameworks", "System/iOSSupport"):
                src_d = src_osdmg_mp / d
                if src_d.is_dir():
                    copy_tree(src_d, os_dst / d, is_root=is_root, workers=os_workers, force_root_owner=True)

            if os_cache_dir is not None:
                os_cache_dir.mkdir(parents=True, exist_ok=True)
                for rel in ("usr/lib", "System/Library/CoreServices", "System/Library/Frameworks", "System/Library/PrivateFrameworks"):
                    src_c = os_dst / rel
                    if src_c.is_dir():
                        copy_tree(src_c, os_cache_dir / rel, is_root=is_root, workers=os_workers)

            dyld_pairs: list[tuple[Path, Path]] = []
            dyld_src = src_osdmg_mp / "System/Library/dyld"
            if dyld_src.is_dir():
                for fp in dyld_src.glob("dyld_shared_cache_arm64e*"):
                    dyld_pairs.append((fp, os_dst / "System/Library/dyld" / fp.name))

            dk_dyld_src = src_osdmg_mp / "System/DriverKit/System/Library/dyld"
            if dk_dyld_src.is_dir():
                dk_dyld_dst = os_dst / "System/DriverKit/System/Library/dyld"
                dk_dyld_dst.mkdir(parents=True, exist_ok=True)
                for fp in dk_dyld_src.glob("dyld_shared_cache_arm64e*"):
                    dyld_pairs.append((fp, dk_dyld_dst / fp.name))

            if dyld_pairs:
                with ThreadPoolExecutor(max_workers=min(os_workers, len(dyld_pairs))) as pool:
                    futs = [pool.submit(copy_tree, s, d, is_root=is_root, workers=1, force_root_owner=True) for s, d in dyld_pairs]
                    for fut in as_completed(futs):
                        fut.result()

            if keep_os_mounted:
                detach_os = False
                if os_mount_out is not None:
                    os_mount_out.append((os_dev, src_osdmg_mp))
        finally:
            if detach_os:
                cm.release_mount_pin(src_osdmg_mp)
                run_cmd(["umount", "-f", str(src_osdmg_mp)], check=False, quiet=True)
                cm.unregister_mount(src_osdmg_mp)
                hdiutil_detach(os_dev, force=True, cm=cm)

    def _unpack_app() -> None:
        log("unpacking app.dmg -> Preboot/Cryptexes/App...")
        src_appdmg_mp = work_mnt / "src_appdmg"
        app_dev, app_vol = hdiutil_attach_dmg(app_dmg, cm=cm)
        try:
            mount_apfs_ro(app_vol, src_appdmg_mp, cm=cm)
            copy_tree(src_appdmg_mp, dst_preboot / "Cryptexes/App", is_root=is_root, workers=app_workers, force_root_owner=True)
        finally:
            cm.release_mount_pin(src_appdmg_mp)
            run_cmd(["umount", "-f", str(src_appdmg_mp)], check=False, quiet=True)
            cm.unregister_mount(src_appdmg_mp)
            hdiutil_detach(app_dev, force=True, cm=cm)

    if has_app:
        with ThreadPoolExecutor(max_workers=2) as dmg_pool:
            f_os = dmg_pool.submit(_unpack_os)
            f_app = dmg_pool.submit(_unpack_app)
            f_os.result()
            f_app.result()
    else:
        _unpack_os()

    if not (dst_preboot / "Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e").is_file():
        raise RuntimeError(f"--strip-rosetta failed to populate {dst_preboot}/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e")

    if is_root:
        # Top-level Cryptexes dirs were mkdir'd before copy_tree; ensure root:wheel on them
        for rel in ("Cryptexes", "Cryptexes/OS", "Cryptexes/App", "Cryptexes/OS/System", "Cryptexes/OS/System/Library", "Cryptexes/OS/System/Library/dyld"):
            dp = dst_preboot / rel
            if dp.exists():
                try:
                    os.chown(dp, 0, 0)
                except OSError:
                    pass


def merge_os_cryptex_into_sys(
    src_preboot_mnt: Path,
    stage_sys: Path,
    *,
    is_gui: bool,
    is_root: bool,
    workers: int,
    work_mnt: Path,
    cm: CleanupManager,
    cached_os_root: Optional[Path] = None,
    mounted_os_mp: Optional[Path] = None,
    merge_dirs_override: Optional[Sequence[str]] = None,
    also_skip_root: Optional[Path] = None,
    create_dyld_symlinks: bool = True,
) -> None:
    if merge_dirs_override is not None:
        merge_dirs = list(merge_dirs_override)
    else:
        merge_dirs = ["usr/lib", "System/Library/CoreServices"]
        if is_gui:
            merge_dirs.extend(["System/Library/Frameworks", "System/Library/PrivateFrameworks"])

    log(f"merging non-dyld os.dmg libraries into System volume (is_gui={int(is_gui)})...")

    direct_src = mounted_os_mp if (mounted_os_mp is not None and mounted_os_mp.is_dir()) else cached_os_root
    if direct_src is not None and direct_src.is_dir():
        use_clone = (mounted_os_mp is None and stage_sys.exists() and os.stat(direct_src).st_dev == os.stat(stage_sys).st_dev)
        for d in merge_dirs:
            src_d = direct_src / d
            if src_d.is_dir():
                alt = (also_skip_root / d) if also_skip_root is not None else None
                copy_tree(
                    src_d,
                    stage_sys / d,
                    is_root=is_root,
                    workers=workers,
                    skip_existing=True,
                    no_clobber_symlinks=True,
                    try_clone=use_clone,
                    also_skip_if_exists_in=alt,
                )
    else:
        os_dmg = find_os_dmg(src_preboot_mnt)
        if os_dmg is not None and os_dmg.is_file():
            mp = work_mnt / "src_osdmg_merge"
            os_dev, os_vol = hdiutil_attach_dmg(os_dmg, cm=cm)
            try:
                mount_apfs_ro(os_vol, mp, cm=cm)
                for d in merge_dirs:
                    src_d = mp / d
                    if src_d.is_dir():
                        alt = (also_skip_root / d) if also_skip_root is not None else None
                        copy_tree(
                            src_d,
                            stage_sys / d,
                            is_root=is_root,
                            workers=workers,
                            skip_existing=True,
                            no_clobber_symlinks=True,
                            also_skip_if_exists_in=alt,
                        )
            finally:
                cm.release_mount_pin(mp)
                run_cmd(["umount", "-f", str(mp)], check=False, quiet=True)
                cm.unregister_mount(mp)
                hdiutil_detach(os_dev, force=True, cm=cm)

    if create_dyld_symlinks:
        dyld_link = stage_sys / "System/Library/dyld"
        dyld_link.parent.mkdir(parents=True, exist_ok=True)
        if dyld_link.is_symlink() or dyld_link.exists():
            if dyld_link.is_dir() and not dyld_link.is_symlink():
                shutil.rmtree(dyld_link)
            else:
                dyld_link.unlink()
        os.symlink("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld", dyld_link)

        dk_dyld_link = stage_sys / "System/DriverKit/System/Library/dyld"
        dk_dyld_link.parent.mkdir(parents=True, exist_ok=True)
        if dk_dyld_link.is_symlink() or dk_dyld_link.exists():
            if dk_dyld_link.is_dir() and not dk_dyld_link.is_symlink():
                shutil.rmtree(dk_dyld_link)
            else:
                dk_dyld_link.unlink()
        os.symlink("/System/Volumes/Preboot/Cryptexes/OS/System/DriverKit/System/Library/dyld", dk_dyld_link)


def stage_core_system(
    src_sys: Path,
    stage_sys: Path,
    *,
    is_gui: bool,
    is_root: bool,
    workers: int,
    strip_x86_64: bool = False,
) -> int:
    stripped = [0]
    for rel in ("usr/libexec", "System/Library/Filesystems", "System/Cryptexes"):
        (stage_sys / rel).mkdir(parents=True, exist_ok=True)

    copy_tree(src_sys / "System/Cryptexes", stage_sys / "System/Cryptexes", is_root=is_root, workers=workers)

    log("staging stripped naios/core System whitelist...")
    for d in ("bin", "sbin"):
        copy_tree(
            src_sys / d,
            stage_sys / d,
            is_root=is_root,
            workers=workers,
            strip_x86_64=strip_x86_64,
            strip_counter=stripped,
        )

    usr_excludes = list(USR_CORE_EXCLUDES)
    if not is_gui:
        usr_excludes.extend(USR_CORE_ONLY_EXCLUDES)
    copy_tree(
        src_sys / "usr",
        stage_sys / "usr",
        is_root=is_root,
        workers=workers,
        excludes=usr_excludes,
        strip_x86_64=strip_x86_64,
        strip_counter=stripped,
    )

    libexec_items = [item for item in LIBEXEC_ALLOW if os.path.lexists(src_sys / "usr/libexec" / item)]
    if libexec_items:
        def _copy_libexec(item: str) -> int:
            c = [0]
            copy_tree(
                src_sys / "usr/libexec" / item,
                stage_sys / "usr/libexec" / item,
                is_root=is_root,
                workers=1,
                strip_x86_64=strip_x86_64,
                strip_counter=c,
            )
            return c[0]
        with ThreadPoolExecutor(max_workers=min(workers, len(libexec_items))) as pool:
            for n in pool.map(_copy_libexec, libexec_items):
                stripped[0] += n

    for sub in CORE_SYSLIB_SUBS:
        p = src_sys / "System/Library" / sub
        if os.path.lexists(p):
            copy_tree(p, stage_sys / "System/Library" / sub, is_root=is_root, workers=workers, excludes=CORE_SYSLIB_EXCLUDES)

    for fs in CORE_FILESYSTEMS:
        p = src_sys / "System/Library/Filesystems" / fs
        if os.path.lexists(p):
            copy_tree(p, stage_sys / "System/Library/Filesystems" / fs, is_root=is_root, workers=workers)
    return stripped[0]


def stage_gui_userland(
    src_sys: Path,
    stage_sys: Path,
    *,
    os_tag: str,
    is_root: bool,
    workers: int,
    incremental_over_core: bool = False,
    skip_existing: bool = False,
    strip_x86_64: bool = False,
) -> int:
    stripped = [0]
    log(f"staging pruned macOS {os_tag} GUI userland (WindowServer + ParavirtGPU + AppKit)...")

    (stage_sys / "System/Library/Extensions").mkdir(parents=True, exist_ok=True)
    main_specs: list[tuple[Path, Path, Sequence[str], bool, Optional[Path]]] = []

    if incremental_over_core:
        for sub in ("usr/share/i18n", "usr/share/locale"):
            p = src_sys / sub
            if os.path.lexists(p):
                main_specs.append((p, stage_sys / sub, (), False, None))
        icu_dir = src_sys / "usr/share/icu"
        if icu_dir.is_dir():
            for p in icu_dir.glob("icudt*.dat"):
                main_specs.append((p, stage_sys / "usr/share/icu" / p.name, (), False, None))

    langid = src_sys / "usr/share/langid"
    if langid.is_dir():
        main_specs.append((langid, stage_sys / "usr/share/langid", (), False, None))

    for ext in GUI_METAL_EXTENSIONS:
        sp = src_sys / "System/Library/Extensions" / ext
        if os.path.lexists(sp):
            main_specs.append((sp, stage_sys / "System/Library/Extensions" / ext, (), True, None))
    for sub in GUI_SUPPORT_SUBS:
        sp = src_sys / "System/Library" / sub
        if os.path.lexists(sp):
            main_specs.append((sp, stage_sys / "System/Library" / sub, (), True, None))

    # Seed the 3 biggest GUI trees together with support dirs into one work-stealing pool
    # (no idle tail barriers between CoreServices / Frameworks / PrivateFrameworks).
    main_specs.append((src_sys / "System/Library/CoreServices", stage_sys / "System/Library/CoreServices", GUI_CORESERVICES_EXCLUDES, True, None))
    main_specs.append((src_sys / "System/Library/Frameworks", stage_sys / "System/Library/Frameworks", GUI_FRAMEWORKS_EXCLUDES, True, None))
    main_specs.append((src_sys / "System/Library/PrivateFrameworks", stage_sys / "System/Library/PrivateFrameworks", GUI_PRIVATEFRAMEWORKS_EXCLUDES, True, None))

    copy_trees_shared(
        main_specs,
        is_root=is_root,
        workers=workers,
        skip_existing=skip_existing,
    )

    gui_libexec_specs = [
        (src_sys / "usr/libexec" / item, stage_sys / "usr/libexec" / item, (), False, None)
        for item in GUI_LIBEXEC_ALLOW
        if os.path.lexists(src_sys / "usr/libexec" / item)
    ]
    if gui_libexec_specs:
        copy_trees_shared(
            gui_libexec_specs,
            is_root=is_root,
            workers=workers,
            skip_existing=skip_existing,
            strip_x86_64=strip_x86_64,
            strip_counter=stripped,
        )

    restore_specs = [
        (
            src_sys / "System/Library/PrivateFrameworks" / keep_pfw,
            stage_sys / "System/Library/PrivateFrameworks" / keep_pfw,
            (),
            True,
            None,
        )
        for keep_pfw in GUI_RESTORE_PRIVATEFRAMEWORKS
        if os.path.lexists(src_sys / "System/Library/PrivateFrameworks" / keep_pfw)
    ]
    if restore_specs:
        copy_trees_shared(
            restore_specs,
            is_root=is_root,
            workers=workers,
            skip_existing=skip_existing,
        )

    # Neutralize Dock first-run app-injection template so stripped default apps never show '?'
    dock_fixup = stage_sys / "System/Library/CoreServices/Dock.app/Contents/Resources/com.apple.dockfixup.plist"
    if dock_fixup.is_file():
        with open(dock_fixup, "rb") as f:
            doc = plistlib.load(f)
        doc["add-app"] = []
        doc["add-doc"] = []
        with open(dock_fixup, "wb") as f:
            plistlib.dump(doc, f, fmt=plistlib.FMT_BINARY)
    return stripped[0]


def stage_gui_fonts_hid_xpc(
    src_sys: Path,
    stage_sys: Path,
    stage_data: Path,
    *,
    is_root: bool,
    workers: int,
    skip_existing: bool = False,
    strip_x86_64: bool = False,
) -> None:
    fonts_src = src_sys / "System/Library/Fonts"
    fonts_dst = stage_sys / "System/Library/Fonts"
    fonts_dst.mkdir(parents=True, exist_ok=True)
    if fonts_src.is_dir():
        matched_fonts: list[Path] = []
        seen: set[str] = set()
        for pat in GUI_FONT_PATTERNS:
            for p in fonts_src.glob(pat):
                if p.name not in seen and os.path.lexists(p):
                    seen.add(p.name)
                    matched_fonts.append(p)
        if matched_fonts:
            def _copy_font(p: Path) -> None:
                copy_tree(p, fonts_dst / p.name, is_root=is_root, workers=1)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for fut in [pool.submit(_copy_font, p) for p in matched_fonts]:
                    fut.result()

    term_src = src_sys / "System/Applications/Utilities/Terminal.app"
    if term_src.is_dir():
        copy_tree(term_src, stage_sys / "System/Applications/Utilities/Terminal.app", is_root=is_root, workers=workers)

    log("copying HIDPlugins, DriverKit, AppleUserHIDDrivers.dext, and AVP HID bridge...")
    copy_tree(src_sys / "System/Library/HIDPlugins", stage_sys / "System/Library/HIDPlugins", is_root=is_root, workers=workers)
    (stage_sys / "System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns").mkdir(parents=True, exist_ok=True)
    (stage_sys / "System/Library/DriverExtensions").mkdir(parents=True, exist_ok=True)
    (stage_sys / "usr/libexec").mkdir(parents=True, exist_ok=True)

    for plugin in GUI_HID_PLUGINS:
        p = src_sys / "System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns" / plugin
        if p.is_dir():
            copy_tree(p, stage_sys / "System/Library/Extensions/IOHIDFamily.kext/Contents/PlugIns" / plugin, is_root=is_root, workers=workers)

    for dext in GUI_DRIVER_EXTENSIONS:
        p = src_sys / "System/Library/DriverExtensions" / dext
        if p.is_dir():
            copy_tree(p, stage_sys / "System/Library/DriverExtensions" / dext, is_root=is_root, workers=workers)

    if (src_sys / "System/DriverKit").is_dir():
        copy_tree(
            src_sys / "System/DriverKit",
            stage_sys / "System/DriverKit",
            is_root=is_root,
            workers=workers,
            skip_existing=skip_existing,
            no_clobber_symlinks=True,
        )

    for bin_name in GUI_EXTRA_LIBEXEC_BINS:
        p = src_sys / "usr/libexec" / bin_name
        if p.is_file():
            dst_p = stage_sys / "usr/libexec" / bin_name
            copy_tree(p, dst_p, is_root=is_root, workers=1, strip_x86_64=strip_x86_64)
            os.chmod(dst_p, 0o755)
            if is_root:
                os.chown(dst_p, 0, 0)

    log("copying signed /System/Library/xpc/ and generating launchd disabled.plist whitelist...")
    (stage_sys / "System/Library/xpc").mkdir(parents=True, exist_ok=True)
    (stage_data / "private/var/db/com.apple.xpc.launchd").mkdir(parents=True, exist_ok=True)
    (stage_data / "private/var/log/com.apple.xpc.launchd").mkdir(parents=True, exist_ok=True)
    copy_tree(src_sys / "System/Library/xpc", stage_sys / "System/Library/xpc", is_root=is_root, workers=workers, skip_existing=skip_existing)

    src_ld = src_sys / "System/Library/xpc/launchd.plist"
    with open(src_ld, "rb") as f:
        doc = plistlib.load(f)
    ld = doc.get("LaunchDaemons", {})
    sys_disabled: dict[str, bool] = {}
    u501_disabled: dict[str, bool] = {}
    kept_sys = 0
    kept_agent = 0
    for path_key, entry in ld.items():
        label = entry.get("Label")
        if not label:
            continue
        is_daemon = "/LaunchDaemons/" in path_key
        if path_key in LAUNCHD_ALLOW_EXACT:
            if is_daemon:
                kept_sys += 1
            else:
                kept_agent += 1
        else:
            if is_daemon:
                sys_disabled[label] = True
            else:
                u501_disabled[label] = True

    with open(stage_data / "private/var/db/com.apple.xpc.launchd/disabled.plist", "wb") as f:
        plistlib.dump(sys_disabled, f, fmt=plistlib.FMT_XML)
    with open(stage_data / "private/var/db/com.apple.xpc.launchd/disabled.501.plist", "wb") as f:
        plistlib.dump(u501_disabled, f, fmt=plistlib.FMT_XML)
    log(f"launchd whitelist: kept {kept_sys} daemons + {kept_agent} agents; disabled {len(sys_disabled)} daemons + {len(u501_disabled)} agents")


def install_agent_bootstrap(
    nai_vmm: Path,
    stage_root: Path,
    stage_sys: Path,
    stage_data: Path,
    *,
    is_gui: bool,
    install_binaries: bool = True,
) -> None:
    agent_bin = nai_vmm.parent / "nai-agent"
    if not (agent_bin.is_file() and os.access(agent_bin, os.X_OK)):
        return

    if install_binaries:
        log("installing nai-agent + nai-netinit + /etc/rc.server bootstrap...")
        usr_bin = stage_sys / "usr/bin"
        usr_bin.mkdir(parents=True, exist_ok=True)
        dst_agent = usr_bin / "nai-agent"
        shutil.copyfile(agent_bin, dst_agent)
        os.chmod(dst_agent, 0o755)

        otool = run_cmd(["otool", "-L", str(dst_agent)], check=False, capture=True)
        if otool.returncode == 0:
            for line in otool.stdout.decode("utf-8", errors="ignore").splitlines():
                tok = line.strip().split(" ", 1)[0]
                if tok.startswith("/nix/store/") and tok.endswith("libiconv.2.dylib"):
                    log(f"relinking nai-agent libiconv: {tok} -> /usr/lib/libiconv.2.dylib")
                    run_cmd(["install_name_tool", "-change", tok, "/usr/lib/libiconv.2.dylib", str(dst_agent)], check=True)
                    run_cmd(["codesign", "--force", "--sign", "-", str(dst_agent)], check=False, quiet=True)
                    break

        netinit_c = stage_root / "nai-netinit.c"
        netinit_ent = stage_root / "nai-netinit.entitlements"
        netinit_bin = usr_bin / "nai-netinit"
        netinit_c.write_text(NAI_NETINIT_C, encoding="utf-8")
        netinit_ent.write_text(NAI_NETINIT_ENTITLEMENTS, encoding="utf-8")
        run_cmd([
            "clang", "-O2", "-arch", "arm64", str(netinit_c),
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(netinit_bin),
        ], check=True)
        run_cmd(["codesign", "-f", "-s", "-", "--entitlements", str(netinit_ent), str(netinit_bin)], check=True, quiet=True)
        os.chmod(netinit_bin, 0o755)

        init_sh = usr_bin / "nai-init.sh"
        init_sh.write_text(NAI_INIT_SH, encoding="utf-8")
        os.chmod(init_sh, 0o755)

    (stage_data / "private/etc").mkdir(parents=True, exist_ok=True)
    rc_server = stage_data / "private/etc/rc.server"
    if is_gui:
        rc_server.write_text(RC_SERVER_GUI, encoding="utf-8")
        for rel in GUI_REMOVE_LAUNCHD_PLISTS:
            p = stage_sys / rel
            if os.path.lexists(p):
                p.unlink()
        ld_dir = stage_sys / "System/Library/LaunchDaemons"
        ld_dir.mkdir(parents=True, exist_ok=True)
        agent_plist = ld_dir / "com.naios.agent.plist"
        agent_plist.write_text(COM_NAIOS_AGENT_PLIST, encoding="utf-8")
        os.chmod(agent_plist, 0o644)
    else:
        rc_server.write_text(RC_SERVER_CORE, encoding="utf-8")
    os.chmod(rc_server, 0o755)


def setup_system_symlinks(src_sys: Path, stage_sys: Path, *, is_gui: bool) -> None:
    for req in ("sbin/launchd", "usr/lib/dyld"):
        if not (stage_sys / req).is_file():
            raise RuntimeError(f"FATAL: required binary missing from staging: {req}")

    for link in ("etc", "tmp", "var"):
        src_l = src_sys / link
        if src_l.is_symlink():
            _symlink_force(os.readlink(src_l), stage_sys / link)

    for d in (
        "cores", "dev", "pkg", "private",
        "System/Volumes/Data", "System/Volumes/Preboot",
        "System/Volumes/VM", "System/Volumes/Hardware",
        "System/Volumes/xarts", "System/Volumes/iSCPreboot",
    ):
        (stage_sys / d).mkdir(parents=True, exist_ok=True)

    if not is_gui:
        _symlink_force("/System/Volumes/Data/private/var", stage_sys / "private/var")
        _symlink_force("/System/Volumes/Data/private/etc", stage_sys / "private/etc")
        _symlink_force("/System/Volumes/Data/private/tmp", stage_sys / "private/tmp")
        _symlink_force("/System/Volumes/Data/Applications", stage_sys / "Applications")
        _symlink_force("/System/Volumes/Data/Library", stage_sys / "Library")
        _symlink_force("/System/Volumes/Data/Users", stage_sys / "Users")

    _symlink_force("/System/Volumes/Data/Volumes", stage_sys / "Volumes")
    _symlink_force("/System/Volumes/Data/opt", stage_sys / "opt")
    _symlink_force("/System/Volumes/Data/usr/local", stage_sys / "usr/local")


def stage_base_data(src_data: Path, stage_data: Path, *, is_root: bool, workers: int) -> None:
    for d in (
        "private/etc", "private/var/db/timezone", "private/var/run", "private/var/tmp",
        "private/var/log/com.apple.xpc.launchd", "private/tmp", "Library/LaunchDaemons",
        "Library/Preferences", "Users/admin", "Volumes", "Applications", "opt", "usr/local",
    ):
        (stage_data / d).mkdir(parents=True, exist_ok=True)

    for rel in ("private/etc", "private/var/db/dslocal", "Users/admin/.ssh"):
        s = src_data / rel
        if s.is_dir():
            ex = ("rc.server",) if rel == "private/etc" else ()
            copy_tree(s, stage_data / rel, is_root=is_root, workers=workers, excludes=ex)


def materialize_data_into_sys(stage_data: Path, stage_sys: Path, *, is_root: bool, workers: int) -> None:
    log("materializing real /Library, /Users, /Applications, /private on unsealed System...")
    for d in ("Library", "Users", "Applications", "private/etc", "private/var", "private/tmp"):
        (stage_sys / d).mkdir(parents=True, exist_ok=True)
        src_d = stage_data / d
        if src_d.is_dir():
            copy_tree(src_d, stage_sys / d, is_root=is_root, workers=workers, try_clone=True)
    if is_root:
        for d in ("Users/Shared", "private/tmp", "private/var/tmp"):
            p = stage_sys / d
            if p.exists():
                try:
                    os.chmod(p, 0o1777)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Preboot staging & writing helpers
# ---------------------------------------------------------------------------

def stage_preboot_from_source(
    src_preboot: Path,
    stage_preboot: Path,
    work_mnt: Path,
    *,
    is_root: bool,
    workers: int,
    cm: CleanupManager,
    with_os_cryptex: bool,
    strip_rosetta: bool,
    kernelcache_img: Optional[Path],
    log_prefix: str = "",
    target_uuid_name: Optional[str] = None,
    keep_os_mounted: bool = False,
    os_mount_out: Optional[list[tuple[str, Path]]] = None,
    os_cache_dir: Optional[Path] = None,
) -> str:
    uuid_dir = find_uuid_dir(src_preboot)
    if uuid_dir is None:
        raise RuntimeError("source Preboot UUID directory not found")
    uuid_name = uuid_dir.name
    dst_uuid = target_uuid_name or uuid_name

    (stage_preboot / dst_uuid).mkdir(parents=True, exist_ok=True)
    if with_os_cryptex or strip_rosetta:
        for d in (
            "Cryptexes/OS", "Cryptexes/App", "Cryptexes/ExclaveOS", "Cryptexes/Rosetta",
            "Cryptexes/Incoming/OS", "Cryptexes/Incoming/App", "com.apple.security.cryptexd",
        ):
            (stage_preboot / d).mkdir(parents=True, exist_ok=True)

    if (uuid_dir / "boot").is_dir():
        copy_tree(uuid_dir / "boot", stage_preboot / dst_uuid / "boot", is_root=is_root, workers=workers)
    if (uuid_dir / "System").is_dir():
        copy_tree(uuid_dir / "System", stage_preboot / dst_uuid / "System", is_root=is_root, workers=workers)

    if kernelcache_img is not None:
        kc_count = 0
        boot_root = stage_preboot / dst_uuid / "boot"
        for root, _, files in os.walk(boot_root):
            for fn in files:
                if fn == "kernelcache":
                    kc_dst = Path(root) / fn
                    shutil.copyfile(kernelcache_img, kc_dst)
                    os.chmod(kc_dst, 0o644)
                    if is_root:
                        os.chown(kc_dst, 0, 0)
                    log(f"{log_prefix}installed custom kernelcache -> {kc_dst.relative_to(stage_preboot)}")
                    kc_count += 1
        if kc_count == 0:
            raise RuntimeError(f"--kernelcache specified but no kernelcache found under {boot_root}")

    src_cx = uuid_dir / "cryptex1/current"
    if strip_rosetta:
        cx_dst = stage_preboot / dst_uuid / "cryptex1"
        if cx_dst.exists():
            shutil.rmtree(cx_dst)
        unpack_cryptexes_no_rosetta(
            src_cx,
            stage_preboot,
            work_mnt,
            is_root=is_root,
            workers=workers,
            cm=cm,
            keep_os_mounted=keep_os_mounted,
            os_mount_out=os_mount_out,
            os_cache_dir=os_cache_dir,
        )
    elif with_os_cryptex and src_cx.is_dir():
        dst_cx = stage_preboot / dst_uuid / "cryptex1/current"
        dst_cx.mkdir(parents=True, exist_ok=True)
        for fn in CRYPTEX_CURRENT_FILES:
            sp = src_cx / fn
            if sp.exists():
                cow_clone_file(sp, dst_cx / fn)
        os_dmg_dst = dst_cx / "os.dmg"
        os_clone_dst = dst_cx / "os.clone.dmg"
        if target_uuid_name and os_dmg_dst.is_file() and not os_clone_dst.exists():
            cow_clone_file(os_dmg_dst, os_clone_dst)
        for sp in src_cx.glob("apticket*.im4m"):
            if sp.exists():
                shutil.copyfile(sp, dst_cx / sp.name)

    return uuid_name


def write_preboot_and_isc(
    stage_preboot: Path,
    dst_preboot: Path,
    dst_isc: Path,
    uuid_name: str,
    dst_vg_uuid: str,
    *,
    is_root: bool,
    workers: int,
) -> None:
    src_uuid_dir = stage_preboot / uuid_name
    if src_uuid_dir.is_dir() and dst_vg_uuid:
        dst_uuid_dir = dst_preboot / dst_vg_uuid
        dst_uuid_dir.mkdir(parents=True, exist_ok=True)
        copy_tree(src_uuid_dir, dst_uuid_dir, is_root=is_root, workers=workers)
        os_dmg = dst_uuid_dir / "cryptex1/current/os.dmg"
        os_clone = dst_uuid_dir / "cryptex1/current/os.clone.dmg"
        if os_dmg.is_file() and not os_clone.exists():
            cow_clone_file(os_dmg, os_clone)
        if (stage_preboot / "Cryptexes").is_dir():
            copy_tree(stage_preboot / "Cryptexes", dst_preboot / "Cryptexes", is_root=is_root, workers=workers)
        if (stage_preboot / "com.apple.security.cryptexd").is_dir():
            copy_tree(stage_preboot / "com.apple.security.cryptexd", dst_preboot / "com.apple.security.cryptexd", is_root=is_root, workers=workers)
        if (dst_isc / uuid_name / "LocalPolicy").is_dir() and uuid_name != dst_vg_uuid:
            copy_tree(dst_isc / uuid_name, dst_isc / dst_vg_uuid, is_root=is_root, workers=workers)
    else:
        copy_tree(stage_preboot, dst_preboot, is_root=is_root, workers=workers)
