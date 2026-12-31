"""Top-level build mode pipelines: ssv-intact, preboot-base, core/gui-unsealed, layered."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

from .apfs import (
    GPT_TYPE_APPLE_APFS_ISC,
    GPT_TYPE_BASIC_DATA,
    copy_gpt_and_isc,
    create_sparse_gpt_disk,
    diskutil_list_partitions,
    find_container_and_volumes,
    find_container_by_content,
    finalize_isc_partition,
    find_volume_by_role,
    format_fresh_apfs_volumes,
    hdiutil_attach_dmg,
    hdiutil_attach_raw,
    hdiutil_detach,
    import_obd,
    mount_apfs_ro,
    mount_apfs_rw,
    set_gpt_p1_type_guid,
    unmount_volumes_fsck_detach,
)
from .config import GUI_REMOVE_LAUNCHD_PLISTS
from .fs import copy_tree, cow_clone_file
from .gui_provision import provision_gui_data
from .macho import strip_x86_64_parallel
from .runtime import (
    CleanupManager,
    PhaseTimer,
    chown_to_sudo_user,
    format_duration,
    log,
    print_du,
    print_ls_lh,
    run_cmd,
)
from .staging import (
    find_os_dmg,
    install_agent_bootstrap,
    materialize_data_into_sys,
    merge_os_cryptex_into_sys,
    setup_system_symlinks,
    stage_base_data,
    stage_core_system,
    stage_gui_fonts_hid_xpc,
    stage_gui_userland,
    stage_preboot_from_source,
    write_preboot_and_isc,
)

def build_ssv_intact(args: argparse.Namespace, work_mnt: Path, cm: CleanupManager) -> None:
    timer = PhaseTimer("ssv-intact")
    work_img = args.out_dir / "work-ssv-intact.raw"
    out_obd = args.out_dir / f"naios-{args.os_tag}-ssv-intact.{args.compression}.obd"

    with timer.phase("cow-clone & attach"):
        log(f"APFS COW-cloning {args.source} -> {work_img}")
        cow_clone_file(args.source, work_img)
        attached = hdiutil_attach_raw(work_img, readonly=False, cm=cm)
        log(f"attached working image at {attached}")
        main_cont = find_container_by_content(attached, "Apple_APFS")
        if not main_cont:
            raise RuntimeError(f"Apple_APFS container not found on {attached}")
        rec_part = None
        for p in diskutil_list_partitions(attached):
            if p.get("Content") == "Apple_APFS_Recovery":
                rec_part = p.get("DeviceIdentifier")
                break
        preboot_vol = find_volume_by_role(main_cont, "Preboot")
        data_vol = find_volume_by_role(main_cont, "Data")
        recovery_vol = find_volume_by_role(main_cont, "Recovery")
        log(f"container={main_cont} preboot={preboot_vol} data={data_vol} recovery={recovery_vol} rec_part={rec_part or 'none'}")

    preboot_mp = work_mnt / "preboot"
    data_mp = work_mnt / "data"
    preboot_mp.mkdir(parents=True, exist_ok=True)
    data_mp.mkdir(parents=True, exist_ok=True)

    with timer.phase("delete-recovery & preboot-strip"):
        if recovery_vol:
            log(f"deleting APFS Recovery volume /dev/{recovery_vol}")
            run_cmd(["diskutil", "apfs", "deleteVolume", f"/dev/{recovery_vol}"], check=False, quiet=True)
        run_cmd(["mount", "-t", "apfs", "-o", "nobrowse", f"/dev/{preboot_vol}", str(preboot_mp)], check=True)
        cm.register_mount(preboot_mp)

        dyld_obd = args.out_dir / f"dyld-cache-{args.os_tag}.{args.compression}.obd"
        if not args.no_dyld_cache and not dyld_obd.is_file():
            os_dmg = find_os_dmg(preboot_mp)
            if os_dmg:
                log(f"exporting A1.3 dyld-cache from {os_dmg}")
                import_obd(args.nai_vmm, os_dmg, dyld_obd, args.compression)

        log("stripping Rosetta 2 cryptex (rosetta.dmg*) from Preboot")
        for root, dirs, files in os.walk(preboot_mp):
            rel = os.path.relpath(root, preboot_mp)
            depth = 0 if rel == "." else rel.count(os.sep) + 1
            for fn in files:
                if fn.startswith("rosetta.dmg"):
                    try:
                        (Path(root) / fn).unlink()
                    except OSError:
                        pass
            if depth >= 3:
                dirs[:] = []

    with timer.phase("strip-data-bloat"):
        run_cmd(["mount", "-t", "apfs", "-o", "nobrowse", f"/dev/{data_vol}", str(data_mp)], check=True)
        cm.register_mount(data_mp)
        log("stripping Data bloat (AssetsV2, CI runner, caches, logs)")
        clear_contents = (
            "System/Library/AssetsV2", "System/Library/PreinstalledAssetsV2", "System/Library/Caches",
            "Users/admin/Library/Caches", "Users/admin/Library/Logs", "Users/admin/Library/Developer",
            "Library/Caches", "Library/Logs",
            "private/var/log", "private/var/folders", "private/var/db/diagnostics",
            "private/var/db/uuidtext", "private/var/vm", "private/tmp",
        )
        for rel in clear_contents:
            d = data_mp / rel
            if d.is_dir():
                for child in d.iterdir():
                    shutil.rmtree(child, ignore_errors=True) if child.is_dir() and not child.is_symlink() else child.unlink(missing_ok=True)
        remove_paths = [
            "Users/admin/actions-runner", "Users/admin/.rbenv", "Users/admin/.npm",
            "Users/admin/Library/Application Support/MobileSync",
        ]
        if not args.keep_homebrew:
            log("stripping /opt/homebrew (pass --keep-homebrew to retain)")
            remove_paths.append("opt/homebrew")
        if not args.keep_developer:
            log("stripping /Library/Developer (pass --keep-developer to retain)")
            remove_paths.append("Library/Developer")
        for rel in remove_paths:
            shutil.rmtree(data_mp / rel, ignore_errors=True)

    with timer.phase("zero-free-space (APFS)"):
        log(f"zeroing freed extents on APFS container ({main_cont}) ({data_mp})...")
        zero_file = data_mp / ".naios-zero-fill"
        run_cmd(["dd", "if=/dev/zero", f"of={zero_file}", "bs=16m"], check=False, quiet=True)
        os.sync()
        zero_file.unlink(missing_ok=True)
        os.sync()
        cm.release_mount_pin(preboot_mp)
        run_cmd(["umount", str(preboot_mp)], check=True)
        cm.unregister_mount(preboot_mp)
        cm.release_mount_pin(data_mp)
        run_cmd(["umount", str(data_mp)], check=True)
        cm.unregister_mount(data_mp)

    with timer.phase("zero-recovery & detach"):
        if rec_part:
            log(f"zeroing Apple_APFS_Recovery partition /dev/{rec_part}")
            run_cmd(["diskutil", "unmountDisk", "force", f"/dev/{rec_part}"], check=False, quiet=True)
            rec_cont = find_container_by_content(attached, "Apple_APFS_Recovery")
            if rec_cont:
                run_cmd(["diskutil", "unmountDisk", "force", f"/dev/{rec_cont}"], check=False, quiet=True)
            run_cmd(["dd", "if=/dev/zero", f"of=/dev/r{rec_part}", "bs=16m"], check=False, quiet=True)
        hdiutil_detach(attached, force=False, retries=5, cm=cm)

    with timer.phase("import-obd"):
        log(f"importing stripped image -> {out_obd} (compression={args.compression})")
        import_obd(args.nai_vmm, work_img, out_obd, args.compression)

    if not args.keep_raw:
        work_img.unlink(missing_ok=True)
    log("DONE:")
    print_ls_lh([out_obd])
    timer.print_summary("ssv-intact")


def build_preboot_base(
    args: argparse.Namespace,
    work_mnt: Path,
    cm: CleanupManager,
    *,
    global_records: Optional[list[tuple[str, str, float]]] = None,
    keep_raw_override: Optional[bool] = None,
    preserve_os_cache_dir: Optional[Path] = None,
) -> Path:
    is_root = (os.geteuid() == 0)
    if args.strip_rosetta and not is_root:
        raise RuntimeError("--strip-rosetta requires sudo (macOS dyld requires root:wheel ownership on static Preboot/Cryptexes/OS)")

    timer = PhaseTimer("preboot-base", global_records=global_records)
    work_img = args.out_dir / "work-preboot-base.raw"
    out_obd = args.out_dir / f"naios-{args.os_tag}-preboot.{args.compression}.obd"
    stage_preboot = work_mnt / "stage_preboot"
    src_preboot_mp = work_mnt / "src_preboot_l0"

    with timer.phase("attach-source"):
        log(f"[Layer 0] attaching source image read-only: {args.source}")
        src_dev = hdiutil_attach_raw(args.source, readonly=True, cm=cm)
        src_cont = find_container_by_content(src_dev, "Apple_APFS")
        src_preboot = find_volume_by_role(src_cont or "", "Preboot")
        if not src_preboot:
            raise RuntimeError(f"Preboot volume not found on {args.source}")
        mount_apfs_ro(f"/dev/{src_preboot}", src_preboot_mp, cm=cm)

    with timer.phase("stage-preboot-cryptex"):
        log("[Layer 0] staging Preboot + os.dmg (dyld_shared_cache)...")
        uuid_name = stage_preboot_from_source(
            src_preboot_mp,
            stage_preboot,
            work_mnt,
            is_root=is_root,
            workers=args.workers,
            cm=cm,
            with_os_cryptex=True,
            strip_rosetta=args.strip_rosetta,
            kernelcache_img=args.kernelcache,
            log_prefix="[Layer 0] ",
        )

    with timer.phase("create-sparse-apfs-disk"):
        log(f"[Layer 0] creating fresh {args.virtual_size_gib} GiB sparse disk with Apple_APFS_ISC + APFS...")
        create_sparse_gpt_disk(work_img, args.source, args.virtual_size_gib)
        cm.release_mount_pin(src_preboot_mp)
        run_cmd(["umount", "-f", str(src_preboot_mp)], check=False, quiet=True)
        cm.unregister_mount(src_preboot_mp)
        hdiutil_detach(src_dev, force=True, cm=cm)

        attached, dst_isc_cont, dst_cont, _dst_data, _dst_sys, dst_preboot, dst_vg_uuid = format_fresh_apfs_volumes(work_img, cm)
        log(f"[Layer 0] Volume Group (Data) UUID: {dst_vg_uuid}")
        dst_preboot_mp = work_mnt / "dst_preboot_l0"
        dst_isc_mp = work_mnt / "dst_isc_l0"
        mount_apfs_rw(dst_preboot, dst_preboot_mp, is_root=is_root, cm=cm)
        mount_apfs_rw(f"{dst_isc_cont}s1", dst_isc_mp, is_root=False, cm=cm)

    with timer.phase("rsync-preboot-to-apfs"):
        log("[Layer 0] writing Preboot + os.dmg into fresh APFS container...")
        write_preboot_and_isc(
            stage_preboot,
            dst_preboot_mp,
            dst_isc_mp,
            uuid_name,
            dst_vg_uuid,
            is_root=is_root,
            workers=args.workers,
        )
        print_du([dst_preboot_mp, dst_isc_mp])

    with timer.phase("unmount & fsck_apfs & detach"):
        unmount_volumes_fsck_detach(
            [f"/dev/{dst_isc_cont}s1", f"/dev/{dst_preboot}"],
            [dst_isc_mp, dst_preboot_mp],
            dst_cont,
            attached,
            cm,
        )

    with timer.phase("import-obd"):
        log(f"[Layer 0] importing base layer -> {out_obd} (compression={args.compression})")
        import_obd(args.nai_vmm, work_img, out_obd, args.compression)

    # Optionally keep only the small non-dyld os.dmg dirs for Layer 1/2 merge, freeing ~4.5G immediately
    if preserve_os_cache_dir is not None and args.strip_rosetta:
        os_src = stage_preboot / "Cryptexes/OS"
        if os_src.is_dir():
            preserve_os_cache_dir.mkdir(parents=True, exist_ok=True)
            for rel in ("usr/lib", "System/Library/CoreServices", "System/Library/Frameworks", "System/Library/PrivateFrameworks"):
                sp = os_src / rel
                if sp.is_dir():
                    dp = preserve_os_cache_dir / rel
                    dp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(sp), str(dp))
    shutil.rmtree(stage_preboot, ignore_errors=True)

    keep_raw = args.keep_raw if keep_raw_override is None else keep_raw_override
    if not keep_raw:
        work_img.unlink(missing_ok=True)
    else:
        chown_to_sudo_user(work_img, is_root)
    chown_to_sudo_user(out_obd, is_root)

    log("[Layer 0] DONE:")
    print_ls_lh([out_obd])
    timer.print_summary("preboot-base")
    return work_img


def build_core_unsealed(args: argparse.Namespace, work_mnt: Path, cm: CleanupManager) -> None:
    is_gui = (args.mode == "gui-unsealed")
    flavor = "gui" if is_gui else "core"
    with_os_cryptex = args.with_os_cryptex or is_gui
    is_root = (os.geteuid() == 0)

    timer = PhaseTimer(args.mode)
    work_img = args.out_dir / f"work-{flavor}-unsealed.raw"
    out_obd = args.out_dir / f"naios-{args.os_tag}-{flavor}.{args.compression}.obd"

    if is_root:
        log("running as root: preserving native APFS uid/gid, setuid/setgid modes, and 04511/0440 system files (sudo, sudoers, security_authtrampoline)")
    else:
        print("[naios-mkrootfs] WARNING: running without sudo — APFS ownership will be 99:99 until first-boot fixup.", file=sys.stderr, flush=True)

    src_sys_mp = work_mnt / "src_sys"
    src_data_mp = work_mnt / "src_data"
    src_preboot_mp = work_mnt / "src_preboot"

    with timer.phase("attach-source"):
        log(f"attaching source image read-only: {args.source}")
        src_dev = hdiutil_attach_raw(args.source, readonly=True, cm=cm)
        _, src_roles, _ = find_container_and_volumes(src_dev, "Apple_APFS")
        src_sys = src_roles.get("System")
        src_data = src_roles.get("Data")
        src_preboot = src_roles.get("Preboot")
        if not (src_sys and src_data and src_preboot):
            raise RuntimeError(f"required System/Data/Preboot volumes not found on {args.source}")
        mount_apfs_ro(f"/dev/{src_sys}", src_sys_mp, cm=cm)
        mount_apfs_ro(f"/dev/{src_data}", src_data_mp, cm=cm)
        mount_apfs_ro(f"/dev/{src_preboot}", src_preboot_mp, cm=cm)

    stage_root = work_mnt / "stage"
    stage_sys = stage_root / "sys"
    stage_data = stage_root / "data"
    stage_preboot = stage_root / "preboot"
    stage_sys.mkdir(parents=True, exist_ok=True)
    stage_data.mkdir(parents=True, exist_ok=True)

    with timer.phase("stage-core-system"):
        thinned = stage_core_system(
            src_sys_mp, stage_sys, is_gui=is_gui, is_root=is_root, workers=args.workers, strip_x86_64=True
        )
        log(f"stripped x86_64 on-the-fly from {thinned} core universal binaries")

    if is_gui:
        with timer.phase("stage-gui-userland"):
            thinned_gui = stage_gui_userland(
                src_sys_mp,
                stage_sys,
                os_tag=args.os_tag,
                is_root=is_root,
                workers=args.workers,
                incremental_over_core=False,
                skip_existing=True,
                strip_x86_64=True,
            )
            log(f"stripped x86_64 on-the-fly from {thinned_gui} GUI universal binaries")

        with timer.phase("stage-gui-fonts-hid-xpc"):
            stage_gui_fonts_hid_xpc(
                src_sys_mp,
                stage_sys,
                stage_data,
                is_root=is_root,
                workers=args.workers,
                skip_existing=True,
                strip_x86_64=True,
            )

    with timer.phase("install-agent-bootstrap"):
        install_agent_bootstrap(args.nai_vmm, work_mnt, stage_sys, stage_data, is_gui=is_gui, install_binaries=True)
        setup_system_symlinks(src_sys_mp, stage_sys, is_gui=is_gui)

    if args.strip_rosetta:
        with timer.phase("merge-os-cryptex"):
            merge_os_cryptex_into_sys(
                src_preboot_mp,
                stage_sys,
                is_gui=is_gui,
                is_root=is_root,
                workers=args.workers,
                work_mnt=work_mnt,
                cm=cm,
            )

    with timer.phase("stage-data-provision"):
        stage_base_data(src_data_mp, stage_data, is_root=is_root, workers=args.workers)
        if is_gui:
            provision_gui_data(stage_data, stage_sys, is_root=is_root, workers=args.workers)
            materialize_data_into_sys(stage_data, stage_sys, is_root=is_root, workers=args.workers)

    uuid_name = ""
    if args.base_raw is None:
        with timer.phase("stage-preboot"):
            stage_preboot.mkdir(parents=True, exist_ok=True)
            uuid_name = stage_preboot_from_source(
                src_preboot_mp,
                stage_preboot,
                work_mnt,
                is_root=is_root,
                workers=args.workers,
                cm=cm,
                with_os_cryptex=with_os_cryptex,
                strip_rosetta=args.strip_rosetta,
                kernelcache_img=args.kernelcache,
            )

    for mp in (src_sys_mp, src_data_mp, src_preboot_mp):
        cm.release_mount_pin(mp)
        run_cmd(["umount", "-f", str(mp)], check=False, quiet=True)
        cm.unregister_mount(mp)
    hdiutil_detach(src_dev, force=True, cm=cm)

    dst_sys_mp = work_mnt / "dst_sys"
    dst_data_mp = work_mnt / "dst_data"
    dst_preboot_mp = work_mnt / "dst_preboot"
    dst_isc_mp = work_mnt / "dst_isc"
    unmount_devs: list[str] = []
    unmount_mps: list[Path] = []

    if args.base_raw is not None:
        with timer.phase("cow-clone & attach-base"):
            log(f"CoW-cloning base raw image {args.base_raw} -> {work_img}...")
            cow_clone_file(args.base_raw, work_img)
            attached = hdiutil_attach_raw(work_img, readonly=False, cm=cm)
            dst_cont, dst_roles, _ = find_container_and_volumes(attached, "Apple_APFS")
            dst_sys = dst_roles.get("System", "")
            dst_data = dst_roles.get("Data", "")
            mount_apfs_rw(dst_sys, dst_sys_mp, is_root=is_root, cm=cm)
            mount_apfs_rw(dst_data, dst_data_mp, is_root=is_root, cm=cm)
            unmount_devs = [f"/dev/{dst_sys}", f"/dev/{dst_data}"]
            unmount_mps = [dst_sys_mp, dst_data_mp]
    else:
        with timer.phase("create-sparse-apfs-disk"):
            log(f"creating fresh {args.virtual_size_gib} GiB sparse disk with Apple_APFS_ISC + APFS...")
            create_sparse_gpt_disk(work_img, args.source, args.virtual_size_gib)
            attached, dst_isc_cont, dst_cont, dst_data, dst_sys, dst_preboot, dst_vg_uuid = format_fresh_apfs_volumes(work_img, cm)
            log(f"Volume Group (Data) UUID: {dst_vg_uuid}")
            mount_apfs_rw(dst_sys, dst_sys_mp, is_root=is_root, cm=cm)
            mount_apfs_rw(dst_data, dst_data_mp, is_root=is_root, cm=cm)
            mount_apfs_rw(dst_preboot, dst_preboot_mp, is_root=is_root, cm=cm)
            mount_apfs_rw(f"{dst_isc_cont}s1", dst_isc_mp, is_root=False, cm=cm)
            unmount_devs = [f"/dev/{dst_isc_cont}s1", f"/dev/{dst_preboot}", f"/dev/{dst_sys}", f"/dev/{dst_data}"]
            unmount_mps = [dst_isc_mp, dst_preboot_mp, dst_sys_mp, dst_data_mp]

    with timer.phase("write-stage-to-apfs"):
        if args.base_raw is None:
            write_preboot_and_isc(
                stage_preboot,
                dst_preboot_mp,
                dst_isc_mp,
                uuid_name,
                dst_vg_uuid,
                is_root=is_root,
                workers=args.workers,
            )
        copy_tree(stage_sys, dst_sys_mp, is_root=is_root, workers=args.workers)
        copy_tree(stage_data, dst_data_mp, is_root=is_root, workers=args.workers)
        print_du([dst_sys_mp, dst_data_mp])

    with timer.phase("unmount & fsck_apfs & detach"):
        unmount_volumes_fsck_detach(unmount_devs, unmount_mps, dst_cont or "", attached, cm)

    shutil.rmtree(stage_root, ignore_errors=True)

    with timer.phase("import-obd-diff" if args.base_raw is not None else "import-obd"):
        import_obd(args.nai_vmm, work_img, out_obd, args.compression, base_raw=args.base_raw)
        chown_to_sudo_user(out_obd, is_root)

    if not args.keep_raw:
        work_img.unlink(missing_ok=True)
    else:
        chown_to_sudo_user(work_img, is_root)

    log("DONE:")
    print_ls_lh([out_obd])
    timer.print_summary(f"{args.mode}{' (incremental)' if args.base_raw else ''}")


def build_layered(args: argparse.Namespace, work_mnt: Path, cm: CleanupManager) -> None:
    is_root = (os.geteuid() == 0)
    preboot_raw = args.out_dir / "work-preboot-base.raw"
    core_raw = args.out_dir / "work-core-unsealed.raw"
    gui_raw = args.out_dir / "work-gui-unsealed.raw"
    preboot_obd = args.out_dir / f"naios-{args.os_tag}-preboot.{args.compression}.obd"
    core_obd = args.out_dir / f"naios-{args.os_tag}-core.{args.compression}.obd"
    gui_obd = args.out_dir / f"naios-{args.os_tag}-gui.{args.compression}.obd"

    print("================================================================", flush=True)
    log(f"Building 3-layer OverlayBD stack (os-tag={args.os_tag}, workers={args.workers}, direct-to-APFS) in {args.out_dir}")
    print(f"  Layer 0: {preboot_obd.name} (shared Preboot + os.dmg)", flush=True)
    print(f"  Layer 1: {core_obd.name}    (headless core delta)", flush=True)
    print(f"  Layer 2: {gui_obd.name}     (GUI desktop delta)", flush=True)
    print("================================================================", flush=True)

    if is_root:
        log("running as root: preserving native APFS uid/gid, setuid/setgid modes, and 04511/0440 system files (sudo, sudoers, security_authtrampoline)")
    else:
        print("[naios-mkrootfs] WARNING: running without sudo — APFS ownership will be 99:99 until first-boot fixup.", file=sys.stderr, flush=True)

    overall_timer = PhaseTimer("layered")
    sub_records: list[tuple[str, str, float]] = []
    l0_timer = PhaseTimer("preboot-base", global_records=sub_records)
    l1_timer = PhaseTimer("core-unsealed", global_records=sub_records)
    l2_timer = PhaseTimer("gui-unsealed", global_records=sub_records)

    src_sys_mp = work_mnt / "src_sys"
    src_preboot_mp = work_mnt / "src_preboot"
    src_data_mp = work_mnt / "src_data"
    os_mount_info: list[tuple[str, Path]] = []

    def _run_import(
        name: str,
        timer: PhaseTimer,
        raw_p: Path,
        obd_p: Path,
        base_p: Optional[Path],
        *,
        low_priority: bool = False,
    ) -> None:
        phase_name = "import-obd" if base_p is None else "import-obd-diff"
        with timer.phase(f"{phase_name} ({name})"):
            import_obd(args.nai_vmm, raw_p, obd_p, args.compression, base_raw=base_p, low_priority=low_priority)
            chown_to_sudo_user(obd_p, is_root)

    def _detach_source(dev: str, mps: list[Path], os_mounts: list[tuple[str, Path]]) -> None:
        for os_dev, mp in os_mounts:
            cm.release_mount_pin(mp)
            run_cmd(["umount", "-f", str(mp)], check=False, quiet=True)
            cm.unregister_mount(mp)
            hdiutil_detach(os_dev, force=True, cm=cm)
        os_mounts.clear()
        for mp in mps:
            cm.release_mount_pin(mp)
            run_cmd(["umount", "-f", str(mp)], check=False, quiet=True)
            cm.unregister_mount(mp)
        hdiutil_detach(dev, force=True, cm=cm)

    import_pool = ThreadPoolExecutor(max_workers=1)
    preboot_import_fut = None
    core_import_fut = None
    gui_import_fut = None

    try:
        # ---------------- Layer 0: Attach source (Preboot), direct-write Preboot, finalize p1 ----------------
        with overall_timer.phase("Layer 0 direct APFS write (preboot)"):
            with l0_timer.phase("attach-source (preboot)"):
                log(f"[Layer 0] attaching source image read-only: {args.source}")
                src_dev = hdiutil_attach_raw(args.source, readonly=True, cm=cm)
                _, src_roles, _ = find_container_and_volumes(src_dev, "Apple_APFS")
                src_preboot = src_roles.get("Preboot")
                mount_apfs_ro(f"/dev/{src_preboot}", src_preboot_mp, cm=cm)

            with l0_timer.phase("create-sparse-apfs-disk"):
                log(f"[Layer 0] creating fresh {args.virtual_size_gib} GiB sparse disk (deferred Apple_APFS_ISC + APFS)...")
                create_sparse_gpt_disk(preboot_raw, args.source, args.virtual_size_gib, defer_isc=True)
                attached, _, dst_cont, _dst_data, _dst_sys, dst_preboot, dst_vg_uuid = format_fresh_apfs_volumes(
                    preboot_raw, cm, expect_isc=False
                )
                log(f"[Layer 0] Volume Group (Data) UUID: {dst_vg_uuid}")
                dst_preboot_mp = work_mnt / "dst_preboot_l0"
                mount_apfs_rw(dst_preboot, dst_preboot_mp, is_root=is_root, cm=cm)

            with l0_timer.phase("direct-write-preboot-cryptex"):
                log("[Layer 0] streaming Preboot + os.dmg (dyld_shared_cache) directly into APFS...")
                uuid_name = stage_preboot_from_source(
                    src_preboot_mp,
                    dst_preboot_mp,
                    work_mnt,
                    is_root=is_root,
                    workers=args.workers,
                    cm=cm,
                    with_os_cryptex=True,
                    strip_rosetta=args.strip_rosetta,
                    kernelcache_img=args.kernelcache,
                    log_prefix="[Layer 0] ",
                    target_uuid_name=dst_vg_uuid,
                    keep_os_mounted=False,
                )
                print_du([dst_preboot_mp])

            with l0_timer.phase("unmount & fsck_apfs & detach"):
                unmount_volumes_fsck_detach(
                    [f"/dev/{dst_preboot}"],
                    [dst_preboot_mp],
                    dst_cont,
                    attached,
                    cm,
                )

            with l0_timer.phase("finalize-isc (p1)"):
                _detach_source(src_dev, [src_preboot_mp], os_mount_info)
                log("[Layer 0] finalizing Apple_APFS_ISC (p1) LocalPolicy on base image...")
                finalize_isc_partition(
                    preboot_raw,
                    args.source,
                    uuid_name,
                    dst_vg_uuid,
                    [],
                    work_mnt=work_mnt,
                    is_root=is_root,
                    workers=args.workers,
                    cm=cm,
                )
                # CoW-clone core_raw and mask p1 GUID while attached alongside source_img
                # to avoid Apple_APFS_ISC container UUID collision.
                cow_clone_file(preboot_raw, core_raw)
                set_gpt_p1_type_guid(core_raw, GPT_TYPE_BASIC_DATA)

        # ---------------- Re-attach source image ONCE for Layer 1 + Layer 2 (System + Data only) ----------------
        with overall_timer.phase("Attach source (Layer 1 + Layer 2)"):
            with l1_timer.phase("attach-source"):
                log(f"attaching source image read-only (shared for Layer 1 & Layer 2): {args.source}")
                src_dev = hdiutil_attach_raw(args.source, readonly=True, cm=cm)
                _, src_roles, _ = find_container_and_volumes(src_dev, "Apple_APFS")
                src_sys = src_roles.get("System")
                src_data = src_roles.get("Data")
                mount_apfs_ro(f"/dev/{src_sys}", src_sys_mp, cm=cm)
                mount_apfs_ro(f"/dev/{src_data}", src_data_mp, cm=cm)
                mounted_src_mps = [src_sys_mp, src_data_mp]

        # ---------------- Layer 1: Attach CoW-cloned core_raw & stream Core directly into APFS ----------------
        with overall_timer.phase("Layer 1 direct APFS write (core)"):
            l1_unmount_devs: list[str] = []
            l1_unmount_mps: list[Path] = []
            dst_preboot_l1_mp: Optional[Path] = None
            with l1_timer.phase("attach-base"):
                attached = hdiutil_attach_raw(core_raw, readonly=False, cm=cm)
                dst_cont, dst_roles, _ = find_container_and_volumes(attached, "Apple_APFS")
                dst_sys = dst_roles.get("System", "")
                dst_data = dst_roles.get("Data", "")
                dst_sys_mp = work_mnt / "dst_sys_l1"
                dst_data_mp = work_mnt / "dst_data_l1"
                mount_apfs_rw(dst_sys, dst_sys_mp, is_root=is_root, cm=cm)
                mount_apfs_rw(dst_data, dst_data_mp, is_root=is_root, cm=cm)
                l1_unmount_devs = [f"/dev/{dst_sys}", f"/dev/{dst_data}"]
                l1_unmount_mps = [dst_sys_mp, dst_data_mp]
                if args.strip_rosetta:
                    dst_pb_l1 = dst_roles.get("Preboot", "")
                    if dst_pb_l1:
                        dst_preboot_l1_mp = work_mnt / "dst_preboot_l1_ro"
                        mount_apfs_ro(f"/dev/{dst_pb_l1}", dst_preboot_l1_mp, cm=cm)
                        l1_unmount_devs.append(f"/dev/{dst_pb_l1}")
                        l1_unmount_mps.append(dst_preboot_l1_mp)

            with l1_timer.phase("direct-write-core-system"):
                thinned_core = stage_core_system(
                    src_sys_mp, dst_sys_mp, is_gui=False, is_root=is_root, workers=args.workers, strip_x86_64=True
                )
                log(f"[Layer 1] stripped x86_64 on-the-fly from {thinned_core} universal binaries")

            with l1_timer.phase("install-agent-bootstrap"):
                install_agent_bootstrap(args.nai_vmm, work_mnt, dst_sys_mp, dst_data_mp, is_gui=False, install_binaries=True)
                setup_system_symlinks(src_sys_mp, dst_sys_mp, is_gui=False)

            if args.strip_rosetta:
                with l1_timer.phase("merge-os-cryptex"):
                    merge_os_cryptex_into_sys(
                        src_preboot_mp,
                        dst_sys_mp,
                        is_gui=False,
                        is_root=is_root,
                        workers=args.workers,
                        work_mnt=work_mnt,
                        cm=cm,
                        cached_os_root=(dst_preboot_l1_mp / "Cryptexes/OS") if dst_preboot_l1_mp else None,
                    )

            with l1_timer.phase("direct-write-core-data"):
                stage_base_data(src_data_mp, dst_data_mp, is_root=is_root, workers=args.workers)
                log("layered APFS usage (core):")
                print_du([dst_sys_mp, dst_data_mp])

            with l1_timer.phase("unmount & fsck_apfs & detach"):
                unmount_volumes_fsck_detach(
                    l1_unmount_devs,
                    l1_unmount_mps,
                    dst_cont or "",
                    attached,
                    cm,
                )

        # ---------------- Layer 2: CoW-clone & stream GUI delta directly into APFS ----------------
        with overall_timer.phase("Layer 2 direct APFS write (gui)"):
            l2_unmount_devs: list[str] = []
            l2_unmount_mps: list[Path] = []
            dst_preboot_l2_mp: Optional[Path] = None
            with l2_timer.phase("cow-clone & attach-base"):
                log(f"[Layer 2] CoW-cloning {core_raw} -> {gui_raw}...")
                cow_clone_file(core_raw, gui_raw)
                # Restore p1 GUID on core_raw so GPT+p1 are byte-identical to preboot_raw before diff import.
                set_gpt_p1_type_guid(core_raw, GPT_TYPE_APPLE_APFS_ISC)

                attached = hdiutil_attach_raw(gui_raw, readonly=False, cm=cm)
                dst_cont, dst_roles, _ = find_container_and_volumes(attached, "Apple_APFS")
                dst_sys = dst_roles.get("System", "")
                dst_data = dst_roles.get("Data", "")
                dst_sys_mp = work_mnt / "dst_sys_l2"
                dst_data_mp = work_mnt / "dst_data_l2"
                mount_apfs_rw(dst_sys, dst_sys_mp, is_root=is_root, cm=cm)
                mount_apfs_rw(dst_data, dst_data_mp, is_root=is_root, cm=cm)
                l2_unmount_devs = [f"/dev/{dst_sys}", f"/dev/{dst_data}"]
                l2_unmount_mps = [dst_sys_mp, dst_data_mp]
                if args.strip_rosetta:
                    dst_pb_l2 = dst_roles.get("Preboot", "")
                    if dst_pb_l2:
                        dst_preboot_l2_mp = work_mnt / "dst_preboot_l2_ro"
                        mount_apfs_ro(f"/dev/{dst_pb_l2}", dst_preboot_l2_mp, cm=cm)
                        l2_unmount_devs.append(f"/dev/{dst_pb_l2}")
                        l2_unmount_mps.append(dst_preboot_l2_mp)
                for rel in ("Library", "Users", "Applications", "private/etc", "private/var", "private/tmp"):
                    p = dst_sys_mp / rel
                    if p.is_symlink():
                        p.unlink()
                for rel in GUI_REMOVE_LAUNCHD_PLISTS:
                    p = dst_sys_mp / rel
                    if os.path.lexists(p):
                        p.unlink()

            with l2_timer.phase("direct-write-gui-userland"):
                thinned_gui = stage_gui_userland(
                    src_sys_mp,
                    dst_sys_mp,
                    os_tag=args.os_tag,
                    is_root=is_root,
                    workers=args.workers,
                    incremental_over_core=True,
                    skip_existing=True,
                    strip_x86_64=True,
                )
                log(f"[Layer 2] stripped x86_64 on-the-fly from {thinned_gui} GUI-only universal binaries")

            with l2_timer.phase("direct-write-gui-fonts-hid-xpc"):
                stage_gui_fonts_hid_xpc(
                    src_sys_mp,
                    dst_sys_mp,
                    dst_data_mp,
                    is_root=is_root,
                    workers=args.workers,
                    skip_existing=True,
                    strip_x86_64=True,
                )

            if args.strip_rosetta:
                with l2_timer.phase("merge-os-cryptex"):
                    merge_os_cryptex_into_sys(
                        src_preboot_mp,
                        dst_sys_mp,
                        is_gui=True,
                        is_root=is_root,
                        workers=args.workers,
                        work_mnt=work_mnt,
                        cm=cm,
                        cached_os_root=(dst_preboot_l2_mp / "Cryptexes/OS") if dst_preboot_l2_mp else None,
                        merge_dirs_override=("System/Library/CoreServices", "System/Library/Frameworks", "System/Library/PrivateFrameworks"),
                        create_dyld_symlinks=False,
                    )

            with l2_timer.phase("provision-gui-data"):
                install_agent_bootstrap(args.nai_vmm, work_mnt, dst_sys_mp, dst_data_mp, is_gui=True, install_binaries=False)
                provision_gui_data(dst_data_mp, dst_sys_mp, is_root=is_root, workers=args.workers)

            with l2_timer.phase("materialize-sys-data"):
                materialize_data_into_sys(dst_data_mp, dst_sys_mp, is_root=is_root, workers=args.workers)
                log("layered APFS usage (gui):")
                print_du([dst_sys_mp, dst_data_mp])

            with l2_timer.phase("unmount & fsck_apfs & detach"):
                unmount_volumes_fsck_detach(
                    l2_unmount_devs,
                    l2_unmount_mps,
                    dst_cont or "",
                    attached,
                    cm,
                )
                set_gpt_p1_type_guid(gui_raw, GPT_TYPE_APPLE_APFS_ISC)

        # ---------------- Import all 3 OverlayBD layers cleanly (zero mdatp/SSD contention with APFS copy) ----------------
        with overall_timer.phase("Import 3 OverlayBD layers (serial)"):
            log(f"importing OverlayBD stack -> {preboot_obd.name}, {core_obd.name}, {gui_obd.name}...")
            preboot_import_fut = import_pool.submit(_run_import, "preboot", l0_timer, preboot_raw, preboot_obd, None)
            core_import_fut = import_pool.submit(_run_import, "core", l1_timer, core_raw, core_obd, preboot_raw)
            gui_import_fut = import_pool.submit(_run_import, "gui", l2_timer, gui_raw, gui_obd, core_raw)
            _detach_source(src_dev, mounted_src_mps, os_mount_info)
            preboot_import_fut.result()
            core_import_fut.result()
            gui_import_fut.result()
    finally:
        import_pool.shutdown(wait=True)

    if not args.keep_raw:
        for raw_p in (preboot_raw, core_raw, gui_raw):
            raw_p.unlink(missing_ok=True)
    else:
        for raw_p in (preboot_raw, core_raw, gui_raw):
            chown_to_sudo_user(raw_p, is_root)

    l0_timer.print_summary("preboot-base", use_sum=True)
    l1_timer.print_summary("core-unsealed (incremental)", use_sum=True)
    l2_timer.print_summary("gui-unsealed (incremental)", use_sum=True)

    print("================================================================", flush=True)
    log("3-layer OverlayBD stack COMPLETE:")
    print_ls_lh([preboot_obd, core_obd, gui_obd])
    total = overall_timer.print_summary("layered (3-layer stack)")
    if sub_records:
        log("Slowest sub-phases across all 3 layers (wall-clock per phase):")
        for scope, name, elapsed in sorted(sub_records, key=lambda x: x[2], reverse=True)[:15]:
            pct = (elapsed / total) * 100.0
            print(f"  [{scope:<13s}] {name:<32s} {format_duration(elapsed):>9s}  ({pct:4.1f}%)", flush=True)
    print("================================================================", flush=True)
