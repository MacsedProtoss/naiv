"""Fast macOS clonefile, fd-level fcopyfile, and parallel work-stealing tree copier."""

from __future__ import annotations

import collections
import ctypes
import fnmatch
import os
import re
import shutil
import stat
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional, Sequence

from .config import KEEP_LPROJ_NAMES

_LIBC = None
_CLONEFILE = None
_FCOPYFILE = None
try:
    _LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    _CLONEFILE = _LIBC.clonefile
    _CLONEFILE.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
    _CLONEFILE.restype = ctypes.c_int
    _FCOPYFILE = _LIBC.fcopyfile
    _FCOPYFILE.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    _FCOPYFILE.restype = ctypes.c_int
except Exception:
    _CLONEFILE = None
    _FCOPYFILE = None

CLONE_NOFOLLOW = 0x0001
COPYFILE_DATA = 1 << 3

_CURRENT_UMASK = os.umask(0o022)
os.umask(_CURRENT_UMASK)
_DIR_DEFAULT_MODE = 0o755 & ~_CURRENT_UMASK
_PROC_EUID = os.geteuid()


def cow_clone_file(src: Path, dst: Path) -> None:
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    if _CLONEFILE is not None:
        rc = _CLONEFILE(os.fsencode(src), os.fsencode(dst), CLONE_NOFOLLOW)
        if rc == 0:
            return
    shutil.copyfile(src, dst)


def _apply_meta(
    dst: str,
    st: os.stat_result,
    is_root: bool,
    is_link: bool,
    *,
    created_gid: Optional[int] = None,
    created_mode: Optional[int] = None,
    force_root_owner: bool = False,
) -> None:
    chowned = False
    if is_root:
        want_uid = 0 if force_root_owner else st.st_uid
        want_gid = 0 if force_root_owner else st.st_gid
        if created_gid is None or want_uid != _PROC_EUID or want_gid != created_gid:
            try:
                os.lchown(dst, want_uid, want_gid)
                chowned = True
            except OSError:
                pass
    if not is_link:
        mode = (st.st_mode & 0o7777) if is_root else (st.st_mode & 0o777)
        if created_mode is None or mode != created_mode or (chowned and (mode & 0o7000)):
            try:
                os.chmod(dst, mode)
            except OSError:
                pass
    try:
        os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
    except (OSError, NotImplementedError):
        pass


def _apply_fd_meta(
    dst_fd: int,
    st: os.stat_result,
    is_root: bool,
    *,
    created_gid: int,
    created_mode: int,
    force_root_owner: bool = False,
) -> None:
    chowned = False
    want_uid = 0 if force_root_owner else st.st_uid
    want_gid = 0 if force_root_owner else st.st_gid
    if is_root and (want_uid != _PROC_EUID or want_gid != created_gid):
        try:
            os.fchown(dst_fd, want_uid, want_gid)
            chowned = True
        except OSError:
            pass
    want_mode = (st.st_mode & 0o7777) if is_root else (st.st_mode & 0o777)
    if want_mode != created_mode or (chowned and (want_mode & 0o7000)):
        try:
            os.fchmod(dst_fd, want_mode)
        except OSError:
            pass
    try:
        os.utime(dst_fd, ns=(st.st_atime_ns, st.st_mtime_ns))
    except (OSError, NotImplementedError):
        pass


def _files_identical(src: str, dst: str, src_st: os.stat_result, dst_st: os.stat_result, is_root: bool) -> bool:
    if not stat.S_ISREG(dst_st.st_mode):
        return False
    if src_st.st_size != dst_st.st_size:
        return False
    if is_root and (src_st.st_uid != dst_st.st_uid or src_st.st_gid != dst_st.st_gid):
        return False
    want_mode = (src_st.st_mode & 0o7777) if is_root else (src_st.st_mode & 0o777)
    have_mode = (dst_st.st_mode & 0o7777) if is_root else (dst_st.st_mode & 0o777)
    if want_mode != have_mode:
        return False
    buf_sz = 128 * 1024
    try:
        with open(src, "rb") as fs, open(dst, "rb") as fd:
            while True:
                b1 = fs.read(buf_sz)
                b2 = fd.read(buf_sz)
                if b1 != b2:
                    return False
                if not b1:
                    return True
    except OSError:
        return False


def _compile_exclude_fn(excludes: Sequence[str], prune_non_en_lproj: bool) -> Callable[[str, str, bool], bool]:
    exact_names: set[str] = set()
    exact_rels: set[str] = set()
    prefix_first: set[str] = set()
    slashed_prefixes: list[str] = []
    name_glob_parts: list[str] = []
    rel_glob_parts: list[str] = []
    for pat in excludes:
        has_glob = any(ch in pat for ch in "*?[")
        has_slash = "/" in pat
        if has_glob:
            tr = fnmatch.translate(pat)
            if has_slash:
                rel_glob_parts.append(tr)
            else:
                name_glob_parts.append(tr)
        else:
            if has_slash:
                exact_rels.add(pat)
                prefix_first.add(pat.split("/", 1)[0])
                slashed_prefixes.append(pat + "/")
            else:
                exact_names.add(pat)

    name_glob_match = re.compile("|".join(name_glob_parts)).match if name_glob_parts else None
    rel_glob_match = re.compile("|".join(rel_glob_parts)).match if rel_glob_parts else None

    if not exact_names and not exact_rels and not slashed_prefixes and name_glob_match is None and rel_glob_match is None:
        if not prune_non_en_lproj:
            return lambda _rel, _name, _is_dir: False
        return lambda _rel, name, is_dir: is_dir and name.endswith(".lproj") and name not in KEEP_LPROJ_NAMES

    def is_excluded(rel: str, name: str, is_dir: bool) -> bool:
        if prune_non_en_lproj and is_dir and name.endswith(".lproj") and name not in KEEP_LPROJ_NAMES:
            return True
        if name in exact_names:
            return True
        if exact_rels and rel in exact_rels:
            return True
        if name_glob_match is not None and name_glob_match(name) is not None:
            return True
        if slashed_prefixes:
            first = rel.split("/", 1)[0]
            if first in prefix_first:
                for p in slashed_prefixes:
                    if rel.startswith(p):
                        return True
        if rel_glob_match is not None and rel_glob_match(rel) is not None:
            return True
        return False

    return is_excluded


def _copy_fd_data(src_fd: int, dst_fd: int, size: int = -1) -> None:
    if size == 0:
        return
    if _FCOPYFILE is not None and (size < 0 or size > 262144):
        if _FCOPYFILE(src_fd, dst_fd, None, COPYFILE_DATA) == 0:
            return
        os.lseek(src_fd, 0, os.SEEK_SET)
    buf_sz = 65536 if (0 < size <= 65536) else 262144
    while True:
        chunk = os.read(src_fd, buf_sz)
        if not chunk:
            break
        written = 0
        total = len(chunk)
        while written < total:
            n = os.write(dst_fd, chunk if written == 0 else memoryview(chunk)[written:])
            if n <= 0:
                raise OSError("short write during fd copy")
            written += n


def _copy_single_entry(
    src: str,
    dst: str,
    st: os.stat_result,
    *,
    is_root: bool,
    skip_existing: bool,
    no_clobber_symlinks: bool,
    skip_identical: bool,
    try_clone: bool,
    strip_x86_64: bool = False,
    parent_gid: int = -1,
    force_root_owner: bool = False,
) -> bool:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        try:
            target = os.readlink(src)
            if skip_existing:
                try:
                    os.symlink(target, dst)
                except FileExistsError:
                    return False
                _apply_meta(
                    dst,
                    st,
                    is_root=is_root,
                    is_link=True,
                    created_gid=parent_gid if parent_gid >= 0 else None,
                    force_root_owner=force_root_owner,
                )
                return False
            if no_clobber_symlinks and os.path.islink(dst):
                return False
            if os.path.islink(dst):
                if os.readlink(dst) == target:
                    if is_root:
                        try:
                            dst_st = os.lstat(dst)
                            if dst_st.st_uid == st.st_uid and dst_st.st_gid == st.st_gid:
                                return False
                        except OSError:
                            pass
                    else:
                        return False
                os.unlink(dst)
            elif os.path.lexists(dst):
                if os.path.isdir(dst):
                    shutil.rmtree(dst)
                else:
                    os.unlink(dst)
            os.symlink(target, dst)
            _apply_meta(
                dst,
                st,
                is_root=is_root,
                is_link=True,
                created_gid=parent_gid if parent_gid >= 0 else None,
                force_root_owner=force_root_owner,
            )
        except OSError:
            pass
        return False

    if not stat.S_ISREG(mode):
        return False

    if skip_identical:
        if no_clobber_symlinks and os.path.islink(dst):
            return False
        if skip_existing and os.path.lexists(dst):
            return False
        try:
            dst_st = os.lstat(dst)
            if _files_identical(src, dst, st, dst_st, is_root):
                return False
        except OSError:
            pass

    if try_clone and _CLONEFILE is not None and not strip_x86_64:
        if not skip_existing and os.path.lexists(dst):
            if no_clobber_symlinks and os.path.islink(dst):
                return False
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst)
            else:
                os.unlink(dst)
        if _CLONEFILE(os.fsencode(src), os.fsencode(dst), CLONE_NOFOLLOW) == 0:
            _apply_meta(dst, st, is_root=is_root, is_link=False, force_root_owner=force_root_owner)
            return False

    create_mode = mode & 0o777
    effective_mode = create_mode & ~_CURRENT_UMASK
    dst_fd = -1
    src_fd = -1
    stripped = False
    try:
        try:
            dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, create_mode)
        except FileExistsError:
            if skip_existing:
                return False
            if no_clobber_symlinks and os.path.islink(dst):
                return False
            if os.path.isdir(dst) and not os.path.islink(dst):
                shutil.rmtree(dst)
            else:
                os.unlink(dst)
            dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, create_mode)

        src_fd = os.open(src, os.O_RDONLY)
        if strip_x86_64 and st.st_size >= 48:
            from .macho import try_write_stripped_fat_fd
            stripped = try_write_stripped_fat_fd(src_fd, dst_fd, src)
        if not stripped:
            _copy_fd_data(src_fd, dst_fd, st.st_size)

        _apply_fd_meta(
            dst_fd,
            st,
            is_root,
            created_gid=parent_gid,
            created_mode=effective_mode,
            force_root_owner=force_root_owner,
        )
        return stripped
    except OSError:
        try:
            if dst_fd >= 0:
                os.close(dst_fd)
                dst_fd = -1
            if os.path.lexists(dst):
                os.unlink(dst)
        except OSError:
            pass
        return False
    finally:
        if src_fd >= 0:
            try:
                os.close(src_fd)
            except OSError:
                pass
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass


def _get_dir_gid(path: str) -> int:
    try:
        return os.lstat(path).st_gid
    except OSError:
        return -1


def copy_trees_shared(
    specs: Sequence[tuple[Path, Path, Sequence[str], bool, Optional[Path]]],
    *,
    is_root: bool,
    workers: int,
    skip_existing: bool = False,
    no_clobber_symlinks: bool = False,
    skip_identical: bool = False,
    try_clone: bool = False,
    strip_x86_64: bool = False,
    strip_counter: Optional[list[int]] = None,
    force_root_owner: bool = False,
) -> int:
    q: collections.deque = collections.deque()
    single_files: list[tuple[str, str, os.stat_result, int]] = []

    for src, dst, excludes, prune_non_en_lproj, also_skip in specs:
        src_s = str(src)
        dst_s = str(dst)
        try:
            root_st = os.lstat(src_s)
        except OSError:
            continue
        if stat.S_ISLNK(root_st.st_mode) or stat.S_ISREG(root_st.st_mode):
            if also_skip is not None and os.path.lexists(str(also_skip)):
                continue
            parent_dir = os.path.dirname(dst_s)
            os.makedirs(parent_dir, exist_ok=True)
            single_files.append((src_s, dst_s, root_st, _get_dir_gid(parent_dir)))
            continue
        if not stat.S_ISDIR(root_st.st_mode):
            continue
        if no_clobber_symlinks and os.path.islink(dst_s):
            continue
        is_excl = _compile_exclude_fn(excludes, prune_non_en_lproj)
        root_created = False
        try:
            os.mkdir(dst_s, 0o755)
            root_created = True
        except FileExistsError:
            root_created = False
        except FileNotFoundError:
            os.makedirs(dst_s, exist_ok=True)
            root_created = True
        root_gid = _get_dir_gid(dst_s)
        also_s = str(also_skip) if also_skip is not None else None
        q.append((0, src_s, dst_s, "", root_st, root_created, root_gid, 0, is_excl, also_s))

    if single_files:
        for idx in range(0, len(single_files), 16):
            batch = [(s, d, st) for s, d, st, _ in single_files[idx : idx + 16]]
            gid = single_files[idx][3]
            q.append((1, batch, gid))

    if not q:
        return 0

    num_workers = max(1, workers)
    active = len(q)
    cond = threading.Condition()
    first_exc: list[BaseException] = []

    def _worker_loop() -> tuple[int, int, list[tuple[int, str, os.stat_result, bool, int]]]:
        nonlocal active
        local_files = 0
        local_stripped = 0
        local_dirs: list[tuple[int, str, os.stat_result, bool, int]] = []
        while True:
            with cond:
                while not q and active > 0 and not first_exc:
                    cond.wait()
                if first_exc or not q:
                    return local_files, local_stripped, local_dirs
                work = q.pop()
            try:
                if work[0] == 1:
                    _, file_batch, cur_gid = work
                    for s_path, d_path, st in file_batch:
                        local_files += 1
                        if _copy_single_entry(
                            s_path,
                            d_path,
                            st,
                            is_root=is_root,
                            skip_existing=skip_existing,
                            no_clobber_symlinks=no_clobber_symlinks,
                            skip_identical=skip_identical,
                            try_clone=try_clone,
                            strip_x86_64=strip_x86_64,
                            parent_gid=cur_gid,
                            force_root_owner=force_root_owner,
                        ):
                            local_stripped += 1
                else:
                    _, cur_src, cur_dst, rel_root, cur_st, cur_created, cur_gid, depth, is_excl, also_s = work
                    new_items: list = []
                    inline_files: list[tuple[str, str, os.stat_result]] = []
                    try:
                        it = os.scandir(cur_src)
                    except OSError:
                        it = None
                    if it is not None:
                        with it:
                            for entry in it:
                                name = entry.name
                                rel = f"{rel_root}/{name}" if rel_root else name
                                try:
                                    st = entry.stat(follow_symlinks=False)
                                except OSError:
                                    continue
                                st_mode = st.st_mode
                                is_lnk = stat.S_ISLNK(st_mode)
                                is_dir = (not is_lnk) and stat.S_ISDIR(st_mode)
                                if is_excl(rel, name, is_dir):
                                    continue
                                d_path = f"{cur_dst}/{name}"
                                if also_s is not None:
                                    alt_path = f"{also_s}/{rel}"
                                    if no_clobber_symlinks and os.path.islink(alt_path):
                                        continue
                                    if skip_existing and not is_dir and os.path.lexists(alt_path):
                                        continue
                                if is_dir:
                                    if no_clobber_symlinks and os.path.islink(d_path):
                                        continue
                                    created = False
                                    child_gid = cur_gid
                                    try:
                                        os.mkdir(d_path, 0o755)
                                        created = True
                                    except FileExistsError:
                                        if os.path.islink(d_path):
                                            if no_clobber_symlinks:
                                                continue
                                            try:
                                                os.unlink(d_path)
                                                os.mkdir(d_path, 0o755)
                                                created = True
                                            except OSError:
                                                continue
                                        else:
                                            child_gid = _get_dir_gid(d_path)
                                    except OSError:
                                        continue
                                    new_items.append((0, entry.path, d_path, rel, st, created, child_gid, depth + 1, is_excl, also_s))
                                else:
                                    inline_files.append((entry.path, d_path, st))
                    if num_workers > 1 and len(inline_files) > 8:
                        batch_sz = 16
                        for idx in range(0, len(inline_files), batch_sz):
                            new_items.append((1, inline_files[idx : idx + batch_sz], cur_gid))
                        inline_files = []
                    if new_items:
                        with cond:
                            q.extend(new_items)
                            active += len(new_items)
                            cond.notify(len(new_items))
                    for s_path, d_path, st in inline_files:
                        local_files += 1
                        if _copy_single_entry(
                            s_path,
                            d_path,
                            st,
                            is_root=is_root,
                            skip_existing=skip_existing,
                            no_clobber_symlinks=no_clobber_symlinks,
                            skip_identical=skip_identical,
                            try_clone=try_clone,
                            strip_x86_64=strip_x86_64,
                            parent_gid=cur_gid,
                            force_root_owner=force_root_owner,
                        ):
                            local_stripped += 1
                    if cur_created or not skip_existing:
                        local_dirs.append((depth, cur_dst, cur_st, cur_created, cur_gid))
            except BaseException as exc:
                with cond:
                    if not first_exc:
                        first_exc.append(exc)
                    q.clear()
                    cond.notify_all()
            finally:
                with cond:
                    active -= 1
                    if active == 0:
                        cond.notify_all()

    total_files = 0
    stripped_total = 0
    all_dirs: list[tuple[int, str, os.stat_result, bool, int]] = []
    if num_workers <= 1:
        total_files, stripped_total, all_dirs = _worker_loop()
    else:
        with ThreadPoolExecutor(max_workers=num_workers) as pool:
            futs = [pool.submit(_worker_loop) for _ in range(num_workers)]
            for fut in as_completed(futs):
                n_files, n_stripped, dirs_part = fut.result()
                total_files += n_files
                stripped_total += n_stripped
                all_dirs.extend(dirs_part)

    if first_exc:
        raise first_exc[0]

    if stripped_total and strip_counter is not None:
        strip_counter[0] += stripped_total

    if all_dirs:
        by_depth: dict[int, list[tuple[str, os.stat_result, bool, int]]] = {}
        for depth, d_path, st, created, c_gid in all_dirs:
            by_depth.setdefault(depth, []).append((d_path, st, created, c_gid))

        def _apply_dir_batch(batch: list[tuple[str, os.stat_result, bool, int]]) -> None:
            for d_path, st, created, c_gid in batch:
                if skip_identical and not created:
                    try:
                        cur = os.lstat(d_path)
                        want_mode = (st.st_mode & 0o7777) if is_root else (st.st_mode & 0o777)
                        have_mode = (cur.st_mode & 0o7777) if is_root else (cur.st_mode & 0o777)
                        if (not is_root or (cur.st_uid == st.st_uid and cur.st_gid == st.st_gid)) and want_mode == have_mode:
                            continue
                    except OSError:
                        pass
                _apply_meta(
                    d_path,
                    st,
                    is_root=is_root,
                    is_link=False,
                    created_gid=c_gid if created and c_gid >= 0 else None,
                    created_mode=_DIR_DEFAULT_MODE if created else None,
                    force_root_owner=force_root_owner,
                )

        if num_workers <= 1 or len(all_dirs) < 128:
            for depth in sorted(by_depth.keys(), reverse=True):
                _apply_dir_batch(by_depth[depth])
        else:
            with ThreadPoolExecutor(max_workers=num_workers) as pool:
                for depth in sorted(by_depth.keys(), reverse=True):
                    level = by_depth[depth]
                    if len(level) < 64:
                        _apply_dir_batch(level)
                    else:
                        chunk = max(32, (len(level) + num_workers - 1) // num_workers)
                        futs = [pool.submit(_apply_dir_batch, level[i:i + chunk]) for i in range(0, len(level), chunk)]
                        for fut in as_completed(futs):
                            fut.result()

    return total_files


def copy_tree(
    src: Path,
    dst: Path,
    *,
    is_root: bool,
    workers: int,
    excludes: Sequence[str] = (),
    prune_non_en_lproj: bool = False,
    skip_existing: bool = False,
    no_clobber_symlinks: bool = False,
    skip_identical: bool = False,
    try_clone: bool = False,
    also_skip_if_exists_in: Optional[Path] = None,
    strip_x86_64: bool = False,
    strip_counter: Optional[list[int]] = None,
    force_root_owner: bool = False,
) -> int:
    return copy_trees_shared(
        [(src, dst, excludes, prune_non_en_lproj, also_skip_if_exists_in)],
        is_root=is_root,
        workers=workers,
        skip_existing=skip_existing,
        no_clobber_symlinks=no_clobber_symlinks,
        skip_identical=skip_identical,
        try_clone=try_clone,
        strip_x86_64=strip_x86_64,
        strip_counter=strip_counter,
        force_root_owner=force_root_owner,
    )


def _symlink_force(target: str, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if link_path.is_symlink() or link_path.exists():
        if link_path.is_dir() and not link_path.is_symlink():
            shutil.rmtree(link_path)
        else:
            link_path.unlink()
    os.symlink(target, link_path)
