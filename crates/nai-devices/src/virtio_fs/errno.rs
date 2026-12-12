//! Darwin (macOS) <-> Linux FUSE wire ABI translation for `errno` and `O_*` open flags.
//!
//! VirtIO-FS (OASIS VirtIO 1.2 §5.11.6) specifies the Linux FUSE 7.x wire protocol, including
//! Linux `errno` numbers and Linux `O_*` open flags. On macOS hosts, Darwin `libc::E*` and
//! `libc::O_*` differ numerically (e.g., `ENOSYS` is 78 on Darwin vs 38 on Linux; `O_CREAT` is
//! `0x200` on Darwin vs `0o100` on Linux). Translating at the boundary ensures macOS
//! `AppleVirtIOFS` receives exact FUSE wire error codes and open semantics.

// Canonical Linux errno values used on the FUSE wire
pub const LINUX_EPERM: i32 = 1;
pub const LINUX_ENOENT: i32 = 2;
pub const LINUX_ESRCH: i32 = 3;
pub const LINUX_EINTR: i32 = 4;
pub const LINUX_EIO: i32 = 5;
pub const LINUX_ENXIO: i32 = 6;
pub const LINUX_E2BIG: i32 = 7;
pub const LINUX_EBADF: i32 = 9;
pub const LINUX_EAGAIN: i32 = 11;
pub const LINUX_ENOMEM: i32 = 12;
pub const LINUX_EACCES: i32 = 13;
pub const LINUX_EFAULT: i32 = 14;
pub const LINUX_EBUSY: i32 = 16;
pub const LINUX_EEXIST: i32 = 17;
pub const LINUX_EXDEV: i32 = 18;
pub const LINUX_ENODEV: i32 = 19;
pub const LINUX_ENOTDIR: i32 = 20;
pub const LINUX_EISDIR: i32 = 21;
pub const LINUX_EINVAL: i32 = 22;
pub const LINUX_ENFILE: i32 = 23;
pub const LINUX_EMFILE: i32 = 24;
pub const LINUX_ENOTTY: i32 = 25;
pub const LINUX_EFBIG: i32 = 27;
pub const LINUX_ENOSPC: i32 = 28;
pub const LINUX_ESPIPE: i32 = 29;
pub const LINUX_EROFS: i32 = 30;
pub const LINUX_EMLINK: i32 = 31;
pub const LINUX_EPIPE: i32 = 32;
pub const LINUX_ERANGE: i32 = 34;
pub const LINUX_EDEADLK: i32 = 35;
pub const LINUX_ENAMETOOLONG: i32 = 36;
pub const LINUX_ENOLCK: i32 = 37;
pub const LINUX_ENOSYS: i32 = 38;
pub const LINUX_ENOTEMPTY: i32 = 39;
pub const LINUX_ELOOP: i32 = 40;
pub const LINUX_ENODATA: i32 = 61;
pub const LINUX_EOVERFLOW: i32 = 75;
pub const LINUX_EOPNOTSUPP: i32 = 95;
pub const LINUX_ETIMEDOUT: i32 = 110;
pub const LINUX_ESTALE: i32 = 116;
pub const LINUX_EDQUOT: i32 = 122;

/// Convert a host OS `errno` (macOS Darwin) into a positive Linux FUSE `errno`.
pub fn host_errno_to_linux(host_err: i32) -> i32 {
    match host_err {
        libc::EPERM => LINUX_EPERM,
        libc::ENOENT => LINUX_ENOENT,
        libc::ESRCH => LINUX_ESRCH,
        libc::EINTR => LINUX_EINTR,
        libc::EIO => LINUX_EIO,
        libc::ENXIO => LINUX_ENXIO,
        libc::E2BIG => LINUX_E2BIG,
        libc::EBADF => LINUX_EBADF,
        libc::EAGAIN => LINUX_EAGAIN,
        libc::ENOMEM => LINUX_ENOMEM,
        libc::EACCES => LINUX_EACCES,
        libc::EFAULT => LINUX_EFAULT,
        libc::EBUSY => LINUX_EBUSY,
        libc::EEXIST => LINUX_EEXIST,
        libc::EXDEV => LINUX_EXDEV,
        libc::ENODEV => LINUX_ENODEV,
        libc::ENOTDIR => LINUX_ENOTDIR,
        libc::EISDIR => LINUX_EISDIR,
        libc::EINVAL => LINUX_EINVAL,
        libc::ENFILE => LINUX_ENFILE,
        libc::EMFILE => LINUX_EMFILE,
        libc::ENOTTY => LINUX_ENOTTY,
        libc::EFBIG => LINUX_EFBIG,
        libc::ENOSPC => LINUX_ENOSPC,
        libc::ESPIPE => LINUX_ESPIPE,
        libc::EROFS => LINUX_EROFS,
        libc::EMLINK => LINUX_EMLINK,
        libc::EPIPE => LINUX_EPIPE,
        libc::ERANGE => LINUX_ERANGE,
        libc::EDEADLK => LINUX_EDEADLK,
        libc::ENAMETOOLONG => LINUX_ENAMETOOLONG,
        libc::ENOLCK => LINUX_ENOLCK,
        libc::ENOSYS => LINUX_ENOSYS,
        libc::ENOTEMPTY => LINUX_ENOTEMPTY,
        libc::ELOOP => LINUX_ELOOP,
        #[cfg(target_os = "macos")]
        libc::ENOATTR => LINUX_ENODATA,
        libc::ENODATA => LINUX_ENODATA,
        libc::EOVERFLOW => LINUX_EOVERFLOW,
        libc::EOPNOTSUPP => LINUX_EOPNOTSUPP,
        #[cfg(target_os = "macos")]
        libc::ENOTSUP => LINUX_EOPNOTSUPP,
        libc::ETIMEDOUT => LINUX_ETIMEDOUT,
        libc::ESTALE => LINUX_ESTALE,
        libc::EDQUOT => LINUX_EDQUOT,
        _ => LINUX_EIO,
    }
}

/// Convert `std::io::Error::last_os_error()` into a negative Linux FUSE error (`-errno`).
pub fn last_os_error_fuse() -> i32 {
    let raw = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO);
    -host_errno_to_linux(raw)
}

// Canonical Linux O_* open flags (x86_64/arm64-generic FUSE wire values)
pub const LINUX_O_ACCMODE: u32 = 0o3;
pub const LINUX_O_RDONLY: u32 = 0o0;
pub const LINUX_O_WRONLY: u32 = 0o1;
pub const LINUX_O_RDWR: u32 = 0o2;
pub const LINUX_O_CREAT: u32 = 0o100;
pub const LINUX_O_EXCL: u32 = 0o200;
pub const LINUX_O_TRUNC: u32 = 0o1000;
pub const LINUX_O_APPEND: u32 = 0o2000;
pub const LINUX_O_NONBLOCK: u32 = 0o4000;
pub const LINUX_O_DSYNC: u32 = 0o10000;
pub const LINUX_O_SYNC: u32 = 0o4010000;
pub const LINUX_O_DIRECTORY: u32 = 0o200000;
pub const LINUX_O_NOFOLLOW: u32 = 0o400000;
// ARM64 Linux uses O_DIRECTORY=0o40000 and O_NOFOLLOW=0o100000; accept both!
pub const LINUX_ARM64_O_DIRECTORY: u32 = 0o40000;
pub const LINUX_ARM64_O_NOFOLLOW: u32 = 0o100000;

/// Returns true if the FUSE `open`/`create` flags request write access or mutation.
pub fn fuse_open_flags_is_write(flags: u32) -> bool {
    let acc = flags & LINUX_O_ACCMODE;
    acc == LINUX_O_WRONLY
        || acc == LINUX_O_RDWR
        || (flags & (LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_APPEND)) != 0
}

/// Translate FUSE wire `O_*` open flags into host OS `libc::O_*` flags.
/// Always forces `O_CLOEXEC | O_NOFOLLOW` so passthrough never leaks fds or follows symlinks.
pub fn fuse_open_flags_to_host(flags: u32) -> libc::c_int {
    let mut out: libc::c_int = match flags & LINUX_O_ACCMODE {
        LINUX_O_WRONLY => libc::O_WRONLY,
        LINUX_O_RDWR => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if (flags & LINUX_O_CREAT) != 0 {
        out |= libc::O_CREAT;
    }
    if (flags & LINUX_O_EXCL) != 0 {
        out |= libc::O_EXCL;
    }
    if (flags & LINUX_O_TRUNC) != 0 {
        out |= libc::O_TRUNC;
    }
    if (flags & LINUX_O_APPEND) != 0 {
        out |= libc::O_APPEND;
    }
    if (flags & LINUX_O_NONBLOCK) != 0 {
        out |= libc::O_NONBLOCK;
    }
    if (flags & LINUX_O_DSYNC) != 0 {
        out |= libc::O_DSYNC;
    }
    if (flags & LINUX_O_SYNC) == LINUX_O_SYNC {
        out |= libc::O_SYNC;
    }
    if (flags & (LINUX_O_DIRECTORY | LINUX_ARM64_O_DIRECTORY)) != 0 {
        out |= libc::O_DIRECTORY;
    }
    // Always enforce O_NOFOLLOW and O_CLOEXEC on host-side fd-anchored opens
    let _ = LINUX_O_NOFOLLOW | LINUX_ARM64_O_NOFOLLOW;
    out | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_to_linux_errno_mapping() {
        assert_eq!(host_errno_to_linux(libc::ENOENT), LINUX_ENOENT);
        assert_eq!(host_errno_to_linux(libc::ENOSYS), LINUX_ENOSYS);
        assert_eq!(host_errno_to_linux(libc::ENOTEMPTY), LINUX_ENOTEMPTY);
        assert_eq!(host_errno_to_linux(libc::ENAMETOOLONG), LINUX_ENAMETOOLONG);
        assert_eq!(host_errno_to_linux(libc::EAGAIN), LINUX_EAGAIN);
        assert_eq!(host_errno_to_linux(libc::EOPNOTSUPP), LINUX_EOPNOTSUPP);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(host_errno_to_linux(libc::ENOATTR), LINUX_ENODATA);
            assert_eq!(host_errno_to_linux(libc::ENOTSUP), LINUX_EOPNOTSUPP);
        }
    }

    #[test]
    fn fuse_open_flags_translation() {
        assert!(!fuse_open_flags_is_write(LINUX_O_RDONLY));
        assert!(fuse_open_flags_is_write(LINUX_O_WRONLY));
        assert!(fuse_open_flags_is_write(LINUX_O_RDWR));
        assert!(fuse_open_flags_is_write(LINUX_O_RDONLY | LINUX_O_TRUNC));

        let host = fuse_open_flags_to_host(LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_TRUNC);
        assert_ne!(host & libc::O_RDWR, 0);
        assert_ne!(host & libc::O_CREAT, 0);
        assert_ne!(host & libc::O_TRUNC, 0);
        assert_ne!(host & libc::O_NOFOLLOW, 0);
        assert_ne!(host & libc::O_CLOEXEC, 0);
    }
}
