//! 4 MiB `AF_UNIX` `SOCK_DGRAM` socketpair <-> `nai_net::VmUserspaceNat` (`10.0.2.15/24`).

use anyhow::{Context, Result};
use nai_devices::NetFrameChannel;
use nai_net::VmUserspaceNat;
use std::ffi::c_void;
use std::os::raw::c_int;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;

pub fn create_dgram_socketpair_4mb() -> Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1 as c_int; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("socketpair(AF_UNIX, SOCK_DGRAM)");
    }
    for &fd in &sv {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                for sz in [
                    4 * 1024 * 1024,
                    2 * 1024 * 1024,
                    1024 * 1024,
                    512 * 1024,
                    256 * 1024,
                    131072,
                    65536,
                ] {
                    let buf_sz: c_int = sz;
                    if libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        &buf_sz as *const c_int as *const c_void,
                        std::mem::size_of::<c_int>() as libc::socklen_t,
                    ) == 0
                    {
                        break;
                    }
                }
            }
        }
    }
    unsafe {
        let fl = libc::fcntl(sv[0], libc::F_GETFL);
        libc::fcntl(sv[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

pub fn spawn_dgram_nat_bridge(host_fd: OwnedFd, nat: Arc<VmUserspaceNat>) -> Result<()> {
    let async_fd = Arc::new(unsafe { AsyncFd::register(host_fd) }.context("AsyncFd(net_fd)")?);

    let rx_fd = Arc::clone(&async_fd);
    let rx_nat = Arc::clone(&nat);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok(mut guard) = rx_fd.readable().await else {
                break;
            };
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::recv(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) if n > 0 => {
                    rx_nat.send_from_guest(&buf[..n]);
                }
                Ok(Ok(_)) => break,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
    });

    let tx_raw_fd = async_fd.get_ref().as_raw_fd();
    let tx_keep = Arc::clone(&async_fd);
    let tx_nat = Arc::clone(&nat);
    std::thread::Builder::new()
        .name("vphone-net-rx-pump".to_string())
        .spawn(move || {
            let _keep = tx_keep;
            loop {
                let mut sent_any = false;
                while let Some(frame) = tx_nat.recv_for_guest() {
                    sent_any = true;
                    let rc = unsafe {
                        libc::send(
                            tx_raw_fd,
                            frame.as_ptr() as *const c_void,
                            frame.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if rc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EBADF)
                            || err.raw_os_error() == Some(libc::EPIPE)
                        {
                            return;
                        }
                    }
                }
                if !sent_any {
                    tx_nat.wait_for_guest(std::time::Duration::from_millis(50));
                }
            }
        })
        .context("spawn vphone-net-rx-pump")?;
    Ok(())
}
