//! Local TCP port forwarder (`nai tunnel <vm_id> <guest_port> [-L 127.0.0.1:<local_port>]`).
//! Bridges standard local TCP clients (`ssh`, `psql`, `curl`, browsers) through `vm-<id>.dial.sock`.

use crate::nat::dial_guest_tcp;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

pub async fn run_local_tunnel(
    bind_addr: SocketAddr,
    dial_sock_path: PathBuf,
    guest_port: u16,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind tunnel at {bind_addr}"))?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let sock = dial_sock_path.clone();
            tokio::spawn(async move {
                if let Ok(mut upstream) = dial_guest_tcp(&sock, guest_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    Ok((local_addr, handle))
}

pub fn default_dial_sock_path(run_dir: &Path, vm_id: &str) -> PathBuf {
    run_dir.join(format!("vm-{vm_id}.dial.sock"))
}
