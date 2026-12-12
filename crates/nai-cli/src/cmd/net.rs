use anyhow::Result;
use nai_net::{default_dial_sock_path, run_local_tunnel};
use std::net::SocketAddr;
use std::path::Path;

pub async fn run_tunnel(
    data_dir: &Path,
    vm_id: String,
    guest_port: u16,
    listen: SocketAddr,
) -> Result<()> {
    let run_dir = data_dir.join("run").join(&vm_id);
    let dial_sock = default_dial_sock_path(&run_dir, &vm_id);
    let (addr, handle) = run_local_tunnel(listen, dial_sock, guest_port).await?;
    println!("Tunnel listening on {addr} -> {vm_id}:{guest_port}");
    handle.await?;
    Ok(())
}
