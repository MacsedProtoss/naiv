//! `nai-net`: Per-VM `smoltcp` userspace NAT (`10.0.2.15/24`) + internal `DIAL` socket
//! + `agentenv`-compatible dynamic reverse proxy + `nai tunnel` local TCP forwarder.

pub mod nat;
pub mod proxy;
pub mod tunnel;

pub use nat::{dial_guest_tcp, dial_guest_tcp_quiet, VmUserspaceNat};
pub use proxy::{
    parse_proxy_route, parse_subdomain_host, DynamicProxyServer, ProxyRoute, VmDialRegistry,
};
pub use tunnel::{
    default_dial_sock_path, dial_guest_via_agent, run_local_tunnel, spawn_port_forwards,
    ActivePortForward,
};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn parses_subdomain_header_and_connect_routes() {
        assert_eq!(
            parse_subdomain_host("3000-vm-alpha.localhost:8000"),
            Some(("vm-alpha".to_string(), 3000))
        );

        let r1 = parse_proxy_route(
            b"GET /hello HTTP/1.1\r\nHost: 8080-fork-1.localhost:8000\r\n\r\n",
        )
        .unwrap();
        match r1 {
            ProxyRoute::Http { vm_id, port, .. } => {
                assert_eq!(vm_id, "fork-1");
                assert_eq!(port, 8080);
            }
            _ => panic!("expected Http route"),
        }

        let r2 = parse_proxy_route(
            b"GET /proxy/api/v1 HTTP/1.1\r\nHost: localhost:8000\r\nx-agentenv-sandbox-id: fork-2\r\nx-agentenv-target-port: 9000\r\n\r\n",
        )
        .unwrap();
        match r2 {
            ProxyRoute::Http {
                vm_id,
                port,
                rewritten_head,
            } => {
                assert_eq!(vm_id, "fork-2");
                assert_eq!(port, 9000);
                let s = String::from_utf8(rewritten_head).unwrap();
                assert!(s.starts_with("GET /api/v1 HTTP/1.1\r\n"));
            }
            _ => panic!("expected Http route"),
        }

        let r3 = parse_proxy_route(b"CONNECT fork-3:22 HTTP/1.1\r\nHost: fork-3:22\r\n\r\n")
            .unwrap();
        assert_eq!(
            r3,
            ProxyRoute::Connect {
                vm_id: "fork-3".to_string(),
                port: 22
            }
        );
    }

    #[tokio::test]
    async fn end_to_end_dynamic_proxy_subdomain_and_connect_and_tunnel() {
        let dir = tempfile::tempdir().unwrap();

        // Start a mock "guest service" on an ephemeral TCP port
        let guest_svc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_svc_addr = guest_svc.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = guest_svc.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if buf[..n].starts_with(b"GET ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                            .await;
                    } else {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        // Start per-VM NAT with internal dial socket + loopback override for guest port 3000
        let dial_sock = dir.path().join("vm-fork42.dial.sock");
        let nat = VmUserspaceNat::new(&dial_sock);
        nat.register_loopback_override(3000, guest_svc_addr);
        let _nat_task = nat.spawn().unwrap();

        // Start dynamic proxy server
        let reg = VmDialRegistry::new();
        reg.register("fork42", dial_sock.clone());
        let (proxy_addr, _proxy_task) = DynamicProxyServer::new("127.0.0.1:0".parse().unwrap(), reg)
            .start()
            .await
            .unwrap();

        // 1. Subdomain HTTP request (`Host: 3000-fork42.localhost`)
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\nHost: 3000-fork42.localhost:8000\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = c1.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).ends_with("hello"));

        // 2. HTTP CONNECT raw TCP stream (`CONNECT fork42:3000`)
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(b"CONNECT fork42:3000 HTTP/1.1\r\nHost: fork42:3000\r\n\r\n")
            .await
            .unwrap();
        let n = c2.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));
        c2.write_all(b"ping-raw-tcp").await.unwrap();
        let n = c2.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ping-raw-tcp");

        // 3. `nai tunnel` local TCP forwarder
        let (tun_addr, _tun_task) =
            run_local_tunnel("127.0.0.1:0".parse().unwrap(), dial_sock, 3000)
                .await
                .unwrap();
        let mut c3 = TcpStream::connect(tun_addr).await.unwrap();
        c3.write_all(b"tunnel-ok").await.unwrap();
        let n = c3.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"tunnel-ok");
    }
}
