use std::time::Duration;

use icmptunnel::config::{
    ClientConfig, EncryptionConfig, EvasionConfig, ForwardConfig, ServerConfig, Socks5Config,
    TransportConfig,
};
use icmptunnel::crypto::{generate_key, CipherMethod};
use icmptunnel::proxy::{PortForwarder, Socks5Server};
use icmptunnel::tunnel::{TunnelClient, TunnelServer};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn is_root() -> bool {
    // SAFETY: POSIX geteuid(2) has no preconditions and never fails.
    #[expect(
        unsafe_code,
        reason = "check root privileges for raw ICMP loopback integration tests"
    )]
    let uid = unsafe { libc::geteuid() };
    uid == 0
}

async fn spawn_tcp_echo() -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => {
                    if let Ok((mut s, _)) = res {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 32 * 1024];
                            loop {
                                match s.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if s.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    });
    (addr, stop_tx)
}

async fn spawn_udp_echo() -> (String, watch::Sender<bool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap().to_string();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        let _ = sock.send_to(&buf[..n], peer).await;
                    }
                }
            }
        }
    });
    (addr, stop_tx)
}

async fn free_tcp_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().to_string()
}

async fn free_udp_addr() -> String {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().to_string()
}

async fn run_e2e_scenario(
    method: &str,
    compression: &str,
    evasion: EvasionConfig,
    concurrent_streams: usize,
    bytes_per_stream: usize,
) {
    if !is_root() {
        eprintln!("Skipping raw ICMP test (not root)");
        return;
    }

    let (echo_tcp, stop_tcp) = spawn_tcp_echo().await;
    let (echo_udp, stop_udp) = spawn_udp_echo().await;
    let fwd_tcp = free_tcp_addr().await;
    let fwd_udp = free_udp_addr().await;
    let socks_addr = free_tcp_addr().await;

    let enc = if method == "none" {
        EncryptionConfig::default()
    } else {
        let m = CipherMethod::parse(method).unwrap();
        EncryptionConfig {
            enabled: true,
            method: method.into(),
            key: generate_key(m).unwrap(),
        }
    };

    let token = format!("test-token-{method}-{}", rand::random::<u32>());
    let transport = TransportConfig {
        window_size: 512,
        compression: compression.into(),
        pacing_enabled: false, // max speed on loopback
        ..Default::default()
    };

    let srv_cfg = ServerConfig {
        listen: "127.0.0.1".into(),
        auth_tokens: vec![token.clone()],
        encryption: enc.clone(),
        evasion: evasion.clone(),
        transport: transport.clone(),
        ..Default::default()
    };

    let cli_cfg = ClientConfig {
        server_addr: "127.0.0.1".into(),
        bind_addr: Some("127.0.0.1".into()),
        auth_token: token,
        encryption: enc,
        evasion,
        transport,
        socks5: vec![Socks5Config {
            listen: socks_addr.clone(),
            username: "u1".into(),
            password: "p1".into(),
        }],
        forwards: vec![
            ForwardConfig {
                listen: fwd_tcp.clone(),
                destination: echo_tcp.clone(),
                protocol: "tcp".into(),
            },
            ForwardConfig {
                listen: fwd_udp.clone(),
                destination: echo_udp.clone(),
                protocol: "udp".into(),
            },
        ],
        ..Default::default()
    };

    let srv = TunnelServer::start(srv_cfg).await.unwrap();
    let cli = TunnelClient::start(cli_cfg.clone()).await.unwrap();

    let (proxy_stop_tx, proxy_stop_rx) = watch::channel(false);
    let opener = cli.opener();

    let s5 = Socks5Server::new(&cli_cfg.socks5[0], opener.clone());
    let s5_rx = proxy_stop_rx.clone();
    let s5_h = tokio::spawn(async move {
        let _ = s5.run(s5_rx).await;
    });

    let tcp_f = PortForwarder::new(&cli_cfg.forwards[0], opener.clone()).unwrap();
    let tcp_rx = proxy_stop_rx.clone();
    let tcp_h = tokio::spawn(async move {
        let _ = tcp_f.run(tcp_rx).await;
    });

    let udp_f = PortForwarder::new(&cli_cfg.forwards[1], opener).unwrap();
    let udp_rx = proxy_stop_rx.clone();
    let udp_h = tokio::spawn(async move {
        let _ = udp_f.run(udp_rx).await;
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    // 1. Concurrent TCP port forward streams (random binary data integrity)
    let mut handles = Vec::new();
    for _ in 0..concurrent_streams {
        let addr = fwd_tcp.clone();
        handles.push(tokio::spawn(async move {
            let mut conn = TcpStream::connect(&addr).await.unwrap();
            let mut payload = vec![0u8; bytes_per_stream];
            OsRng.fill_bytes(&mut payload);
            let expected = payload.clone();

            let (mut rd, mut wr) = conn.split();
            let write_fut = async move {
                wr.write_all(&payload).await.unwrap();
            };
            let mut recv = vec![0u8; bytes_per_stream];
            let read_fut = async {
                rd.read_exact(&mut recv).await.unwrap();
            };
            tokio::join!(write_fut, read_fut);
            assert_eq!(recv, expected, "TCP echoed payload mismatch!");
        }));
    }
    for h in handles {
        tokio::time::timeout(Duration::from_secs(30), h)
            .await
            .expect("concurrent TCP stream timed out")
            .unwrap();
    }

    // 2. SOCKS5 with RFC 1929 auth
    {
        let mut s = TcpStream::connect(&socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x05, 0x02]);

        // Auth u1 / p1
        s.write_all(&[0x01, 2, b'u', b'1', 2, b'p', b'1'])
            .await
            .unwrap();
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x01, 0x00]);

        // Connect to echo_tcp (IPv4 127.0.0.1:port)
        let port: u16 = echo_tcp.rsplit(':').next().unwrap().parse().unwrap();
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        let msg = b"hello-via-socks5-authenticated-tunnel!";
        s.write_all(msg).await.unwrap();
        let mut out = vec![0u8; msg.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, msg);
    }

    // 3. UDP port forwarding
    {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dgram = b"udp-datagram-through-icmptunnel-v2";
        u.send_to(dgram, &fwd_udp).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), u.recv_from(&mut buf))
            .await
            .expect("UDP forward echo timed out")
            .unwrap();
        assert_eq!(&buf[..n], dgram);
    }

    let _ = proxy_stop_tx.send(true);
    let _ = tokio::join!(s5_h, tcp_h, udp_h);
    cli.stop().await;
    srv.stop().await;
    let _ = stop_tcp.send(true);
    let _ = stop_udp.send(true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_aes256gcm_lz4_concurrent_streams() {
    run_e2e_scenario(
        "aes-256-gcm",
        "lz4",
        EvasionConfig::default(),
        12,
        64 * 1024,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_chacha20_evasion_padding_adaptive_fragmentation() {
    let ev = EvasionConfig {
        enabled: true,
        padding: true,
        padding_min: 8,
        padding_max: 32,
        adaptive_size: true,
        adaptive_min: 128,
        adaptive_max: 400,
        adaptive_step: 64,
        fragment: true,
        fragment_size: 256,
        ..Default::default()
    };
    run_e2e_scenario("chacha20-poly1305", "lz4", ev, 6, 16 * 1024).await;
}
