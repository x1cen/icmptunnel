use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::Rng;
use tokio::sync::watch;

use crate::auth::{compute_diag_mac, generate_nonce16};
use crate::config::{ClientConfig, EvasionConfig};
use crate::crypto::CryptoEngine;
use crate::error::{Result, TunnelError};
use crate::evasion::EvasionManager;
use crate::icmp::{RawIcmpSocket, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST};
use crate::protocol::{decode_frames, encode_frames, split_wire_packet, Frame, PacketKind};
use crate::tunnel::client::resolve_ipv4;
use crate::tunnel::seal_handshake_packet;

/// Diagnostic utility suite with accurate ICMP ID/Seq matching, clean worker cancellation,
/// and HMAC-authenticated status probes (zero plaintext token leakage!).
pub struct Diagnostics {
    socket: Arc<RawIcmpSocket>,
}

impl Diagnostics {
    pub fn new() -> Result<Self> {
        let socket = Arc::new(RawIcmpSocket::bind(Ipv4Addr::UNSPECIFIED, 8, 64, 1472)?);
        Ok(Self { socket })
    }

    pub async fn ping(&self, target: &str, count: usize) -> Result<()> {
        if count == 0 {
            return Err(TunnelError::Config("ping count must be > 0".into()));
        }
        let dst = resolve_ipv4(target).await?;
        let src = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, dst);
        let icmp_id: u16 = OsRng.gen::<u16>().max(1);
        let mut scratch = vec![0u8; 65536];
        let mut rtts = Vec::with_capacity(count);

        println!("PING {target} ({dst}): 56 data bytes");

        for idx in 1..=count {
            let seq = ((idx - 1) % 65535 + 1) as u16;
            let mut payload = vec![0u8; 56];
            let sent = Instant::now();
            payload[..2].copy_from_slice(&seq.to_be_bytes());
            self.socket
                .send_icmp(src, dst, ICMP_ECHO_REQUEST, icmp_id, seq, &payload)
                .await?;

            let deadline = Instant::now() + Duration::from_secs(3);
            let mut got = None;
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, self.socket.recv_icmp(&mut scratch)).await {
                    Ok(Ok(pkt))
                        if pkt.icmp_type == ICMP_ECHO_REPLY
                            && pkt.src_ip == dst
                            && pkt.icmp_id == icmp_id
                            && pkt.icmp_seq == seq =>
                    {
                        got = Some(sent.elapsed());
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    _ => break,
                }
            }

            match got {
                Some(rtt) => {
                    rtts.push(rtt);
                    println!(
                        "64 bytes from {dst}: icmp_seq={seq} time={:.2} ms",
                        rtt.as_secs_f64() * 1000.0
                    );
                }
                None => println!("Request timeout for icmp_seq={seq}"),
            }

            if idx < count {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }

        let loss = ((count - rtts.len()) as f64 / count as f64) * 100.0;
        println!("\n--- {target} ping statistics ---");
        println!(
            "{count} packets transmitted, {} received, {:.1}% packet loss",
            rtts.len(),
            loss
        );
        if !rtts.is_empty() {
            let min = rtts.iter().min().copied().unwrap_or_default();
            let max = rtts.iter().max().copied().unwrap_or_default();
            let avg = rtts.iter().sum::<Duration>() / (rtts.len() as u32);
            println!(
                "rtt min/avg/max = {:.2}/{:.2}/{:.2} ms",
                min.as_secs_f64() * 1000.0,
                avg.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0
            );
        }
        Ok(())
    }

    pub async fn throughput(&self, target: &str, duration_secs: u64) -> Result<()> {
        if duration_secs == 0 {
            return Err(TunnelError::Config("duration must be > 0".into()));
        }
        let dst = resolve_ipv4(target).await?;
        let src = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, dst);
        let icmp_id: u16 = OsRng.gen::<u16>().max(1);
        let payload = vec![0x42u8; 1400];

        let rx_count = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let rx_sock = Arc::clone(&self.socket);
        let rx_c = Arc::clone(&rx_count);
        let rx_b = Arc::clone(&rx_bytes);
        let recv_task = tokio::spawn(async move {
            let mut scratch = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = rx_sock.recv_icmp(&mut scratch) => {
                        if let Ok(pkt) = res {
                            if pkt.icmp_type == ICMP_ECHO_REPLY && pkt.src_ip == dst && pkt.icmp_id == icmp_id {
                                rx_c.fetch_add(1, Ordering::Relaxed);
                                rx_b.fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });

        let start = Instant::now();
        let deadline = start + Duration::from_secs(duration_secs);
        let mut tx_count = 0u64;
        let mut seq = 1u16;
        while Instant::now() < deadline {
            if self
                .socket
                .send_icmp(src, dst, ICMP_ECHO_REQUEST, icmp_id, seq, &payload)
                .await
                .is_ok()
            {
                tx_count += 1;
                seq = seq.wrapping_add(1);
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = stop_tx.send(true);
        let _ = recv_task.await;

        let elapsed = start.elapsed().as_secs_f64();
        let tx_mbps = (tx_count as f64 * payload.len() as f64 * 8.0) / (elapsed * 1_000_000.0);
        let rxc = rx_count.load(Ordering::Relaxed);
        let rxb = rx_bytes.load(Ordering::Relaxed);
        let rx_mbps = (rxb as f64 * 8.0) / (elapsed * 1_000_000.0);

        println!("ICMP Throughput Test -> {target} ({dst}) [{elapsed:.2}s]");
        println!(
            "  TX: {tx_count} pkts ({:.0} pps, {tx_mbps:.2} Mbps)",
            tx_count as f64 / elapsed
        );
        println!("  RX: {rxc} replies ({rx_mbps:.2} Mbps)");
        Ok(())
    }

    pub async fn dpi_detect(&self, target: &str) -> Result<()> {
        let dst = resolve_ipv4(target).await?;
        let src = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, dst);
        let icmp_id: u16 = OsRng.gen::<u16>().max(1);
        let mut scratch = vec![0u8; 65536];

        println!("DPI / Firewall Detection -> {target} ({dst})");

        // Probe 1: 56B standard ping
        let p1 = self
            .probe_once(src, dst, icmp_id, 1, 56, &mut scratch)
            .await;
        println!(
            "  [1/3] Standard 56B ICMP:   {}",
            if p1 { "PASS" } else { "BLOCKED" }
        );

        // Probe 2: 1400B large ping
        let p2 = self
            .probe_once(src, dst, icmp_id, 2, 1400, &mut scratch)
            .await;
        println!(
            "  [2/3] Large 1400B ICMP:    {}",
            if p2 { "PASS" } else { "BLOCKED/FILTERED" }
        );

        // Probe 3: 50-packet rapid burst
        let mut received = 0usize;
        for s in 10..60u16 {
            let _ = self
                .socket
                .send_icmp(src, dst, ICMP_ECHO_REQUEST, icmp_id, s, &[0x55; 128])
                .await;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && received < 50 {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, self.socket.recv_icmp(&mut scratch)).await {
                Ok(Ok(pkt))
                    if pkt.icmp_type == ICMP_ECHO_REPLY
                        && pkt.src_ip == dst
                        && pkt.icmp_id == icmp_id
                        && (10..60).contains(&pkt.icmp_seq) =>
                {
                    received += 1;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        println!(
            "  [3/3] Rapid burst (50x):   {} ({received}/50 received)",
            if received >= 25 {
                "PASS"
            } else {
                "RATE-LIMITED"
            }
        );
        Ok(())
    }

    async fn probe_once(
        &self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        icmp_id: u16,
        seq: u16,
        size: usize,
        scratch: &mut [u8],
    ) -> bool {
        if self
            .socket
            .send_icmp(src, dst, ICMP_ECHO_REQUEST, icmp_id, seq, &vec![0xAA; size])
            .await
            .is_err()
        {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, self.socket.recv_icmp(scratch)).await {
                Ok(Ok(pkt))
                    if pkt.icmp_type == ICMP_ECHO_REPLY
                        && pkt.src_ip == dst
                        && pkt.icmp_id == icmp_id
                        && pkt.icmp_seq == seq =>
                {
                    return true;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        false
    }

    /// HMAC-authenticated server status probe (never transmits raw auth token on the wire!).
    pub async fn status_check(&self, target: &str, cfg: &ClientConfig) -> Result<()> {
        let dst = resolve_ipv4(target).await?;
        let src = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, dst);
        let crypto = CryptoEngine::from_config(&cfg.encryption)?;
        let evasion = EvasionManager::from_config(&cfg.evasion);

        let nonce = generate_nonce16();
        let payload = Bytes::from_static(b"status-v2");
        let auth_mac = compute_diag_mac(cfg.auth_token.as_bytes(), &nonce, &payload);
        let body = encode_frames(&[Frame::DiagReq {
            nonce,
            auth_mac,
            payload: payload.clone(),
        }])?;

        let packets = seal_handshake_packet(
            PacketKind::Diag,
            0,
            0,
            0,
            &body,
            cfg.transport.enable_crc,
            &crypto,
            &evasion,
            None,
            false,
        )?;

        let icmp_id: u16 = OsRng.gen::<u16>().max(1);
        let sent = Instant::now();
        for (idx, pkt) in packets.iter().enumerate() {
            self.socket
                .send_icmp(src, dst, ICMP_ECHO_REQUEST, icmp_id, (idx + 1) as u16, pkt)
                .await?;
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut scratch = vec![0u8; 65536];
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, self.socket.recv_icmp(&mut scratch)).await {
                Ok(Ok(pkt)) if pkt.icmp_type == ICMP_ECHO_REPLY && pkt.src_ip == dst => {
                    if let Ok(Some(unframed)) = evasion.transform_inbound(pkt.src_ip, &pkt.payload)
                    {
                        if let Ok((hdr, aad, enc_body)) = split_wire_packet(&unframed) {
                            if hdr.kind == PacketKind::Diag {
                                if let Ok(pt) = crypto.decrypt_handshake(&aad, enc_body) {
                                    if let Ok(frames) = decode_frames(&pt) {
                                        for f in frames {
                                            if let Frame::DiagResp {
                                                nonce: rn,
                                                payload: rp,
                                            } = f
                                            {
                                                if rn == nonce && rp == payload {
                                                    println!(
                                                        "Server {target} ({dst}) is ALIVE and authenticated (RTT {:.2} ms)",
                                                        sent.elapsed().as_secs_f64() * 1000.0
                                                    );
                                                    return Ok(());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }

        Err(TunnelError::Timeout(format!(
            "no authenticated diagnostic reply from {target} ({dst})"
        )))
    }

    /// Verifies spoofed ICMP forwarding through a relay toward a target server.
    pub async fn spoof_test(&self, relay: &str, server: &str) -> Result<()> {
        let relay_ip = resolve_ipv4(relay).await?;
        let server_ip = resolve_ipv4(server).await?;
        let local_ip = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, relay_ip);
        let hdr = crate::icmp::SpoofHeader {
            real_client_ip: local_ip,
            route_flag: crate::icmp::ROUTE_DIRECT,
            relay_ip,
        };
        let payload = hdr.prepend(b"icmptunnel-spoof-probe");
        let icmp_id: u16 = OsRng.gen::<u16>().max(1);
        self.socket
            .send_icmp(server_ip, relay_ip, ICMP_ECHO_REQUEST, icmp_id, 1, &payload)
            .await?;
        println!("Sent spoofed ICMP probe via relay {relay_ip} claiming source {server_ip}");
        println!("Check relay/server logs to verify receipt (requires rp_filter=0 on client).");
        Ok(())
    }

    /// Multi-worker ICMP stress test with clean broadcast cancellation (fixing legacy deadlock!)
    /// and bounded RTT reservoir sampling.
    pub async fn stress_test(&self, target: &str, level: &str, duration: Duration) -> Result<()> {
        if duration.is_zero() {
            return Err(TunnelError::Config("stress duration must be > 0".into()));
        }
        let (workers, payload_size) = match level.trim().to_ascii_lowercase().as_str() {
            "low" => (1usize, 100usize),
            "medium" => (4usize, 500usize),
            "high" => (8usize, 1400usize),
            other => {
                return Err(TunnelError::Config(format!(
                    "invalid stress level '{other}' (expected low|medium|high)"
                )));
            }
        };

        let dst = resolve_ipv4(target).await?;
        let src = RawIcmpSocket::resolve_local_ip_for(Ipv4Addr::UNSPECIFIED, dst);
        let base_id: u16 = OsRng.gen_range(1000..60000);
        let (tx_stop_tx, tx_stop_rx) = watch::channel(false);
        let (rx_stop_tx, mut rx_stop_rx) = watch::channel(false);

        let tx_pkts = Arc::new(AtomicU64::new(0));
        let rx_pkts = Arc::new(AtomicU64::new(0));
        // Bounded RTT sample reservoir (max 10,000 samples -> fixed ~80KB RAM!)
        let rtt_samples = Arc::new(Mutex::new(Vec::<u64>::with_capacity(10_000)));

        // Receiver task measuring real round-trip time from embedded 8-byte nanosecond timestamp
        let rx_sock = Arc::clone(&self.socket);
        let rx_counter = Arc::clone(&rx_pkts);
        let rx_samples = Arc::clone(&rtt_samples);
        let epoch = Instant::now();
        let recv_handle = tokio::spawn(async move {
            let mut scratch = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = rx_stop_rx.changed() => break,
                    res = rx_sock.recv_icmp(&mut scratch) => {
                        if let Ok(pkt) = res {
                            if pkt.icmp_type == ICMP_ECHO_REPLY
                                && pkt.src_ip == dst
                                && pkt.icmp_id >= base_id
                                && pkt.icmp_id < base_id + workers as u16
                                && pkt.payload.len() >= 8
                            {
                                rx_counter.fetch_add(1, Ordering::Relaxed);
                                let sent_ns = u64::from_be_bytes([
                                    pkt.payload[0], pkt.payload[1], pkt.payload[2], pkt.payload[3],
                                    pkt.payload[4], pkt.payload[5], pkt.payload[6], pkt.payload[7],
                                ]);
                                let now_ns = epoch.elapsed().as_nanos() as u64;
                                if let Some(rtt_ns) = now_ns.checked_sub(sent_ns) {
                                    let mut guard = rx_samples.lock();
                                    if guard.len() < 10_000 {
                                        guard.push(rtt_ns);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let sock = Arc::clone(&self.socket);
            let srx = tx_stop_rx.clone();
            let txc = Arc::clone(&tx_pkts);
            let wid = base_id + w as u16;
            handles.push(tokio::spawn(async move {
                let mut payload = vec![0x5Au8; payload_size.max(16)];
                let mut seq = 1u16;
                while !*srx.borrow() {
                    let ts_ns = epoch.elapsed().as_nanos() as u64;
                    payload[..8].copy_from_slice(&ts_ns.to_be_bytes());
                    if sock
                        .send_icmp(src, dst, ICMP_ECHO_REQUEST, wid, seq, &payload)
                        .await
                        .is_ok()
                    {
                        txc.fetch_add(1, Ordering::Relaxed);
                        seq = seq.wrapping_add(1);
                    }
                    if workers == 1 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }

        tokio::time::sleep(duration).await;
        let _ = tx_stop_tx.send(true);
        for h in handles {
            let _ = h.await;
        }
        // Keep receiver alive for 150ms to capture in-flight tail replies!
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = rx_stop_tx.send(true);
        let _ = recv_handle.await;

        let tx = tx_pkts.load(Ordering::Relaxed);
        let rx = rx_pkts.load(Ordering::Relaxed);
        let secs = duration.as_secs_f64();
        let tx_mbps = (tx as f64 * payload_size as f64 * 8.0) / (secs * 1_000_000.0);

        println!("Stress Test [{level}] -> {target} ({dst}) | workers={workers}, size={payload_size}B, dur={secs:.1}s");
        println!(
            "  TX: {tx} pkts ({:.0} pps, {tx_mbps:.2} Mbps)",
            tx as f64 / secs
        );
        println!("  RX: {rx} replies");

        let mut samples = rtt_samples.lock();
        if !samples.is_empty() {
            samples.sort_unstable();
            let p50 = samples[samples.len() / 2] as f64 / 1_000_000.0;
            let p99 = samples[(samples.len() * 99) / 100] as f64 / 1_000_000.0;
            println!(
                "  RTT: p50={p50:.2} ms, p99={p99:.2} ms (n={})",
                samples.len()
            );
        }
        Ok(())
    }
}

/// Ensures evasion config default compiles cleanly when status check has no evasion.
#[allow(dead_code)]
fn _default_evasion() -> EvasionConfig {
    EvasionConfig::default()
}
