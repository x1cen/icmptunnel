use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ipnet::IpNet;
use rand::rngs::OsRng;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};
use tracing::{debug, info, warn};

use crate::auth::{derive_session_keys, generate_nonce32, verify_resume_mac, TokenValidator};
use crate::config::{parse_duration, EgressPolicyConfig, ServerConfig};
use crate::crypto::{CryptoEngine, SessionCipher};
use crate::error::{Result, TunnelError};
use crate::evasion::EvasionManager;
use crate::icmp::{
    RawIcmpSocket, ReceivedIcmp, SpoofHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ROUTE_VIA_RELAY,
    SPOOF_MAGIC,
};
use crate::protocol::{
    decode_frames, decompress_bounded, encode_frames, split_wire_packet, Frame, PacketKind,
    StreamProto, FLAG_COMPRESSED,
};
use crate::transport::session::MAX_STREAM_SEND_BUFFER;
use crate::transport::{SessionCore, SessionEvent};
use crate::tunnel::{
    compute_max_body_bytes, seal_handshake_packet, seal_session_packet, StreamRxMsg,
};

#[derive(Debug, Clone, Default)]
pub struct ServerStats {
    pub active_sessions: usize,
    pub total_sessions: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub packets_dropped_rate: u64,
    pub stealth_pings_answered: u64,
}

struct SharedServerMetrics {
    active_sessions: AtomicU64,
    total_sessions: AtomicU64,
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    packets_dropped_rate: AtomicU64,
    stealth_pings_answered: AtomicU64,
}

impl Default for SharedServerMetrics {
    fn default() -> Self {
        Self {
            active_sessions: AtomicU64::new(0),
            total_sessions: AtomicU64::new(0),
            packets_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            packets_dropped_rate: AtomicU64::new(0),
            stealth_pings_answered: AtomicU64::new(0),
        }
    }
}

/// RAII drop guard restoring modified Linux sysctl values cleanly on stop or drop.
struct SysctlGuard {
    entries: Vec<(&'static str, String)>,
}

impl SysctlGuard {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn apply(&mut self, path: &'static str, value: &str) {
        let prev = std::fs::read_to_string(path).ok();
        if let Err(e) = std::fs::write(path, value) {
            warn!(path, error = %e, "could not update sysctl (continuing)");
            return;
        }
        if let Some(p) = prev {
            self.entries.push((path, p));
        }
    }
}

impl Drop for SysctlGuard {
    fn drop(&mut self) {
        for (path, prev) in self.entries.drain(..) {
            let _ = std::fs::write(path, prev);
        }
    }
}

/// Compiled destination egress filter preventing SSRF / unauthorized pivoting,
/// including IPv4-mapped IPv6 (`::ffff:127.0.0.1`), ULA, link-local, and CGNAT canonicalization.
#[derive(Clone)]
struct EgressFilter {
    allow_cidrs: Vec<IpNet>,
    deny_cidrs: Vec<IpNet>,
    allow_private: bool,
}

impl EgressFilter {
    fn from_config(cfg: &EgressPolicyConfig) -> Result<Self> {
        let allow_cidrs = cfg
            .allow_cidrs
            .iter()
            .map(|c| {
                c.parse::<IpNet>()
                    .map_err(|e| TunnelError::Config(format!("invalid allow_cidr '{c}': {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let deny_cidrs = cfg
            .deny_cidrs
            .iter()
            .map(|c| {
                c.parse::<IpNet>()
                    .map_err(|e| TunnelError::Config(format!("invalid deny_cidr '{c}': {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            allow_cidrs,
            deny_cidrs,
            allow_private: cfg.allow_private,
        })
    }

    fn is_ip_allowed(&self, raw_ip: IpAddr) -> bool {
        // Canonicalize IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) so IPv4 rules always match!
        let ip = match raw_ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        if self.deny_cidrs.iter().any(|net| net.contains(&ip)) {
            return false;
        }
        if !self.allow_cidrs.is_empty() {
            return self.allow_cidrs.iter().any(|net| net.contains(&ip));
        }
        if !self.allow_private && is_private_or_special(ip) {
            return false;
        }
        true
    }
}

fn is_private_or_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64; // 100.64.0.0/10
            let is_this_net = oct[0] == 0; // 0.0.0.0/8
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_this_net
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xFE00) == 0xFC00; // fc00::/7
            let is_link_local = (seg0 & 0xFFC0) == 0xFE80; // fe80::/10
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

enum SessionInboundMsg {
    Data {
        peer_ip: Ipv4Addr,
        reply_dst_ip: Ipv4Addr,
        spoof_hdr: Option<SpoofHeader>,
        icmp_id: u16,
        icmp_seq: u16,
        pkt_num: u32,
        flags: u8,
        aad: [u8; 12],
        body: Vec<u8>,
    },
    Resumed {
        peer_ip: Ipv4Addr,
        reply_dst_ip: Ipv4Addr,
        spoof_hdr: Option<SpoofHeader>,
        icmp_id: u16,
        icmp_seq: u16,
    },
}

struct SessionEntry {
    inbound_tx: mpsc::Sender<SessionInboundMsg>,
    resume_key: [u8; 32],
    shutdown_tx: watch::Sender<bool>,
}

/// High-performance multi-session async ICMP tunnel server.
pub struct TunnelServer {
    shutdown_tx: watch::Sender<bool>,
    metrics: Arc<SharedServerMetrics>,
    driver_handle: Option<tokio::task::JoinHandle<()>>,
    _sysctl_guard: SysctlGuard,
}

impl TunnelServer {
    pub async fn start(cfg: ServerConfig) -> Result<Self> {
        cfg.validate()?;

        let bind_ip: Ipv4Addr = cfg.listen.parse().map_err(|e| {
            TunnelError::Config(format!("invalid listen IPv4 '{}': {e}", cfg.listen))
        })?;

        let validator = Arc::new(TokenValidator::new(&cfg.auth_tokens)?);
        let crypto = Arc::new(CryptoEngine::from_config(&cfg.encryption)?);
        let evasion = Arc::new(EvasionManager::from_config(&cfg.evasion));
        let egress = Arc::new(EgressFilter::from_config(&cfg.egress)?);
        let ttl = evasion.mimicry().map_or(cfg.icmp.ttl, |m| m.ttl);

        // Bind raw ICMP socket FIRST (with kernel BPF filter for Echo Request = type 8)
        let socket = Arc::new(RawIcmpSocket::bind_filtered(
            bind_ip,
            cfg.icmp.socket_buf_mb,
            ttl,
            cfg.icmp.max_packet_size,
            Some(ICMP_ECHO_REQUEST),
        )?);

        // Configure sysctls AFTER bind succeeds, with RAII drop restoration!
        let mut sysctl_guard = SysctlGuard::new();
        if cfg.firewall.disable_echo_reply {
            sysctl_guard.apply("/proc/sys/net/ipv4/icmp_echo_ignore_all", "1");
        }
        if cfg.firewall.enable_forwarding {
            sysctl_guard.apply("/proc/sys/net/ipv4/ip_forward", "1");
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::new(SharedServerMetrics::default());

        info!(
            listen = %bind_ip,
            cipher = crypto.method().as_str(),
            max_sessions = cfg.limits.max_sessions,
            max_streams = cfg.limits.max_streams_per_session,
            max_pps = cfg.limits.max_pps,
            "ICMP tunnel server listening"
        );

        let driver_metrics = Arc::clone(&metrics);
        let driver_handle = tokio::spawn(async move {
            run_server_loop(
                cfg,
                bind_ip,
                socket,
                validator,
                crypto,
                evasion,
                egress,
                shutdown_rx,
                driver_metrics,
            )
            .await;
        });

        Ok(Self {
            shutdown_tx,
            metrics,
            driver_handle: Some(driver_handle),
            _sysctl_guard: sysctl_guard,
        })
    }

    pub fn stats(&self) -> ServerStats {
        ServerStats {
            active_sessions: self.metrics.active_sessions.load(Ordering::Relaxed) as usize,
            total_sessions: self.metrics.total_sessions.load(Ordering::Relaxed),
            packets_in: self.metrics.packets_in.load(Ordering::Relaxed),
            packets_out: self.metrics.packets_out.load(Ordering::Relaxed),
            packets_dropped_rate: self.metrics.packets_dropped_rate.load(Ordering::Relaxed),
            stealth_pings_answered: self.metrics.stealth_pings_answered.load(Ordering::Relaxed),
        }
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.driver_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_loop(
    cfg: ServerConfig,
    bind_ip: Ipv4Addr,
    socket: Arc<RawIcmpSocket>,
    validator: Arc<TokenValidator>,
    crypto: Arc<CryptoEngine>,
    evasion: Arc<EvasionManager>,
    egress: Arc<EgressFilter>,
    mut shutdown_rx: watch::Receiver<bool>,
    metrics: Arc<SharedServerMetrics>,
) {
    let max_body_bytes = compute_max_body_bytes(
        &cfg.icmp,
        &crypto,
        &cfg.evasion,
        cfg.transport.enable_crc,
        cfg.relay.enabled,
    );

    let mut sessions: HashMap<u32, SessionEntry> = HashMap::new();
    // Bounded 60s replay cache of accepted (session_id, server_nonce) preventing AuthVerify resurrection!
    let mut accepted_handshakes: HashMap<(u32, [u8; 32]), Instant> = HashMap::new();
    // Local IP route lookup cache (avoids per-packet UDP connect syscalls)
    let mut local_ip_cache: HashMap<Ipv4Addr, Ipv4Addr> = HashMap::new();
    let (session_dead_tx, mut session_dead_rx) = mpsc::unbounded_channel::<u32>();

    let max_pps = cfg.limits.max_pps;
    let mut pps_window_start = Instant::now();
    let mut pps_count: u64 = 0;

    let (pkt_tx, mut pkt_rx) = mpsc::channel::<ReceivedIcmp>(8192);
    let reader_sock = Arc::clone(&socket);
    let mut reader_shutdown = shutdown_rx.clone();
    let reader_handle = tokio::spawn(async move {
        let mut scratch = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = reader_shutdown.changed() => break,
                res = reader_sock.recv_icmp(&mut scratch) => {
                    match res {
                        Ok(pkt) => {
                            if pkt.icmp_type == ICMP_ECHO_REQUEST {
                                let _ = pkt_tx.try_send(pkt);
                            }
                        }
                        Err(e) => {
                            debug!("server raw recv error: {e}");
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }
    });

    let mut prune_tick = tokio::time::interval(Duration::from_secs(10));

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }

            Some(dead_sid) = session_dead_rx.recv() => {
                if sessions.remove(&dead_sid).is_some() {
                    metrics.active_sessions.store(sessions.len() as u64, Ordering::Relaxed);
                    info!(session_id = dead_sid, "session closed and cleaned up");
                }
            }

            _ = prune_tick.tick() => {
                evasion.prune_defrag();
                let now = Instant::now();
                accepted_handshakes.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
                if local_ip_cache.len() > 4096 {
                    local_ip_cache.clear();
                }
            }

            Some(icmp) = pkt_rx.recv() => {
                if max_pps > 0 {
                    if pps_window_start.elapsed() >= Duration::from_secs(1) {
                        pps_window_start = Instant::now();
                        pps_count = 0;
                    }
                    pps_count += 1;
                    if pps_count > max_pps {
                        metrics.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                metrics.packets_in.fetch_add(1, Ordering::Relaxed);

                let (spoof_hdr, payload_after_spoof, effective_client_ip, reply_dst_ip) =
                    if cfg.relay.enabled && icmp.payload.first() == Some(&SPOOF_MAGIC) {
                        match SpoofHeader::decode(&icmp.payload) {
                            Ok((sh, rest)) => {
                                let reply_dst = if sh.route_flag == ROUTE_VIA_RELAY {
                                    sh.relay_ip
                                } else {
                                    sh.real_client_ip
                                };
                                (Some(sh), rest, sh.real_client_ip, reply_dst)
                            }
                            Err(_) => continue,
                        }
                    } else {
                        (None, icmp.payload.as_slice(), icmp.src_ip, icmp.src_ip)
                    };

                let resolve_src = |cache: &mut HashMap<Ipv4Addr, Ipv4Addr>, dst: Ipv4Addr| -> Ipv4Addr {
                    *cache
                        .entry(dst)
                        .or_insert_with(|| RawIcmpSocket::resolve_local_ip_for(bind_ip, dst))
                };

                let unframed = match evasion.transform_inbound(effective_client_ip, payload_after_spoof) {
                    Ok(Some(v)) => v,
                    Ok(None) => continue,
                    Err(_) => {
                        if validator.payload_contains_valid_token(payload_after_spoof) {
                            let src_ip = resolve_src(&mut local_ip_cache, icmp.src_ip);
                            let _ = socket
                                .send_icmp(src_ip, icmp.src_ip, ICMP_ECHO_REPLY, icmp.icmp_id, icmp.icmp_seq, payload_after_spoof)
                                .await;
                            metrics.stealth_pings_answered.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                };

                let (hdr, aad, body) = match split_wire_packet(&unframed) {
                    Ok(v) => v,
                    Err(_) => {
                        if validator.payload_contains_valid_token(payload_after_spoof) {
                            let src_ip = resolve_src(&mut local_ip_cache, icmp.src_ip);
                            let _ = socket
                                .send_icmp(src_ip, icmp.src_ip, ICMP_ECHO_REPLY, icmp.icmp_id, icmp.icmp_seq, payload_after_spoof)
                                .await;
                            metrics.stealth_pings_answered.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                };

                match hdr.kind {
                    PacketKind::Data => {
                        if let Some(entry) = sessions.get(&hdr.session_id) {
                            let msg = SessionInboundMsg::Data {
                                peer_ip: effective_client_ip,
                                reply_dst_ip,
                                spoof_hdr,
                                icmp_id: icmp.icmp_id,
                                icmp_seq: icmp.icmp_seq,
                                pkt_num: hdr.pkt_num,
                                flags: hdr.flags,
                                aad,
                                body: body.to_vec(),
                            };
                            let _ = entry.inbound_tx.try_send(msg);
                        }
                    }

                    PacketKind::Handshake => {
                        let Ok(pt) = crypto.decrypt_handshake(&aad, body) else {
                            continue;
                        };
                        let Ok(frames) = decode_frames(&pt) else {
                            continue;
                        };
                        let local_src = resolve_src(&mut local_ip_cache, reply_dst_ip);
                        for frame in frames {
                            match frame {
                                Frame::AuthHello { client_nonce, .. } => {
                                    let server_nonce = generate_nonce32();
                                    let assigned_session_id = allocate_session_id(&sessions);
                                    let cookie_ts = now_unix_secs();
                                    let cookie_mac = validator.compute_cookie(
                                        effective_client_ip.octets(),
                                        &client_nonce,
                                        &server_nonce,
                                        assigned_session_id,
                                        cookie_ts,
                                    );
                                    send_server_handshake(
                                        Arc::clone(&socket),
                                        Arc::clone(&crypto),
                                        Arc::clone(&evasion),
                                        cfg.transport.enable_crc,
                                        local_src,
                                        reply_dst_ip,
                                        spoof_hdr,
                                        icmp.icmp_id,
                                        icmp.icmp_seq,
                                        assigned_session_id,
                                        PacketKind::Handshake,
                                        vec![Frame::AuthChallenge {
                                            server_nonce,
                                            assigned_session_id,
                                            cookie_ts,
                                            cookie_mac,
                                        }],
                                        Arc::clone(&metrics),
                                    );
                                }

                                Frame::AuthVerify {
                                    client_nonce,
                                    server_nonce,
                                    assigned_session_id,
                                    cookie_ts,
                                    cookie_mac,
                                    auth_mac,
                                } => {
                                    let now_s = now_unix_secs();
                                    if !validator.verify_cookie(
                                        effective_client_ip.octets(),
                                        &client_nonce,
                                        &server_nonce,
                                        assigned_session_id,
                                        cookie_ts,
                                        &cookie_mac,
                                        now_s,
                                    ) {
                                        send_server_handshake(
                                            Arc::clone(&socket),
                                            Arc::clone(&crypto),
                                            Arc::clone(&evasion),
                                            cfg.transport.enable_crc,
                                            local_src,
                                            reply_dst_ip,
                                            spoof_hdr,
                                            icmp.icmp_id,
                                            icmp.icmp_seq,
                                            assigned_session_id,
                                            PacketKind::Handshake,
                                            vec![Frame::AuthFail {
                                                reason: "invalid or expired handshake cookie".into(),
                                            }],
                                            Arc::clone(&metrics),
                                        );
                                        continue;
                                    }

                                    let Some(matched_token) = validator.verify_auth_mac(
                                        &client_nonce,
                                        &server_nonce,
                                        assigned_session_id,
                                        &auth_mac,
                                    ) else {
                                        warn!(client = %effective_client_ip, "rejected invalid auth MAC");
                                        send_server_handshake(
                                            Arc::clone(&socket),
                                            Arc::clone(&crypto),
                                            Arc::clone(&evasion),
                                            cfg.transport.enable_crc,
                                            local_src,
                                            reply_dst_ip,
                                            spoof_hdr,
                                            icmp.icmp_id,
                                            icmp.icmp_seq,
                                            assigned_session_id,
                                            PacketKind::Handshake,
                                            vec![Frame::AuthFail {
                                                reason: "invalid authentication token".into(),
                                            }],
                                            Arc::clone(&metrics),
                                        );
                                        continue;
                                    };

                                    // Prevent replay resurrection of an already-closed session within 60s cookie window
                                    let hs_key = (assigned_session_id, server_nonce);
                                    let already_seen = accepted_handshakes.contains_key(&hs_key);
                                    if already_seen && !sessions.contains_key(&assigned_session_id) {
                                        warn!(session_id = assigned_session_id, "rejected replayed AuthVerify for closed session");
                                        send_server_handshake(
                                            Arc::clone(&socket),
                                            Arc::clone(&crypto),
                                            Arc::clone(&evasion),
                                            cfg.transport.enable_crc,
                                            local_src,
                                            reply_dst_ip,
                                            spoof_hdr,
                                            icmp.icmp_id,
                                            icmp.icmp_seq,
                                            assigned_session_id,
                                            PacketKind::Handshake,
                                            vec![Frame::AuthFail {
                                                reason: "handshake replay rejected".into(),
                                            }],
                                            Arc::clone(&metrics),
                                        );
                                        continue;
                                    }

                                    if sessions.len() >= cfg.limits.max_sessions
                                        && !sessions.contains_key(&assigned_session_id)
                                    {
                                        send_server_handshake(
                                            Arc::clone(&socket),
                                            Arc::clone(&crypto),
                                            Arc::clone(&evasion),
                                            cfg.transport.enable_crc,
                                            local_src,
                                            reply_dst_ip,
                                            spoof_hdr,
                                            icmp.icmp_id,
                                            icmp.icmp_seq,
                                            assigned_session_id,
                                            PacketKind::Handshake,
                                            vec![Frame::AuthFail {
                                                reason: "server max_sessions limit reached".into(),
                                            }],
                                            Arc::clone(&metrics),
                                        );
                                        continue;
                                    }

                                    if let std::collections::hash_map::Entry::Vacant(vacant) =
                                        sessions.entry(assigned_session_id)
                                    {
                                        let keys = derive_session_keys(
                                            crypto.psk(),
                                            &matched_token,
                                            &client_nonce,
                                            &server_nonce,
                                            assigned_session_id,
                                        );
                                        if let Ok(cipher) = crypto.session_cipher(&keys, true) {
                                            if accepted_handshakes.len() < 16_384 {
                                                accepted_handshakes.insert(hs_key, Instant::now());
                                            }
                                            let (in_tx, in_rx) = mpsc::channel(2048);
                                            let (sess_stop_tx, sess_stop_rx) = watch::channel(false);
                                            vacant.insert(SessionEntry {
                                                inbound_tx: in_tx,
                                                resume_key: keys.resume_key,
                                                shutdown_tx: sess_stop_tx,
                                            });
                                            metrics.active_sessions.store(sessions.len() as u64, Ordering::Relaxed);
                                            metrics.total_sessions.fetch_add(1, Ordering::Relaxed);

                                            info!(
                                                session_id = assigned_session_id,
                                                client = %effective_client_ip,
                                                "authenticated new tunnel session"
                                            );

                                            spawn_server_session(
                                                assigned_session_id,
                                                effective_client_ip,
                                                reply_dst_ip,
                                                local_src,
                                                spoof_hdr,
                                                icmp.icmp_id,
                                                icmp.icmp_seq,
                                                max_body_bytes,
                                                cfg.clone(),
                                                cipher,
                                                Arc::clone(&socket),
                                                Arc::clone(&evasion),
                                                Arc::clone(&egress),
                                                in_rx,
                                                sess_stop_rx,
                                                session_dead_tx.clone(),
                                                Arc::clone(&metrics),
                                            );
                                        }
                                    }

                                    send_server_handshake(
                                        Arc::clone(&socket),
                                        Arc::clone(&crypto),
                                        Arc::clone(&evasion),
                                        cfg.transport.enable_crc,
                                        local_src,
                                        reply_dst_ip,
                                        spoof_hdr,
                                        icmp.icmp_id,
                                        icmp.icmp_seq,
                                        assigned_session_id,
                                        PacketKind::Handshake,
                                        vec![Frame::AuthOk {
                                            session_id: assigned_session_id,
                                            negotiated_mtu: max_body_bytes as u16,
                                            initial_stream_window: cfg.transport.stream_window_bytes,
                                        }],
                                        Arc::clone(&metrics),
                                    );
                                }

                                Frame::ResumeReq {
                                    session_id,
                                    client_nonce,
                                    resume_mac,
                                } => {
                                    let reply_frame = if let Some(entry) = sessions.get(&session_id) {
                                        if verify_resume_mac(
                                            &entry.resume_key,
                                            session_id,
                                            &client_nonce,
                                            &resume_mac,
                                        ) {
                                            info!(session_id, client = %effective_client_ip, "verified authenticated session resume");
                                            // Notify active session task to refresh liveness, NAT routing & slot!
                                            let _ = entry.inbound_tx.try_send(SessionInboundMsg::Resumed {
                                                peer_ip: effective_client_ip,
                                                reply_dst_ip,
                                                spoof_hdr,
                                                icmp_id: icmp.icmp_id,
                                                icmp_seq: icmp.icmp_seq,
                                            });
                                            Frame::ResumeOk { session_id }
                                        } else {
                                            Frame::AuthFail {
                                                reason: "invalid resume MAC".into(),
                                            }
                                        }
                                    } else {
                                        Frame::AuthFail {
                                            reason: "session not found".into(),
                                        }
                                    };
                                    send_server_handshake(
                                        Arc::clone(&socket),
                                        Arc::clone(&crypto),
                                        Arc::clone(&evasion),
                                        cfg.transport.enable_crc,
                                        local_src,
                                        reply_dst_ip,
                                        spoof_hdr,
                                        icmp.icmp_id,
                                        icmp.icmp_seq,
                                        session_id,
                                        PacketKind::Handshake,
                                        vec![reply_frame],
                                        Arc::clone(&metrics),
                                    );
                                }

                                _ => {}
                            }
                        }
                    }

                    PacketKind::Diag => {
                        let Ok(pt) = crypto.decrypt_handshake(&aad, body) else {
                            continue;
                        };
                        let Ok(frames) = decode_frames(&pt) else {
                            continue;
                        };
                        let local_src = resolve_src(&mut local_ip_cache, reply_dst_ip);
                        for frame in frames {
                            if let Frame::DiagReq {
                                nonce,
                                auth_mac,
                                payload,
                            } = frame
                            {
                                if validator.verify_diag_mac(&nonce, &payload, &auth_mac) {
                                    send_server_handshake(
                                        Arc::clone(&socket),
                                        Arc::clone(&crypto),
                                        Arc::clone(&evasion),
                                        cfg.transport.enable_crc,
                                        local_src,
                                        reply_dst_ip,
                                        spoof_hdr,
                                        icmp.icmp_id,
                                        icmp.icmp_seq,
                                        0,
                                        PacketKind::Diag,
                                        vec![Frame::DiagResp { nonce, payload }],
                                        Arc::clone(&metrics),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for (_, entry) in sessions.drain() {
        let _ = entry.shutdown_tx.send(true);
    }
    reader_handle.abort();
}

/// Spawns handshake/diag reply transmission off the global server loop so evasion timing
/// or slow sends can never stall packet dispatch for other sessions.
#[allow(clippy::too_many_arguments)]
fn send_server_handshake(
    socket: Arc<RawIcmpSocket>,
    crypto: Arc<CryptoEngine>,
    evasion: Arc<EvasionManager>,
    enable_crc: bool,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    spoof_hdr: Option<SpoofHeader>,
    icmp_id: u16,
    icmp_seq: u16,
    session_id: u32,
    kind: PacketKind,
    frames: Vec<Frame>,
    metrics: Arc<SharedServerMetrics>,
) {
    tokio::spawn(async move {
        let Ok(body) = encode_frames(&frames) else {
            return;
        };
        let Ok(pkts) = seal_handshake_packet(
            kind,
            session_id,
            0,
            0,
            &body,
            enable_crc,
            &crypto,
            &evasion,
            spoof_hdr.as_ref(),
            true,
        ) else {
            return;
        };
        for p in pkts {
            if socket
                .send_icmp(src_ip, dst_ip, ICMP_ECHO_REPLY, icmp_id, icmp_seq, &p)
                .await
                .is_ok()
            {
                metrics.packets_out.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
}

enum DestEvent {
    DialedOk {
        stream_id: u16,
        writer_tx: mpsc::UnboundedSender<StreamRxMsg>,
        dn_permits: Arc<Semaphore>,
    },
    DialedErr {
        stream_id: u16,
        code: u8,
        reason: String,
    },
    DownlinkData {
        stream_id: u16,
        data: Bytes,
    },
    DownlinkFin {
        stream_id: u16,
    },
    DownlinkReset {
        stream_id: u16,
        code: u16,
    },
    Consumed {
        stream_id: u16,
        bytes: u64,
    },
}

struct ServerStreamHandle {
    writer_tx: mpsc::UnboundedSender<StreamRxMsg>,
    dn_permits: Arc<Semaphore>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_server_session(
    session_id: u32,
    initial_client_ip: Ipv4Addr,
    mut reply_dst_ip: Ipv4Addr,
    local_src_ip: Ipv4Addr,
    mut spoof_hdr: Option<SpoofHeader>,
    initial_icmp_id: u16,
    initial_icmp_seq: u16,
    max_body_bytes: usize,
    cfg: ServerConfig,
    cipher: SessionCipher,
    socket: Arc<RawIcmpSocket>,
    evasion: Arc<EvasionManager>,
    egress: Arc<EgressFilter>,
    mut inbound_rx: mpsc::Receiver<SessionInboundMsg>,
    mut shutdown_rx: watch::Receiver<bool>,
    session_dead_tx: mpsc::UnboundedSender<u32>,
    metrics: Arc<SharedServerMetrics>,
) {
    tokio::spawn(async move {
        let enable_lz4 = cfg.transport.compression.eq_ignore_ascii_case("lz4");
        let enable_crc = cfg.transport.enable_crc;
        let initial_rto = parse_duration(
            &cfg.transport.retransmit_timeout,
            Duration::from_millis(150),
        );
        let session_timeout =
            parse_duration(&cfg.transport.session_timeout, Duration::from_secs(60));
        let max_streams = cfg
            .limits
            .max_streams_per_session
            .min(cfg.transport.max_streams);

        let now = Instant::now();
        let mut core = SessionCore::new(
            session_id,
            true,
            max_body_bytes,
            cfg.transport.window_size,
            cfg.transport.stream_window_bytes,
            max_streams,
            initial_rto,
            cfg.transport.pacing_enabled,
            cfg.transport.max_pacing_mbps,
            now,
        );
        core.push_nat_slot(initial_icmp_id, initial_icmp_seq, now);

        let mut _peer_ip = initial_client_ip;
        let (dest_tx, mut dest_rx) = mpsc::channel::<DestEvent>(2048);
        let mut stream_handles: HashMap<u16, ServerStreamHandle> = HashMap::new();
        let mut pending_stream_data: HashMap<u16, Vec<StreamRxMsg>> = HashMap::new();

        let mut idle_check = tokio::time::interval(Duration::from_secs(5));
        let mut next_evasion_at = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            if Instant::now() >= next_evasion_at {
                for _ in 0..64 {
                    if Instant::now() < next_evasion_at {
                        break;
                    }
                    match core.poll_transmit(Instant::now()) {
                        Ok(Some(out)) => {
                            for (sid, drained) in out.drained_streams {
                                if let Some(sh) = stream_handles.get(&sid) {
                                    sh.dn_permits.add_permits(drained);
                                }
                            }
                            let (icmp_id, icmp_seq) =
                                out.icmp_slot.unwrap_or((initial_icmp_id, initial_icmp_seq));
                            match seal_session_packet(
                                session_id,
                                out.pkt_num,
                                out.flags,
                                &out.body,
                                enable_lz4,
                                enable_crc,
                                &cipher,
                                &evasion,
                                spoof_hdr.as_ref(),
                                true,
                            ) {
                                Ok(wire_pkts) => {
                                    for wp in wire_pkts {
                                        if socket
                                            .send_icmp(
                                                local_src_ip,
                                                reply_dst_ip,
                                                ICMP_ECHO_REPLY,
                                                icmp_id,
                                                icmp_seq,
                                                &wp,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            metrics.packets_out.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let delay = evasion.next_timing_delay();
                                        if !delay.is_zero() {
                                            next_evasion_at = Instant::now() + delay;
                                        }
                                    }
                                }
                                Err(e) => debug!(session_id, "server seal error: {e}"),
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            warn!(session_id, "server session exhausted/error: {e}");
                            break;
                        }
                    }
                }
            }

            let now = Instant::now();
            let mut wake_dur = core
                .next_timeout(now)
                .map(|t| t.saturating_duration_since(now))
                .unwrap_or(Duration::from_millis(20))
                .min(Duration::from_millis(25));
            if next_evasion_at > now {
                wake_dur = wake_dur.min(next_evasion_at.saturating_duration_since(now));
            }

            tokio::select! {
                biased;

                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }

                Some(msg) = inbound_rx.recv() => {
                    let mut batch = vec![msg];
                    while batch.len() < 32 {
                        match inbound_rx.try_recv() {
                            Ok(m) => batch.push(m),
                            Err(_) => break,
                        }
                    }
                    for m in batch {
                        match m {
                            SessionInboundMsg::Resumed {
                                peer_ip,
                                reply_dst_ip: rdst,
                                spoof_hdr: sh,
                                icmp_id,
                                icmp_seq,
                            } => {
                                let rx_now = Instant::now();
                                _peer_ip = peer_ip;
                                reply_dst_ip = rdst;
                                if sh.is_some() {
                                    spoof_hdr = sh;
                                }
                                core.touch_rx(rx_now);
                                core.push_nat_slot(icmp_id, icmp_seq, rx_now);
                            }
                            SessionInboundMsg::Data {
                                peer_ip,
                                reply_dst_ip: rdst,
                                spoof_hdr: sh,
                                icmp_id,
                                icmp_seq,
                                pkt_num,
                                flags,
                                aad,
                                body,
                            } => {
                                let Ok(mut pt) = cipher.decrypt(0, pkt_num, &aad, &body) else {
                                    continue;
                                };
                                _peer_ip = peer_ip;
                                reply_dst_ip = rdst;
                                if sh.is_some() {
                                    spoof_hdr = sh;
                                }
                                let rx_now = Instant::now();
                                core.push_nat_slot(icmp_id, icmp_seq, rx_now);

                                if (flags & FLAG_COMPRESSED) != 0 {
                                    match decompress_bounded(&pt) {
                                        Ok(dec) => pt = dec,
                                        Err(_) => continue,
                                    }
                                }
                                let Ok(frames) = decode_frames(&pt) else {
                                    continue;
                                };

                                let events = core.on_packet_received(pkt_num, frames, rx_now);
                                for ev in events {
                                    match ev {
                                        SessionEvent::StreamOpenRequested { stream_id, proto, dest } => {
                                            pending_stream_data.entry(stream_id).or_default();
                                            let dtx = dest_tx.clone();
                                            let eg = Arc::clone(&egress);
                                            tokio::spawn(async move {
                                                dial_and_bridge_destination(stream_id, proto, dest, eg, dtx).await;
                                            });
                                        }
                                        SessionEvent::StreamData { stream_id, data } => {
                                            if let Some(sh) = stream_handles.get(&stream_id) {
                                                if sh.writer_tx.send(StreamRxMsg::Data(data)).is_err() {
                                                    if let Some(removed) = stream_handles.remove(&stream_id) {
                                                        removed.dn_permits.close();
                                                    }
                                                    core.reset_stream(stream_id, 0);
                                                }
                                            } else if let Some(buf) = pending_stream_data.get_mut(&stream_id) {
                                                buf.push(StreamRxMsg::Data(data));
                                            }
                                        }
                                        SessionEvent::StreamFin { stream_id } => {
                                            if let Some(sh) = stream_handles.get(&stream_id) {
                                                let _ = sh.writer_tx.send(StreamRxMsg::Fin);
                                            } else if let Some(buf) = pending_stream_data.get_mut(&stream_id) {
                                                buf.push(StreamRxMsg::Fin);
                                            }
                                        }
                                        SessionEvent::StreamReset { stream_id, error_code } => {
                                            pending_stream_data.remove(&stream_id);
                                            if let Some(sh) = stream_handles.remove(&stream_id) {
                                                sh.dn_permits.close();
                                                let _ = sh.writer_tx.send(StreamRxMsg::Reset(error_code));
                                            }
                                        }
                                        SessionEvent::StreamClosed { stream_id } => {
                                            pending_stream_data.remove(&stream_id);
                                            if let Some(sh) = stream_handles.remove(&stream_id) {
                                                sh.dn_permits.close();
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }

                Some(dev) = dest_rx.recv() => {
                    let mut batch = vec![dev];
                    while batch.len() < 32 {
                        match dest_rx.try_recv() {
                            Ok(d) => batch.push(d),
                            Err(_) => break,
                        }
                    }
                    for d in batch {
                        match d {
                            DestEvent::DialedOk { stream_id, writer_tx, dn_permits } => {
                                if core.accept_stream(stream_id) {
                                    if let Some(queued) = pending_stream_data.remove(&stream_id) {
                                        for item in queued {
                                            let _ = writer_tx.send(item);
                                        }
                                    }
                                    stream_handles.insert(stream_id, ServerStreamHandle { writer_tx, dn_permits });
                                } else {
                                    // Client reset/canceled before dial finished -> clean up immediately!
                                    pending_stream_data.remove(&stream_id);
                                    dn_permits.close();
                                    let _ = writer_tx.send(StreamRxMsg::Reset(0));
                                }
                            }
                            DestEvent::DialedErr { stream_id, code, reason } => {
                                pending_stream_data.remove(&stream_id);
                                core.reject_stream(stream_id, code, reason);
                            }
                            DestEvent::DownlinkData { stream_id, data } => {
                                if core.queue_stream_data(stream_id, data).is_err() {
                                    if let Some(sh) = stream_handles.remove(&stream_id) {
                                        sh.dn_permits.close();
                                        let _ = sh.writer_tx.send(StreamRxMsg::Reset(2));
                                    }
                                }
                            }
                            DestEvent::DownlinkFin { stream_id } => {
                                core.finish_stream(stream_id);
                                for reaped in core.drain_reaped_streams() {
                                    if let Some(sh) = stream_handles.remove(&reaped) {
                                        sh.dn_permits.close();
                                    }
                                }
                            }
                            DestEvent::DownlinkReset { stream_id, code } => {
                                if let Some(sh) = stream_handles.remove(&stream_id) {
                                    sh.dn_permits.close();
                                }
                                core.reset_stream(stream_id, code);
                            }
                            DestEvent::Consumed { stream_id, bytes } => {
                                core.on_stream_consumed(stream_id, bytes);
                            }
                        }
                    }
                }

                _ = idle_check.tick() => {
                    if core.last_rx_at().elapsed() > session_timeout {
                        info!(session_id, "session idle timeout exceeded");
                        break;
                    }
                }

                _ = tokio::time::sleep(wake_dur) => {}
            }
        }

        for (_, sh) in stream_handles.drain() {
            sh.dn_permits.close();
            let _ = sh.writer_tx.send(StreamRxMsg::Reset(0));
        }
        let _ = session_dead_tx.send(session_id);
    });
}

async fn dial_and_bridge_destination(
    stream_id: u16,
    proto: StreamProto,
    dest: String,
    egress: Arc<EgressFilter>,
    dest_tx: mpsc::Sender<DestEvent>,
) {
    let resolved: Vec<SocketAddr> =
        match tokio::time::timeout(Duration::from_secs(8), tokio::net::lookup_host(&dest)).await {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(e)) => {
                let _ = dest_tx
                    .send(DestEvent::DialedErr {
                        stream_id,
                        code: 4,
                        reason: format!("DNS lookup failed: {e}"),
                    })
                    .await;
                return;
            }
            Err(_) => {
                let _ = dest_tx
                    .send(DestEvent::DialedErr {
                        stream_id,
                        code: 4,
                        reason: "DNS lookup timed out".into(),
                    })
                    .await;
                return;
            }
        };

    let Some(target_addr) = resolved
        .into_iter()
        .find(|addr| egress.is_ip_allowed(addr.ip()))
    else {
        let _ = dest_tx
            .send(DestEvent::DialedErr {
                stream_id,
                code: 1,
                reason: "destination denied by egress policy".into(),
            })
            .await;
        return;
    };

    match proto {
        StreamProto::Tcp => bridge_tcp_destination(stream_id, target_addr, dest_tx).await,
        StreamProto::Udp => bridge_udp_destination(stream_id, target_addr, dest_tx).await,
    }
}

async fn bridge_tcp_destination(
    stream_id: u16,
    target_addr: SocketAddr,
    dest_tx: mpsc::Sender<DestEvent>,
) {
    let stream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(target_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = dest_tx
                .send(DestEvent::DialedErr {
                    stream_id,
                    code: 5,
                    reason: format!("TCP connect failed: {e}"),
                })
                .await;
            return;
        }
        Err(_) => {
            let _ = dest_tx
                .send(DestEvent::DialedErr {
                    stream_id,
                    code: 6,
                    reason: "TCP connect timed out".into(),
                })
                .await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);

    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<StreamRxMsg>();
    let dn_permits = Arc::new(Semaphore::new(MAX_STREAM_SEND_BUFFER));
    if dest_tx
        .send(DestEvent::DialedOk {
            stream_id,
            writer_tx,
            dn_permits: Arc::clone(&dn_permits),
        })
        .await
        .is_err()
    {
        return;
    }

    let (mut tcp_rd, mut tcp_wr) = stream.into_split();
    let dtx_up = dest_tx.clone();
    let dtx_dn = dest_tx;

    let mut up_task = tokio::spawn(async move {
        let mut consumed_acc: u64 = 0;
        while let Some(msg) = writer_rx.recv().await {
            match msg {
                StreamRxMsg::Data(data) => {
                    let n = data.len() as u64;
                    if tcp_wr.write_all(&data).await.is_err() {
                        let _ = dtx_up
                            .send(DestEvent::DownlinkReset { stream_id, code: 1 })
                            .await;
                        return false;
                    }
                    consumed_acc += n;
                    if consumed_acc >= 32 * 1024 || writer_rx.is_empty() {
                        let _ = dtx_up
                            .send(DestEvent::Consumed {
                                stream_id,
                                bytes: consumed_acc,
                            })
                            .await;
                        consumed_acc = 0;
                    }
                }
                StreamRxMsg::Fin => {
                    if consumed_acc > 0 {
                        let _ = dtx_up
                            .send(DestEvent::Consumed {
                                stream_id,
                                bytes: consumed_acc,
                            })
                            .await;
                    }
                    let _ = tcp_wr.shutdown().await;
                    return true;
                }
                StreamRxMsg::Reset(_) => return false,
            }
        }
        false
    });

    // Per-stream backpressured downlink reader: acquires `dn_permits` proportional to chunk size
    // so a fast backend can NEVER OOM the server or starve other streams!
    let mut dn_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = dtx_dn.send(DestEvent::DownlinkFin { stream_id }).await;
                    return;
                }
                Ok(n) => {
                    // Acquire per-stream byte permits (released when SessionCore pops chunk onto wire)
                    let Ok(permit) = dn_permits.acquire_many(n as u32).await else {
                        return;
                    };
                    permit.forget();
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    if dtx_dn
                        .send(DestEvent::DownlinkData {
                            stream_id,
                            data: chunk,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(_) => {
                    let _ = dtx_dn
                        .send(DestEvent::DownlinkReset { stream_id, code: 2 })
                        .await;
                    return;
                }
            }
        }
    });

    tokio::select! {
        res = &mut up_task => {
            let clean_fin = res.unwrap_or(false);
            if !clean_fin {
                dn_task.abort();
            } else {
                // Client half-closed cleanly (e.g. HTTP request + FIN); wait for full backend response.
                let _ = dn_task.await;
            }
        }
        _ = &mut dn_task => {
            let _ = up_task.await;
        }
    }
}

async fn bridge_udp_destination(
    stream_id: u16,
    target_addr: SocketAddr,
    dest_tx: mpsc::Sender<DestEvent>,
) {
    let bind_addr = if target_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            let _ = dest_tx
                .send(DestEvent::DialedErr {
                    stream_id,
                    code: 5,
                    reason: format!("UDP bind failed: {e}"),
                })
                .await;
            return;
        }
    };
    if let Err(e) = udp.connect(target_addr).await {
        let _ = dest_tx
            .send(DestEvent::DialedErr {
                stream_id,
                code: 5,
                reason: format!("UDP connect failed: {e}"),
            })
            .await;
        return;
    }

    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<StreamRxMsg>();
    let dn_permits = Arc::new(Semaphore::new(MAX_STREAM_SEND_BUFFER));
    if dest_tx
        .send(DestEvent::DialedOk {
            stream_id,
            writer_tx,
            dn_permits: Arc::clone(&dn_permits),
        })
        .await
        .is_err()
    {
        return;
    }

    let udp = Arc::new(udp);
    let udp_rx = Arc::clone(&udp);
    let dtx_up = dest_tx.clone();
    let dtx_dn = dest_tx;

    let mut up_task = tokio::spawn(async move {
        let mut acc = Vec::<u8>::new();
        while let Some(msg) = writer_rx.recv().await {
            match msg {
                StreamRxMsg::Data(data) => {
                    let len = data.len() as u64;
                    acc.extend_from_slice(&data);
                    while acc.len() >= 2 {
                        let dlen = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
                        if acc.len() < 2 + dlen {
                            break;
                        }
                        let dgram = acc[2..2 + dlen].to_vec();
                        acc.drain(..2 + dlen);
                        let _ = udp.send(&dgram).await;
                    }
                    let _ = dtx_up
                        .send(DestEvent::Consumed {
                            stream_id,
                            bytes: len,
                        })
                        .await;
                }
                StreamRxMsg::Fin | StreamRxMsg::Reset(_) => return,
            }
        }
    });

    let mut dn_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(Duration::from_secs(60), udp_rx.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let total = 2 + n;
                    let Ok(permit) = dn_permits.acquire_many(total as u32).await else {
                        return;
                    };
                    permit.forget();
                    let mut framed = Vec::with_capacity(total);
                    framed.extend_from_slice(&(n as u16).to_be_bytes());
                    framed.extend_from_slice(&buf[..n]);
                    if dtx_dn
                        .send(DestEvent::DownlinkData {
                            stream_id,
                            data: Bytes::from(framed),
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    let _ = dtx_dn.send(DestEvent::DownlinkFin { stream_id }).await;
                    return;
                }
            }
        }
    });

    tokio::select! {
        _ = &mut up_task => {
            dn_task.abort();
        }
        _ = &mut dn_task => {
            up_task.abort();
        }
    }
}

fn allocate_session_id(sessions: &HashMap<u32, SessionEntry>) -> u32 {
    loop {
        let id: u32 = OsRng.gen::<u32>().max(1);
        if !sessions.contains_key(&id) {
            return id;
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_filter_blocks_ipv4_mapped_ipv6_and_cgnat() {
        let filter = EgressFilter::from_config(&EgressPolicyConfig {
            allow_private: false,
            deny_cidrs: vec!["169.254.169.254/32".into()],
            allow_cidrs: vec![],
        })
        .unwrap();

        assert!(!filter.is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!filter.is_ip_allowed("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!filter.is_ip_allowed("100.64.0.1".parse().unwrap()));
        assert!(!filter.is_ip_allowed("fc00::1".parse().unwrap()));
        assert!(!filter.is_ip_allowed("fe80::1".parse().unwrap()));
        assert!(filter.is_ip_allowed("1.1.1.1".parse().unwrap()));
    }
}
