use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::Rng;
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};
use tracing::{debug, info, warn};

use crate::auth::{
    compute_auth_mac, compute_resume_mac, derive_session_keys, generate_nonce16, generate_nonce32,
    SessionKeys,
};
use crate::config::{parse_duration, ClientConfig};
use crate::crypto::CryptoEngine;
use crate::error::{Result, TunnelError};
use crate::evasion::EvasionManager;
use crate::icmp::{
    RawIcmpSocket, ReceivedIcmp, SpoofHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ROUTE_DIRECT,
    ROUTE_VIA_RELAY, SPOOF_MAGIC,
};
use crate::protocol::{
    decode_frames, decompress_bounded, encode_frames, split_wire_packet, Frame, PacketKind,
    StreamProto, FLAG_COMPRESSED, FLAG_MORE_DATA,
};
use crate::transport::session::MAX_STREAM_SEND_BUFFER;
use crate::transport::{SessionCore, SessionEvent};
use crate::tunnel::{
    compute_max_body_bytes, seal_handshake_packet, seal_session_packet, StreamRxMsg, StreamTxMsg,
    TunnelStream,
};

const STREAM_CHANNEL_CAP: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct ClientStats {
    pub connected: bool,
    pub session_id: u32,
    pub reconnects: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_retransmitted: u64,
    pub active_streams: usize,
    pub srtt_ms: f64,
}

struct OpenStreamCmd {
    proto: StreamProto,
    dest: String,
    reply: oneshot::Sender<Result<TunnelStream>>,
}

struct ActiveStreamHandle {
    rx_tx: mpsc::UnboundedSender<StreamRxMsg>,
    tx_permits: Arc<Semaphore>,
    pending_open: Option<oneshot::Sender<Result<TunnelStream>>>,
    pending_rx: Option<mpsc::UnboundedReceiver<StreamRxMsg>>,
    pending_tx: Option<mpsc::Sender<StreamTxMsg>>,
}

struct SharedClientMetrics {
    connected: AtomicBool,
    session_id: AtomicU32,
    reconnects: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    packets_retransmitted: AtomicU64,
    active_streams: AtomicU64,
    srtt_us: AtomicU64,
}

impl Default for SharedClientMetrics {
    fn default() -> Self {
        Self {
            connected: AtomicBool::new(false),
            session_id: AtomicU32::new(0),
            reconnects: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            packets_received: AtomicU64::new(0),
            packets_retransmitted: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            srtt_us: AtomicU64::new(0),
        }
    }
}

/// High-performance async ICMP tunnel client with multiplexed per-stream reliable transport,
/// kernel BPF filtering, per-stream backpressure, NAT slot replenishment, disconnect detection,
/// and single-reader authenticated session resume/reconnect.
pub struct TunnelClient {
    cfg: ClientConfig,
    open_tx: mpsc::Sender<OpenStreamCmd>,
    shutdown_tx: watch::Sender<bool>,
    metrics: Arc<SharedClientMetrics>,
    ready_notify: Arc<Notify>,
    driver_handle: Option<tokio::task::JoinHandle<()>>,
}

impl TunnelClient {
    pub async fn start(cfg: ClientConfig) -> Result<Self> {
        cfg.validate()?;

        let server_ip = resolve_ipv4(&cfg.server_addr).await?;
        let bind_ip = match cfg.bind_addr.as_deref() {
            Some(s) if !s.trim().is_empty() => s
                .parse::<Ipv4Addr>()
                .map_err(|e| TunnelError::Config(format!("invalid bind_addr '{s}': {e}")))?,
            _ => Ipv4Addr::UNSPECIFIED,
        };

        let crypto = Arc::new(CryptoEngine::from_config(&cfg.encryption)?);
        let evasion = Arc::new(EvasionManager::from_config(&cfg.evasion));
        let ttl = evasion.mimicry().map_or(cfg.icmp.ttl, |m| m.ttl);

        // Attach Linux kernel BPF filter accepting only ICMP Echo Replies (type 0)
        let socket = Arc::new(RawIcmpSocket::bind_filtered(
            bind_ip,
            cfg.icmp.socket_buf_mb,
            ttl,
            cfg.icmp.max_packet_size,
            Some(ICMP_ECHO_REPLY),
        )?);

        let dst_ip = if cfg.spoof.enabled && !cfg.spoof.relay_addr.trim().is_empty() {
            resolve_ipv4(&cfg.spoof.relay_addr).await?
        } else {
            server_ip
        };
        let src_ip = if cfg.spoof.enabled {
            if !cfg.spoof.source_ip.trim().is_empty() {
                cfg.spoof
                    .source_ip
                    .parse::<Ipv4Addr>()
                    .map_err(|e| TunnelError::Config(format!("invalid spoof.source_ip: {e}")))?
            } else {
                server_ip
            }
        } else {
            RawIcmpSocket::resolve_local_ip_for(bind_ip, dst_ip)
        };

        let spoof_hdr = if cfg.spoof.enabled {
            let relay_ip = resolve_ipv4(&cfg.spoof.relay_addr).await?;
            Some(SpoofHeader {
                real_client_ip: RawIcmpSocket::resolve_local_ip_for(bind_ip, relay_ip),
                route_flag: if cfg.spoof.route_via_relay {
                    ROUTE_VIA_RELAY
                } else {
                    ROUTE_DIRECT
                },
                relay_ip,
            })
        } else {
            None
        };

        let icmp_id = {
            let lo = cfg.icmp.id_range[0].max(1);
            let hi = cfg.icmp.id_range[1].max(lo);
            if let Some(m) = evasion.mimicry() {
                m.id_base.wrapping_add(OsRng.gen_range(0..=255)).max(1)
            } else {
                OsRng.gen_range(lo..=hi)
            }
        };
        let icmp_seq = Arc::new(AtomicU16::new(cfg.icmp.sequence_start.max(1)));

        let (open_tx, open_rx) = mpsc::channel::<OpenStreamCmd>(512);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::new(SharedClientMetrics::default());
        let ready_notify = Arc::new(Notify::new());

        // Spawn single dedicated raw-socket reader task BEFORE initial handshake so all
        // handshake, data, and reconnect/resume paths share one contention-free RX queue!
        let (raw_rx_tx, mut raw_rx_rx) = mpsc::channel::<ReceivedIcmp>(4096);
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
                                if pkt.icmp_type == ICMP_ECHO_REPLY {
                                    let _ = raw_rx_tx.try_send(pkt);
                                }
                            }
                            Err(e) => {
                                debug!("client raw recv error: {e}");
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                        }
                    }
                }
            }
        });

        let initial_ctx = HandshakeContext {
            socket: Arc::clone(&socket),
            crypto: Arc::clone(&crypto),
            evasion: Arc::clone(&evasion),
            spoof_hdr,
            src_ip,
            dst_ip,
            server_ip,
            auth_token: cfg.auth_token.clone(),
            enable_crc: cfg.transport.enable_crc,
            icmp_id,
            icmp_seq: Arc::clone(&icmp_seq),
        };

        let hs_res = perform_handshake(&initial_ctx, &mut raw_rx_rx, Duration::from_secs(10)).await;
        let (session_id, session_keys, negotiated_mtu, initial_stream_win) = match hs_res {
            Ok(v) => v,
            Err(e) => {
                let _ = shutdown_tx.send(true);
                reader_handle.abort();
                return Err(e);
            }
        };

        metrics.connected.store(true, Ordering::Relaxed);
        metrics.session_id.store(session_id, Ordering::Relaxed);
        info!(
            session_id,
            server = %server_ip,
            negotiated_mtu,
            cipher = crypto.method().as_str(),
            "ICMP tunnel client authenticated"
        );

        let driver_cfg = cfg.clone();
        let driver_metrics = Arc::clone(&metrics);
        let driver_ready = Arc::clone(&ready_notify);
        let driver_handle = tokio::spawn(async move {
            run_client_driver(
                driver_cfg,
                initial_ctx,
                session_id,
                session_keys,
                negotiated_mtu,
                initial_stream_win,
                raw_rx_rx,
                reader_handle,
                open_rx,
                shutdown_rx,
                driver_metrics,
                driver_ready,
            )
            .await;
        });

        Ok(Self {
            cfg,
            open_tx,
            shutdown_tx,
            metrics,
            ready_notify,
            driver_handle: Some(driver_handle),
        })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    pub fn opener(&self) -> StreamOpener {
        StreamOpener {
            open_tx: self.open_tx.clone(),
        }
    }

    pub async fn open_stream(&self, proto: StreamProto, dest: String) -> Result<TunnelStream> {
        self.opener().open(proto, dest).await
    }

    pub fn stats(&self) -> ClientStats {
        ClientStats {
            connected: self.metrics.connected.load(Ordering::Relaxed),
            session_id: self.metrics.session_id.load(Ordering::Relaxed),
            reconnects: self.metrics.reconnects.load(Ordering::Relaxed),
            bytes_tx: self.metrics.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.metrics.bytes_rx.load(Ordering::Relaxed),
            packets_sent: self.metrics.packets_sent.load(Ordering::Relaxed),
            packets_received: self.metrics.packets_received.load(Ordering::Relaxed),
            packets_retransmitted: self.metrics.packets_retransmitted.load(Ordering::Relaxed),
            active_streams: self.metrics.active_streams.load(Ordering::Relaxed) as usize,
            srtt_ms: self.metrics.srtt_us.load(Ordering::Relaxed) as f64 / 1000.0,
        }
    }

    pub async fn wait_connected(&self) {
        if !self.metrics.connected.load(Ordering::Relaxed) {
            self.ready_notify.notified().await;
        }
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.driver_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
    }
}

#[derive(Clone)]
pub struct StreamOpener {
    open_tx: mpsc::Sender<OpenStreamCmd>,
}

impl StreamOpener {
    pub async fn open(&self, proto: StreamProto, dest: String) -> Result<TunnelStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.open_tx
            .send(OpenStreamCmd {
                proto,
                dest,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TunnelError::Session("tunnel client stopped".into()))?;

        tokio::time::timeout(Duration::from_secs(15), reply_rx)
            .await
            .map_err(|_| TunnelError::Timeout("stream open timed out".into()))?
            .map_err(|_| TunnelError::Session("stream open canceled".into()))?
    }
}

#[derive(Clone)]
struct HandshakeContext {
    socket: Arc<RawIcmpSocket>,
    crypto: Arc<CryptoEngine>,
    evasion: Arc<EvasionManager>,
    spoof_hdr: Option<SpoofHeader>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    auth_token: String,
    enable_crc: bool,
    icmp_id: u16,
    icmp_seq: Arc<AtomicU16>,
}

impl HandshakeContext {
    fn next_seq(&self) -> u16 {
        self.icmp_seq.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_handshake_frames(&self, session_id: u32, frames: &[Frame]) -> Result<()> {
        let body = encode_frames(frames)?;
        let packets = seal_handshake_packet(
            PacketKind::Handshake,
            session_id,
            0,
            0,
            &body,
            self.enable_crc,
            &self.crypto,
            &self.evasion,
            self.spoof_hdr.as_ref(),
            false,
        )?;
        for pkt in packets {
            self.socket
                .send_icmp(
                    self.src_ip,
                    self.dst_ip,
                    ICMP_ECHO_REQUEST,
                    self.icmp_id,
                    self.next_seq(),
                    &pkt,
                )
                .await?;
        }
        Ok(())
    }

    fn decode_inbound_handshake(
        &self,
        peer: Ipv4Addr,
        raw_payload: &[u8],
    ) -> Result<Option<(u32, Vec<Frame>)>> {
        let payload = if self.spoof_hdr.is_some() && raw_payload.first() == Some(&SPOOF_MAGIC) {
            let (_, rest) = SpoofHeader::decode(raw_payload)?;
            rest
        } else {
            raw_payload
        };

        let Some(unframed) = self.evasion.transform_inbound(peer, payload)? else {
            return Ok(None);
        };
        let (header, aad, body) = split_wire_packet(&unframed)?;
        if header.kind != PacketKind::Handshake {
            return Ok(None);
        }
        let plaintext = self.crypto.decrypt_handshake(&aad, body)?;
        let frames = decode_frames(&plaintext)?;
        Ok(Some((header.session_id, frames)))
    }
}

/// Runs the 2-RTT stateless-cookie HMAC-SHA256 challenge-response handshake using the shared RX channel.
async fn perform_handshake(
    ctx: &HandshakeContext,
    raw_rx: &mut mpsc::Receiver<ReceivedIcmp>,
    timeout: Duration,
) -> Result<(u32, SessionKeys, u16, u64)> {
    let client_nonce = generate_nonce32();
    let session_hint: u32 = OsRng.gen::<u32>().max(1);
    let deadline = Instant::now() + timeout;

    let mut challenge_opt = None;
    let mut last_send = Instant::now() - Duration::from_secs(10);

    while Instant::now() < deadline {
        if last_send.elapsed() >= Duration::from_millis(500) {
            ctx.send_handshake_frames(
                session_hint,
                &[Frame::AuthHello {
                    client_nonce,
                    client_session_hint: session_hint,
                }],
            )
            .await?;
            last_send = Instant::now();
        }

        let wait =
            Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        if let Ok(Some(icmp)) = tokio::time::timeout(wait, raw_rx.recv()).await {
            if icmp.icmp_type != ICMP_ECHO_REPLY {
                continue;
            }
            if ctx.spoof_hdr.is_none() && icmp.src_ip != ctx.server_ip {
                continue;
            }
            if let Ok(Some((_, frames))) = ctx.decode_inbound_handshake(icmp.src_ip, &icmp.payload)
            {
                for f in frames {
                    match f {
                        Frame::AuthChallenge {
                            server_nonce,
                            assigned_session_id,
                            cookie_ts,
                            cookie_mac,
                        } => {
                            challenge_opt =
                                Some((server_nonce, assigned_session_id, cookie_ts, cookie_mac));
                            break;
                        }
                        Frame::AuthFail { reason } => return Err(TunnelError::Auth(reason)),
                        _ => {}
                    }
                }
            }
        }
        if challenge_opt.is_some() {
            break;
        }
    }

    let (server_nonce, assigned_session_id, cookie_ts, cookie_mac) = challenge_opt
        .ok_or_else(|| TunnelError::Timeout("timed out waiting for AuthChallenge".into()))?;

    let auth_mac = compute_auth_mac(
        ctx.auth_token.as_bytes(),
        &client_nonce,
        &server_nonce,
        assigned_session_id,
    );

    last_send = Instant::now() - Duration::from_secs(10);
    while Instant::now() < deadline {
        if last_send.elapsed() >= Duration::from_millis(500) {
            ctx.send_handshake_frames(
                assigned_session_id,
                &[Frame::AuthVerify {
                    client_nonce,
                    server_nonce,
                    assigned_session_id,
                    cookie_ts,
                    cookie_mac,
                    auth_mac,
                }],
            )
            .await?;
            last_send = Instant::now();
        }

        let wait =
            Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        if let Ok(Some(icmp)) = tokio::time::timeout(wait, raw_rx.recv()).await {
            if icmp.icmp_type != ICMP_ECHO_REPLY {
                continue;
            }
            if ctx.spoof_hdr.is_none() && icmp.src_ip != ctx.server_ip {
                continue;
            }
            if let Ok(Some((_, frames))) = ctx.decode_inbound_handshake(icmp.src_ip, &icmp.payload)
            {
                for f in frames {
                    match f {
                        Frame::AuthOk {
                            session_id,
                            negotiated_mtu,
                            initial_stream_window,
                        } if session_id == assigned_session_id => {
                            let keys = derive_session_keys(
                                ctx.crypto.psk(),
                                ctx.auth_token.as_bytes(),
                                &client_nonce,
                                &server_nonce,
                                session_id,
                            );
                            return Ok((session_id, keys, negotiated_mtu, initial_stream_window));
                        }
                        Frame::AuthFail { reason } => return Err(TunnelError::Auth(reason)),
                        _ => {}
                    }
                }
            }
        }
    }

    Err(TunnelError::Timeout("timed out waiting for AuthOk".into()))
}

/// Attempts authenticated session resume using the shared RX channel (zero socket contention).
async fn try_authenticated_resume(
    ctx: &HandshakeContext,
    raw_rx: &mut mpsc::Receiver<ReceivedIcmp>,
    session_id: u32,
    resume_key: &[u8; 32],
    timeout: Duration,
) -> Result<bool> {
    let client_nonce = generate_nonce16();
    let resume_mac = compute_resume_mac(resume_key, session_id, &client_nonce);
    let deadline = Instant::now() + timeout;
    let mut last_send = Instant::now() - Duration::from_secs(10);

    while Instant::now() < deadline {
        if last_send.elapsed() >= Duration::from_millis(400) {
            ctx.send_handshake_frames(
                session_id,
                &[Frame::ResumeReq {
                    session_id,
                    client_nonce,
                    resume_mac,
                }],
            )
            .await?;
            last_send = Instant::now();
        }
        let wait =
            Duration::from_millis(150).min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        if let Ok(Some(icmp)) = tokio::time::timeout(wait, raw_rx.recv()).await {
            if icmp.icmp_type != ICMP_ECHO_REPLY {
                continue;
            }
            if let Ok(Some((_, frames))) = ctx.decode_inbound_handshake(icmp.src_ip, &icmp.payload)
            {
                for f in frames {
                    match f {
                        Frame::ResumeOk { session_id: sid } if sid == session_id => {
                            return Ok(true);
                        }
                        Frame::AuthFail { .. } => return Ok(false),
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn run_client_driver(
    cfg: ClientConfig,
    ctx: HandshakeContext,
    mut session_id: u32,
    mut session_keys: SessionKeys,
    negotiated_mtu: u16,
    initial_stream_win: u64,
    mut raw_rx_rx: mpsc::Receiver<ReceivedIcmp>,
    reader_handle: tokio::task::JoinHandle<()>,
    mut open_rx: mpsc::Receiver<OpenStreamCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
    metrics: Arc<SharedClientMetrics>,
    ready_notify: Arc<Notify>,
) {
    let enable_lz4 = cfg.transport.compression.eq_ignore_ascii_case("lz4");
    let enable_crc = cfg.transport.enable_crc;
    let initial_rto = parse_duration(
        &cfg.transport.retransmit_timeout,
        Duration::from_millis(150),
    );
    let heartbeat_interval =
        parse_duration(&cfg.transport.heartbeat_interval, Duration::from_secs(5));
    let session_timeout = parse_duration(&cfg.transport.session_timeout, Duration::from_secs(60));
    let local_body_max = compute_max_body_bytes(
        &cfg.icmp,
        &ctx.crypto,
        &cfg.evasion,
        enable_crc,
        cfg.spoof.enabled,
    );
    let mut effective_body_max = local_body_max.min(usize::from(negotiated_mtu).max(128));

    let Ok(mut cipher) = ctx.crypto.session_cipher(&session_keys, false) else {
        warn!("failed to create session cipher");
        reader_handle.abort();
        return;
    };

    let now = Instant::now();
    let mut core = SessionCore::new(
        session_id,
        false,
        effective_body_max,
        cfg.transport.window_size,
        cfg.transport
            .stream_window_bytes
            .min(initial_stream_win.max(32 * 1024)),
        cfg.transport.max_streams,
        initial_rto,
        cfg.transport.pacing_enabled,
        cfg.transport.max_pacing_mbps,
        now,
    );

    let (stream_up_tx, mut stream_up_rx) = mpsc::channel::<(u16, StreamTxMsg)>(2048);
    let (consumed_tx, mut consumed_rx) = mpsc::unbounded_channel::<(u16, u64)>();
    let mut active_streams: HashMap<u16, ActiveStreamHandle> = HashMap::new();

    let mut heartbeat_tick = tokio::time::interval(heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping_seq: u64 = 1;
    let mut last_defrag_prune = Instant::now();
    let mut next_evasion_at = Instant::now();
    let mut pending_nat_polls: usize = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let mut need_rehandshake = core.needs_rekey();

        // Flush ready outbound packets without blocking select! on evasion timing
        if !need_rehandshake && Instant::now() >= next_evasion_at {
            for _ in 0..64 {
                if Instant::now() < next_evasion_at {
                    break;
                }
                match core.poll_transmit(Instant::now()) {
                    Ok(Some(out)) => {
                        for (sid, drained) in out.drained_streams {
                            if let Some(st) = active_streams.get(&sid) {
                                st.tx_permits.add_permits(drained);
                            }
                        }
                        match seal_session_packet(
                            session_id,
                            out.pkt_num,
                            out.flags,
                            &out.body,
                            enable_lz4,
                            enable_crc,
                            &cipher,
                            &ctx.evasion,
                            ctx.spoof_hdr.as_ref(),
                            false,
                        ) {
                            Ok(wire_pkts) => {
                                for wp in wire_pkts {
                                    if let Err(e) = ctx
                                        .socket
                                        .send_icmp(
                                            ctx.src_ip,
                                            ctx.dst_ip,
                                            ICMP_ECHO_REQUEST,
                                            ctx.icmp_id,
                                            ctx.next_seq(),
                                            &wp,
                                        )
                                        .await
                                    {
                                        debug!("client send_icmp error: {e}");
                                    }
                                    let delay = ctx.evasion.next_timing_delay();
                                    if !delay.is_zero() {
                                        next_evasion_at = Instant::now() + delay;
                                    }
                                }
                            }
                            Err(e) => warn!("seal_session_packet failed: {e}"),
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        warn!("poll_transmit error ({e}); forcing session re-handshake");
                        need_rehandshake = true;
                        break;
                    }
                }
            }
        }

        // Send standalone lightweight NAT-slot replenishment Echo Requests when server signaled MORE_DATA
        while pending_nat_polls > 0 && Instant::now() >= next_evasion_at && !need_rehandshake {
            pending_nat_polls -= 1;
            core.queue_poll(1);
            if let Ok(Some(out)) = core.poll_transmit(Instant::now()) {
                if let Ok(wire_pkts) = seal_session_packet(
                    session_id,
                    out.pkt_num,
                    out.flags,
                    &out.body,
                    false,
                    enable_crc,
                    &cipher,
                    &ctx.evasion,
                    ctx.spoof_hdr.as_ref(),
                    false,
                ) {
                    for wp in wire_pkts {
                        let _ = ctx
                            .socket
                            .send_icmp(
                                ctx.src_ip,
                                ctx.dst_ip,
                                ICMP_ECHO_REQUEST,
                                ctx.icmp_id,
                                ctx.next_seq(),
                                &wp,
                            )
                            .await;
                    }
                }
            }
        }

        if need_rehandshake {
            warn!(
                session_id,
                "packet number rekey threshold reached; re-handshaking"
            );
            while raw_rx_rx.try_recv().is_ok() {}
            if let Ok((new_sid, new_keys, new_mtu, new_win)) =
                perform_handshake(&ctx, &mut raw_rx_rx, Duration::from_secs(10)).await
            {
                session_id = new_sid;
                session_keys = new_keys;
                effective_body_max = local_body_max.min(usize::from(new_mtu).max(128));
                if let Ok(new_cipher) = ctx.crypto.session_cipher(&session_keys, false) {
                    cipher = new_cipher;
                }
                fail_all_streams(&mut active_streams, "session rekeyed");
                core = SessionCore::new(
                    session_id,
                    false,
                    effective_body_max,
                    cfg.transport.window_size,
                    cfg.transport
                        .stream_window_bytes
                        .min(new_win.max(32 * 1024)),
                    cfg.transport.max_streams,
                    initial_rto,
                    cfg.transport.pacing_enabled,
                    cfg.transport.max_pacing_mbps,
                    Instant::now(),
                );
                metrics.session_id.store(session_id, Ordering::Relaxed);
                metrics.reconnects.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }

        // Update atomic metrics
        metrics.bytes_tx.store(core.bytes_tx, Ordering::Relaxed);
        metrics.bytes_rx.store(core.bytes_rx, Ordering::Relaxed);
        metrics
            .packets_sent
            .store(core.packets_sent, Ordering::Relaxed);
        metrics
            .packets_received
            .store(core.packets_received, Ordering::Relaxed);
        metrics
            .packets_retransmitted
            .store(core.packets_retransmitted, Ordering::Relaxed);
        metrics
            .active_streams
            .store(active_streams.len() as u64, Ordering::Relaxed);
        metrics
            .srtt_us
            .store(core.srtt().as_micros() as u64, Ordering::Relaxed);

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

            Some(icmp) = raw_rx_rx.recv() => {
                let mut batch = vec![icmp];
                while batch.len() < 32 {
                    match raw_rx_rx.try_recv() {
                        Ok(p) => batch.push(p),
                        Err(_) => break,
                    }
                }
                let mut more_data_seen = 0usize;
                for pkt in batch {
                    if ctx.spoof_hdr.is_none() && pkt.src_ip != ctx.server_ip {
                        continue;
                    }
                    let raw = if ctx.spoof_hdr.is_some() && pkt.payload.first() == Some(&SPOOF_MAGIC) {
                        match SpoofHeader::decode(&pkt.payload) {
                            Ok((_, rest)) => rest,
                            Err(_) => continue,
                        }
                    } else {
                        &pkt.payload
                    };
                    let unframed = match ctx.evasion.transform_inbound(pkt.src_ip, raw) {
                        Ok(Some(v)) => v,
                        Ok(None) | Err(_) => continue,
                    };
                    let Ok((hdr, aad, body)) = split_wire_packet(&unframed) else {
                        continue;
                    };
                    if hdr.kind != PacketKind::Data || hdr.session_id != session_id {
                        continue;
                    }
                    let Ok(mut pt) = cipher.decrypt(0, hdr.pkt_num, &aad, body) else {
                        continue;
                    };
                    if hdr.has_flag(FLAG_COMPRESSED) {
                        match decompress_bounded(&pt) {
                            Ok(dec) => pt = dec,
                            Err(e) => {
                                debug!("decompress error: {e}");
                                continue;
                            }
                        }
                    }
                    let Ok(frames) = decode_frames(&pt) else {
                        continue;
                    };

                    if hdr.has_flag(FLAG_MORE_DATA) {
                        more_data_seen += 1;
                    }

                    let events = core.on_packet_received(hdr.pkt_num, frames, Instant::now());
                    dispatch_client_events(
                        events,
                        &mut active_streams,
                        &mut core,
                        &consumed_tx,
                    );
                }

                // Replenish distinct NAT (icmp_id, icmp_seq) slots proportionally on heavy asymmetric downlink
                if more_data_seen > 0 {
                    let target = (more_data_seen.min(8)).saturating_sub(if core.has_pending_work(Instant::now()) { 1 } else { 0 });
                    pending_nat_polls = (pending_nat_polls + target).min(12);
                }
            }

            Some((sid, bytes)) = consumed_rx.recv() => {
                core.on_stream_consumed(sid, bytes);
                while let Ok((s2, b2)) = consumed_rx.try_recv() {
                    core.on_stream_consumed(s2, b2);
                }
            }

            Some((sid, msg)) = stream_up_rx.recv() => {
                handle_client_stream_tx(sid, msg, &mut core, &mut active_streams);
                for _ in 0..32 {
                    match stream_up_rx.try_recv() {
                        Ok((s2, m2)) => handle_client_stream_tx(s2, m2, &mut core, &mut active_streams),
                        Err(_) => break,
                    }
                }
            }

            Some(cmd) = open_rx.recv() => {
                match core.open_stream(cmd.proto, cmd.dest) {
                    Ok(stream_id) => {
                        let (rx_tx, rx_rx) = mpsc::unbounded_channel::<StreamRxMsg>();
                        let (local_tx, mut local_rx) = mpsc::channel::<StreamTxMsg>(STREAM_CHANNEL_CAP);
                        let tx_permits = Arc::new(Semaphore::new(MAX_STREAM_SEND_BUFFER));
                        let fwd_tx = stream_up_tx.clone();
                        tokio::spawn(async move {
                            while let Some(m) = local_rx.recv().await {
                                if fwd_tx.send((stream_id, m)).await.is_err() {
                                    break;
                                }
                            }
                        });
                        active_streams.insert(stream_id, ActiveStreamHandle {
                            rx_tx,
                            tx_permits,
                            pending_open: Some(cmd.reply),
                            pending_rx: Some(rx_rx),
                            pending_tx: Some(local_tx),
                        });
                    }
                    Err(e) => {
                        let _ = cmd.reply.send(Err(e));
                    }
                }
            }

            _ = heartbeat_tick.tick() => {
                let silent_for = Instant::now().saturating_duration_since(core.last_rx_at());
                let disconnect_thresh = (heartbeat_interval * 3).max(Duration::from_secs(12)).min(session_timeout);

                if silent_for >= disconnect_thresh {
                    warn!(
                        silent_secs = silent_for.as_secs(),
                        session_id,
                        "tunnel server silent past threshold; initiating recovery"
                    );
                    metrics.connected.store(false, Ordering::Relaxed);

                    if cfg.recovery.enabled {
                        while raw_rx_rx.try_recv().is_ok() {}
                        let base_delay = parse_duration(&cfg.recovery.reconnect_delay, Duration::from_millis(200));
                        let max_delay = parse_duration(&cfg.recovery.max_reconnect_delay, Duration::from_secs(30));

                        let mut recovered = false;
                        for attempt in 0..cfg.recovery.max_reconnects.max(1) {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            if let Ok(true) = try_authenticated_resume(
                                &ctx,
                                &mut raw_rx_rx,
                                session_id,
                                &session_keys.resume_key,
                                Duration::from_secs(3),
                            ).await {
                                info!(session_id, "authenticated session resume succeeded");
                                core.touch_rx(Instant::now());
                                metrics.connected.store(true, Ordering::Relaxed);
                                metrics.reconnects.fetch_add(1, Ordering::Relaxed);
                                ready_notify.notify_waiters();
                                core.queue_ping(ping_seq);
                                ping_seq = ping_seq.wrapping_add(1);
                                recovered = true;
                                break;
                            }

                            if let Ok((new_sid, new_keys, new_mtu, new_win)) =
                                perform_handshake(&ctx, &mut raw_rx_rx, Duration::from_secs(5)).await
                            {
                                info!(old_session_id = session_id, new_session_id = new_sid, "re-established fresh tunnel session");
                                session_id = new_sid;
                                session_keys = new_keys;
                                effective_body_max = local_body_max.min(usize::from(new_mtu).max(128));
                                if let Ok(new_cipher) = ctx.crypto.session_cipher(&session_keys, false) {
                                    cipher = new_cipher;
                                }
                                fail_all_streams(&mut active_streams, "session reset during reconnect");
                                core = SessionCore::new(
                                    session_id,
                                    false,
                                    effective_body_max,
                                    cfg.transport.window_size,
                                    cfg.transport.stream_window_bytes.min(new_win.max(32 * 1024)),
                                    cfg.transport.max_streams,
                                    initial_rto,
                                    cfg.transport.pacing_enabled,
                                    cfg.transport.max_pacing_mbps,
                                    Instant::now(),
                                );
                                metrics.connected.store(true, Ordering::Relaxed);
                                metrics.session_id.store(session_id, Ordering::Relaxed);
                                metrics.reconnects.fetch_add(1, Ordering::Relaxed);
                                ready_notify.notify_waiters();
                                recovered = true;
                                break;
                            }

                            let shift = (attempt as u32).min(16);
                            let mult = 1u32 << shift;
                            let delay = base_delay.saturating_mul(mult).min(max_delay);
                            let jitter_ms = OsRng.gen_range(0..=delay.as_millis().min(500) as u64);
                            tokio::time::sleep(delay + Duration::from_millis(jitter_ms)).await;
                        }
                        if !recovered {
                            warn!("exhausted max reconnect attempts; shutting down client driver");
                            break;
                        }
                    } else {
                        warn!("recovery disabled; stopping client after server timeout");
                        break;
                    }
                } else {
                    core.queue_ping(ping_seq);
                    ping_seq = ping_seq.wrapping_add(1);
                }

                if last_defrag_prune.elapsed() >= Duration::from_secs(10) {
                    ctx.evasion.prune_defrag();
                    last_defrag_prune = Instant::now();
                }
            }

            _ = tokio::time::sleep(wake_dur) => {}
        }
    }

    fail_all_streams(&mut active_streams, "tunnel client stopped");
    metrics.connected.store(false, Ordering::Relaxed);
    reader_handle.abort();
}

fn fail_all_streams(active: &mut HashMap<u16, ActiveStreamHandle>, reason: &str) {
    for (_, mut st) in active.drain() {
        st.tx_permits.close();
        if let Some(reply) = st.pending_open.take() {
            let _ = reply.send(Err(TunnelError::Session(reason.into())));
        }
        let _ = st.rx_tx.send(StreamRxMsg::Reset(1));
    }
}

fn handle_client_stream_tx(
    stream_id: u16,
    msg: StreamTxMsg,
    core: &mut SessionCore,
    active: &mut HashMap<u16, ActiveStreamHandle>,
) {
    match msg {
        StreamTxMsg::Data(data) => {
            if core.queue_stream_data(stream_id, data).is_err() {
                if let Some(st) = active.remove(&stream_id) {
                    st.tx_permits.close();
                }
            }
        }
        StreamTxMsg::Fin => {
            core.finish_stream(stream_id);
            for reaped in core.drain_reaped_streams() {
                if let Some(st) = active.remove(&reaped) {
                    st.tx_permits.close();
                }
            }
        }
        StreamTxMsg::Reset(code) => {
            core.reset_stream(stream_id, code);
            if let Some(st) = active.remove(&stream_id) {
                st.tx_permits.close();
            }
        }
    }
}

fn dispatch_client_events(
    events: Vec<SessionEvent>,
    active: &mut HashMap<u16, ActiveStreamHandle>,
    core: &mut SessionCore,
    consumed_tx: &mpsc::UnboundedSender<(u16, u64)>,
) {
    for ev in events {
        match ev {
            SessionEvent::StreamOpened { stream_id } => {
                let mut timed_out = false;
                if let Some(st) = active.get_mut(&stream_id) {
                    if let (Some(reply), Some(rx), Some(tx)) = (
                        st.pending_open.take(),
                        st.pending_rx.take(),
                        st.pending_tx.take(),
                    ) {
                        let stream = TunnelStream {
                            stream_id,
                            tx,
                            tx_permits: Arc::clone(&st.tx_permits),
                            rx,
                            consumed_tx: consumed_tx.clone(),
                        };
                        if reply.send(Ok(stream)).is_err() {
                            timed_out = true;
                        }
                    }
                }
                if timed_out {
                    if let Some(st) = active.remove(&stream_id) {
                        st.tx_permits.close();
                    }
                    core.reset_stream(stream_id, 0);
                }
            }
            SessionEvent::StreamOpenFailed {
                stream_id, reason, ..
            } => {
                if let Some(mut st) = active.remove(&stream_id) {
                    st.tx_permits.close();
                    if let Some(reply) = st.pending_open.take() {
                        let _ = reply.send(Err(TunnelError::Stream {
                            stream_id,
                            message: reason,
                        }));
                    }
                }
            }
            SessionEvent::StreamData { stream_id, data } => {
                if let Some(st) = active.get(&stream_id) {
                    if st.rx_tx.send(StreamRxMsg::Data(data)).is_err() {
                        if let Some(removed) = active.remove(&stream_id) {
                            removed.tx_permits.close();
                        }
                        core.reset_stream(stream_id, 0);
                    }
                }
            }
            SessionEvent::StreamFin { stream_id } => {
                if let Some(st) = active.get(&stream_id) {
                    let _ = st.rx_tx.send(StreamRxMsg::Fin);
                }
            }
            SessionEvent::StreamReset {
                stream_id,
                error_code,
            } => {
                if let Some(mut st) = active.remove(&stream_id) {
                    st.tx_permits.close();
                    if let Some(reply) = st.pending_open.take() {
                        let _ = reply.send(Err(TunnelError::Stream {
                            stream_id,
                            message: format!("reset by server (code={error_code})"),
                        }));
                    }
                    let _ = st.rx_tx.send(StreamRxMsg::Reset(error_code));
                }
            }
            SessionEvent::StreamClosed { stream_id } => {
                if let Some(st) = active.remove(&stream_id) {
                    st.tx_permits.close();
                }
            }
            SessionEvent::PongReceived { seq } => {
                debug!(seq, "received heartbeat pong from server");
            }
            SessionEvent::StreamOpenRequested { .. }
            | SessionEvent::PollReceived { .. }
            | SessionEvent::SendWindowAvailable { .. } => {}
        }
    }
}

/// Resolves a hostname or IP string to its first IPv4 address.
pub async fn resolve_ipv4(host: &str) -> Result<Ipv4Addr> {
    if let Ok(ip) = host.trim().parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = tokio::net::lookup_host((host.trim(), 0))
        .await
        .map_err(|e| TunnelError::Config(format!("DNS lookup for '{host}' failed: {e}")))?;
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(TunnelError::Config(format!(
        "no IPv4 address found for '{host}'"
    )))
}
