use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::config::RelayServerConfig;
use crate::error::{Result, TunnelError};
use crate::icmp::{
    RawIcmpSocket, SpoofHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ROUTE_VIA_RELAY, SPOOF_MAGIC,
};

#[derive(Debug, Clone, Default)]
pub struct RelayStats {
    pub relayed: u64,
    pub dropped_acl: u64,
    pub dropped_rate: u64,
    pub dropped_invalid: u64,
}

struct RateEntry {
    window_start: Instant,
    count: u64,
}

/// Secure ICMP Spoofing Relay.
///
/// Fixes all legacy Go bugs:
/// - Explicitly routes to configured `target_server` (never an open reflector to attacker-chosen IPs).
/// - Caches local IP at startup (never dials `8.8.8.8:80` per packet).
/// - Preserves ICMP `id` and `seq` for NAT/correlation integrity.
/// - Bounded, periodically evicted per-source rate limiter (immune to spoofed-source OOM).
pub struct RelayServer {
    cfg: RelayServerConfig,
    relayed: Arc<AtomicU64>,
    dropped_acl: Arc<AtomicU64>,
    dropped_rate: Arc<AtomicU64>,
    dropped_invalid: Arc<AtomicU64>,
}

impl RelayServer {
    pub fn new(cfg: RelayServerConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            relayed: Arc::new(AtomicU64::new(0)),
            dropped_acl: Arc::new(AtomicU64::new(0)),
            dropped_rate: Arc::new(AtomicU64::new(0)),
            dropped_invalid: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn stats(&self) -> RelayStats {
        RelayStats {
            relayed: self.relayed.load(Ordering::Relaxed),
            dropped_acl: self.dropped_acl.load(Ordering::Relaxed),
            dropped_rate: self.dropped_rate.load(Ordering::Relaxed),
            dropped_invalid: self.dropped_invalid.load(Ordering::Relaxed),
        }
    }

    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let bind_ip: Ipv4Addr = self
            .cfg
            .listen
            .parse()
            .map_err(|e| TunnelError::Config(format!("invalid relay listen IP: {e}")))?;
        let target_server: Ipv4Addr = self
            .cfg
            .target_server
            .parse()
            .map_err(|e| TunnelError::Config(format!("invalid relay target_server IP: {e}")))?;

        let allowed_nets: Vec<IpNet> = self
            .cfg
            .allowed_sources
            .iter()
            .filter_map(|s| {
                s.parse::<IpNet>()
                    .ok()
                    .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
            })
            .collect();

        let socket = RawIcmpSocket::bind(bind_ip, 16, 64, 1472)?;
        let local_ip_to_server = RawIcmpSocket::resolve_local_ip_for(bind_ip, target_server);

        info!(
            listen = %bind_ip,
            target_server = %target_server,
            rate_limit = self.cfg.rate_limit,
            "ICMP relay server listening"
        );

        let mut rates: HashMap<Ipv4Addr, RateEntry> = HashMap::new();
        let mut local_ip_cache: HashMap<Ipv4Addr, Ipv4Addr> = HashMap::new();
        let max_tracked = self.cfg.max_tracked_sources.max(1024);
        let mut scratch = vec![0u8; 65536];
        let mut stats_tick = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = stats_tick.tick() => {
                    let now = Instant::now();
                    rates.retain(|_, r| now.duration_since(r.window_start) < Duration::from_secs(60));
                    info!(
                        relayed = self.relayed.load(Ordering::Relaxed),
                        dropped_acl = self.dropped_acl.load(Ordering::Relaxed),
                        dropped_rate = self.dropped_rate.load(Ordering::Relaxed),
                        tracked_sources = rates.len(),
                        "relay stats"
                    );
                }
                res = socket.recv_icmp(&mut scratch) => {
                    let pkt = match res {
                        Ok(p) => p,
                        Err(e) => {
                            debug!("relay recv error: {e}");
                            continue;
                        }
                    };

                    // Must carry SpoofHeader magic
                    if pkt.payload.first() != Some(&SPOOF_MAGIC) {
                        continue;
                    }
                    let Ok((hdr, _)) = SpoofHeader::decode(&pkt.payload) else {
                        self.dropped_invalid.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };

                    // Source allowlist check (allows target_server replies + allowlisted clients)
                    if !allowed_nets.is_empty() && pkt.src_ip != target_server {
                        let ip_addr = IpAddr::V4(pkt.src_ip);
                        if !allowed_nets.iter().any(|n| n.contains(&ip_addr)) {
                            self.dropped_acl.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    // Per-source bounded rate limit
                    if self.cfg.rate_limit > 0 {
                        let now = Instant::now();
                        if rates.len() >= max_tracked && !rates.contains_key(&pkt.src_ip) {
                            rates.retain(|_, r| now.duration_since(r.window_start) < Duration::from_secs(5));
                            if rates.len() >= max_tracked {
                                self.dropped_rate.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                        let entry = rates.entry(pkt.src_ip).or_insert(RateEntry {
                            window_start: now,
                            count: 0,
                        });
                        if now.duration_since(entry.window_start) >= Duration::from_secs(1) {
                            entry.window_start = now;
                            entry.count = 0;
                        }
                        entry.count += 1;
                        if entry.count > self.cfg.rate_limit {
                            self.dropped_rate.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    // Forward cleanly without self-loop:
                    // - Echo Request from client/spoofed -> forward Echo Request to configured `target_server`
                    // - Echo Reply from `target_server` (route_via_relay) -> forward Echo Reply to `hdr.real_client_ip`
                    if pkt.icmp_type == ICMP_ECHO_REQUEST {
                        if target_server == local_ip_to_server && pkt.src_ip == local_ip_to_server {
                            continue;
                        }
                        if socket
                            .send_icmp(
                                local_ip_to_server,
                                target_server,
                                ICMP_ECHO_REQUEST,
                                pkt.icmp_id,
                                pkt.icmp_seq,
                                &pkt.payload,
                            )
                            .await
                            .is_ok()
                        {
                            self.relayed.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if pkt.icmp_type == ICMP_ECHO_REPLY
                        && pkt.src_ip == target_server
                        && hdr.route_flag == ROUTE_VIA_RELAY
                    {
                        // Enforce allowed_sources on destination client IP to prevent reflection abuse
                        if !allowed_nets.is_empty() {
                            let client_addr = IpAddr::V4(hdr.real_client_ip);
                            if !allowed_nets.iter().any(|n| n.contains(&client_addr)) {
                                self.dropped_acl.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                        if local_ip_cache.len() > 4096 {
                            local_ip_cache.clear();
                        }
                        let local_ip_to_client = *local_ip_cache
                            .entry(hdr.real_client_ip)
                            .or_insert_with(|| {
                                RawIcmpSocket::resolve_local_ip_for(bind_ip, hdr.real_client_ip)
                            });
                        if socket
                            .send_icmp(
                                local_ip_to_client,
                                hdr.real_client_ip,
                                ICMP_ECHO_REPLY,
                                pkt.icmp_id,
                                pkt.icmp_seq,
                                &pkt.payload,
                            )
                            .await
                            .is_ok()
                        {
                            self.relayed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
