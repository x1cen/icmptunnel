use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::Rng;

use crate::config::{parse_duration, EvasionConfig};
use crate::error::{Result, TunnelError};

pub const FRAGMENT_HEADER_SIZE: usize = 4;
const MAX_FRAGMENTS: usize = 255;
const MAX_INCOMPLETE_FRAG_GROUPS: usize = 2048;
const MAX_GROUPS_PER_PEER: usize = 32;
const MAX_GROUP_BYTES: usize = 65_536;
const MAX_TOTAL_FRAG_BYTES: usize = 8 * 1024 * 1024;
const FRAG_REASSEMBLY_TTL: Duration = Duration::from_secs(15);

/// OS-specific ICMP mimicry profile.
#[derive(Debug, Clone, Copy)]
pub struct MimicryProfile {
    pub ttl: u8,
    pub fill_byte: u8,
    pub id_base: u16,
}

impl MimicryProfile {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "linux" => Some(Self {
                ttl: 64,
                fill_byte: 0x00,
                id_base: 0x1000,
            }),
            "windows" => Some(Self {
                ttl: 128,
                fill_byte: b'a',
                id_base: 0x0001,
            }),
            "macos" | "darwin" => Some(Self {
                ttl: 64,
                fill_byte: 0x08,
                id_base: 0x2000,
            }),
            _ => None,
        }
    }
}

struct FragmentGroup {
    total: u8,
    created: Instant,
    parts: Vec<Option<Vec<u8>>>,
    received_count: usize,
    stored_bytes: usize,
}

struct FragmentState {
    groups: HashMap<(Ipv4Addr, u16), FragmentGroup>,
    total_bytes: usize,
}

/// Thread-safe, byte-bounded, per-peer-isolated, TTL-evicting fragment reassembly buffer.
pub struct FragmentBuffer {
    state: Mutex<FragmentState>,
}

impl Default for FragmentBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl FragmentBuffer {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FragmentState {
                groups: HashMap::new(),
                total_bytes: 0,
            }),
        }
    }

    /// Inserts a fragment and returns the reassembled payload once all parts arrive.
    pub fn add(&self, peer: Ipv4Addr, raw_frag: &[u8]) -> Result<Option<Vec<u8>>> {
        if raw_frag.len() < FRAGMENT_HEADER_SIZE {
            return Err(TunnelError::Evasion("fragment shorter than header".into()));
        }
        let frag_id = u16::from_be_bytes([raw_frag[0], raw_frag[1]]);
        let idx = raw_frag[2];
        let total = raw_frag[3];
        if total == 0 || idx >= total {
            return Err(TunnelError::Evasion(format!(
                "invalid fragment indices idx={idx} total={total}"
            )));
        }
        let chunk = &raw_frag[FRAGMENT_HEADER_SIZE..];
        if chunk.len() > MAX_GROUP_BYTES {
            return Err(TunnelError::Evasion(
                "fragment chunk exceeds max size".into(),
            ));
        }
        if total == 1 {
            return Ok(Some(chunk.to_vec()));
        }

        let now = Instant::now();
        let mut st = self.state.lock();

        if st.groups.len() >= MAX_INCOMPLETE_FRAG_GROUPS
            || st.total_bytes.saturating_add(chunk.len()) > MAX_TOTAL_FRAG_BYTES
        {
            let mut freed = 0usize;
            st.groups.retain(|_, g| {
                let keep = now.duration_since(g.created) < FRAG_REASSEMBLY_TTL;
                if !keep {
                    freed += g.stored_bytes;
                }
                keep
            });
            st.total_bytes = st.total_bytes.saturating_sub(freed);

            while st.groups.len() >= MAX_INCOMPLETE_FRAG_GROUPS
                || st.total_bytes.saturating_add(chunk.len()) > MAX_TOTAL_FRAG_BYTES
            {
                let victim = st
                    .groups
                    .iter()
                    .filter(|((p, _), _)| *p == peer)
                    .min_by_key(|(_, g)| g.created)
                    .or_else(|| st.groups.iter().min_by_key(|(_, g)| g.created))
                    .map(|(k, _)| *k);
                match victim {
                    Some(k) => {
                        if let Some(removed) = st.groups.remove(&k) {
                            st.total_bytes = st.total_bytes.saturating_sub(removed.stored_bytes);
                        }
                    }
                    None => break,
                }
            }
        }

        let key = (peer, frag_id);
        if !st.groups.contains_key(&key) {
            let peer_count = st.groups.keys().filter(|(p, _)| *p == peer).count();
            if peer_count >= MAX_GROUPS_PER_PEER {
                if let Some(oldest_peer_key) = st
                    .groups
                    .iter()
                    .filter(|((p, _), _)| *p == peer)
                    .min_by_key(|(_, g)| g.created)
                    .map(|(k, _)| *k)
                {
                    if let Some(removed) = st.groups.remove(&oldest_peer_key) {
                        st.total_bytes = st.total_bytes.saturating_sub(removed.stored_bytes);
                    }
                }
            }
        }

        let mut added_bytes = 0usize;
        let completed = {
            let entry = st.groups.entry(key).or_insert_with(|| FragmentGroup {
                total,
                created: now,
                parts: vec![None; usize::from(total)],
                received_count: 0,
                stored_bytes: 0,
            });

            if entry.total != total {
                let freed = entry.stored_bytes;
                st.groups.remove(&key);
                st.total_bytes = st.total_bytes.saturating_sub(freed);
                return Err(TunnelError::Evasion(
                    "inconsistent fragment total for same frag_id".into(),
                ));
            }

            if entry.parts[usize::from(idx)].is_none() {
                if entry.stored_bytes.saturating_add(chunk.len()) > MAX_GROUP_BYTES {
                    let freed = entry.stored_bytes;
                    st.groups.remove(&key);
                    st.total_bytes = st.total_bytes.saturating_sub(freed);
                    return Err(TunnelError::Evasion(
                        "reassembled fragment group exceeds max byte limit".into(),
                    ));
                }
                entry.parts[usize::from(idx)] = Some(chunk.to_vec());
                entry.received_count += 1;
                entry.stored_bytes += chunk.len();
                added_bytes = chunk.len();
            }

            entry.received_count == usize::from(entry.total)
        };
        st.total_bytes += added_bytes;

        if completed {
            if let Some(done) = st.groups.remove(&key) {
                st.total_bytes = st.total_bytes.saturating_sub(done.stored_bytes);
                let mut reassembled = Vec::with_capacity(done.stored_bytes);
                for part in done.parts.into_iter().flatten() {
                    reassembled.extend_from_slice(&part);
                }
                return Ok(Some(reassembled));
            }
        }
        Ok(None)
    }

    pub fn prune_expired(&self) {
        let now = Instant::now();
        let mut st = self.state.lock();
        let mut freed = 0usize;
        st.groups.retain(|_, g| {
            let keep = now.duration_since(g.created) < FRAG_REASSEMBLY_TTL;
            if !keep {
                freed += g.stored_bytes;
            }
            keep
        });
        st.total_bytes = st.total_bytes.saturating_sub(freed);
    }
}

/// Thread-safe DPI evasion pipeline applied symmetrically to all outbound/inbound payloads.
pub struct EvasionManager {
    enabled: bool,
    padding: bool,
    padding_min: u8,
    padding_max: u8,
    adaptive_size: bool,
    adaptive_min: usize,
    adaptive_max: usize,
    adaptive_step: usize,
    adaptive_current: AtomicUsize,
    fragment: bool,
    fragment_size: usize,
    next_frag_id: AtomicU16,
    jitter: bool,
    jitter_min: Duration,
    jitter_max: Duration,
    mimicry: Option<MimicryProfile>,
    traffic_shaping: bool,
    burst_min: usize,
    burst_max: usize,
    burst_remaining: AtomicUsize,
    defrag: FragmentBuffer,
}

impl EvasionManager {
    pub fn from_config(cfg: &EvasionConfig) -> Self {
        let padding_min = cfg.padding_min.min(255) as u8;
        let padding_max = cfg.padding_max.clamp(usize::from(padding_min), 255) as u8;
        let adaptive_min = cfg.adaptive_min.max(16);
        let adaptive_max = cfg.adaptive_max.max(adaptive_min);
        let adaptive_step = cfg.adaptive_step.max(1);
        let fragment_size = cfg.fragment_size.max(32);
        let jitter_min = parse_duration(&cfg.jitter_min, Duration::from_millis(1));
        let jitter_max = parse_duration(&cfg.jitter_max, Duration::from_millis(10)).max(jitter_min);
        let burst_min = cfg.burst_min.max(1);
        let burst_max = cfg.burst_max.max(burst_min);
        let mimicry = if cfg.enabled {
            MimicryProfile::from_name(&cfg.mimicry)
        } else {
            None
        };

        Self {
            enabled: cfg.enabled,
            padding: cfg.enabled && cfg.padding,
            padding_min,
            padding_max,
            adaptive_size: cfg.enabled && cfg.adaptive_size,
            adaptive_min,
            adaptive_max,
            adaptive_step,
            adaptive_current: AtomicUsize::new(adaptive_min),
            fragment: cfg.enabled && cfg.fragment,
            fragment_size,
            next_frag_id: AtomicU16::new(OsRng.gen()),
            jitter: cfg.enabled && cfg.jitter,
            jitter_min,
            jitter_max,
            mimicry,
            traffic_shaping: cfg.enabled && cfg.traffic_shaping,
            burst_min,
            burst_max,
            burst_remaining: AtomicUsize::new(burst_max),
            defrag: FragmentBuffer::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_fragment_enabled(&self) -> bool {
        self.fragment
    }

    pub fn mimicry(&self) -> Option<MimicryProfile> {
        self.mimicry
    }

    /// Maximum worst-case per-packet overhead added by outbound evasion (excluding fragmentation).
    pub fn max_overhead(&self) -> usize {
        if !self.enabled {
            return 0;
        }
        let mut overhead = 0usize;
        if self.padding {
            overhead += usize::from(self.padding_max) + 1;
        }
        if self.adaptive_size {
            overhead += 2;
        }
        if self.fragment {
            overhead += FRAGMENT_HEADER_SIZE;
        }
        overhead
    }

    /// Outbound transformation: Pad -> AdaptiveSize -> Fragment.
    /// Returns 1 or more wire payloads ready to transmit as ICMP payloads.
    pub fn transform_outbound(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        if !self.enabled {
            return Ok(vec![data.to_vec()]);
        }
        let mut current = data.to_vec();

        if self.padding {
            current = self.pad(&current);
        }
        if self.adaptive_size {
            current = self.resize(&current)?;
        }
        if self.fragment {
            self.split_fragments(&current)
        } else {
            Ok(vec![current])
        }
    }

    /// Inbound transformation (exact mirror reverse): Defrag -> Unresize -> Unpad.
    /// Returns `Ok(None)` if waiting for additional fragments.
    pub fn transform_inbound(&self, peer: Ipv4Addr, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if !self.enabled {
            return Ok(Some(data.to_vec()));
        }
        let mut current = if self.fragment {
            match self.defrag.add(peer, data)? {
                Some(assembled) => assembled,
                None => return Ok(None),
            }
        } else {
            data.to_vec()
        };

        if self.adaptive_size {
            current = self.unresize(&current)?;
        }
        if self.padding {
            current = self.unpad(&current)?;
        }
        Ok(Some(current))
    }

    /// Computes the next non-blocking timing delay (jitter + traffic shaping) without sleeping.
    pub fn next_timing_delay(&self) -> Duration {
        if !self.enabled {
            return Duration::ZERO;
        }
        let mut total_us = 0u64;
        if self.jitter {
            let min_us = self.jitter_min.as_micros() as u64;
            let max_us = self.jitter_max.as_micros() as u64;
            total_us += if max_us > min_us {
                OsRng.gen_range(min_us..=max_us)
            } else {
                min_us
            };
        }
        if self.traffic_shaping {
            let prev = self.burst_remaining.fetch_sub(1, Ordering::Relaxed);
            if prev <= 1 {
                let next_burst = if self.burst_max > self.burst_min {
                    OsRng.gen_range(self.burst_min..=self.burst_max)
                } else {
                    self.burst_min
                };
                self.burst_remaining.store(next_burst, Ordering::Relaxed);
                total_us += OsRng.gen_range(500..=5000);
            }
        }
        Duration::from_micros(total_us)
    }

    /// Optional async pacing delay for timing jitter / traffic shaping.
    pub async fn apply_timing(&self) {
        let d = self.next_timing_delay();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }

    pub fn prune_defrag(&self) {
        if self.fragment {
            self.defrag.prune_expired();
        }
    }

    fn pad(&self, data: &[u8]) -> Vec<u8> {
        let pad_len = if self.padding_max > self.padding_min {
            OsRng.gen_range(self.padding_min..=self.padding_max)
        } else {
            self.padding_min
        };
        let mut out = Vec::with_capacity(data.len() + usize::from(pad_len) + 1);
        out.extend_from_slice(data);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + usize::from(pad_len), 0);
            if let Some(profile) = self.mimicry {
                out[start..].fill(profile.fill_byte);
            } else {
                rand::RngCore::fill_bytes(&mut OsRng, &mut out[start..]);
            }
        }
        out.push(pad_len);
        out
    }

    fn unpad(&self, data: &[u8]) -> Result<Vec<u8>> {
        let Some(&pad_len) = data.last() else {
            return Err(TunnelError::Evasion("empty padded payload".into()));
        };
        let total_pad = usize::from(pad_len) + 1;
        if total_pad > data.len() {
            return Err(TunnelError::Evasion(format!(
                "invalid pad_len {pad_len} for payload len {}",
                data.len()
            )));
        }
        Ok(data[..data.len() - total_pad].to_vec())
    }

    fn resize(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > usize::from(u16::MAX) {
            return Err(TunnelError::Evasion(
                "payload exceeds u16 for adaptive resize".into(),
            ));
        }
        let target = self.next_adaptive_size();
        let orig_len = data.len() as u16;
        let out_len = (2 + data.len()).max(target);
        let mut out = Vec::with_capacity(out_len);
        out.extend_from_slice(&orig_len.to_be_bytes());
        out.extend_from_slice(data);
        if out.len() < out_len {
            let pad_start = out.len();
            out.resize(out_len, 0);
            rand::RngCore::fill_bytes(&mut OsRng, &mut out[pad_start..]);
        }
        Ok(out)
    }

    fn unresize(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < 2 {
            return Err(TunnelError::Evasion(
                "adaptive payload shorter than 2B length".into(),
            ));
        }
        let orig_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
        if 2 + orig_len > data.len() {
            return Err(TunnelError::Evasion(format!(
                "adaptive orig_len {orig_len} exceeds buffer {}",
                data.len() - 2
            )));
        }
        Ok(data[2..2 + orig_len].to_vec())
    }

    fn next_adaptive_size(&self) -> usize {
        let prev = self
            .adaptive_current
            .fetch_add(self.adaptive_step, Ordering::Relaxed);
        if prev > self.adaptive_max {
            self.adaptive_current
                .store(self.adaptive_min, Ordering::Relaxed);
            self.adaptive_min
        } else {
            prev
        }
    }

    fn split_fragments(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        let max_chunk = self
            .fragment_size
            .saturating_sub(FRAGMENT_HEADER_SIZE)
            .max(16);
        let total = data.len().div_ceil(max_chunk).max(1);
        if total > MAX_FRAGMENTS {
            return Err(TunnelError::Evasion(format!(
                "payload requires {total} fragments (max {MAX_FRAGMENTS})"
            )));
        }
        let frag_id = self.next_frag_id.fetch_add(1, Ordering::Relaxed);
        let total_u8 = total as u8;
        let mut out = Vec::with_capacity(total);
        if data.is_empty() {
            let mut f = Vec::with_capacity(FRAGMENT_HEADER_SIZE);
            f.extend_from_slice(&frag_id.to_be_bytes());
            f.push(0);
            f.push(1);
            out.push(f);
            return Ok(out);
        }
        for (idx, chunk) in data.chunks(max_chunk).enumerate() {
            let mut f = Vec::with_capacity(FRAGMENT_HEADER_SIZE + chunk.len());
            f.extend_from_slice(&frag_id.to_be_bytes());
            f.push(idx as u8);
            f.push(total_u8);
            f.extend_from_slice(chunk);
            out.push(f);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_evasion_roundtrip_with_reordered_fragments() {
        let cfg = EvasionConfig {
            enabled: true,
            padding: true,
            padding_min: 10,
            padding_max: 40,
            adaptive_size: true,
            adaptive_min: 128,
            adaptive_max: 512,
            adaptive_step: 64,
            fragment: true,
            fragment_size: 100,
            ..Default::default()
        };
        let mgr = EvasionManager::from_config(&cfg);
        let payload = vec![0xAB; 450];
        let mut frags = mgr.transform_outbound(&payload).unwrap();
        assert!(frags.len() >= 5);
        frags.reverse(); // Reordered arrival!

        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let mut assembled = None;
        for f in &frags {
            if let Some(res) = mgr.transform_inbound(peer, f).unwrap() {
                assembled = Some(res);
            }
        }
        assert_eq!(assembled.unwrap(), payload);
    }

    #[test]
    fn rejects_malformed_fragment_headers() {
        let fb = FragmentBuffer::new();
        let peer = Ipv4Addr::LOCALHOST;
        // total == 0
        assert!(fb.add(peer, &[0, 1, 0, 0, 0xAA]).is_err());
        // idx >= total
        assert!(fb.add(peer, &[0, 1, 2, 2, 0xAA]).is_err());
        // inconsistent total
        assert!(fb.add(peer, &[0, 9, 0, 2, 0xAA]).unwrap().is_none());
        assert!(fb.add(peer, &[0, 9, 1, 3, 0xBB]).is_err());
    }
}
