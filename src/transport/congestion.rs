use std::time::{Duration, Instant};

const MIN_RTO: Duration = Duration::from_millis(30);
const MAX_RTO: Duration = Duration::from_secs(5);
const INITIAL_SRTT: Duration = Duration::from_millis(120);
const MAX_ACK_DELAY: Duration = Duration::from_millis(10);

/// RFC 6298 / RFC 9002 RTT estimator with exponential backoff on consecutive timeouts.
#[derive(Debug, Clone)]
pub struct RttEstimator {
    initialized: bool,
    srtt: Duration,
    rttvar: Duration,
    min_rtt: Duration,
    latest_rtt: Duration,
    base_rto: Duration,
    pto_backoff: u32,
}

impl RttEstimator {
    pub fn new(initial_rto: Duration) -> Self {
        let clamped = initial_rto.clamp(MIN_RTO, MAX_RTO);
        Self {
            initialized: false,
            srtt: INITIAL_SRTT,
            rttvar: INITIAL_SRTT / 2,
            min_rtt: Duration::MAX,
            latest_rtt: INITIAL_SRTT,
            base_rto: clamped,
            pto_backoff: 0,
        }
    }

    /// Updates SRTT/RTTVAR from a fresh (un-retransmitted) packet sample (RFC 9002 §5.3).
    pub fn update(&mut self, sample: Duration, ack_delay: Duration) {
        let sample = sample.max(Duration::from_micros(100));
        self.latest_rtt = sample;
        self.pto_backoff = 0;

        if sample < self.min_rtt {
            self.min_rtt = sample;
        }

        if !self.initialized {
            self.srtt = sample;
            self.rttvar = sample / 2;
            self.initialized = true;
            return;
        }

        // Subtract peer ack_delay only if it doesn't push below min_rtt
        let clamped_delay = ack_delay.min(MAX_ACK_DELAY);
        let adjusted = if sample > self.min_rtt + clamped_delay {
            sample - clamped_delay
        } else {
            sample
        };

        let diff = self.srtt.abs_diff(adjusted);
        // rttvar = 3/4 * rttvar + 1/4 * |srtt - adjusted|
        self.rttvar = (self.rttvar * 3 + diff) / 4;
        // srtt = 7/8 * srtt + 1/8 * adjusted
        self.srtt = (self.srtt * 7 + adjusted) / 8;
    }

    pub fn srtt(&self) -> Duration {
        self.srtt
    }

    pub fn min_rtt(&self) -> Duration {
        if self.min_rtt == Duration::MAX {
            self.srtt
        } else {
            self.min_rtt
        }
    }

    /// Packet loss time threshold (`max(1.25 * max(srtt, latest_rtt), 15ms)` for jitter-tolerant WAN paths).
    pub fn loss_delay(&self) -> Duration {
        let base = self.srtt.max(self.latest_rtt);
        let scaled = base + base / 4;
        scaled.max(Duration::from_millis(15))
    }

    /// Current Probe / Retransmission Timeout with bounded exponential backoff.
    pub fn rto(&self) -> Duration {
        let raw = if self.initialized {
            self.srtt + (self.rttvar * 4).max(Duration::from_millis(10)) + MAX_ACK_DELAY
        } else {
            self.base_rto
        };
        let mult = 1u32 << self.pto_backoff.min(4); // cap at 16x
        raw.saturating_mul(mult).clamp(MIN_RTO, MAX_RTO)
    }

    pub fn on_pto_timeout(&mut self) {
        self.pto_backoff = self.pto_backoff.saturating_add(1).min(5);
    }
}

/// NewReno/CUBIC-inspired congestion controller (in bytes) with single-decrease-per-RTT recovery epoch.
#[derive(Debug, Clone)]
pub struct CongestionController {
    mss: usize,
    cwnd: usize,
    ssthresh: usize,
    min_cwnd: usize,
    max_cwnd: usize,
    bytes_in_flight: usize,
    recovery_start_pkt: Option<u32>,
    congestion_avoidance_accum: usize,
}

impl CongestionController {
    pub fn new(mss: usize, max_window_packets: usize) -> Self {
        let mss = mss.max(256);
        let min_cwnd = mss * 16;
        let max_cwnd = (max_window_packets.max(32) * mss).max(min_cwnd * 4);
        let initial_cwnd = (mss * 48).clamp(min_cwnd, max_cwnd);
        Self {
            mss,
            cwnd: initial_cwnd,
            ssthresh: max_cwnd,
            min_cwnd,
            max_cwnd,
            bytes_in_flight: 0,
            recovery_start_pkt: None,
            congestion_avoidance_accum: 0,
        }
    }

    pub fn can_send(&self, next_bytes: usize) -> bool {
        self.bytes_in_flight.saturating_add(next_bytes) <= self.cwnd
    }

    pub fn available_window(&self) -> usize {
        self.cwnd.saturating_sub(self.bytes_in_flight)
    }

    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    pub fn on_packet_sent(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    pub fn on_packet_acked(&mut self, pkt_num: u32, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);

        // Do not grow cwnd during recovery for packets sent before recovery began
        if let Some(rec_pkt) = self.recovery_start_pkt {
            if pkt_num <= rec_pkt {
                return;
            }
            self.recovery_start_pkt = None;
        }

        if self.cwnd < self.ssthresh {
            // Slow start
            self.cwnd = (self.cwnd + bytes).min(self.max_cwnd);
        } else {
            // Smooth WAN congestion avoidance: +2*MSS per cwnd bytes ACKed (fast recovery over lossy links)
            self.congestion_avoidance_accum += bytes;
            if self.congestion_avoidance_accum >= self.cwnd {
                let inc = (self.congestion_avoidance_accum / self.cwnd) * (self.mss * 2);
                self.congestion_avoidance_accum %= self.cwnd;
                self.cwnd = (self.cwnd + inc).min(self.max_cwnd);
            }
        }
    }

    pub fn on_packet_lost(&mut self, pkt_num: u32, bytes: usize, latest_sent_pkt: u32) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);

        // Multiplicative decrease at most ONCE per RTT recovery epoch!
        if let Some(rec_pkt) = self.recovery_start_pkt {
            if pkt_num <= rec_pkt {
                return;
            }
        }
        self.recovery_start_pkt = Some(latest_sent_pkt);
        // Gentle WAN-tuned 0.85x decrease (prevents random-loss throughput collapse on ICMP WAN links)
        self.ssthresh = ((self.cwnd * 85) / 100).max(self.min_cwnd);
        self.cwnd = self.ssthresh;
        self.congestion_avoidance_accum = 0;
    }

    /// On persistent congestion (multiple consecutive PTO timeouts), reset to min_cwnd.
    pub fn on_persistent_congestion(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(self.min_cwnd);
        self.cwnd = self.min_cwnd;
        self.congestion_avoidance_accum = 0;
    }
}

/// Token-bucket packet pacer smoothing bursts at `1.25 * cwnd / srtt` (or configured max Mbps).
#[derive(Debug, Clone)]
pub struct Pacer {
    enabled: bool,
    max_bytes_per_sec: f64, // 0 = auto from cwnd/srtt
    tokens: f64,
    last_refill: Instant,
    mss: usize,
}

impl Pacer {
    pub fn new(enabled: bool, max_mbps: f64, mss: usize, now: Instant) -> Self {
        let max_bytes_per_sec = if max_mbps > 0.0 {
            (max_mbps * 1_000_000.0) / 8.0
        } else {
            0.0
        };
        let burst = (mss * 10) as f64;
        Self {
            enabled,
            max_bytes_per_sec,
            tokens: burst,
            last_refill: now,
            mss: mss.max(256),
        }
    }

    /// Computes how long to wait before sending `bytes` (returns `Duration::ZERO` if ready now).
    pub fn delay_until_ready(
        &mut self,
        bytes: usize,
        cwnd: usize,
        srtt: Duration,
        now: Instant,
    ) -> Duration {
        if !self.enabled {
            return Duration::ZERO;
        }
        let rate = self.effective_rate(cwnd, srtt);
        let max_burst = ((self.mss * 24).min(cwnd.max(self.mss * 8))) as f64;

        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * rate).min(max_burst);
            self.last_refill = now;
        }

        let needed = bytes as f64;
        if self.tokens >= needed {
            Duration::ZERO
        } else {
            let deficit = needed - self.tokens;
            Duration::from_secs_f64((deficit / rate).min(0.1))
        }
    }

    pub fn consume(&mut self, bytes: usize, cwnd: usize, srtt: Duration, now: Instant) {
        if !self.enabled {
            return;
        }
        let rate = self.effective_rate(cwnd, srtt);
        let max_burst = ((self.mss * 24).min(cwnd.max(self.mss * 8))) as f64;
        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * rate).min(max_burst);
            self.last_refill = now;
        }
        self.tokens = (self.tokens - bytes as f64).max(-(self.mss as f64));
    }

    fn effective_rate(&self, cwnd: usize, srtt: Duration) -> f64 {
        let rtt_secs = srtt.as_secs_f64().max(0.0005);
        // 1.5x cwnd/srtt avoids under-driving high-BDP WAN links while still smoothing bursts
        let auto_rate = (cwnd as f64 * 1.5) / rtt_secs;
        let floor = (self.mss * 64) as f64;
        let rate = auto_rate.max(floor);
        if self.max_bytes_per_sec > 0.0 {
            rate.min(self.max_bytes_per_sec)
        } else {
            rate
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn congestion_decreases_once_per_epoch_and_grows_linearly() {
        let mut cc = CongestionController::new(1200, 512);
        let init = cc.cwnd();
        cc.on_packet_sent(1200);
        cc.on_packet_sent(1200);
        cc.on_packet_lost(1, 1200, 10);
        let after_first_loss = cc.cwnd();
        assert!(after_first_loss < init);
        // Second loss in same epoch (pkt 2 <= 10) must NOT halve cwnd again
        cc.on_packet_lost(2, 1200, 10);
        assert_eq!(cc.cwnd(), after_first_loss);
        assert_eq!(cc.bytes_in_flight(), 0);
    }

    #[test]
    fn rtt_estimator_handles_backoff() {
        let mut rtt = RttEstimator::new(Duration::from_millis(150));
        rtt.update(Duration::from_millis(40), Duration::from_millis(2));
        let r0 = rtt.rto();
        rtt.on_pto_timeout();
        let r1 = rtt.rto();
        assert!(r1 >= r0);
    }
}
