use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::error::{Result, TunnelError};
use crate::protocol::{
    encode_frames, Frame, StreamProto, FLAG_ACK_ELICITING, FLAG_MORE_DATA, MAX_SACK_RANGES,
};
use crate::transport::congestion::{CongestionController, Pacer, RttEstimator};
use crate::transport::stream::{StreamLifecycle, StreamRecvBuffer, StreamSendQueue};

const PACKET_LOSS_THRESHOLD: u32 = 12; // Jitter/reordering-resilient packet-threshold loss detection
const ACK_DELAY_TARGET: Duration = Duration::from_millis(5);
const ACK_ELICITING_THRESHOLD: u32 = 2;
const DUP_ACK_MIN_INTERVAL: Duration = Duration::from_millis(15);
const MAX_NAT_SLOTS: usize = 512;
const MAX_RECV_RANGES: usize = 64;
pub const MAX_STREAM_SEND_BUFFER: usize = 2 * 1024 * 1024; // 2 MiB local backpressure cap per stream
pub const PKT_NUM_REKEY_SOFT_LIMIT: u32 = 1 << 30;
const PKT_NUM_REKEY_HARD_LIMIT: u32 = PKT_NUM_REKEY_SOFT_LIMIT + 16_384;

/// Events emitted by `SessionCore` to the surrounding async tunnel runtime (`client.rs` / `server.rs`).
#[derive(Debug, Clone)]
pub enum SessionEvent {
    StreamOpenRequested {
        stream_id: u16,
        proto: StreamProto,
        dest: String,
    },
    StreamOpened {
        stream_id: u16,
    },
    StreamOpenFailed {
        stream_id: u16,
        code: u8,
        reason: String,
    },
    StreamData {
        stream_id: u16,
        data: Bytes,
    },
    StreamFin {
        stream_id: u16,
    },
    StreamReset {
        stream_id: u16,
        error_code: u16,
    },
    /// Emitted once a gracefully closed (`FIN`/`FIN`) stream has finished draining all in-flight frames
    /// and has been garbage-collected from `SessionCore`.
    StreamClosed {
        stream_id: u16,
    },
    PongReceived {
        seq: u64,
    },
    PollReceived {
        count: u16,
    },
    SendWindowAvailable {
        stream_id: u16,
    },
}

/// Outbound packet ready for encryption, evasion, and ICMP transmission.
#[derive(Debug, Clone)]
pub struct OutboundPacket {
    pub pkt_num: u32,
    pub flags: u8,
    pub body: Vec<u8>,
    pub icmp_slot: Option<(u16, u16)>,
    /// Per-stream bytes popped from `StreamSendQueue` into this packet (for releasing backpressure permits).
    pub drained_streams: Vec<(u16, usize)>,
}

struct InFlightPacket {
    sent_at: Instant,
    wire_bytes: usize,
    ack_eliciting: bool,
    frames: Vec<Frame>,
}

struct StreamState {
    lifecycle: StreamLifecycle,
    open_acked: bool,
    local_fin_requested: bool,
    fin_emitted: bool,
    recv: StreamRecvBuffer,
    send: StreamSendQueue,
    in_rr: bool,
    /// Number of unacknowledged frames in `inflight` or `retransmit_data` belonging to this stream.
    unacked_tx_frames: usize,
}

/// Tracks received packet numbers for both anti-replay AND SACK generation (capped & O(log K)).
#[derive(Debug, Default)]
struct RecvPktTracker {
    /// Sorted, non-overlapping inclusive ranges `(start, end)`.
    ranges: Vec<(u32, u32)>,
    largest_received: u32,
    largest_received_at: Option<Instant>,
    has_received: bool,
}

impl RecvPktTracker {
    /// Records `pkt_num`. Returns `(is_duplicate, created_gap)`.
    fn record(&mut self, pkt_num: u32, now: Instant) -> (bool, bool) {
        if pkt_num == 0 {
            return (true, false);
        }
        if !self.has_received {
            self.has_received = true;
            self.largest_received = pkt_num;
            self.largest_received_at = Some(now);
            self.ranges.push((pkt_num, pkt_num));
            return (false, pkt_num > 1);
        }

        for &(s, e) in &self.ranges {
            if pkt_num >= s && pkt_num <= e {
                return (true, false);
            }
        }
        if let Some(&(min_s, _)) = self.ranges.first() {
            if pkt_num < min_s && self.largest_received.saturating_sub(pkt_num) > 16_384 {
                return (true, false);
            }
        }

        let created_gap = pkt_num > self.largest_received.saturating_add(1);
        if pkt_num > self.largest_received {
            self.largest_received = pkt_num;
            self.largest_received_at = Some(now);
        }

        self.ranges.push((pkt_num, pkt_num));
        self.ranges.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        if merged.len() > MAX_RECV_RANGES {
            let drain_count = merged.len() - MAX_RECV_RANGES;
            merged.drain(0..drain_count);
        }
        self.ranges = merged;
        (false, created_gap)
    }

    fn build_ack_frame(&self, now: Instant) -> Option<Frame> {
        if !self.has_received {
            return None;
        }
        let ack_delay_us = self
            .largest_received_at
            .map_or(0, |t| now.saturating_duration_since(t).as_micros() as u32);
        let skip = self.ranges.len().saturating_sub(MAX_SACK_RANGES);
        let ranges = self.ranges[skip..].to_vec();
        Some(Frame::Ack {
            largest_acked: self.largest_received,
            ack_delay_us,
            ranges,
        })
    }
}

fn frame_stream_id(frame: &Frame) -> Option<u16> {
    match frame {
        Frame::StreamOpen { stream_id, .. }
        | Frame::StreamOpenAck { stream_id, .. }
        | Frame::StreamOpenFail { stream_id, .. }
        | Frame::StreamData { stream_id, .. }
        | Frame::StreamFin { stream_id, .. }
        | Frame::StreamReset { stream_id, .. }
        | Frame::StreamWindow { stream_id, .. } => Some(*stream_id),
        _ => None,
    }
}

/// Sans-I/O QUIC-inspired multiplexed session state machine.
pub struct SessionCore {
    session_id: u32,
    is_server: bool,
    max_body_bytes: usize,
    stream_window_bytes: u64,
    max_streams: usize,

    next_pkt_num: u32,
    next_stream_id: u16,
    inflight: BTreeMap<u32, InFlightPacket>,
    largest_acked_sent: u32,

    recv_tracker: RecvPktTracker,
    ack_eliciting_since_ack: u32,
    ack_deadline: Option<Instant>,
    force_ack: bool,
    last_dup_ack_at: Option<Instant>,

    rtt: RttEstimator,
    cc: CongestionController,
    pacer: Pacer,

    streams: HashMap<u16, StreamState>,
    rr_queue: VecDeque<u16>,
    control_queue: VecDeque<Frame>,
    retransmit_data: VecDeque<(u16, u64, Bytes)>,
    pending_reaped_streams: Vec<u16>,

    nat_slots: VecDeque<(u16, u16, Instant)>,
    last_icmp_id: u16,
    last_icmp_seq: u16,

    last_rx_at: Instant,
    last_tx_at: Instant,
    consecutive_ptos: u32,

    // Metrics
    pub packets_sent: u64,
    pub packets_received: u64,
    pub packets_retransmitted: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

impl SessionCore {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: u32,
        is_server: bool,
        max_body_bytes: usize,
        window_packets: usize,
        stream_window_bytes: u64,
        max_streams: usize,
        initial_rto: Duration,
        pacing_enabled: bool,
        max_pacing_mbps: f64,
        now: Instant,
    ) -> Self {
        let max_body = max_body_bytes.max(128);
        let mss = max_body.max(256);
        Self {
            session_id,
            is_server,
            max_body_bytes: max_body,
            stream_window_bytes: stream_window_bytes.max(32 * 1024),
            max_streams: max_streams.max(1),
            next_pkt_num: 1,
            next_stream_id: if is_server { 2 } else { 1 },
            inflight: BTreeMap::new(),
            largest_acked_sent: 0,
            recv_tracker: RecvPktTracker::default(),
            ack_eliciting_since_ack: 0,
            ack_deadline: None,
            force_ack: false,
            last_dup_ack_at: None,
            rtt: RttEstimator::new(initial_rto),
            cc: CongestionController::new(mss, window_packets),
            pacer: Pacer::new(pacing_enabled, max_pacing_mbps, mss, now),
            streams: HashMap::new(),
            rr_queue: VecDeque::new(),
            control_queue: VecDeque::new(),
            retransmit_data: VecDeque::new(),
            pending_reaped_streams: Vec::new(),
            nat_slots: VecDeque::with_capacity(MAX_NAT_SLOTS),
            last_icmp_id: (session_id & 0xFFFF).max(1) as u16,
            last_icmp_seq: 1,
            last_rx_at: now,
            last_tx_at: now,
            consecutive_ptos: 0,
            packets_sent: 0,
            packets_received: 0,
            packets_retransmitted: 0,
            bytes_tx: 0,
            bytes_rx: 0,
        }
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    pub fn cwnd(&self) -> usize {
        self.cc.cwnd()
    }

    pub fn srtt(&self) -> Duration {
        self.rtt.srtt()
    }

    pub fn last_rx_at(&self) -> Instant {
        self.last_rx_at
    }

    /// Explicitly refreshes session liveness (e.g. after authenticated `ResumeOk`).
    pub fn touch_rx(&mut self, now: Instant) {
        self.last_rx_at = now;
        self.consecutive_ptos = 0;
    }

    /// Returns true when the monotonic packet number is approaching the AEAD safety threshold
    /// and the caller should trigger a fresh re-handshake to derive fresh keys.
    pub fn needs_rekey(&self) -> bool {
        self.next_pkt_num >= PKT_NUM_REKEY_SOFT_LIMIT
    }

    /// Drains IDs of gracefully closed streams that have been garbage-collected.
    pub fn drain_reaped_streams(&mut self) -> Vec<u16> {
        std::mem::take(&mut self.pending_reaped_streams)
    }

    /// Records a client `(icmp_id, icmp_seq)` pair into the bounded non-blocking NAT slot ring.
    pub fn push_nat_slot(&mut self, icmp_id: u16, icmp_seq: u16, now: Instant) {
        self.last_icmp_id = icmp_id;
        self.last_icmp_seq = icmp_seq;
        if self.nat_slots.len() >= MAX_NAT_SLOTS {
            self.nat_slots.pop_front();
        }
        self.nat_slots.push_back((icmp_id, icmp_seq, now));
    }

    /// Pops the freshest NAT slot without ever blocking. Falls back to latest `(id, seq)`.
    pub fn pop_nat_slot(&mut self, now: Instant) -> (u16, u16) {
        while let Some(&(_, _, ts)) = self.nat_slots.front() {
            if now.saturating_duration_since(ts) > Duration::from_secs(15) {
                self.nat_slots.pop_front();
            } else {
                break;
            }
        }
        if let Some((id, seq, _)) = self.nat_slots.pop_back() {
            (id, seq)
        } else {
            (self.last_icmp_id, self.last_icmp_seq)
        }
    }

    /// Allocates a collision-free StreamID and initiates `StreamOpen`.
    pub fn open_stream(&mut self, proto: StreamProto, dest: String) -> Result<u16> {
        if self.streams.len() >= self.max_streams {
            return Err(TunnelError::LimitExceeded(format!(
                "max streams ({}) reached",
                self.max_streams
            )));
        }
        let mut attempts = 0usize;
        let stream_id = loop {
            let candidate = self.next_stream_id;
            self.next_stream_id = self.next_stream_id.wrapping_add(2);
            if self.next_stream_id == 0 {
                self.next_stream_id = if self.is_server { 2 } else { 1 };
            }
            if candidate != 0 && !self.streams.contains_key(&candidate) {
                break candidate;
            }
            attempts += 1;
            if attempts > 32_768 {
                return Err(TunnelError::LimitExceeded("no free stream IDs".into()));
            }
        };

        self.streams.insert(
            stream_id,
            StreamState {
                lifecycle: StreamLifecycle::Connecting,
                open_acked: false,
                local_fin_requested: false,
                fin_emitted: false,
                recv: StreamRecvBuffer::new(self.stream_window_bytes),
                send: StreamSendQueue::new(self.stream_window_bytes),
                in_rr: false,
                unacked_tx_frames: 0,
            },
        );
        self.control_queue.push_back(Frame::StreamOpen {
            stream_id,
            proto,
            dest,
        });
        Ok(stream_id)
    }

    /// Server accepts an inbound stream request after dialing destination.
    /// Returns `false` if the stream was already reset/removed before dialing finished.
    pub fn accept_stream(&mut self, stream_id: u16) -> bool {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if st.lifecycle == StreamLifecycle::Connecting && !st.open_acked {
                st.lifecycle = StreamLifecycle::Open;
                st.open_acked = true;
                self.control_queue.push_back(Frame::StreamOpenAck {
                    stream_id,
                    initial_window: st.recv.advertised_max_data(),
                });
                return true;
            }
        }
        false
    }

    /// Server rejects an inbound stream request if it is still in `Connecting`.
    pub fn reject_stream(&mut self, stream_id: u16, code: u8, reason: String) {
        let should_reject = self
            .streams
            .get(&stream_id)
            .is_some_and(|st| st.lifecycle == StreamLifecycle::Connecting && !st.open_acked);
        if should_reject {
            self.streams.remove(&stream_id);
            self.control_queue.push_back(Frame::StreamOpenFail {
                stream_id,
                code,
                reason,
            });
        }
    }

    pub fn stream_can_queue(&self, stream_id: u16) -> bool {
        self.streams
            .get(&stream_id)
            .is_some_and(|st| st.send.queued_bytes() < MAX_STREAM_SEND_BUFFER)
    }

    /// Queues outbound application bytes for `stream_id` (enforcing defense-in-depth cap).
    pub fn queue_stream_data(&mut self, stream_id: u16, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let st = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| TunnelError::Stream {
                stream_id,
                message: "stream not found".into(),
            })?;
        if st.send.queued_bytes().saturating_add(data.len()) > MAX_STREAM_SEND_BUFFER * 2 {
            return Err(TunnelError::LimitExceeded(format!(
                "stream {stream_id} send buffer cap exceeded"
            )));
        }
        st.send.push(data);
        if st.open_acked && !st.in_rr {
            st.in_rr = true;
            self.rr_queue.push_back(stream_id);
        }
        Ok(())
    }

    /// Requests graceful half-close (FIN) on `stream_id`.
    pub fn finish_stream(&mut self, stream_id: u16) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            st.local_fin_requested = true;
            st.send.request_fin();
            if st.fin_emitted {
                st.lifecycle = StreamLifecycle::Closed;
            } else if st.lifecycle == StreamLifecycle::Open {
                st.lifecycle = StreamLifecycle::HalfClosedLocal;
            }
            if st.open_acked && !st.in_rr {
                st.in_rr = true;
                self.rr_queue.push_back(stream_id);
            }
        }
        self.try_reap_stream(stream_id);
    }

    /// Immediately resets and removes `stream_id`.
    pub fn reset_stream(&mut self, stream_id: u16, error_code: u16) {
        if self.streams.remove(&stream_id).is_some() {
            self.control_queue.push_back(Frame::StreamReset {
                stream_id,
                error_code,
            });
        }
    }

    pub fn remove_stream(&mut self, stream_id: u16) {
        self.streams.remove(&stream_id);
    }

    /// Reaps a `Closed` stream once both halves have FIN'd and zero frames remain in
    /// `inflight`, `retransmit_data`, or `control_queue`.
    fn try_reap_stream(&mut self, stream_id: u16) {
        let ready_in_state = self.streams.get(&stream_id).is_some_and(|st| {
            st.local_fin_requested
                && st.fin_emitted
                && st.send.is_fin_sent()
                && st.send.queued_bytes() == 0
                && st.unacked_tx_frames == 0
        });
        if !ready_in_state {
            return;
        }
        let has_pending_frames = self
            .retransmit_data
            .iter()
            .any(|(sid, _, _)| *sid == stream_id)
            || self
                .control_queue
                .iter()
                .any(|f| frame_stream_id(f) == Some(stream_id));
        if !has_pending_frames {
            self.streams.remove(&stream_id);
            self.pending_reaped_streams.push(stream_id);
        }
    }

    /// Notifies `SessionCore` that the local application has consumed `bytes` from `stream_id`,
    /// potentially emitting a `StreamWindow` credit update.
    pub fn on_stream_consumed(&mut self, stream_id: u16, bytes: u64) {
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if let Some(new_max) = st.recv.on_app_consumed(bytes) {
                self.control_queue.push_back(Frame::StreamWindow {
                    stream_id,
                    max_data: new_max,
                });
            }
        }
    }

    pub fn queue_ping(&mut self, seq: u64) {
        self.control_queue.push_back(Frame::Ping { seq });
    }

    pub fn queue_poll(&mut self, count: u16) {
        self.control_queue.push_back(Frame::Poll { count });
    }

    pub fn has_pending_work(&self, now: Instant) -> bool {
        if self.force_ack {
            return true;
        }
        if let Some(dl) = self.ack_deadline {
            if now >= dl {
                return true;
            }
        }
        if !self.control_queue.is_empty() || !self.retransmit_data.is_empty() {
            return true;
        }
        self.has_rr_stream_work()
    }

    /// Processes a decoded inbound packet (`pkt_num`, `frames`) and emits application events.
    pub fn on_packet_received(
        &mut self,
        pkt_num: u32,
        frames: Vec<Frame>,
        now: Instant,
    ) -> Vec<SessionEvent> {
        let (is_dup, created_gap) = self.recv_tracker.record(pkt_num, now);
        let mut events = Vec::new();

        if is_dup {
            // Rate-limit duplicate re-ACKs to prevent ACK amplification; do NOT refresh liveness!
            let allow_dup_ack = self
                .last_dup_ack_at
                .is_none_or(|prev| now.saturating_duration_since(prev) >= DUP_ACK_MIN_INTERVAL);
            if allow_dup_ack {
                self.force_ack = true;
                self.last_dup_ack_at = Some(now);
            }
            return events;
        }

        // Only fresh non-duplicate packets refresh liveness and reset persistent congestion backoff.
        self.last_rx_at = now;
        self.consecutive_ptos = 0;
        self.packets_received += 1;

        let mut ack_eliciting = false;
        for frame in frames {
            if frame.is_ack_eliciting() {
                ack_eliciting = true;
            }
            match frame {
                Frame::Ack {
                    largest_acked,
                    ack_delay_us,
                    ranges,
                } => {
                    self.process_ack(
                        largest_acked,
                        Duration::from_micros(u64::from(ack_delay_us)),
                        &ranges,
                        now,
                    );
                }
                Frame::Ping { seq } => {
                    self.control_queue.push_back(Frame::Pong { seq });
                }
                Frame::Pong { seq } => {
                    events.push(SessionEvent::PongReceived { seq });
                }
                Frame::Poll { count } => {
                    events.push(SessionEvent::PollReceived { count });
                }
                Frame::StreamOpen {
                    stream_id,
                    proto,
                    dest,
                } => {
                    if let Some(st) = self.streams.get(&stream_id) {
                        // Idempotent: re-ACK if already accepted (in ANY post-Connecting state!)
                        if st.open_acked {
                            self.control_queue.push_back(Frame::StreamOpenAck {
                                stream_id,
                                initial_window: st.recv.advertised_max_data(),
                            });
                        }
                    } else if self.streams.len() >= self.max_streams {
                        self.control_queue.push_back(Frame::StreamOpenFail {
                            stream_id,
                            code: 2,
                            reason: "max streams exceeded".into(),
                        });
                    } else {
                        self.streams.insert(
                            stream_id,
                            StreamState {
                                lifecycle: StreamLifecycle::Connecting,
                                open_acked: false,
                                local_fin_requested: false,
                                fin_emitted: false,
                                recv: StreamRecvBuffer::new(self.stream_window_bytes),
                                send: StreamSendQueue::new(self.stream_window_bytes),
                                in_rr: false,
                                unacked_tx_frames: 0,
                            },
                        );
                        events.push(SessionEvent::StreamOpenRequested {
                            stream_id,
                            proto,
                            dest,
                        });
                    }
                }
                Frame::StreamOpenAck {
                    stream_id,
                    initial_window,
                } => {
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        st.send.update_peer_window(initial_window);
                        if !st.open_acked {
                            st.open_acked = true;
                            if st.lifecycle == StreamLifecycle::Connecting {
                                st.lifecycle = StreamLifecycle::Open;
                            }
                            if !st.in_rr
                                && (st.send.has_sendable_data() || st.send.should_send_fin())
                            {
                                st.in_rr = true;
                                self.rr_queue.push_back(stream_id);
                            }
                            events.push(SessionEvent::StreamOpened { stream_id });
                        }
                    }
                }
                Frame::StreamOpenFail {
                    stream_id,
                    code,
                    reason,
                } => {
                    if self.streams.remove(&stream_id).is_some() {
                        events.push(SessionEvent::StreamOpenFailed {
                            stream_id,
                            code,
                            reason,
                        });
                    }
                }
                Frame::StreamData {
                    stream_id,
                    offset,
                    data,
                } => {
                    self.bytes_rx += data.len() as u64;
                    let mut should_reap = false;
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        match st.recv.push_data(stream_id, offset, data) {
                            Ok(()) => {
                                while let Some(chunk) = st.recv.pop_ready() {
                                    events.push(SessionEvent::StreamData {
                                        stream_id,
                                        data: chunk,
                                    });
                                }
                                if st.recv.fin_reached() && !st.fin_emitted {
                                    st.fin_emitted = true;
                                    st.lifecycle = if st.local_fin_requested {
                                        StreamLifecycle::Closed
                                    } else {
                                        StreamLifecycle::HalfClosedRemote
                                    };
                                    events.push(SessionEvent::StreamFin { stream_id });
                                    should_reap = st.local_fin_requested;
                                }
                            }
                            Err(_) => {
                                self.streams.remove(&stream_id);
                                self.control_queue.push_back(Frame::StreamReset {
                                    stream_id,
                                    error_code: 3,
                                });
                                events.push(SessionEvent::StreamReset {
                                    stream_id,
                                    error_code: 3,
                                });
                            }
                        }
                    }
                    if should_reap {
                        self.try_reap_stream(stream_id);
                    }
                }
                Frame::StreamFin {
                    stream_id,
                    final_offset,
                } => {
                    let mut should_reap = false;
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        st.recv.push_fin(final_offset);
                        while let Some(chunk) = st.recv.pop_ready() {
                            events.push(SessionEvent::StreamData {
                                stream_id,
                                data: chunk,
                            });
                        }
                        if st.recv.fin_reached() && !st.fin_emitted {
                            st.fin_emitted = true;
                            st.lifecycle = if st.local_fin_requested {
                                StreamLifecycle::Closed
                            } else {
                                StreamLifecycle::HalfClosedRemote
                            };
                            events.push(SessionEvent::StreamFin { stream_id });
                            should_reap = st.local_fin_requested;
                        }
                    }
                    if should_reap {
                        self.try_reap_stream(stream_id);
                    }
                }
                Frame::StreamReset {
                    stream_id,
                    error_code,
                } => {
                    if self.streams.remove(&stream_id).is_some() {
                        events.push(SessionEvent::StreamReset {
                            stream_id,
                            error_code,
                        });
                    }
                }
                Frame::StreamWindow {
                    stream_id,
                    max_data,
                } => {
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        let had_sendable = st.send.has_sendable_data();
                        st.send.update_peer_window(max_data);
                        if !had_sendable
                            && st.open_acked
                            && st.send.has_sendable_data()
                            && !st.in_rr
                        {
                            st.in_rr = true;
                            self.rr_queue.push_back(stream_id);
                        }
                        events.push(SessionEvent::SendWindowAvailable { stream_id });
                    }
                }
                _ => {}
            }
        }

        // Emit any newly garbage-collected streams so runtime maps stay clean
        for sid in self.drain_reaped_streams() {
            events.push(SessionEvent::StreamClosed { stream_id: sid });
        }

        if ack_eliciting {
            self.ack_eliciting_since_ack += 1;
            if created_gap || self.ack_eliciting_since_ack >= ACK_ELICITING_THRESHOLD {
                self.force_ack = true;
                self.ack_deadline = None;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + ACK_DELAY_TARGET);
            }
        }

        events
    }

    fn process_ack(
        &mut self,
        largest_acked: u32,
        ack_delay: Duration,
        ranges: &[(u32, u32)],
        now: Instant,
    ) {
        if largest_acked > self.largest_acked_sent {
            self.largest_acked_sent = largest_acked;
        }

        let mut newly_acked_largest_sent_at: Option<Instant> = None;
        let mut candidate_reaps = Vec::new();

        for &(start, end) in ranges {
            let keys: Vec<u32> = self.inflight.range(start..=end).map(|(&k, _)| k).collect();
            for k in keys {
                if let Some(pkt) = self.inflight.remove(&k) {
                    if k == largest_acked && pkt.ack_eliciting {
                        newly_acked_largest_sent_at = Some(pkt.sent_at);
                    }
                    self.cc.on_packet_acked(k, pkt.wire_bytes);
                    for f in &pkt.frames {
                        if let Some(sid) = frame_stream_id(f) {
                            if let Some(st) = self.streams.get_mut(&sid) {
                                st.unacked_tx_frames = st.unacked_tx_frames.saturating_sub(1);
                                if st.local_fin_requested
                                    && st.fin_emitted
                                    && st.unacked_tx_frames == 0
                                {
                                    candidate_reaps.push(sid);
                                }
                            }
                        }
                    }
                }
            }
        }

        for sid in candidate_reaps {
            self.try_reap_stream(sid);
        }

        if let Some(sent_at) = newly_acked_largest_sent_at {
            let sample = now.saturating_duration_since(sent_at);
            self.rtt.update(sample, ack_delay);
        }

        self.detect_lost_packets(now);
    }

    /// RFC 9002 packet-threshold + time-threshold loss detection.
    pub fn detect_lost_packets(&mut self, now: Instant) {
        let loss_delay = self.rtt.loss_delay();
        let rto = self.rtt.rto();
        let largest_acked = self.largest_acked_sent;
        let latest_sent = self.next_pkt_num.saturating_sub(1);

        let mut lost_keys = Vec::new();
        for (&pkt_num, pkt) in &self.inflight {
            let pkt_thresh_lost = largest_acked >= pkt_num.saturating_add(PACKET_LOSS_THRESHOLD);
            let time_thresh_lost =
                pkt_num < largest_acked && now.saturating_duration_since(pkt.sent_at) >= loss_delay;
            let rto_lost = now.saturating_duration_since(pkt.sent_at) >= rto;

            if pkt_thresh_lost || time_thresh_lost || rto_lost {
                lost_keys.push((pkt_num, rto_lost));
            } else if pkt_num >= largest_acked && now.saturating_duration_since(pkt.sent_at) < rto {
                break;
            }
        }

        let mut had_rto = false;
        for (pkt_num, is_rto) in lost_keys {
            if let Some(pkt) = self.inflight.remove(&pkt_num) {
                if is_rto {
                    had_rto = true;
                }
                self.cc.on_packet_lost(pkt_num, pkt.wire_bytes, latest_sent);
                self.requeue_lost_frames(pkt.frames);
                self.packets_retransmitted += 1;
            }
        }

        if had_rto {
            self.rtt.on_pto_timeout();
            self.consecutive_ptos += 1;
            if self.consecutive_ptos >= 4 {
                self.cc.on_persistent_congestion();
            }
        }
    }

    fn requeue_lost_frames(&mut self, frames: Vec<Frame>) {
        for frame in frames {
            if let Some(sid) = frame_stream_id(&frame) {
                if let Some(st) = self.streams.get_mut(&sid) {
                    st.unacked_tx_frames = st.unacked_tx_frames.saturating_sub(1);
                }
            }
            match frame {
                Frame::StreamData {
                    stream_id,
                    offset,
                    data,
                } => {
                    if self.streams.contains_key(&stream_id) {
                        self.retransmit_data.push_back((stream_id, offset, data));
                    }
                }
                Frame::StreamOpen { stream_id, .. }
                | Frame::StreamOpenAck { stream_id, .. }
                | Frame::StreamFin { stream_id, .. } => {
                    if self.streams.contains_key(&stream_id) {
                        self.control_queue.push_back(frame);
                    }
                }
                Frame::StreamWindow { stream_id, .. } => {
                    if let Some(st) = self.streams.get(&stream_id) {
                        self.control_queue.push_back(Frame::StreamWindow {
                            stream_id,
                            max_data: st.recv.advertised_max_data(),
                        });
                    }
                }
                Frame::StreamOpenFail { .. } | Frame::StreamReset { .. } => {
                    self.control_queue.push_back(frame);
                }
                Frame::Ack { .. }
                | Frame::Ping { .. }
                | Frame::Pong { .. }
                | Frame::Poll { .. } => {}
                _ => {}
            }
        }
    }

    pub fn next_timeout(&self, now: Instant) -> Option<Instant> {
        let mut earliest: Option<Instant> = self.ack_deadline;

        if let Some((_, oldest)) = self.inflight.first_key_value() {
            let rto_at = oldest.sent_at + self.rtt.rto();
            earliest = Some(earliest.map_or(rto_at, |e| e.min(rto_at)));
        }

        if self.has_pending_work(now) && self.cc.can_send(self.max_body_bytes.min(512)) {
            let srtt = self.rtt.srtt();
            let mut pacer_peek = self.pacer.clone();
            let probe_bytes = self.max_body_bytes.min(512);
            let d = pacer_peek.delay_until_ready(probe_bytes, self.cc.cwnd(), srtt, now);
            let pace_at = now + d;
            earliest = Some(earliest.map_or(pace_at, |e| e.min(pace_at)));
        }

        earliest
    }

    /// Packs the next MTU-bounded outbound packet (coalescing ACK + control + retransmits + fair RR stream data).
    pub fn poll_transmit(&mut self, now: Instant) -> Result<Option<OutboundPacket>> {
        if self.next_pkt_num >= PKT_NUM_REKEY_HARD_LIMIT {
            return Err(TunnelError::Session(
                "packet number space exhausted; session re-handshake required".into(),
            ));
        }

        self.detect_lost_packets(now);

        let ack_due = self.force_ack || self.ack_deadline.is_some_and(|dl| now >= dl);
        let has_data_or_ctrl = !self.control_queue.is_empty()
            || !self.retransmit_data.is_empty()
            || self.has_rr_stream_work();

        if !ack_due && !has_data_or_ctrl {
            return Ok(None);
        }

        let cc_allows_data = self.cc.can_send(self.max_body_bytes.min(512));
        let pacer_ready = self
            .pacer
            .delay_until_ready(
                self.max_body_bytes.min(512),
                self.cc.cwnd(),
                self.rtt.srtt(),
                now,
            )
            .is_zero();

        let mut frames = Vec::new();
        let mut drained_streams: Vec<(u16, usize)> = Vec::new();
        let mut budget = self.max_body_bytes;

        // 1. Piggyback ACK first if due
        if ack_due || (has_data_or_ctrl && self.ack_eliciting_since_ack > 0) {
            if let Some(ack_frame) = self.recv_tracker.build_ack_frame(now) {
                let sz = ack_frame.encoded_len();
                if sz <= budget {
                    budget -= sz;
                    frames.push(ack_frame);
                    self.force_ack = false;
                    self.ack_deadline = None;
                    self.ack_eliciting_since_ack = 0;
                }
            }
        }

        // 2. Pack high-priority control frames.
        // Reverse-path flow-control & lifecycle frames (StreamWindow, StreamReset, StreamOpenAck,
        // StreamOpenFail, Pong, Poll) ALWAYS bypass outbound data cwnd so saturated uplink never
        // starves downlink window credits!
        let allow_all_ctrl = (cc_allows_data || self.inflight.is_empty())
            && (pacer_ready || self.inflight.is_empty());
        if allow_all_ctrl {
            while let Some(front) = self.control_queue.front() {
                let sz = front.encoded_len();
                if sz > budget {
                    if frames.is_empty() {
                        self.control_queue.pop_front();
                    }
                    break;
                }
                if let Some(f) = self.control_queue.pop_front() {
                    budget -= sz;
                    frames.push(f);
                }
            }
        } else {
            let mut idx = 0;
            while idx < self.control_queue.len() {
                let is_unthrottled = matches!(
                    self.control_queue[idx],
                    Frame::Pong { .. }
                        | Frame::Poll { .. }
                        | Frame::StreamWindow { .. }
                        | Frame::StreamReset { .. }
                        | Frame::StreamOpenAck { .. }
                        | Frame::StreamOpenFail { .. }
                );
                if is_unthrottled && self.control_queue[idx].encoded_len() <= budget {
                    if let Some(f) = self.control_queue.remove(idx) {
                        budget -= f.encoded_len();
                        frames.push(f);
                        continue;
                    }
                }
                idx += 1;
            }
        }

        // 3. Pack retransmitted StreamData (highest data priority)
        if allow_all_ctrl {
            while let Some((stream_id, offset, data)) = self.retransmit_data.pop_front() {
                if !self.streams.contains_key(&stream_id) {
                    continue;
                }
                let hdr_len = Frame::stream_data_header_len(offset);
                if budget <= hdr_len {
                    self.retransmit_data.push_front((stream_id, offset, data));
                    break;
                }
                let max_chunk = budget - hdr_len;
                let (take, rem) = if data.len() <= max_chunk {
                    (data, None)
                } else {
                    let head = data.slice(..max_chunk);
                    let tail = data.slice(max_chunk..);
                    (head, Some((offset + max_chunk as u64, tail)))
                };
                if let Some((rem_off, rem_data)) = rem {
                    self.retransmit_data
                        .push_front((stream_id, rem_off, rem_data));
                }
                let f = Frame::StreamData {
                    stream_id,
                    offset,
                    data: take,
                };
                budget -= f.encoded_len();
                frames.push(f);
                if budget < 32 {
                    break;
                }
            }

            // 4. Pack fresh StreamData & StreamFin in Fair Round-Robin across active streams
            let rr_len = self.rr_queue.len();
            let mut visited = 0usize;
            while visited < rr_len && budget >= 24 {
                let Some(stream_id) = self.rr_queue.pop_front() else {
                    break;
                };
                visited += 1;
                let Some(st) = self.streams.get_mut(&stream_id) else {
                    continue;
                };
                if !st.open_acked {
                    st.in_rr = false;
                    continue;
                }

                if st.send.has_sendable_data() {
                    let hdr_len = Frame::stream_data_header_len(st.send.next_send_offset());
                    if budget > hdr_len {
                        let chunk_budget = budget - hdr_len;
                        if let Some((offset, chunk)) = st.send.pop_chunk(chunk_budget) {
                            let chunk_len = chunk.len();
                            self.bytes_tx += chunk_len as u64;
                            drained_streams.push((stream_id, chunk_len));
                            let f = Frame::StreamData {
                                stream_id,
                                offset,
                                data: chunk,
                            };
                            budget = budget.saturating_sub(f.encoded_len());
                            frames.push(f);
                        }
                    }
                }

                if st.send.should_send_fin() && budget >= 14 {
                    if let Some(fin_off) = st.send.take_fin_offset() {
                        let f = Frame::StreamFin {
                            stream_id,
                            final_offset: fin_off,
                        };
                        budget = budget.saturating_sub(f.encoded_len());
                        frames.push(f);
                    }
                }

                if st.send.has_sendable_data() || st.send.should_send_fin() {
                    self.rr_queue.push_back(stream_id);
                } else {
                    st.in_rr = false;
                }
            }
        }

        if frames.is_empty() {
            return Ok(None);
        }

        let body = encode_frames(&frames)?;
        let ack_eliciting = frames.iter().any(Frame::is_ack_eliciting);
        let pkt_num = self.next_pkt_num;
        self.next_pkt_num = self.next_pkt_num.saturating_add(1);

        let mut flags = 0u8;
        if ack_eliciting {
            flags |= FLAG_ACK_ELICITING;
        }
        if self.has_rr_stream_work() || !self.retransmit_data.is_empty() {
            flags |= FLAG_MORE_DATA;
        }

        let wire_bytes = body.len() + 48;
        if ack_eliciting {
            for f in &frames {
                if let Some(sid) = frame_stream_id(f) {
                    if let Some(st) = self.streams.get_mut(&sid) {
                        st.unacked_tx_frames += 1;
                    }
                }
            }
            self.cc.on_packet_sent(wire_bytes);
            self.pacer
                .consume(wire_bytes, self.cc.cwnd(), self.rtt.srtt(), now);
            self.inflight.insert(
                pkt_num,
                InFlightPacket {
                    sent_at: now,
                    wire_bytes,
                    ack_eliciting,
                    frames,
                },
            );
        }

        self.packets_sent += 1;
        self.last_tx_at = now;

        let icmp_slot = if self.is_server {
            Some(self.pop_nat_slot(now))
        } else {
            None
        };

        Ok(Some(OutboundPacket {
            pkt_num,
            flags,
            body,
            icmp_slot,
            drained_streams,
        }))
    }

    fn has_rr_stream_work(&self) -> bool {
        self.rr_queue.iter().any(|id| {
            self.streams.get(id).is_some_and(|st| {
                st.open_acked && (st.send.has_sendable_data() || st.send.should_send_fin())
            })
        })
    }
}
