use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use crate::error::{Result, TunnelError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLifecycle {
    Connecting,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

/// Out-of-order byte-stream reassembler with strict credit-based receive window.
///
/// Guarantees:
/// - Exact in-order TCP byte delivery regardless of ICMP reordering or duplicate retransmissions.
/// - Zero silent byte drops (enforces peer respects `advertised_window`).
/// - Automatic `StreamWindow` credit emission as the local application drains bytes.
pub struct StreamRecvBuffer {
    window_size: u64,
    next_offset: u64,
    consumed_offset: u64,
    advertised_max_data: u64,
    fin_offset: Option<u64>,
    reassembly: BTreeMap<u64, Bytes>,
    ready: VecDeque<Bytes>,
}

impl StreamRecvBuffer {
    pub fn new(window_size: u64) -> Self {
        let win = window_size.max(32 * 1024);
        Self {
            window_size: win,
            next_offset: 0,
            consumed_offset: 0,
            advertised_max_data: win,
            fin_offset: None,
            reassembly: BTreeMap::new(),
            ready: VecDeque::new(),
        }
    }

    pub fn advertised_max_data(&self) -> u64 {
        self.advertised_max_data
    }

    pub fn fin_reached(&self) -> bool {
        self.fin_offset
            .is_some_and(|fin| self.next_offset >= fin && self.ready.is_empty())
    }

    /// Inserts an incoming `(offset, data)` chunk. Idempotent on duplicates/overlaps.
    pub fn push_data(&mut self, stream_id: u16, offset: u64, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| TunnelError::Stream {
                stream_id,
                message: "stream offset overflow".into(),
            })?;

        // Enforce flow-control receive window (allow small slack for in-flight packets)
        if end > self.advertised_max_data.saturating_add(65_536) {
            return Err(TunnelError::Stream {
                stream_id,
                message: format!(
                    "flow control violation: end={end} > advertised={}",
                    self.advertised_max_data
                ),
            });
        }

        // Completely duplicate/already delivered
        if end <= self.next_offset {
            return Ok(());
        }

        // Trim any prefix already delivered
        let (adj_offset, adj_data) = if offset < self.next_offset {
            let skip = (self.next_offset - offset) as usize;
            (self.next_offset, data.slice(skip..))
        } else {
            (offset, data)
        };

        if adj_offset == self.next_offset {
            self.next_offset += adj_data.len() as u64;
            self.ready.push_back(adj_data);
            self.drain_contiguous();
        } else {
            // Store out-of-order segment, keeping longest chunk if same start offset
            let replace = self
                .reassembly
                .get(&adj_offset)
                .is_none_or(|existing| adj_data.len() > existing.len());
            if replace {
                self.reassembly.insert(adj_offset, adj_data);
            }
        }
        Ok(())
    }

    pub fn push_fin(&mut self, final_offset: u64) {
        self.fin_offset = Some(final_offset);
        self.drain_contiguous();
    }

    fn drain_contiguous(&mut self) {
        while let Some((&seg_start, _)) = self.reassembly.first_key_value() {
            if seg_start > self.next_offset {
                break;
            }
            let Some((_, seg)) = self.reassembly.pop_first() else {
                break;
            };
            let seg_end = seg_start + seg.len() as u64;
            if seg_end <= self.next_offset {
                continue;
            }
            let skip = (self.next_offset - seg_start) as usize;
            let fresh = seg.slice(skip..);
            self.next_offset += fresh.len() as u64;
            self.ready.push_back(fresh);
        }
    }

    /// Pops the next contiguous chunk ready for delivery to the local application.
    /// Call `on_app_consumed(bytes)` once the local socket has written/consumed the bytes
    /// to advance flow-control credits (`StreamWindow`).
    pub fn pop_ready(&mut self) -> Option<Bytes> {
        self.ready.pop_front()
    }

    pub fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Marks `bytes` as consumed by the local application and returns an updated `max_data`
    /// credit if >= 25% of the receive window has opened up.
    pub fn on_app_consumed(&mut self, bytes: u64) -> Option<u64> {
        self.consumed_offset += bytes;
        self.maybe_advance_window()
    }

    fn maybe_advance_window(&mut self) -> Option<u64> {
        let target = self.consumed_offset.saturating_add(self.window_size);
        let delta = target.saturating_sub(self.advertised_max_data);
        if delta >= self.window_size / 4 {
            self.advertised_max_data = target;
            Some(target)
        } else {
            None
        }
    }
}

/// Outbound byte queue for a single stream respecting peer's `max_data` credit window.
pub struct StreamSendQueue {
    queued: VecDeque<Bytes>,
    queued_bytes: usize,
    next_send_offset: u64,
    peer_max_data: u64,
    fin_requested: bool,
    fin_sent: bool,
}

impl StreamSendQueue {
    pub fn new(initial_peer_window: u64) -> Self {
        Self {
            queued: VecDeque::new(),
            queued_bytes: 0,
            next_send_offset: 0,
            peer_max_data: initial_peer_window.max(32 * 1024),
            fin_requested: false,
            fin_sent: false,
        }
    }

    pub fn update_peer_window(&mut self, max_data: u64) {
        if max_data > self.peer_max_data {
            self.peer_max_data = max_data;
        }
    }

    pub fn push(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        self.queued_bytes += data.len();
        self.queued.push_back(data);
    }

    pub fn request_fin(&mut self) {
        self.fin_requested = true;
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub fn next_send_offset(&self) -> u64 {
        self.next_send_offset
    }

    pub fn is_fin_sent(&self) -> bool {
        self.fin_sent
    }

    pub fn peer_window_remaining(&self) -> u64 {
        self.peer_max_data.saturating_sub(self.next_send_offset)
    }

    pub fn has_sendable_data(&self) -> bool {
        self.queued_bytes > 0 && self.peer_window_remaining() > 0
    }

    pub fn should_send_fin(&self) -> bool {
        self.fin_requested && !self.fin_sent && self.queued_bytes == 0
    }

    /// Pops up to `max_bytes` respecting `peer_max_data`, returning `(offset, chunk)`.
    pub fn pop_chunk(&mut self, max_bytes: usize) -> Option<(u64, Bytes)> {
        let allowed = (self.peer_window_remaining().min(max_bytes as u64)) as usize;
        if allowed == 0 || self.queued.is_empty() {
            return None;
        }
        let offset = self.next_send_offset;
        let front = self.queued.front_mut()?;
        let chunk = if front.len() <= allowed {
            let taken = self.queued.pop_front()?;
            self.queued_bytes -= taken.len();
            taken
        } else {
            let taken = front.split_to(allowed);
            self.queued_bytes -= taken.len();
            taken
        };
        self.next_send_offset += chunk.len() as u64;
        Some((offset, chunk))
    }

    pub fn take_fin_offset(&mut self) -> Option<u64> {
        if self.should_send_fin() {
            self.fin_sent = true;
            Some(self.next_send_offset)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_out_of_order_and_overlapping_chunks() {
        let mut rx = StreamRecvBuffer::new(64 * 1024);
        rx.push_data(1, 10, Bytes::from_static(b"WORLD")).unwrap();
        rx.push_data(1, 5, Bytes::from_static(b"_____")).unwrap();
        assert!(!rx.has_ready());

        // Overlapping prefix + bridge
        rx.push_data(1, 0, Bytes::from_static(b"HELLO__")).unwrap();
        let mut out = Vec::new();
        while let Some(chunk) = rx.pop_ready() {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, b"HELLO_____WORLD");

        // Duplicate segment is ignored cleanly
        rx.push_data(1, 0, Bytes::from_static(b"HELLO")).unwrap();
        assert!(!rx.has_ready());
    }

    #[test]
    fn enforces_send_window_and_emits_fin() {
        let mut tx = StreamSendQueue::new(32 * 1024);
        tx.push(Bytes::from(vec![7u8; 40_000]));
        tx.request_fin();

        let mut sent = 0usize;
        while let Some((off, chunk)) = tx.pop_chunk(1000) {
            assert_eq!(off as usize, sent);
            sent += chunk.len();
        }
        assert_eq!(sent, 32 * 1024);
        assert!(!tx.has_sendable_data());
        assert!(!tx.should_send_fin());

        // Peer grants more credit
        tx.update_peer_window(64 * 1024);
        while let Some((off, chunk)) = tx.pop_chunk(1000) {
            assert_eq!(off as usize, sent);
            sent += chunk.len();
        }
        assert_eq!(sent, 40_000);
        assert_eq!(tx.take_fin_offset(), Some(40_000));
    }
}
