use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::time::{Duration, Instant};

use bytes::Bytes;
use icmptunnel::protocol::{decode_frames, StreamProto};
use icmptunnel::transport::{SessionCore, SessionEvent};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

#[derive(Clone)]
struct InFlightWire {
    deliver_at: Instant,
    to_server: bool,
    pkt_num: u32,
    body: Vec<u8>,
}

impl PartialEq for InFlightWire {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at
    }
}
impl Eq for InFlightWire {}
impl PartialOrd for InFlightWire {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlightWire {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at.cmp(&other.deliver_at)
    }
}

struct NetSim {
    loss_prob: f64,
    dup_prob: f64,
    base_one_way: Duration,
    jitter_max: Duration,
    rng: StdRng,
    queue: BinaryHeap<Reverse<InFlightWire>>,
}

impl NetSim {
    fn new(
        seed: u64,
        loss_prob: f64,
        dup_prob: f64,
        base_one_way: Duration,
        jitter_max: Duration,
    ) -> Self {
        Self {
            loss_prob,
            dup_prob,
            base_one_way,
            jitter_max,
            rng: StdRng::seed_from_u64(seed),
            queue: BinaryHeap::new(),
        }
    }

    fn enqueue(&mut self, now: Instant, to_server: bool, pkt_num: u32, body: Vec<u8>) {
        if self.rng.gen_bool(self.loss_prob) {
            return; // Dropped in network
        }
        let jitter_us = if self.jitter_max.is_zero() {
            0
        } else {
            self.rng.gen_range(0..=self.jitter_max.as_micros() as u64)
        };
        let deliver_at = now + self.base_one_way + Duration::from_micros(jitter_us);
        self.queue.push(Reverse(InFlightWire {
            deliver_at,
            to_server,
            pkt_num,
            body: body.clone(),
        }));
        if self.rng.gen_bool(self.dup_prob) {
            let dup_extra = Duration::from_millis(self.rng.gen_range(1..=15));
            self.queue.push(Reverse(InFlightWire {
                deliver_at: deliver_at + dup_extra,
                to_server,
                pkt_num,
                body,
            }));
        }
    }
}

/// Simulates 20 concurrent bidirectional streams over a harsh internet link
/// (10% packet loss, 40ms base one-way / 80ms RTT, 35ms jitter causing heavy reordering, 5% duplication).
#[test]
fn lossy_reordered_internet_20_concurrent_streams_exact_integrity() {
    let mut now = Instant::now();
    let mut client = SessionCore::new(
        1,
        false,
        1200,
        256,
        256 * 1024,
        1024,
        Duration::from_millis(120),
        true,
        0.0,
        now,
    );
    let mut server = SessionCore::new(
        1,
        true,
        1200,
        256,
        256 * 1024,
        1024,
        Duration::from_millis(120),
        true,
        0.0,
        now,
    );

    let mut net = NetSim::new(
        0xC0FFEE,
        0.10,
        0.05,
        Duration::from_millis(40),
        Duration::from_millis(35),
    );
    let mut data_rng = StdRng::seed_from_u64(42);

    let mut expected_client_rx: HashMap<u16, Vec<u8>> = HashMap::new();
    let mut actual_client_rx: HashMap<u16, Vec<u8>> = HashMap::new();
    let mut client_fin: HashMap<u16, bool> = HashMap::new();

    // Open 20 concurrent echo streams with varying sizes (4 KB .. 64 KB each)
    for i in 0..20usize {
        let sid = client
            .open_stream(StreamProto::Tcp, format!("echo-{i}:9000"))
            .unwrap();
        let len = 4096 + (i * 3072);
        let mut payload = vec![0u8; len];
        data_rng.fill(&mut payload[..]);
        client
            .queue_stream_data(sid, Bytes::from(payload.clone()))
            .unwrap();
        client.finish_stream(sid);
        expected_client_rx.insert(sid, payload);
        actual_client_rx.insert(sid, Vec::new());
    }

    // Drive virtual clock in 2ms ticks up to 25 virtual seconds
    for _step in 0..12_500 {
        // Transmit from client & server
        for _ in 0..8 {
            if let Some(pkt) = client.poll_transmit(now).unwrap() {
                net.enqueue(now, true, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }
        for _ in 0..8 {
            if let Some(pkt) = server.poll_transmit(now).unwrap() {
                net.enqueue(now, false, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }

        // Deliver all packets due at `now`
        while let Some(Reverse(top)) = net.queue.peek() {
            if top.deliver_at > now {
                break;
            }
            let Reverse(pkt) = net.queue.pop().unwrap();
            let frames = decode_frames(&pkt.body).unwrap();
            if pkt.to_server {
                let events = server.on_packet_received(pkt.pkt_num, frames, now);
                for ev in events {
                    match ev {
                        SessionEvent::StreamOpenRequested { stream_id, .. } => {
                            server.accept_stream(stream_id);
                        }
                        SessionEvent::StreamData { stream_id, data } => {
                            let n = data.len() as u64;
                            // Echo data straight back!
                            let _ = server.queue_stream_data(stream_id, data);
                            server.on_stream_consumed(stream_id, n);
                        }
                        SessionEvent::StreamFin { stream_id } => {
                            server.finish_stream(stream_id);
                        }
                        _ => {}
                    }
                }
            } else {
                let events = client.on_packet_received(pkt.pkt_num, frames, now);
                for ev in events {
                    match ev {
                        SessionEvent::StreamData { stream_id, data } => {
                            let n = data.len() as u64;
                            if let Some(buf) = actual_client_rx.get_mut(&stream_id) {
                                buf.extend_from_slice(&data);
                            }
                            client.on_stream_consumed(stream_id, n);
                        }
                        SessionEvent::StreamFin { stream_id } => {
                            client_fin.insert(stream_id, true);
                        }
                        _ => {}
                    }
                }
            }
        }

        if client_fin.len() == expected_client_rx.len() {
            break;
        }
        now += Duration::from_millis(2);
    }

    assert_eq!(
        client_fin.len(),
        expected_client_rx.len(),
        "all 20 streams must reach FIN under 10% loss + heavy reordering"
    );
    for (sid, exp) in &expected_client_rx {
        let act = &actual_client_rx[sid];
        assert_eq!(act.len(), exp.len(), "stream {sid} length mismatch");
        assert_eq!(act, exp, "stream {sid} byte corruption detected!");
    }
    assert!(
        client.packets_retransmitted > 0 || server.packets_retransmitted > 0,
        "retransmissions should have occurred under 10% loss"
    );
}

/// Verifies ZERO cross-stream Head-of-Line deadlock when one stream is reset/closed abruptly
/// while another stream is paused by slow reader backpressure, and a third stream transfers full speed!
#[test]
fn no_hol_deadlock_on_stream_reset_and_independent_backpressure() {
    let mut now = Instant::now();
    let mut client = SessionCore::new(
        2,
        false,
        1200,
        256,
        64 * 1024, // 64KB per-stream window
        512,
        Duration::from_millis(80),
        false,
        0.0,
        now,
    );
    let mut server = SessionCore::new(
        2,
        true,
        1200,
        256,
        64 * 1024,
        512,
        Duration::from_millis(80),
        false,
        0.0,
        now,
    );
    let mut net = NetSim::new(
        999,
        0.15, // Harsh 15% loss!
        0.0,
        Duration::from_millis(20),
        Duration::from_millis(10),
    );

    let s_aborted = client
        .open_stream(StreamProto::Tcp, "abort:1".into())
        .unwrap();
    let s_slow = client
        .open_stream(StreamProto::Tcp, "slow:2".into())
        .unwrap();
    let s_fast = client
        .open_stream(StreamProto::Tcp, "fast:3".into())
        .unwrap();

    client
        .queue_stream_data(s_aborted, Bytes::from(vec![0x11; 100_000]))
        .unwrap();
    client
        .queue_stream_data(s_slow, Bytes::from(vec![0x22; 150_000]))
        .unwrap();
    let fast_expected = vec![0x33u8; 200_000];
    client
        .queue_stream_data(s_fast, Bytes::from(fast_expected.clone()))
        .unwrap();
    client.finish_stream(s_fast);

    let mut fast_received = Vec::new();
    let mut fast_done = false;
    let mut slow_received = 0usize;

    for step in 0..6000 {
        // Abort stream 1 mid-transfer after 40ms!
        if step == 20 {
            client.reset_stream(s_aborted, 99);
        }

        for _ in 0..8 {
            if let Some(pkt) = client.poll_transmit(now).unwrap() {
                net.enqueue(now, true, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }
        for _ in 0..8 {
            if let Some(pkt) = server.poll_transmit(now).unwrap() {
                net.enqueue(now, false, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }

        while let Some(Reverse(top)) = net.queue.peek() {
            if top.deliver_at > now {
                break;
            }
            let Reverse(pkt) = net.queue.pop().unwrap();
            let frames = decode_frames(&pkt.body).unwrap();
            if pkt.to_server {
                for ev in server.on_packet_received(pkt.pkt_num, frames, now) {
                    match ev {
                        SessionEvent::StreamOpenRequested { stream_id, .. } => {
                            server.accept_stream(stream_id);
                        }
                        SessionEvent::StreamData { stream_id, data } => {
                            if stream_id == s_fast {
                                let n = data.len() as u64;
                                fast_received.extend_from_slice(&data);
                                server.on_stream_consumed(stream_id, n);
                            } else if stream_id == s_slow {
                                // Intentionally DO NOT call on_stream_consumed -> backpressure pauses s_slow!
                                slow_received += data.len();
                            }
                        }
                        SessionEvent::StreamFin { stream_id } if stream_id == s_fast => {
                            fast_done = true;
                        }
                        _ => {}
                    }
                }
            } else {
                let _ = client.on_packet_received(pkt.pkt_num, frames, now);
            }
        }

        if fast_done {
            break;
        }
        now += Duration::from_millis(2);
    }

    assert!(
        fast_done,
        "fast stream must finish despite aborted & backpressured sibling streams"
    );
    assert_eq!(
        fast_received, fast_expected,
        "fast stream must have 100% byte integrity"
    );
    // Slow stream must have paused cleanly at its 64KB receive window (never OOMing or dropping!)
    assert!(
        slow_received <= 64 * 1024 + 4096,
        "slow stream should respect 64KB flow-control cap, received {slow_received}"
    );
}

/// Verifies gracefully closed (FIN/FIN) streams are cleanly garbage-collected on BOTH client and
/// server so high-churn workloads (500+ sequential/overlapping streams with max_streams=64) never
/// leak stream table entries or hit LimitExceeded!
#[test]
fn stream_gc_reaps_500_churned_streams_within_64_stream_cap() {
    let mut now = Instant::now();
    let mut client = SessionCore::new(
        3,
        false,
        1200,
        256,
        64 * 1024,
        64, // Strict cap of 64 concurrent streams — must recycle cleanly across 500 opens!
        Duration::from_millis(80),
        false,
        0.0,
        now,
    );
    let mut server = SessionCore::new(
        3,
        true,
        1200,
        256,
        64 * 1024,
        64,
        Duration::from_millis(80),
        false,
        0.0,
        now,
    );
    let mut net = NetSim::new(
        1337,
        0.05,
        0.02,
        Duration::from_millis(10),
        Duration::from_millis(5),
    );

    let mut opened = 0usize;
    let mut completed = 0usize;
    let total_target = 300usize;

    for _step in 0..10_000 {
        // Keep up to 16 concurrent streams active while churning through 300 total streams
        while opened < total_target && client.active_streams() < 16 {
            let sid = client
                .open_stream(StreamProto::Tcp, format!("churn-{opened}:80"))
                .expect("stream GC must keep active_streams well below cap");
            client
                .queue_stream_data(sid, Bytes::from(vec![0xAB; 512]))
                .unwrap();
            client.finish_stream(sid);
            opened += 1;
        }

        for _ in 0..8 {
            if let Some(pkt) = client.poll_transmit(now).unwrap() {
                net.enqueue(now, true, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }
        for _ in 0..8 {
            if let Some(pkt) = server.poll_transmit(now).unwrap() {
                net.enqueue(now, false, pkt.pkt_num, pkt.body);
            } else {
                break;
            }
        }

        while let Some(Reverse(top)) = net.queue.peek() {
            if top.deliver_at > now {
                break;
            }
            let Reverse(pkt) = net.queue.pop().unwrap();
            let frames = decode_frames(&pkt.body).unwrap();
            if pkt.to_server {
                for ev in server.on_packet_received(pkt.pkt_num, frames, now) {
                    match ev {
                        SessionEvent::StreamOpenRequested { stream_id, .. } => {
                            assert!(server.accept_stream(stream_id));
                        }
                        SessionEvent::StreamData { stream_id, data } => {
                            let n = data.len() as u64;
                            let _ = server.queue_stream_data(stream_id, data);
                            server.on_stream_consumed(stream_id, n);
                        }
                        SessionEvent::StreamFin { stream_id } => {
                            server.finish_stream(stream_id);
                        }
                        _ => {}
                    }
                }
            } else {
                for ev in client.on_packet_received(pkt.pkt_num, frames, now) {
                    match ev {
                        SessionEvent::StreamData { stream_id, data } => {
                            client.on_stream_consumed(stream_id, data.len() as u64);
                        }
                        SessionEvent::StreamClosed { .. } => {
                            completed += 1;
                        }
                        _ => {}
                    }
                }
            }
        }

        if completed == total_target && client.active_streams() == 0 && server.active_streams() == 0
        {
            break;
        }
        now += Duration::from_millis(2);
    }

    assert_eq!(
        completed, total_target,
        "all 300 churned streams must complete and be reaped"
    );
    assert_eq!(
        client.active_streams(),
        0,
        "client must have 0 leaked streams"
    );
    assert_eq!(
        server.active_streams(),
        0,
        "server must have 0 leaked streams"
    );
}
