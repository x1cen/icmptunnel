# icmptunnel v2.0 — Rust Architecture & Design Decisions

This document captures the architectural decisions (ADRs), domain glossary, wire protocol specification, and audit remediation summary for the pure-Rust rewrite of `icmptunnel`.

## Architecture Decision Records (ADRs)

### ADR-001: QUIC-Inspired Per-Stream Multiplexed Reliable Transport over ICMP
- **Context**: The legacy Go implementation used a single session-wide `uint32` sequence number across all multiplexed streams. Dropping a packet for a closed stream, hitting a send error, or exceeding retry limits permanently froze `NextRecvSeq` for every stream in the session (head-of-line deadlock). Concurrent sender workers also assigned `SeqNum` *after* queueing, reordering TCP bytes within the same stream.
- **Decision**: Separate **transport packet numbers** (`pkt_num: u32`, strictly monotonic per transmission) from **per-stream byte offsets** (`offset: u64` varint in `StreamData` frames). Every stream owns an independent `StreamRecvBuffer` (`BTreeMap<u64, Bytes>`) and `StreamSendQueue` governed by per-stream credit-based flow control (`StreamWindow`).
- **Consequences**:
  - Zero cross-stream head-of-line blocking under packet loss.
  - Closing or resetting one stream never stalls any sibling stream.
  - Retransmitted frames receive a brand-new `pkt_num`, eliminating Karn's algorithm ambiguity and AEAD nonce reuse.
  - Multiple control, ACK, and stream frames coalesce into a single MTU-bounded ICMP packet via fair round-robin scheduling.

### ADR-002: Per-Session HKDF-SHA256 Keys & Deterministic 96-Bit AEAD Nonces
- **Context**: Using a static PSK with random 96-bit nonces in AES-256-GCM / ChaCha20-Poly1305 hits NIST SP 800-38D nonce collision limits under high packet rates, and failed to bind outer header metadata.
- **Decision**: Perform a 2-RTT stateless-cookie HMAC-SHA256 challenge-response handshake (`AuthHello` → `AuthChallenge` → `AuthVerify` → `AuthOk`), deriving separate client-to-server (`c2s_key`, `c2s_iv`), server-to-client (`s2c_key`, `s2c_iv`), and `resume_key` via HKDF-SHA256. Data packets construct deterministic nonces (`iv XOR (dir || epoch || pkt_num)`) with the 12-byte `OuterHeader` authenticated as AEAD AAD.
- **Consequences**: Zero nonce collision risk across billions of packets, only 16-byte AEAD tag overhead on data packets, and full protection against header tampering and cross-session replay.

### ADR-003: Non-Blocking Epoll Raw ICMP Socket & NAT Slot Replenishment
- **Context**: Blocking on `GetICMPSlot()` in shared server sender workers caused circular server-wide deadlocks on asymmetric downloads, while per-packet `SO_RCVTIMEO` syscalls, global `sendMu`, and 10ms stream read-deadline busy-polling burned CPU.
- **Decision**: Wrap a non-blocking `socket2::Socket` (`IP_HDRINCL`) in `tokio::io::unix::AsyncFd` with a dedicated reader task, zero global send lock, and true epoll-driven destination TCP/UDP tasks. Server sessions maintain a bounded non-blocking ring of client `(icmp_id, icmp_seq)` NAT slots and set `FLAG_MORE_DATA` when downlink data remains queued, prompting the client to emit lightweight `Poll` Echo Requests to replenish NAT state.
- **Consequences**: Zero circular deadlocks, 0% CPU usage on idle streams, and high asymmetric downlink throughput behind stateful NATs and across internet paths.

### ADR-004: Symmetric Framing Pipeline & Bounded Resource Controls
- **Context**: Legacy outbound and inbound pipelines inverted encryption and evasion/fragmentation ordering, used unbounded LZ4 decompression and fragment buffers, and ignored `limits.*` and `egress` policies.
- **Decision**: Enforce exact mirror pipelines:
  - Outbound: `Frames → Optional LZ4 → AEAD/XOR → OuterHeader(+CRC) → Evasion(Pad → AdaptiveSize → Fragment) → Optional SpoofHeader → ICMP`
  - Inbound: `ICMP → Optional SpoofHeader → Evasion(Defrag[TTL+bounded] → Unresize → Unpad) → OuterHeader(+CRC) → AEAD/XOR → Bounded LZ4(≤64KiB) → Frames`
  Enforce `max_sessions`, `max_streams_per_session`, `max_pps`, and destination `egress` CIDR/private-IP policies.

## Domain Glossary

| Term | Rust Type / Module | Meaning |
|---|---|---|
| Outer Envelope | `protocol::packet::OuterHeader` | 12-byte unencrypted header (`magic\|kind`, `flags`, `session_id`, `pkt_num`, `payload_len`) authenticated as AEAD AAD |
| Frame | `protocol::frame::Frame` | Multiplexed inner unit (`StreamOpen`, `StreamData`, `StreamFin`, `StreamReset`, `StreamWindow`, `Ack`, `Ping`/`Pong`, `Poll`, `Auth*`, `Diag*`) |
| Session Core | `transport::session::SessionCore` | Sans-I/O multiplexed ARQ, SACK, fair round-robin packer, congestion control, and NAT slot state machine |
| Stream Buffer | `transport::stream::StreamRecvBuffer` | Per-stream out-of-order byte-offset reassembler with strict receive-window credit enforcement |
| Congestion & Pacing | `transport::congestion::{RttEstimator, CongestionController, Pacer}` | RFC 9002 SRTT/PTO, single-decrease-per-RTT cwnd, and token-bucket burst pacer |
| Tunnel Stream | `tunnel::TunnelStream` | Async bidirectional handle bridging SOCKS5 / TCP / UDP forwarders to `SessionCore` |
