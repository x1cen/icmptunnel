# icmptunnel (Rust v2.0)

> High-performance, encrypted ICMP tunnel written in pure Rust — featuring QUIC-inspired per-stream multiplexed reliable transport, credit-based flow control, SOCKS5 proxy, TCP & UDP port forwarding, DPI evasion, and secure ICMP spoofing relay.

## Why v2.0 (Rust Rewrite)

`icmptunnel` v2.0 is a ground-up pure-Rust rewrite designed to eliminate head-of-line deadlocks, high-load data corruption, resource leaks, and slowdowns over real-world internet paths:

- **Zero Cross-Stream Head-of-Line Blocking**: Independent per-stream byte-offset reassembly (`u64` varint offsets) and credit-based receive windows (`StreamWindow`). Packet loss or closing/resetting one stream never stalls any sibling stream.
- **Zero Data Interference or Silent Drops**: Exact in-order reassembly, end-to-end TCP/UDP backpressure, and frame packing (coalescing multiple streams + ACKs into a single MTU-bounded ICMP packet via fair round-robin scheduling).
- **Internet-Grade Congestion Control & Loss Recovery**: RFC 9002 packet-threshold + time-threshold loss detection, single-decrease-per-RTT recovery epochs, token-bucket pacing, and fresh packet numbers on every retransmission (clean RTT sampling, zero Karn's ambiguity).
- **Modern Cryptography & Authentication**: 2-RTT stateless-cookie HMAC-SHA256 challenge-response handshake, per-session HKDF-SHA256 directional keys, deterministic 96-bit AEAD nonces (AES-256-GCM / ChaCha20-Poly1305) with outer header AAD authentication, and authenticated session resume.
- **NAT & Asymmetric Link Resilience**: Non-blocking bounded NAT `(icmp_id, icmp_seq)` slot ring + proactive client `Poll` replenishment during heavy downlink downloads.
- **True Epoll Async I/O**: Non-blocking raw ICMPv4 socket (`tokio` + `AsyncFd`) with zero per-packet `setsockopt`, zero global send mutex, and zero idle-stream polling.
- **Hardened Operations**: Bounded LZ4 decompression (anti zip-bomb), bounded TTL fragment reassembly, strict `max_sessions` / `max_streams_per_session` / `max_pps` enforcement, destination egress CIDR policy, and hardened systemd service management.

## Quick Start

### Build from Source

```bash
cargo build --release
```

Static musl binaries are also built automatically on CI for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.

### Generate Credentials

```bash
# Generate a 256-bit authentication token
./icmptunnel keygen --token

# Generate a 256-bit encryption key (aes-256-gcm | chacha20-poly1305 | xor)
./icmptunnel keygen --method chacha20-poly1305
```

### Run Server & Client

```bash
# On the remote server (requires root / CAP_NET_RAW)
sudo ./icmptunnel server --config examples/server.toml

# On the client (requires root / CAP_NET_RAW)
sudo ./icmptunnel client --config examples/client.toml

# Validate configs without starting
./icmptunnel server --config examples/server.toml --dry-run
./icmptunnel client --config examples/client.toml --dry-run
```

### Use SOCKS5 & Port Forwarding

```bash
curl --socks5 127.0.0.1:1080 https://example.com
```

## CLI Commands

| Command | Description |
|---|---|
| `icmptunnel server --config <path> [--dry-run]` | Start the tunnel server |
| `icmptunnel client --config <path> [--dry-run]` | Start the tunnel client |
| `icmptunnel relay --config <path> [--dry-run]` | Start the ICMP spoofing relay |
| `icmptunnel keygen [--token] [--method <m>]` | Generate 256-bit tokens or encryption keys |
| `icmptunnel debug ping <target> [-c N]` | Accurate ID/Seq-matched ICMP ping |
| `icmptunnel debug throughput <target> [-d S]` | Raw ICMP throughput test |
| `icmptunnel debug loss <target> [-c N]` | ICMP packet loss test |
| `icmptunnel debug detect <target>` | Detect DPI / size / burst filtering |
| `icmptunnel debug spoof-test <relay> <server>` | Send spoofed probe via relay |
| `icmptunnel debug status <target> --config <path>` | HMAC-authenticated server liveness probe |
| `icmptunnel debug stress <target> [-l low\|medium\|high] [-d 10s]` | Multi-worker ICMP stress test with RTT p50/p99 |
| `icmptunnel install [--binary <path>]` | Atomically install to `/usr/local/bin/icmptunnel` |
| `icmptunnel service create\|start\|stop\|restart\|enable\|status\|logs\|remove\|list` | Hardened systemd unit management |

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the wire protocol v2 specification, ADRs, and domain glossary.

## Testing & Internet Simulation

```bash
# Unit & deterministic lossy-network transport tests
cargo test

# Full multi-namespace two-server internet stress test (requires root + tc netem)
sudo ./scripts/netem_stress_test.sh ./target/release/icmptunnel
```

## License

MIT License — see [LICENSE](LICENSE).
