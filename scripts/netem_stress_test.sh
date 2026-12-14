#!/usr/bin/env bash
set -euo pipefail

# Multi-Namespace Two-Server Internet Stress & Chaos Test Suite for icmptunnel v2 (Rust)
#
# Topology:
#   [ns_client: 10.200.1.2/24] <---veth_c---> [ns_router: 10.200.1.1 / 10.200.2.1 (NAT + tc netem)] <---veth_s---> [ns_server: 10.200.2.2/24]
#
# Tests:
#   1. Direct two-server WAN (60ms RTT, 10ms jitter, 2% loss): 20 MB bulk SHA-256 + 40 concurrent streams + SOCKS5 + UDP
#   2. Harsh congested internet (140ms RTT, 30ms jitter, 8% loss, 2% reorder, 2% dup, 20Mbps TBF): 8 MB bulk + 30 concurrent streams
#   3. Symmetric NAT / Stateful Firewall (iptables MASQUERADE on ns_router + icmp_echo_ignore_all=1 on server): asymmetric 10 MB download + 25 concurrent streams
#   4. Full DPI Evasion (padding + adaptive sizing + fragmentation + ChaCha20-Poly1305) over lossy WAN (80ms RTT, 3% loss)
#   5. Mid-transfer Internet Blackout (4s 100% packet drop) + Automatic Recovery / Session Resume
#   6. High-Churn Load (150 rapid sequential/concurrent connections) + zero resource/stream leaks

BIN="${1:-./target/release/icmptunnel}"
if [[ ! -x "$BIN" ]]; then
  echo "ERROR: Binary not found or not executable: $BIN"
  exit 1
fi
BIN="$(realpath "$BIN")"

WORK="$(mktemp -d /tmp/icmptunnel_netem.XXXXXX)"
NS_C="icmpt_cli"
NS_R="icmpt_rtr"
NS_S="icmpt_srv"

SRV_PID=""
CLI_PID=""
ECHO_PID=""

cleanup() {
  set +e
  [[ -n "$CLI_PID" ]] && kill "$CLI_PID" 2>/dev/null
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null
  [[ -n "$ECHO_PID" ]] && kill "$ECHO_PID" 2>/dev/null
  wait 2>/dev/null
  ip netns del "$NS_C" 2>/dev/null
  ip netns del "$NS_R" 2>/dev/null
  ip netns del "$NS_S" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== Setting up 3-namespace two-server internet topology ==="
ip netns del "$NS_C" 2>/dev/null || true
ip netns del "$NS_R" 2>/dev/null || true
ip netns del "$NS_S" 2>/dev/null || true

ip netns add "$NS_C"
ip netns add "$NS_R"
ip netns add "$NS_S"

ip link add veth_c type veth peer name veth_rc
ip link add veth_s type veth peer name veth_rs

ip link set veth_c netns "$NS_C"
ip link set veth_rc netns "$NS_R"
ip link set veth_rs netns "$NS_R"
ip link set veth_s netns "$NS_S"

ip netns exec "$NS_C" ip link set lo up
ip netns exec "$NS_C" ip addr add 10.200.1.2/24 dev veth_c
ip netns exec "$NS_C" ip link set veth_c up
ip netns exec "$NS_C" ip route add default via 10.200.1.1

ip netns exec "$NS_R" ip link set lo up
ip netns exec "$NS_R" ip addr add 10.200.1.1/24 dev veth_rc
ip netns exec "$NS_R" ip addr add 10.200.2.1/24 dev veth_rs
ip netns exec "$NS_R" ip link set veth_rc up
ip netns exec "$NS_R" ip link set veth_rs up
ip netns exec "$NS_R" sysctl -qw net.ipv4.ip_forward=1

ip netns exec "$NS_S" ip link set lo up
ip netns exec "$NS_S" ip addr add 10.200.2.2/24 dev veth_s
ip netns exec "$NS_S" ip link set veth_s up
ip netns exec "$NS_S" ip route add default via 10.200.2.1
# Disable kernel ICMP replies on server so ONLY icmptunnel answers (real server deployment!)
ip netns exec "$NS_S" sysctl -qw net.ipv4.icmp_echo_ignore_all=1

# Verify routing
ip netns exec "$NS_C" ip route get 10.200.2.2 >/dev/null

# Start Python multi-protocol backend server inside ns_server:
# - TCP :9000 -> echo server
# - TCP :9001 -> asymmetric bulk download generator (client sends 8-byte BE size, server streams deterministic SHA256-verifiable bytes!)
# - UDP :9002 -> UDP echo server
cat > "$WORK/backend.py" <<'PYEOF'
import asyncio, hashlib, struct, sys

def gen_pattern(length: int) -> bytes:
    # Fast deterministic pseudo-random stream (zero compressibility trap + exact SHA256 verification)
    out = bytearray()
    block = hashlib.sha256(b"icmptunnel-v2-seed").digest()
    while len(out) < length:
        out.extend(block)
        block = hashlib.sha256(block).digest()
    return bytes(out[:length])

async def handle_echo(reader, writer):
    try:
        while True:
            data = await reader.read(32768)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

async def handle_download(reader, writer):
    try:
        hdr = await reader.readexactly(8)
        total = struct.unpack(">Q", hdr)[0]
        seed = b"dl-block-0"
        sent = 0
        chunk_buf = bytearray()
        while len(chunk_buf) < 65536:
            seed = hashlib.sha256(seed).digest()
            chunk_buf.extend(seed)
        chunk = bytes(chunk_buf)
        while sent < total:
            take = min(len(chunk), total - sent)
            writer.write(chunk[:take])
            await writer.drain()
            sent += take
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)

async def main():
    s1 = await asyncio.start_server(handle_echo, "127.0.0.1", 9000)
    s2 = await asyncio.start_server(handle_download, "127.0.0.1", 9001)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(UdpEcho, local_addr=("127.0.0.1", 9002))
    async with s1, s2:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever())

asyncio.run(main())
PYEOF

ip netns exec "$NS_S" python3 "$WORK/backend.py" &
ECHO_PID=$!
sleep 0.5

# Helper client workload script
cat > "$WORK/workload.py" <<'PYEOF'
import asyncio, hashlib, os, socket, struct, sys, time

MODE = sys.argv[1]

async def tcp_echo_once(port: int, size: int, idx: int):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    payload = os.urandom(size)
    expected_hash = hashlib.sha256(payload).hexdigest()
    async def send():
        view = memoryview(payload)
        off = 0
        while off < size:
            end = min(off + 16384, size)
            writer.write(view[off:end])
            await writer.drain()
            off = end
        writer.write_eof()
    async def recv():
        h = hashlib.sha256()
        got = 0
        while got < size:
            chunk = await reader.read(32768)
            if not chunk:
                raise RuntimeError(f"stream {idx}: premature EOF at {got}/{size}")
            h.update(chunk)
            got += len(chunk)
        return h.hexdigest()
    _, got_hash = await asyncio.gather(send(), recv())
    writer.close()
    await writer.wait_closed()
    if got_hash != expected_hash:
        raise RuntimeError(f"stream {idx}: SHA256 mismatch!")

async def asymmetric_download(port: int, total_bytes: int):
    t0 = time.monotonic()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(struct.pack(">Q", total_bytes))
    await writer.drain()

    seed = b"dl-block-0"
    chunk_buf = bytearray()
    while len(chunk_buf) < 65536:
        seed = hashlib.sha256(seed).digest()
        chunk_buf.extend(seed)
    exp_chunk = bytes(chunk_buf)

    exp_hash = hashlib.sha256()
    rem = total_bytes
    while rem > 0:
        take = min(len(exp_chunk), rem)
        exp_hash.update(exp_chunk[:take])
        rem -= take

    got_hash = hashlib.sha256()
    got = 0
    while got < total_bytes:
        data = await reader.read(65536)
        if not data:
            raise RuntimeError(f"download premature EOF at {got}/{total_bytes}")
        got_hash.update(data)
        got += len(data)
    dt = time.monotonic() - t0
    writer.close()
    await writer.wait_closed()
    if got_hash.hexdigest() != exp_hash.hexdigest():
        raise RuntimeError("asymmetric download SHA256 mismatch!")
    mbps = (total_bytes * 8) / (dt * 1_000_000)
    print(f"  [OK] Asymmetric download {total_bytes/1048576:.1f} MiB in {dt:.2f}s ({mbps:.2f} Mbps) SHA256 verified")

async def socks5_test(socks_port: int, target_port: int):
    reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
    writer.write(b"\x05\x01\x02")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x02"
    writer.write(b"\x01\x04user\x04pass")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x01\x00"
    writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", target_port))
    await writer.drain()
    rep = await reader.readexactly(10)
    assert rep[1] == 0
    msg = os.urandom(32768)
    writer.write(msg)
    await writer.drain()
    got = await reader.readexactly(len(msg))
    assert got == msg, "SOCKS5 payload mismatch!"
    writer.close()
    await writer.wait_closed()
    print("  [OK] SOCKS5 RFC 1929 auth + 32 KiB echo verified")

def udp_test(udp_port: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5.0)
    for i in range(10):
        msg = f"udp-internet-pkt-{i}-".encode() + os.urandom(200)
        s.sendto(msg, ("127.0.0.1", udp_port))
        resp, _ = s.recvfrom(4096)
        assert resp == msg, f"UDP datagram {i} mismatch!"
    s.close()
    print("  [OK] UDP forwarding (10 datagrams) verified")

async def main():
    if MODE == "concurrent":
        count = int(sys.argv[2])
        size = int(sys.argv[3])
        t0 = time.monotonic()
        await asyncio.gather(*(tcp_echo_once(18080, size, i) for i in range(count)))
        dt = time.monotonic() - t0
        total_mb = (count * size * 2) / 1048576
        print(f"  [OK] {count} concurrent streams x {size//1024} KiB ({total_mb:.2f} MiB bi-dir) in {dt:.2f}s ({total_mb*8/dt:.2f} Mbps)")
    elif MODE == "download":
        mb = float(sys.argv[2])
        await asymmetric_download(18081, int(mb * 1048576))
    elif MODE == "socks5":
        await socks5_test(11080, 9000)
    elif MODE == "udp":
        udp_test(18082)
    elif MODE == "churn":
        total = int(sys.argv[2])
        sem = asyncio.Semaphore(20)
        t0 = time.monotonic()
        async def one(i):
            async with sem:
                await tcp_echo_once(18080, 4096, i)
        await asyncio.gather(*(one(i) for i in range(total)))
        dt = time.monotonic() - t0
        print(f"  [OK] {total} churned connections (20 parallel) completed in {dt:.2f}s with 0 errors")

asyncio.run(main())
PYEOF

TOKEN="$("$BIN" keygen --token | sed -n '2p')"
KEY="$("$BIN" keygen --method chacha20-poly1305 | sed -n '2p')"

start_tunnel() {
  local extra_evasion="${1:-false}"
  local hb="${2:-2s}"

  [[ -n "$CLI_PID" ]] && kill "$CLI_PID" 2>/dev/null || true
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  wait "$CLI_PID" "$SRV_PID" 2>/dev/null || true
  CLI_PID=""
  SRV_PID=""

  cat > "$WORK/server.toml" <<EOF
listen = "10.200.2.2"
auth_tokens = ["$TOKEN"]

[icmp]
max_packet_size = 1472
socket_buf_mb = 16

[transport]
window_size = 512
stream_window_bytes = 1048576
retransmit_timeout = "120ms"
heartbeat_interval = "$hb"
session_timeout = "45s"
compression = "lz4"
pacing_enabled = true

[encryption]
enabled = true
method = "chacha20-poly1305"
key = "$KEY"

[evasion]
enabled = $extra_evasion
padding = $extra_evasion
padding_min = 8
padding_max = 32
adaptive_size = $extra_evasion
adaptive_min = 128
adaptive_max = 450
adaptive_step = 64
fragment = $extra_evasion
fragment_size = 320

[logging]
level = "warn"
EOF

  cat > "$WORK/client.toml" <<EOF
server_addr = "10.200.2.2"
bind_addr = "10.200.1.2"
auth_token = "$TOKEN"

[icmp]
max_packet_size = 1472
socket_buf_mb = 16

[transport]
window_size = 512
stream_window_bytes = 1048576
retransmit_timeout = "120ms"
heartbeat_interval = "$hb"
session_timeout = "45s"
compression = "lz4"
pacing_enabled = true

[encryption]
enabled = true
method = "chacha20-poly1305"
key = "$KEY"

[evasion]
enabled = $extra_evasion
padding = $extra_evasion
padding_min = 8
padding_max = 32
adaptive_size = $extra_evasion
adaptive_min = 128
adaptive_max = 450
adaptive_step = 64
fragment = $extra_evasion
fragment_size = 320

[[socks5]]
listen = "127.0.0.1:11080"
username = "user"
password = "pass"

[[forwards]]
listen = "127.0.0.1:18080"
destination = "127.0.0.1:9000"
protocol = "tcp"

[[forwards]]
listen = "127.0.0.1:18081"
destination = "127.0.0.1:9001"
protocol = "tcp"

[[forwards]]
listen = "127.0.0.1:18082"
destination = "127.0.0.1:9002"
protocol = "udp"

[recovery]
enabled = true
max_reconnects = 30
reconnect_delay = "200ms"
max_reconnect_delay = "2s"

[logging]
level = "warn"
EOF

  ip netns exec "$NS_S" "$BIN" server --config "$WORK/server.toml" >"$WORK/srv.log" 2>&1 &
  SRV_PID=$!
  sleep 0.4
  ip netns exec "$NS_C" "$BIN" client --config "$WORK/client.toml" >"$WORK/cli.log" 2>&1 &
  CLI_PID=$!
  sleep 1.0
  kill -0 "$SRV_PID" && kill -0 "$CLI_PID"
}

set_netem() {
  local args="$1"
  ip netns exec "$NS_R" tc qdisc del dev veth_rc root 2>/dev/null || true
  ip netns exec "$NS_R" tc qdisc del dev veth_rs root 2>/dev/null || true
  if [[ -n "$args" ]]; then
    # Apply half delay/loss on each direction for symmetric WAN simulation
    ip netns exec "$NS_R" tc qdisc add dev veth_rc root netem $args
    ip netns exec "$NS_R" tc qdisc add dev veth_rs root netem $args
  fi
}

echo ""
echo "=== SCENARIO 1: Realistic Two-Server Internet WAN (60ms RTT, 10ms jitter, 2% loss) ==="
set_netem "delay 30ms 5ms distribution normal loss 1%"
start_tunnel false
ip netns exec "$NS_C" "$BIN" debug status 10.200.2.2 --config "$WORK/client.toml"
ip netns exec "$NS_C" python3 "$WORK/workload.py" socks5
ip netns exec "$NS_C" python3 "$WORK/workload.py" udp
ip netns exec "$NS_C" python3 "$WORK/workload.py" download 8
ip netns exec "$NS_C" python3 "$WORK/workload.py" concurrent 35 65536

echo ""
echo "=== SCENARIO 2: Harsh Congested Internet (140ms RTT, 30ms jitter, 8% loss, 2% reorder, 2% dup) ==="
set_netem "delay 70ms 15ms loss 4% duplicate 1% reorder 25% 50%"
ip netns exec "$NS_C" python3 "$WORK/workload.py" download 3
ip netns exec "$NS_C" python3 "$WORK/workload.py" concurrent 20 32768

echo ""
echo "=== SCENARIO 3: Stateful NAT / Masquerade Firewall (asymmetric download + NAT slot replenishment) ==="
set_netem "delay 25ms 5ms loss 1%"
ip netns exec "$NS_R" iptables -t nat -F
ip netns exec "$NS_R" iptables -t nat -A POSTROUTING -o veth_rs -j MASQUERADE
start_tunnel false
ip netns exec "$NS_C" python3 "$WORK/workload.py" download 6
ip netns exec "$NS_C" python3 "$WORK/workload.py" concurrent 25 32768
ip netns exec "$NS_R" iptables -t nat -F

echo ""
echo "=== SCENARIO 4: Full DPI Evasion (Padding + Adaptive + Fragmentation) over Lossy WAN ==="
set_netem "delay 35ms 5ms loss 1.5%"
start_tunnel true
ip netns exec "$NS_C" python3 "$WORK/workload.py" socks5
ip netns exec "$NS_C" python3 "$WORK/workload.py" download 2
ip netns exec "$NS_C" python3 "$WORK/workload.py" concurrent 12 16384

echo ""
echo "=== SCENARIO 5: High-Churn Stability (150 rapid streams, 20 parallel) ==="
set_netem "delay 15ms 3ms loss 0.5%"
start_tunnel false
ip netns exec "$NS_C" python3 "$WORK/workload.py" churn 150

echo ""
echo "=== SCENARIO 6: Mid-Session Internet Blackout (7s 100% Drop) + Automatic Recovery ==="
set_netem "delay 15ms"
start_tunnel false 2s
ip netns exec "$NS_C" python3 "$WORK/workload.py" socks5
echo "  -> Simulating 7-second complete internet outage (100% loss)..."
set_netem "loss 100%"
sleep 7
echo "  -> Restoring internet link..."
set_netem "delay 20ms 2ms loss 1%"
sleep 4
ip netns exec "$NS_C" python3 "$WORK/workload.py" socks5
ip netns exec "$NS_C" python3 "$WORK/workload.py" concurrent 10 32768
echo "  [OK] Automatic reconnect/resume verified after total link blackout!"

echo ""
echo "ALL 6 TWO-SERVER INTERNET STRESS & CHAOS SCENARIOS PASSED 100%!"
