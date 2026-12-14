use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::io::AsRawFd;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use crate::error::{Result, TunnelError};

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const IPV4_HEADER_LEN: usize = 20;
pub const ICMP_HEADER_LEN: usize = 8;
pub const MAX_RAW_PACKET_SIZE: usize = 65535;

/// Parsed inbound raw ICMPv4 packet.
#[derive(Debug, Clone)]
pub struct ReceivedIcmp {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub payload: Vec<u8>,
}

/// Non-blocking epoll-driven raw ICMPv4 socket (`IP_HDRINCL`).
///
/// Design fixes over legacy Go implementation:
/// - Zero per-packet `SO_RCVTIMEO` syscalls.
/// - Zero global `sendMu` lock (kernel raw socket `sendto` is thread-safe).
/// - Strict RFC 1071 ICMP checksum validation on receive.
/// - Safe IPv4 header + total length validation.
/// - Cached local IP route lookup (never dials `8.8.8.8:80` per packet).
pub struct RawIcmpSocket {
    inner: AsyncFd<Socket>,
    ttl: u8,
    max_payload: usize,
    bind_ip: Ipv4Addr,
}

impl RawIcmpSocket {
    pub fn bind(bind_ip: Ipv4Addr, buf_mb: usize, ttl: u8, max_payload: usize) -> Result<Self> {
        Self::bind_filtered(bind_ip, buf_mb, ttl, max_payload, None)
    }

    /// Binds a raw ICMPv4 socket and optionally attaches a Linux kernel classic-BPF filter
    /// (`SO_ATTACH_FILTER`) accepting only packets of `filter_icmp_type` (e.g. `8` on server,
    /// `0` on client), eliminating kernel-to-userspace self-echo overhead at high PPS.
    pub fn bind_filtered(
        bind_ip: Ipv4Addr,
        buf_mb: usize,
        ttl: u8,
        max_payload: usize,
        filter_icmp_type: Option<u8>,
    ) -> Result<Self> {
        let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).map_err(|e| {
            TunnelError::Io(io::Error::new(
                e.kind(),
                format!("creating raw ICMP socket (requires root / CAP_NET_RAW): {e}"),
            ))
        })?;

        sock.set_header_included_v4(true)?;
        sock.set_nonblocking(true)?;

        let buf_bytes = buf_mb.clamp(1, 64) * 1024 * 1024;
        // Best-effort kernel buffer sizing (clamped by net.core.rmem_max / wmem_max)
        let _ = sock.set_recv_buffer_size(buf_bytes);
        let _ = sock.set_send_buffer_size(buf_bytes);

        if bind_ip != Ipv4Addr::UNSPECIFIED {
            let addr = SockAddr::from(SocketAddrV4::new(bind_ip, 0));
            sock.bind(&addr)?;
        }

        if let Some(icmp_type) = filter_icmp_type {
            attach_icmp_type_bpf(sock.as_raw_fd(), icmp_type);
        }

        // SAFETY: `sock` is an exclusively owned valid `socket2::Socket` whose file descriptor
        // remains open for the full lifetime of `AsyncFd` and is closed only on drop.
        #[expect(
            unsafe_code,
            reason = "register exclusively owned socket2::Socket with tokio AsyncFd"
        )]
        let inner = unsafe { AsyncFd::register(sock) }
            .map_err(|e| TunnelError::Io(io::Error::other(format!("AsyncFd register: {e}"))))?;
        Ok(Self {
            inner,
            ttl: ttl.max(1),
            max_payload,
            bind_ip,
        })
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    pub fn bind_ip(&self) -> Ipv4Addr {
        self.bind_ip
    }

    /// Resolves the best local IPv4 source address for reaching `target` via kernel routing table
    /// (zero packets sent on the wire).
    pub fn resolve_local_ip_for(bind_ip: Ipv4Addr, target: Ipv4Addr) -> Ipv4Addr {
        if bind_ip != Ipv4Addr::UNSPECIFIED {
            return bind_ip;
        }
        if target.is_loopback() {
            return Ipv4Addr::LOCALHOST;
        }
        if let Ok(udp) = UdpSocket::bind("0.0.0.0:0") {
            if udp.connect(SocketAddrV4::new(target, 9)).is_ok() {
                if let Ok(SocketAddr::V4(local)) = udp.local_addr() {
                    return *local.ip();
                }
            }
        }
        Ipv4Addr::LOCALHOST
    }

    /// Sends an ICMPv4 Echo Request (type 8) or Echo Reply (type 0).
    pub async fn send_icmp(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        icmp_type: u8,
        icmp_id: u16,
        icmp_seq: u16,
        payload: &[u8],
    ) -> Result<()> {
        self.send_icmp_with_ttl(
            src_ip, dst_ip, icmp_type, icmp_id, icmp_seq, self.ttl, payload,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_icmp_with_ttl(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        icmp_type: u8,
        icmp_id: u16,
        icmp_seq: u16,
        ttl: u8,
        payload: &[u8],
    ) -> Result<()> {
        let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + payload.len();
        if total_len > MAX_RAW_PACKET_SIZE {
            return Err(TunnelError::Protocol(format!(
                "ICMP packet total length {total_len} exceeds IPv4 limit"
            )));
        }

        let mut pkt = vec![0u8; total_len];
        // IPv4 header (20 bytes)
        pkt[0] = 0x45; // Version 4, IHL 5
        pkt[1] = 0x00;
        let len_u16 = total_len as u16;
        pkt[2..4].copy_from_slice(&len_u16.to_be_bytes());
        pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // Kernel fills ID
        pkt[6..8].copy_from_slice(&0u16.to_be_bytes()); // Flags/FragOffset
        pkt[8] = ttl.max(1);
        pkt[9] = 1; // IPPROTO_ICMP
        pkt[10..12].copy_from_slice(&0u16.to_be_bytes()); // Kernel fills IP checksum
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());

        // ICMP header (8 bytes)
        pkt[20] = icmp_type;
        pkt[21] = 0; // Code 0
        pkt[22..24].copy_from_slice(&0u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&icmp_id.to_be_bytes());
        pkt[26..28].copy_from_slice(&icmp_seq.to_be_bytes());
        pkt[28..].copy_from_slice(payload);

        let csum = icmp_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&csum.to_be_bytes());

        let dst_addr = SockAddr::from(SocketAddrV4::new(dst_ip, 0));

        // Fast-path direct non-blocking sendto before hitting AsyncFd epoll readiness.
        match self.inner.get_ref().send_to(&pkt, &dst_addr) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(TunnelError::Io(e)),
        }

        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| inner.get_ref().send_to(&pkt, &dst_addr)) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(e)) => return Err(TunnelError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    /// Receives and parses the next valid ICMPv4 packet (verifying IPv4 bounds and ICMP checksum).
    pub async fn recv_icmp(&self, scratch: &mut [u8]) -> Result<ReceivedIcmp> {
        loop {
            let n = self
                .inner
                .async_io(Interest::READABLE, |sock| {
                    recv_raw_bytes(sock.as_raw_fd(), scratch)
                })
                .await?;

            if let Some(parsed) = parse_ipv4_icmp(&scratch[..n]) {
                return Ok(parsed);
            }
        }
    }
}

/// Attaches a 4-instruction Linux classic BPF filter (`SO_ATTACH_FILTER`) that accepts
/// only IPv4 packets whose ICMP Type byte (`[ihl + 0]`) equals `expected_type`.
/// Best-effort: silently falls back to userspace filtering if unsupported.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "Linux setsockopt(SO_ATTACH_FILTER) with static 4-instruction BPF program"
)]
fn attach_icmp_type_bpf(fd: std::os::unix::io::RawFd, expected_type: u8) {
    // Classic BPF instructions:
    // 0: ldx 4*([0]&0xf)      -> X = IPv4 header length (ihl * 4)
    // 1: ldb [x + 0]          -> A = ICMP type byte
    // 2: jeq #expected, +0,+1 -> if A == expected_type -> accept else reject
    // 3: ret #65535
    // 4: ret #0
    let mut filter = [
        libc::sock_filter {
            code: 0xB1, // BPF_LDX | BPF_B | BPF_MSH
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x50, // BPF_LD | BPF_B | BPF_IND
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
            jt: 0,
            jf: 1,
            k: u32::from(expected_type),
        },
        libc::sock_filter {
            code: 0x06, // BPF_RET | BPF_K
            jt: 0,
            jf: 0,
            k: 0xFFFF,
        },
        libc::sock_filter {
            code: 0x06, // BPF_RET | BPF_K
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `prog` points to stack-allocated `filter` array valid for the duration of `setsockopt`.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&prog as *const libc::sock_fprog).cast::<libc::c_void>(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn attach_icmp_type_bpf(_fd: std::os::unix::io::RawFd, _expected_type: u8) {}

/// Thin wrapper around POSIX `recv(2)` into an initialized `&mut [u8]` slice.
#[expect(
    unsafe_code,
    reason = "POSIX recv(2) on validated raw ICMP file descriptor with bounded initialized buffer"
)]
fn recv_raw_bytes(fd: std::os::unix::io::RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is an open socket owned by `RawIcmpSocket`, and `buf` is a valid
    // mutable slice of length `buf.len()`. `libc::recv` writes at most `buf.len()` bytes.
    let ret = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

/// Parses a raw IPv4 + ICMPv4 packet, checking version, IHL, length, and RFC 1071 checksum.
pub fn parse_ipv4_icmp(raw: &[u8]) -> Option<ReceivedIcmp> {
    if raw.len() < IPV4_HEADER_LEN + ICMP_HEADER_LEN {
        return None;
    }
    let version = raw[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = usize::from(raw[0] & 0x0F) * 4;
    if ihl < IPV4_HEADER_LEN || ihl + ICMP_HEADER_LEN > raw.len() {
        return None;
    }
    // Verify IPv4 total length if provided and sane
    let ip_total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    let end = if ip_total_len >= ihl + ICMP_HEADER_LEN && ip_total_len <= raw.len() {
        ip_total_len
    } else {
        raw.len()
    };

    let icmp_slice = &raw[ihl..end];
    if icmp_slice.len() < ICMP_HEADER_LEN {
        return None;
    }

    // Verify RFC 1071 ICMP checksum (checksum over valid packet with checksum included == 0)
    if icmp_checksum(icmp_slice) != 0 {
        return None;
    }

    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
    let icmp_type = icmp_slice[0];
    let icmp_code = icmp_slice[1];
    let icmp_id = u16::from_be_bytes([icmp_slice[4], icmp_slice[5]]);
    let icmp_seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
    let payload = icmp_slice[ICMP_HEADER_LEN..].to_vec();

    Some(ReceivedIcmp {
        src_ip,
        dst_ip,
        icmp_type,
        icmp_code,
        icmp_id,
        icmp_seq,
        payload,
    })
}

/// Computes the standard RFC 1071 ones'-complement internet checksum.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_and_parse_roundtrip() {
        let payload = b"hello-icmp-checksum-test!";
        let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20] = ICMP_ECHO_REQUEST;
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&0x0007u16.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let csum = icmp_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&csum.to_be_bytes());

        let parsed = parse_ipv4_icmp(&pkt).unwrap();
        assert_eq!(parsed.src_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(parsed.dst_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(parsed.icmp_type, ICMP_ECHO_REQUEST);
        assert_eq!(parsed.icmp_id, 0x1234);
        assert_eq!(parsed.icmp_seq, 7);
        assert_eq!(parsed.payload, payload);

        // Corrupt a byte -> checksum verification must reject
        pkt[29] ^= 0xFF;
        assert!(parse_ipv4_icmp(&pkt).is_none());
    }
}
