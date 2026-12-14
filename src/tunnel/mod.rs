pub mod client;
pub mod server;

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{mpsc, Semaphore};

use crate::config::{EvasionConfig, IcmpConfig};
use crate::crypto::CryptoEngine;
use crate::icmp::{ICMP_HEADER_LEN, IPV4_HEADER_LEN, SPOOF_HEADER_SIZE};
use crate::protocol::{CRC32_SIZE, OUTER_HEADER_SIZE};

pub use client::{ClientStats, TunnelClient};
pub use server::{ServerStats, TunnelServer};

/// Messages sent from a local proxy/forwarder task into a multiplexed tunnel stream.
#[derive(Debug)]
pub enum StreamTxMsg {
    Data(Bytes),
    Fin,
    Reset(u16),
}

/// Messages delivered from the tunnel to a local proxy/forwarder task.
#[derive(Debug)]
pub enum StreamRxMsg {
    Data(Bytes),
    Fin,
    Reset(u16),
}

/// Bidirectional handle for an opened multiplexed stream on the client.
///
/// - `tx_permits` enforces strict per-stream outbound byte backpressure so a single fast
///   TCP/UDP sender can never OOM `SessionCore` or starve sibling streams.
/// - `rx` is backed by an unbounded channel whose total buffered bytes are strictly
///   bounded by the per-stream `stream_window_bytes` flow-control credit window.
pub struct TunnelStream {
    pub stream_id: u16,
    pub tx: mpsc::Sender<StreamTxMsg>,
    pub tx_permits: Arc<Semaphore>,
    pub rx: mpsc::UnboundedReceiver<StreamRxMsg>,
    pub consumed_tx: mpsc::UnboundedSender<(u16, u64)>,
}

impl TunnelStream {
    pub fn notify_consumed(&self, bytes: u64) {
        if bytes > 0 {
            let _ = self.consumed_tx.send((self.stream_id, bytes));
        }
    }
}

/// Computes the exact maximum plaintext `PacketBody` byte budget that fits inside
/// `icmp.max_packet_size` without causing IPv4 fragmentation.
pub fn compute_max_body_bytes(
    icmp: &IcmpConfig,
    crypto: &CryptoEngine,
    evasion: &EvasionConfig,
    enable_crc: bool,
    spoof_enabled: bool,
) -> usize {
    // `max_packet_size` is the max ICMP payload (default 1472 for 1500B Ethernet MTU = 1500 - 20 - 8).
    // Guard against misconfiguration exceeding IPv4 max.
    let icmp_payload_budget = icmp
        .max_packet_size
        .min(65535 - IPV4_HEADER_LEN - ICMP_HEADER_LEN);

    let mut overhead = OUTER_HEADER_SIZE + crypto.session_overhead();
    if enable_crc && !crypto.method().is_aead() {
        overhead += CRC32_SIZE;
    }
    if spoof_enabled {
        overhead += SPOOF_HEADER_SIZE;
    }
    if evasion.enabled {
        if evasion.padding {
            overhead += evasion.padding_max.min(255) + 1;
        }
        if evasion.adaptive_size {
            overhead += 2;
        }
        // Note: when evasion.fragment is enabled, the fragmenter splits packets above fragment_size,
        // so we don't need to shrink body below fragment_size, just leave room for non-fragment overhead.
    }

    icmp_payload_budget.saturating_sub(overhead).max(128)
}

/// Applies symmetric outbound wire pipeline:
/// `FrameBody -> Optional LZ4 -> Encrypt -> OuterHeader (+ optional CRC) -> Evasion -> Optional SpoofHeader`.
#[allow(clippy::too_many_arguments)]
pub fn seal_session_packet(
    session_id: u32,
    pkt_num: u32,
    mut flags: u8,
    body: &[u8],
    enable_lz4: bool,
    enable_crc: bool,
    cipher: &crate::crypto::SessionCipher,
    evasion: &crate::evasion::EvasionManager,
    spoof_hdr: Option<&crate::icmp::SpoofHeader>,
    is_server: bool,
) -> crate::error::Result<Vec<Vec<u8>>> {
    use crate::protocol::{
        assemble_wire_packet, maybe_compress, OuterHeader, PacketKind, FLAG_COMPRESSED, FLAG_CRC,
        FLAG_DIRECTION_S2C,
    };

    if is_server {
        flags |= FLAG_DIRECTION_S2C;
    }
    let (maybe_comp, compressed) = maybe_compress(body, enable_lz4);
    if compressed {
        flags |= FLAG_COMPRESSED;
    }
    // Use CRC32 when AEAD is not active (AEAD already authenticates header + body)
    let use_crc = enable_crc && cipher.overhead() == 0;
    if use_crc {
        flags |= FLAG_CRC;
    }

    let encrypted_len = maybe_comp.len() + cipher.overhead();
    if encrypted_len > usize::from(u16::MAX) {
        return Err(crate::error::TunnelError::Protocol(
            "encrypted payload exceeds u16::MAX".into(),
        ));
    }

    let header = OuterHeader {
        kind: PacketKind::Data,
        flags,
        session_id,
        pkt_num,
        payload_len: encrypted_len as u16,
    };
    let aad = header.encode();
    let encrypted = cipher.encrypt(0, pkt_num, &aad, &maybe_comp)?;
    let wire = assemble_wire_packet(&header, &encrypted)?;

    let fragments = evasion.transform_outbound(&wire)?;
    if let Some(sh) = spoof_hdr {
        Ok(fragments.into_iter().map(|f| sh.prepend(&f)).collect())
    } else {
        Ok(fragments)
    }
}

/// Applies symmetric outbound pipeline for Handshake / Diag packets.
#[expect(
    clippy::too_many_arguments,
    reason = "handshake sealing takes explicit wire metadata without heap wrapper"
)]
pub fn seal_handshake_packet(
    kind: crate::protocol::PacketKind,
    session_id: u32,
    pkt_num: u32,
    mut flags: u8,
    body: &[u8],
    enable_crc: bool,
    crypto: &CryptoEngine,
    evasion: &crate::evasion::EvasionManager,
    spoof_hdr: Option<&crate::icmp::SpoofHeader>,
    is_server: bool,
) -> crate::error::Result<Vec<Vec<u8>>> {
    use crate::protocol::{assemble_wire_packet, OuterHeader, FLAG_CRC, FLAG_DIRECTION_S2C};

    if is_server {
        flags |= FLAG_DIRECTION_S2C;
    }
    let use_crc = enable_crc && !crypto.method().is_aead();
    if use_crc {
        flags |= FLAG_CRC;
    }

    let encrypted_len = body.len() + crypto.handshake_overhead();
    if encrypted_len > usize::from(u16::MAX) {
        return Err(crate::error::TunnelError::Protocol(
            "handshake payload exceeds u16::MAX".into(),
        ));
    }

    let header = OuterHeader {
        kind,
        flags,
        session_id,
        pkt_num,
        payload_len: encrypted_len as u16,
    };
    let aad = header.encode();
    let encrypted = crypto.encrypt_handshake(&aad, body)?;
    let wire = assemble_wire_packet(&header, &encrypted)?;
    let fragments = evasion.transform_outbound(&wire)?;
    if let Some(sh) = spoof_hdr {
        Ok(fragments.into_iter().map(|f| sh.prepend(&f)).collect())
    } else {
        Ok(fragments)
    }
}
