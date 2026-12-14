use crate::error::{Result, TunnelError};

pub const PROTOCOL_MAGIC_NIBBLE: u8 = 0xA0; // Upper 4 bits = 1010
pub const OUTER_HEADER_SIZE: usize = 12;
pub const CRC32_SIZE: usize = 4;
pub const MAX_DECOMPRESSED_SIZE: usize = 65_536;
pub const MIN_COMPRESS_LEN: usize = 64;

pub const FLAG_COMPRESSED: u8 = 0x01;
pub const FLAG_CRC: u8 = 0x02;
pub const FLAG_MORE_DATA: u8 = 0x04;
pub const FLAG_ACK_ELICITING: u8 = 0x08;
pub const FLAG_DIRECTION_S2C: u8 = 0x10;
pub const FLAG_REKEY_PHASE: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketKind {
    Handshake = 0,
    Data = 1,
    Diag = 2,
}

impl PacketKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v & 0x0F {
            0 => Ok(Self::Handshake),
            1 => Ok(Self::Data),
            2 => Ok(Self::Diag),
            other => Err(TunnelError::Protocol(format!(
                "unknown packet kind {other}"
            ))),
        }
    }
}

/// 12-byte unencrypted outer envelope header (also authenticated as AEAD AAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuterHeader {
    pub kind: PacketKind,
    pub flags: u8,
    pub session_id: u32,
    pub pkt_num: u32,
    pub payload_len: u16,
}

impl OuterHeader {
    pub fn encode(&self) -> [u8; OUTER_HEADER_SIZE] {
        let mut buf = [0u8; OUTER_HEADER_SIZE];
        buf[0] = PROTOCOL_MAGIC_NIBBLE | (self.kind as u8 & 0x0F);
        buf[1] = self.flags;
        buf[2..6].copy_from_slice(&self.session_id.to_be_bytes());
        buf[6..10].copy_from_slice(&self.pkt_num.to_be_bytes());
        buf[10..12].copy_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < OUTER_HEADER_SIZE {
            return Err(TunnelError::Protocol(format!(
                "packet shorter than outer header: {} < {OUTER_HEADER_SIZE}",
                raw.len()
            )));
        }
        if (raw[0] & 0xF0) != PROTOCOL_MAGIC_NIBBLE {
            return Err(TunnelError::Protocol("invalid protocol magic".into()));
        }
        let kind = PacketKind::from_u8(raw[0] & 0x0F)?;
        let flags = raw[1];
        let session_id = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        let pkt_num = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
        let payload_len = u16::from_be_bytes([raw[10], raw[11]]);
        Ok(Self {
            kind,
            flags,
            session_id,
            pkt_num,
            payload_len,
        })
    }

    pub fn has_flag(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }
}

/// Encodes outer header + encrypted/raw payload + optional trailing CRC32.
pub fn assemble_wire_packet(header: &OuterHeader, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() != usize::from(header.payload_len) {
        return Err(TunnelError::Protocol(format!(
            "header payload_len {} != body len {}",
            header.payload_len,
            body.len()
        )));
    }
    let has_crc = header.has_flag(FLAG_CRC);
    let total = OUTER_HEADER_SIZE + body.len() + if has_crc { CRC32_SIZE } else { 0 };
    let mut out = Vec::with_capacity(total);
    let hdr_bytes = header.encode();
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(body);
    if has_crc {
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    Ok(out)
}

/// Decodes outer header, validates exact length and optional CRC32, returning `(header, aad_bytes, body_slice)`.
pub fn split_wire_packet(raw: &[u8]) -> Result<(OuterHeader, [u8; OUTER_HEADER_SIZE], &[u8])> {
    let header = OuterHeader::decode(raw)?;
    let body_len = usize::from(header.payload_len);
    let has_crc = header.has_flag(FLAG_CRC);
    let expected = OUTER_HEADER_SIZE + body_len + if has_crc { CRC32_SIZE } else { 0 };
    if raw.len() != expected {
        return Err(TunnelError::Protocol(format!(
            "wire packet length mismatch: got {}, expected {expected}",
            raw.len()
        )));
    }
    let body_end = OUTER_HEADER_SIZE + body_len;
    if has_crc {
        let expected_crc = u32::from_be_bytes([
            raw[body_end],
            raw[body_end + 1],
            raw[body_end + 2],
            raw[body_end + 3],
        ]);
        let actual_crc = crc32fast::hash(&raw[..body_end]);
        if actual_crc != expected_crc {
            return Err(TunnelError::Protocol(format!(
                "CRC32 mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }
    }
    let mut aad = [0u8; OUTER_HEADER_SIZE];
    aad.copy_from_slice(&raw[..OUTER_HEADER_SIZE]);
    Ok((header, aad, &raw[OUTER_HEADER_SIZE..body_end]))
}

/// Compresses payload with LZ4 block format + 2-byte BE uncompressed length prefix
/// if `enable_lz4` is true, payload exceeds `MIN_COMPRESS_LEN`, and compression shrinks it.
pub fn maybe_compress(data: &[u8], enable_lz4: bool) -> (Vec<u8>, bool) {
    if !enable_lz4 || data.len() <= MIN_COMPRESS_LEN || data.len() > MAX_DECOMPRESSED_SIZE {
        return (data.to_vec(), false);
    }
    let compressed = lz4_flex::block::compress(data);
    if compressed.len() + 2 < data.len() {
        let mut out = Vec::with_capacity(2 + compressed.len());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&compressed);
        (out, true)
    } else {
        (data.to_vec(), false)
    }
}

/// Decompresses an LZ4 block payload with strict `MAX_DECOMPRESSED_SIZE` DoS protection.
pub fn decompress_bounded(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 2 {
        return Err(TunnelError::Protocol("compressed payload truncated".into()));
    }
    let orig_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if orig_len == 0 || orig_len > MAX_DECOMPRESSED_SIZE {
        return Err(TunnelError::Protocol(format!(
            "invalid decompressed size {orig_len} (max {MAX_DECOMPRESSED_SIZE})"
        )));
    }
    let out = lz4_flex::block::decompress(&data[2..], orig_len)
        .map_err(|e| TunnelError::Protocol(format!("lz4 decompress failed: {e}")))?;
    if out.len() != orig_len {
        return Err(TunnelError::Protocol(format!(
            "lz4 decompressed length mismatch: expected {orig_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_packet_with_crc_and_tamper_detection() {
        let body = b"hello world body";
        let hdr = OuterHeader {
            kind: PacketKind::Data,
            flags: FLAG_CRC | FLAG_ACK_ELICITING,
            session_id: 0x1122_3344,
            pkt_num: 42,
            payload_len: body.len() as u16,
        };
        let mut wire = assemble_wire_packet(&hdr, body).unwrap();
        let (decoded, aad, slice) = split_wire_packet(&wire).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(aad, hdr.encode());
        assert_eq!(slice, body);

        // Tamper 1 bit -> CRC must fail
        wire[15] ^= 0x01;
        assert!(split_wire_packet(&wire).is_err());
    }

    #[test]
    fn lz4_compress_roundtrip_and_zip_bomb_rejection() {
        let repetitive = vec![b'A'; 1000];
        let (comp, did_comp) = maybe_compress(&repetitive, true);
        assert!(did_comp);
        assert!(comp.len() < 100);
        assert_eq!(decompress_bounded(&comp).unwrap(), repetitive);

        // Corrupt claimed size > MAX_DECOMPRESSED_SIZE (impossible for u16=65535, test 0 and bad stream)
        assert!(decompress_bounded(&[0x00, 0x00, 0x01]).is_err());
        assert!(decompress_bounded(&[0xFF, 0xFF, 0x00]).is_err());
    }
}
