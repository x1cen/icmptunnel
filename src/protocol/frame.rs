use bytes::Bytes;

use crate::error::{Result, TunnelError};

pub const MAX_SACK_RANGES: usize = 16;
pub const MAX_DEST_LEN: usize = 512;
pub const MAX_REASON_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamProto {
    Tcp = 0,
    Udp = 1,
}

impl StreamProto {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Udp),
            other => Err(TunnelError::Protocol(format!(
                "unknown stream protocol {other}"
            ))),
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(TunnelError::Protocol(format!(
                "unknown stream protocol '{other}'"
            ))),
        }
    }
}

/// Multiplexed frames packed inside a `TunnelPacket` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    AuthHello {
        client_nonce: [u8; 32],
        client_session_hint: u32,
    },
    AuthChallenge {
        server_nonce: [u8; 32],
        assigned_session_id: u32,
        cookie_ts: u64,
        cookie_mac: [u8; 32],
    },
    AuthVerify {
        client_nonce: [u8; 32],
        server_nonce: [u8; 32],
        assigned_session_id: u32,
        cookie_ts: u64,
        cookie_mac: [u8; 32],
        auth_mac: [u8; 32],
    },
    AuthOk {
        session_id: u32,
        negotiated_mtu: u16,
        initial_stream_window: u64,
    },
    AuthFail {
        reason: String,
    },
    ResumeReq {
        session_id: u32,
        client_nonce: [u8; 16],
        resume_mac: [u8; 32],
    },
    ResumeOk {
        session_id: u32,
    },
    StreamOpen {
        stream_id: u16,
        proto: StreamProto,
        dest: String,
    },
    StreamOpenAck {
        stream_id: u16,
        initial_window: u64,
    },
    StreamOpenFail {
        stream_id: u16,
        code: u8,
        reason: String,
    },
    StreamData {
        stream_id: u16,
        offset: u64,
        data: Bytes,
    },
    StreamFin {
        stream_id: u16,
        final_offset: u64,
    },
    StreamReset {
        stream_id: u16,
        error_code: u16,
    },
    StreamWindow {
        stream_id: u16,
        max_data: u64,
    },
    Ack {
        largest_acked: u32,
        ack_delay_us: u32,
        /// Inclusive contiguous received packet-number ranges `(start, end)`.
        ranges: Vec<(u32, u32)>,
    },
    Ping {
        seq: u64,
    },
    Pong {
        seq: u64,
    },
    Poll {
        count: u16,
    },
    DiagReq {
        nonce: [u8; 16],
        auth_mac: [u8; 32],
        payload: Bytes,
    },
    DiagResp {
        nonce: [u8; 16],
        payload: Bytes,
    },
}

const FT_AUTH_HELLO: u8 = 0x01;
const FT_AUTH_CHALLENGE: u8 = 0x02;
const FT_AUTH_VERIFY: u8 = 0x03;
const FT_AUTH_OK: u8 = 0x04;
const FT_AUTH_FAIL: u8 = 0x05;
const FT_RESUME_REQ: u8 = 0x06;
const FT_RESUME_OK: u8 = 0x07;
const FT_STREAM_OPEN: u8 = 0x10;
const FT_STREAM_OPEN_ACK: u8 = 0x11;
const FT_STREAM_OPEN_FAIL: u8 = 0x12;
const FT_STREAM_DATA: u8 = 0x13;
const FT_STREAM_FIN: u8 = 0x14;
const FT_STREAM_RESET: u8 = 0x15;
const FT_STREAM_WINDOW: u8 = 0x16;
const FT_ACK: u8 = 0x20;
const FT_PING: u8 = 0x21;
const FT_PONG: u8 = 0x22;
const FT_POLL: u8 = 0x23;
const FT_DIAG_REQ: u8 = 0x24;
const FT_DIAG_RESP: u8 = 0x25;

impl Frame {
    /// Returns true if receiving this frame should trigger an ACK from the peer.
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Ack { .. } | Self::Pong { .. } | Self::Poll { .. }
        )
    }

    /// Exact encoded byte length of this frame.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::AuthHello { .. } => 1 + 32 + 4,
            Self::AuthChallenge { .. } => 1 + 32 + 4 + 8 + 32,
            Self::AuthVerify { .. } => 1 + 32 + 32 + 4 + 8 + 32 + 32,
            Self::AuthOk {
                initial_stream_window,
                ..
            } => 1 + 4 + 2 + varint_len(*initial_stream_window),
            Self::AuthFail { reason } => 1 + 2 + reason.len().min(MAX_REASON_LEN),
            Self::ResumeReq { .. } => 1 + 4 + 16 + 32,
            Self::ResumeOk { .. } => 1 + 4,
            Self::StreamOpen { dest, .. } => 1 + 2 + 1 + 2 + dest.len().min(MAX_DEST_LEN),
            Self::StreamOpenAck { initial_window, .. } => 1 + 2 + varint_len(*initial_window),
            Self::StreamOpenFail { reason, .. } => 1 + 2 + 1 + 2 + reason.len().min(MAX_REASON_LEN),
            Self::StreamData { offset, data, .. } => 1 + 2 + varint_len(*offset) + 2 + data.len(),
            Self::StreamFin { final_offset, .. } => 1 + 2 + varint_len(*final_offset),
            Self::StreamReset { .. } => 1 + 2 + 2,
            Self::StreamWindow { max_data, .. } => 1 + 2 + varint_len(*max_data),
            Self::Ack {
                ack_delay_us,
                ranges,
                ..
            } => {
                let count = ranges.len().min(MAX_SACK_RANGES);
                1 + 4 + varint_len(u64::from(*ack_delay_us)) + 1 + count * 8
            }
            Self::Ping { seq } | Self::Pong { seq } => 1 + varint_len(*seq),
            Self::Poll { .. } => 1 + 2,
            Self::DiagReq { payload, .. } => 1 + 16 + 32 + 2 + payload.len(),
            Self::DiagResp { payload, .. } => 1 + 16 + 2 + payload.len(),
        }
    }

    /// Overhead of a `StreamData` frame excluding the raw data bytes.
    pub fn stream_data_header_len(offset: u64) -> usize {
        1 + 2 + varint_len(offset) + 2
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::AuthHello {
                client_nonce,
                client_session_hint,
            } => {
                out.push(FT_AUTH_HELLO);
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(&client_session_hint.to_be_bytes());
            }
            Self::AuthChallenge {
                server_nonce,
                assigned_session_id,
                cookie_ts,
                cookie_mac,
            } => {
                out.push(FT_AUTH_CHALLENGE);
                out.extend_from_slice(server_nonce);
                out.extend_from_slice(&assigned_session_id.to_be_bytes());
                out.extend_from_slice(&cookie_ts.to_be_bytes());
                out.extend_from_slice(cookie_mac);
            }
            Self::AuthVerify {
                client_nonce,
                server_nonce,
                assigned_session_id,
                cookie_ts,
                cookie_mac,
                auth_mac,
            } => {
                out.push(FT_AUTH_VERIFY);
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(server_nonce);
                out.extend_from_slice(&assigned_session_id.to_be_bytes());
                out.extend_from_slice(&cookie_ts.to_be_bytes());
                out.extend_from_slice(cookie_mac);
                out.extend_from_slice(auth_mac);
            }
            Self::AuthOk {
                session_id,
                negotiated_mtu,
                initial_stream_window,
            } => {
                out.push(FT_AUTH_OK);
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(&negotiated_mtu.to_be_bytes());
                encode_varint(*initial_stream_window, out);
            }
            Self::AuthFail { reason } => {
                out.push(FT_AUTH_FAIL);
                let bytes = &reason.as_bytes()[..reason.len().min(MAX_REASON_LEN)];
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Self::ResumeReq {
                session_id,
                client_nonce,
                resume_mac,
            } => {
                out.push(FT_RESUME_REQ);
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(client_nonce);
                out.extend_from_slice(resume_mac);
            }
            Self::ResumeOk { session_id } => {
                out.push(FT_RESUME_OK);
                out.extend_from_slice(&session_id.to_be_bytes());
            }
            Self::StreamOpen {
                stream_id,
                proto,
                dest,
            } => {
                let bytes = dest.as_bytes();
                if bytes.len() > MAX_DEST_LEN {
                    return Err(TunnelError::Protocol(
                        "destination exceeds max length".into(),
                    ));
                }
                out.push(FT_STREAM_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.push(*proto as u8);
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Self::StreamOpenAck {
                stream_id,
                initial_window,
            } => {
                out.push(FT_STREAM_OPEN_ACK);
                out.extend_from_slice(&stream_id.to_be_bytes());
                encode_varint(*initial_window, out);
            }
            Self::StreamOpenFail {
                stream_id,
                code,
                reason,
            } => {
                out.push(FT_STREAM_OPEN_FAIL);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.push(*code);
                let bytes = &reason.as_bytes()[..reason.len().min(MAX_REASON_LEN)];
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Self::StreamData {
                stream_id,
                offset,
                data,
            } => {
                if data.len() > usize::from(u16::MAX) {
                    return Err(TunnelError::Protocol("stream data exceeds u16::MAX".into()));
                }
                out.push(FT_STREAM_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                encode_varint(*offset, out);
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::StreamFin {
                stream_id,
                final_offset,
            } => {
                out.push(FT_STREAM_FIN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                encode_varint(*final_offset, out);
            }
            Self::StreamReset {
                stream_id,
                error_code,
            } => {
                out.push(FT_STREAM_RESET);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&error_code.to_be_bytes());
            }
            Self::StreamWindow {
                stream_id,
                max_data,
            } => {
                out.push(FT_STREAM_WINDOW);
                out.extend_from_slice(&stream_id.to_be_bytes());
                encode_varint(*max_data, out);
            }
            Self::Ack {
                largest_acked,
                ack_delay_us,
                ranges,
            } => {
                out.push(FT_ACK);
                out.extend_from_slice(&largest_acked.to_be_bytes());
                encode_varint(u64::from(*ack_delay_us), out);
                let count = ranges.len().min(MAX_SACK_RANGES);
                out.push(count as u8);
                for &(start, end) in ranges.iter().take(count) {
                    out.extend_from_slice(&start.to_be_bytes());
                    out.extend_from_slice(&end.to_be_bytes());
                }
            }
            Self::Ping { seq } => {
                out.push(FT_PING);
                encode_varint(*seq, out);
            }
            Self::Pong { seq } => {
                out.push(FT_PONG);
                encode_varint(*seq, out);
            }
            Self::Poll { count } => {
                out.push(FT_POLL);
                out.extend_from_slice(&count.to_be_bytes());
            }
            Self::DiagReq {
                nonce,
                auth_mac,
                payload,
            } => {
                if payload.len() > usize::from(u16::MAX) {
                    return Err(TunnelError::Protocol("diag payload too large".into()));
                }
                out.push(FT_DIAG_REQ);
                out.extend_from_slice(nonce);
                out.extend_from_slice(auth_mac);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
            Self::DiagResp { nonce, payload } => {
                if payload.len() > usize::from(u16::MAX) {
                    return Err(TunnelError::Protocol("diag resp payload too large".into()));
                }
                out.push(FT_DIAG_RESP);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }
}

/// Encodes a slice of frames into a single contiguous byte buffer.
pub fn encode_frames(frames: &[Frame]) -> Result<Vec<u8>> {
    let cap: usize = frames.iter().map(Frame::encoded_len).sum();
    let mut out = Vec::with_capacity(cap);
    for f in frames {
        f.encode(&mut out)?;
    }
    Ok(out)
}

/// Decodes all packed frames from a packet body buffer with strict bounds checking.
pub fn decode_frames(mut buf: &[u8]) -> Result<Vec<Frame>> {
    let mut frames = Vec::new();
    while !buf.is_empty() {
        let ft = take_u8(&mut buf)?;
        let frame = match ft {
            FT_AUTH_HELLO => Frame::AuthHello {
                client_nonce: take_array::<32>(&mut buf)?,
                client_session_hint: take_u32(&mut buf)?,
            },
            FT_AUTH_CHALLENGE => Frame::AuthChallenge {
                server_nonce: take_array::<32>(&mut buf)?,
                assigned_session_id: take_u32(&mut buf)?,
                cookie_ts: take_u64(&mut buf)?,
                cookie_mac: take_array::<32>(&mut buf)?,
            },
            FT_AUTH_VERIFY => Frame::AuthVerify {
                client_nonce: take_array::<32>(&mut buf)?,
                server_nonce: take_array::<32>(&mut buf)?,
                assigned_session_id: take_u32(&mut buf)?,
                cookie_ts: take_u64(&mut buf)?,
                cookie_mac: take_array::<32>(&mut buf)?,
                auth_mac: take_array::<32>(&mut buf)?,
            },
            FT_AUTH_OK => Frame::AuthOk {
                session_id: take_u32(&mut buf)?,
                negotiated_mtu: take_u16(&mut buf)?,
                initial_stream_window: decode_varint(&mut buf)?,
            },
            FT_AUTH_FAIL => {
                let len = usize::from(take_u16(&mut buf)?);
                if len > MAX_REASON_LEN {
                    return Err(TunnelError::Protocol("auth fail reason too long".into()));
                }
                let raw = take_slice(&mut buf, len)?;
                Frame::AuthFail {
                    reason: String::from_utf8_lossy(raw).into_owned(),
                }
            }
            FT_RESUME_REQ => Frame::ResumeReq {
                session_id: take_u32(&mut buf)?,
                client_nonce: take_array::<16>(&mut buf)?,
                resume_mac: take_array::<32>(&mut buf)?,
            },
            FT_RESUME_OK => Frame::ResumeOk {
                session_id: take_u32(&mut buf)?,
            },
            FT_STREAM_OPEN => {
                let stream_id = take_u16(&mut buf)?;
                let proto = StreamProto::from_u8(take_u8(&mut buf)?)?;
                let len = usize::from(take_u16(&mut buf)?);
                if len > MAX_DEST_LEN {
                    return Err(TunnelError::Protocol("stream dest too long".into()));
                }
                let raw = take_slice(&mut buf, len)?;
                let dest = String::from_utf8(raw.to_vec())
                    .map_err(|_| TunnelError::Protocol("non-utf8 stream dest".into()))?;
                Frame::StreamOpen {
                    stream_id,
                    proto,
                    dest,
                }
            }
            FT_STREAM_OPEN_ACK => Frame::StreamOpenAck {
                stream_id: take_u16(&mut buf)?,
                initial_window: decode_varint(&mut buf)?,
            },
            FT_STREAM_OPEN_FAIL => {
                let stream_id = take_u16(&mut buf)?;
                let code = take_u8(&mut buf)?;
                let len = usize::from(take_u16(&mut buf)?);
                if len > MAX_REASON_LEN {
                    return Err(TunnelError::Protocol("stream fail reason too long".into()));
                }
                let raw = take_slice(&mut buf, len)?;
                Frame::StreamOpenFail {
                    stream_id,
                    code,
                    reason: String::from_utf8_lossy(raw).into_owned(),
                }
            }
            FT_STREAM_DATA => {
                let stream_id = take_u16(&mut buf)?;
                let offset = decode_varint(&mut buf)?;
                let len = usize::from(take_u16(&mut buf)?);
                let raw = take_slice(&mut buf, len)?;
                Frame::StreamData {
                    stream_id,
                    offset,
                    data: Bytes::copy_from_slice(raw),
                }
            }
            FT_STREAM_FIN => Frame::StreamFin {
                stream_id: take_u16(&mut buf)?,
                final_offset: decode_varint(&mut buf)?,
            },
            FT_STREAM_RESET => Frame::StreamReset {
                stream_id: take_u16(&mut buf)?,
                error_code: take_u16(&mut buf)?,
            },
            FT_STREAM_WINDOW => Frame::StreamWindow {
                stream_id: take_u16(&mut buf)?,
                max_data: decode_varint(&mut buf)?,
            },
            FT_ACK => {
                let largest_acked = take_u32(&mut buf)?;
                let ack_delay_us = decode_varint(&mut buf)?.min(u64::from(u32::MAX)) as u32;
                let count = usize::from(take_u8(&mut buf)?);
                if count > MAX_SACK_RANGES {
                    return Err(TunnelError::Protocol(format!(
                        "too many SACK ranges: {count} > {MAX_SACK_RANGES}"
                    )));
                }
                let mut ranges = Vec::with_capacity(count);
                for _ in 0..count {
                    let start = take_u32(&mut buf)?;
                    let end = take_u32(&mut buf)?;
                    if start > end || end > largest_acked {
                        return Err(TunnelError::Protocol(format!(
                            "invalid SACK range [{start}..={end}] vs largest_acked {largest_acked}"
                        )));
                    }
                    ranges.push((start, end));
                }
                Frame::Ack {
                    largest_acked,
                    ack_delay_us,
                    ranges,
                }
            }
            FT_PING => Frame::Ping {
                seq: decode_varint(&mut buf)?,
            },
            FT_PONG => Frame::Pong {
                seq: decode_varint(&mut buf)?,
            },
            FT_POLL => Frame::Poll {
                count: take_u16(&mut buf)?,
            },
            FT_DIAG_REQ => {
                let nonce = take_array::<16>(&mut buf)?;
                let auth_mac = take_array::<32>(&mut buf)?;
                let len = usize::from(take_u16(&mut buf)?);
                let raw = take_slice(&mut buf, len)?;
                Frame::DiagReq {
                    nonce,
                    auth_mac,
                    payload: Bytes::copy_from_slice(raw),
                }
            }
            FT_DIAG_RESP => {
                let nonce = take_array::<16>(&mut buf)?;
                let len = usize::from(take_u16(&mut buf)?);
                let raw = take_slice(&mut buf, len)?;
                Frame::DiagResp {
                    nonce,
                    payload: Bytes::copy_from_slice(raw),
                }
            }
            other => {
                return Err(TunnelError::Protocol(format!(
                    "unknown frame type 0x{other:02x}"
                )));
            }
        };
        frames.push(frame);
    }
    Ok(frames)
}

fn varint_len(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(buf: &mut &[u8]) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = take_u8(buf)?;
        val |= u64::from(b & 0x7F)
            .checked_shl(shift)
            .ok_or_else(|| TunnelError::Protocol("varint overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(TunnelError::Protocol("varint exceeds 10 bytes".into()))
}

fn take_u8(buf: &mut &[u8]) -> Result<u8> {
    let (&b, rest) = buf
        .split_first()
        .ok_or_else(|| TunnelError::Protocol("unexpected EOF reading u8".into()))?;
    *buf = rest;
    Ok(b)
}

fn take_u16(buf: &mut &[u8]) -> Result<u16> {
    let s = take_slice(buf, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn take_u32(buf: &mut &[u8]) -> Result<u32> {
    let s = take_slice(buf, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_u64(buf: &mut &[u8]) -> Result<u64> {
    let s = take_slice(buf, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn take_array<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N]> {
    let s = take_slice(buf, N)?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(s);
    Ok(arr)
}

fn take_slice<'a>(buf: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if buf.len() < len {
        return Err(TunnelError::Protocol(format!(
            "unexpected EOF: need {len} bytes, have {}",
            buf.len()
        )));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_decode_mixed_frames() {
        let frames = vec![
            Frame::StreamOpen {
                stream_id: 7,
                proto: StreamProto::Tcp,
                dest: "example.com:443".into(),
            },
            Frame::StreamData {
                stream_id: 7,
                offset: 1_234_567,
                data: Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n"),
            },
            Frame::Ack {
                largest_acked: 99,
                ack_delay_us: 450,
                ranges: vec![(1, 50), (55, 99)],
            },
            Frame::StreamWindow {
                stream_id: 7,
                max_data: 4 * 1024 * 1024,
            },
            Frame::Ping { seq: 12 },
        ];
        let encoded = encode_frames(&frames).unwrap();
        let expected_len: usize = frames.iter().map(Frame::encoded_len).sum();
        assert_eq!(encoded.len(), expected_len);
        let decoded = decode_frames(&encoded).unwrap();
        assert_eq!(decoded, frames);
    }

    #[test]
    fn rejects_invalid_sack_ranges() {
        // FT_ACK, largest=10, delay=0, count=1, start=12, end=5 (invalid)
        let bad = [FT_ACK, 0, 0, 0, 10, 0, 1, 0, 0, 0, 12, 0, 0, 0, 5];
        assert!(decode_frames(&bad).is_err());
    }
}
