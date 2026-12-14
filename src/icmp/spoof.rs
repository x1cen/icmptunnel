use std::net::Ipv4Addr;

use crate::error::{Result, TunnelError};

pub const SPOOF_MAGIC: u8 = 0x5F;
pub const SPOOF_HEADER_SIZE: usize = 10; // [1B magic][4B real_client_ip][1B route_flag][4B relay_ip]

pub const ROUTE_DIRECT: u8 = 0;
pub const ROUTE_VIA_RELAY: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoofHeader {
    pub real_client_ip: Ipv4Addr,
    pub route_flag: u8,
    pub relay_ip: Ipv4Addr,
}

impl SpoofHeader {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(SPOOF_MAGIC);
        out.extend_from_slice(&self.real_client_ip.octets());
        out.push(self.route_flag);
        out.extend_from_slice(&self.relay_ip.octets());
    }

    pub fn decode(data: &[u8]) -> Result<(Self, &[u8])> {
        if data.len() < SPOOF_HEADER_SIZE {
            return Err(TunnelError::Protocol("spoof header truncated".into()));
        }
        if data[0] != SPOOF_MAGIC {
            return Err(TunnelError::Protocol("invalid spoof header magic".into()));
        }
        let real_client_ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
        let route_flag = data[5];
        let relay_ip = Ipv4Addr::new(data[6], data[7], data[8], data[9]);
        Ok((
            Self {
                real_client_ip,
                route_flag,
                relay_ip,
            },
            &data[SPOOF_HEADER_SIZE..],
        ))
    }

    pub fn prepend(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SPOOF_HEADER_SIZE + payload.len());
        self.encode(&mut out);
        out.extend_from_slice(payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spoof_header_roundtrip() {
        let hdr = SpoofHeader {
            real_client_ip: Ipv4Addr::new(192, 168, 1, 10),
            route_flag: ROUTE_VIA_RELAY,
            relay_ip: Ipv4Addr::new(198, 51, 100, 1),
        };
        let wrapped = hdr.prepend(b"payload");
        let (decoded, rest) = SpoofHeader::decode(&wrapped).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(rest, b"payload");
    }
}
