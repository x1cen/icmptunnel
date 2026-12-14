use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{Result, TunnelError};

type HmacSha256 = Hmac<Sha256>;

pub const TOKEN_BYTES: usize = 32; // 256-bit token (64 hex chars)
pub const NONCE_BYTES: usize = 32;
pub const MAC_BYTES: usize = 32;

/// Cryptographic material derived per session via HKDF-SHA256.
#[derive(Clone)]
pub struct SessionKeys {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_iv: [u8; 12],
    pub s2c_iv: [u8; 12],
    pub resume_key: [u8; 32],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("c2s_key", &"[REDACTED]")
            .field("s2c_key", &"[REDACTED]")
            .field("resume_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
        self.c2s_iv.zeroize();
        self.s2c_iv.zeroize();
        self.resume_key.zeroize();
    }
}

/// Constant-time token validator supporting HMAC challenge-response and secure token ping.
#[derive(Clone)]
pub struct TokenValidator {
    tokens: Vec<Vec<u8>>,
    cookie_secret: [u8; 32],
}

impl TokenValidator {
    pub fn new(tokens: &[String]) -> Result<Self> {
        let mut parsed = Vec::with_capacity(tokens.len());
        for t in tokens {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return Err(TunnelError::Auth("empty auth token is not allowed".into()));
            }
            parsed.push(trimmed.as_bytes().to_vec());
        }
        if parsed.is_empty() {
            return Err(TunnelError::Auth(
                "at least one auth token is required".into(),
            ));
        }
        let mut cookie_secret = [0u8; 32];
        OsRng.fill_bytes(&mut cookie_secret);
        Ok(Self {
            tokens: parsed,
            cookie_secret,
        })
    }

    /// Constant-time check for an exact bearer token match.
    pub fn is_valid_token(&self, candidate: &[u8]) -> bool {
        let mut matched = subtle::Choice::from(0u8);
        for tok in &self.tokens {
            if tok.len() == candidate.len() {
                matched |= tok.ct_eq(candidate);
            }
        }
        bool::from(matched)
    }

    /// Constant-time check for whether a raw ICMP ping payload contains any configured token
    /// (used for stealth token-authenticated ICMP ping).
    pub fn payload_contains_valid_token(&self, payload: &[u8]) -> bool {
        let mut matched = subtle::Choice::from(0u8);
        for tok in &self.tokens {
            if payload.len() >= tok.len() {
                // Check prefix and also sliding window up to first 64 bytes (for standard `ping -p`)
                let max_start = (payload.len() - tok.len()).min(64);
                for start in 0..=max_start {
                    matched |= payload[start..start + tok.len()].ct_eq(tok);
                }
            }
        }
        bool::from(matched)
    }

    /// Computes a stateless handshake cookie MAC bound to client IP, nonces, session ID, and timestamp.
    pub fn compute_cookie(
        &self,
        client_ip: [u8; 4],
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        session_id: u32,
        ts_secs: u64,
    ) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.cookie_secret)
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
        mac.update(b"icmptunnel-v2-cookie");
        mac.update(&client_ip);
        mac.update(client_nonce);
        mac.update(server_nonce);
        mac.update(&session_id.to_be_bytes());
        mac.update(&ts_secs.to_be_bytes());
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit stateless cookie inputs prevent struct allocation on hot auth path"
    )]
    pub fn verify_cookie(
        &self,
        client_ip: [u8; 4],
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        session_id: u32,
        ts_secs: u64,
        candidate: &[u8; 32],
        now_secs: u64,
    ) -> bool {
        if now_secs.abs_diff(ts_secs) > 30 {
            return false;
        }
        let expected =
            self.compute_cookie(client_ip, client_nonce, server_nonce, session_id, ts_secs);
        bool::from(expected.ct_eq(candidate))
    }

    /// Verifies client handshake `auth_mac` against all configured tokens in constant time,
    /// returning the matched token bytes (for session key derivation) if valid.
    pub fn verify_auth_mac(
        &self,
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        session_id: u32,
        candidate_mac: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let mut matched_idx: Option<usize> = None;
        for (idx, tok) in self.tokens.iter().enumerate() {
            let expected = compute_auth_mac(tok, client_nonce, server_nonce, session_id);
            if bool::from(expected.ct_eq(candidate_mac)) {
                matched_idx = Some(idx);
            }
        }
        matched_idx.map(|i| self.tokens[i].clone())
    }

    /// Verifies an authenticated diagnostic request MAC against all configured tokens.
    pub fn verify_diag_mac(
        &self,
        nonce: &[u8; 16],
        payload: &[u8],
        candidate_mac: &[u8; 32],
    ) -> bool {
        let mut matched = subtle::Choice::from(0u8);
        for tok in &self.tokens {
            let expected = compute_diag_mac(tok, nonce, payload);
            matched |= expected.ct_eq(candidate_mac);
        }
        bool::from(matched)
    }
}

/// Generates a 256-bit cryptographically random hex token.
pub fn generate_token() -> String {
    let mut buf = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Generates a 32-byte cryptographically random nonce.
pub fn generate_nonce32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Generates a 16-byte cryptographically random nonce.
pub fn generate_nonce16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Computes `HMAC-SHA256(token, "icmptunnel-v2-auth" || client_nonce || server_nonce || session_id)`.
pub fn compute_auth_mac(
    token: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    session_id: u32,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(token)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
    mac.update(b"icmptunnel-v2-auth");
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac.update(&session_id.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes `HMAC-SHA256(resume_key, "icmptunnel-v2-resume" || session_id || client_nonce)`.
pub fn compute_resume_mac(
    resume_key: &[u8; 32],
    session_id: u32,
    client_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(resume_key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
    mac.update(b"icmptunnel-v2-resume");
    mac.update(&session_id.to_be_bytes());
    mac.update(client_nonce);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn verify_resume_mac(
    resume_key: &[u8; 32],
    session_id: u32,
    client_nonce: &[u8; 16],
    candidate: &[u8; 32],
) -> bool {
    let expected = compute_resume_mac(resume_key, session_id, client_nonce);
    bool::from(expected.ct_eq(candidate))
}

/// Computes `HMAC-SHA256(token, "icmptunnel-v2-diag" || nonce || payload)`.
pub fn compute_diag_mac(token: &[u8], nonce: &[u8; 16], payload: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(token)
        .unwrap_or_else(|_| unreachable!("HMAC accepts any key size"));
    mac.update(b"icmptunnel-v2-diag");
    mac.update(nonce);
    mac.update(payload);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Derives a handshake key from the static PSK via HKDF-SHA256.
pub fn derive_handshake_key(psk: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"icmptunnel-v2-handshake-salt"), psk);
    let mut okm = [0u8; 32];
    hk.expand(b"icmptunnel-v2-handshake-key", &mut okm)
        .unwrap_or_else(|_| unreachable!("32 bytes <= 255*32"));
    okm
}

/// Derives directional session AEAD keys, IVs, and resume key from PSK + auth token + nonces.
pub fn derive_session_keys(
    psk: &[u8],
    token: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    session_id: u32,
) -> SessionKeys {
    let mut ikm = Vec::with_capacity(psk.len() + token.len() + 4);
    ikm.extend_from_slice(psk);
    ikm.extend_from_slice(token);
    ikm.extend_from_slice(&session_id.to_be_bytes());

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_nonce);
    salt[32..].copy_from_slice(server_nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);

    let mut okm = [0u8; 120]; // 32 + 32 + 12 + 12 + 32 = 120
    hk.expand(b"icmptunnel-v2-session-keys", &mut okm)
        .unwrap_or_else(|_| unreachable!("120 bytes <= 255*32"));

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_iv = [0u8; 12];
    let mut s2c_iv = [0u8; 12];
    let mut resume_key = [0u8; 32];

    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_iv.copy_from_slice(&okm[64..76]);
    s2c_iv.copy_from_slice(&okm[76..88]);
    resume_key.copy_from_slice(&okm[88..120]);

    SessionKeys {
        c2s_key,
        s2c_key,
        c2s_iv,
        s2c_iv,
        resume_key,
    }
}

/// Computes a short non-reversible fingerprint of a token for logging/debugging.
pub fn token_fingerprint(token: &[u8]) -> String {
    let hash = Sha256::digest(token);
    hex::encode(&hash[..4])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation_and_challenge_response() {
        let tok = generate_token();
        assert_eq!(tok.len(), TOKEN_BYTES * 2);

        let val = TokenValidator::new(std::slice::from_ref(&tok)).unwrap();
        assert!(val.is_valid_token(tok.as_bytes()));
        assert!(!val.is_valid_token(b"wrong-token"));

        let cn = generate_nonce32();
        let sn = generate_nonce32();
        let mac = compute_auth_mac(tok.as_bytes(), &cn, &sn, 42);
        assert!(val.verify_auth_mac(&cn, &sn, 42, &mac).is_some());
        assert!(val.verify_auth_mac(&cn, &sn, 43, &mac).is_none());

        let cookie = val.compute_cookie([10, 0, 0, 1], &cn, &sn, 42, 1000);
        assert!(val.verify_cookie([10, 0, 0, 1], &cn, &sn, 42, 1000, &cookie, 1015));
        assert!(!val.verify_cookie([10, 0, 0, 1], &cn, &sn, 42, 1000, &cookie, 1060));
        assert!(!val.verify_cookie([10, 0, 0, 2], &cn, &sn, 42, 1000, &cookie, 1015));
    }

    #[test]
    fn session_keys_are_directional_and_deterministic() {
        let cn = [1u8; 32];
        let sn = [2u8; 32];
        let k1 = derive_session_keys(b"psk", b"tok", &cn, &sn, 99);
        let k2 = derive_session_keys(b"psk", b"tok", &cn, &sn, 99);
        assert_eq!(k1.c2s_key, k2.c2s_key);
        assert_ne!(k1.c2s_key, k1.s2c_key);
        assert_ne!(k1.c2s_iv, k1.s2c_iv);
    }

    #[test]
    fn stealth_ping_contains_token() {
        let val = TokenValidator::new(&["secret123456".into()]).unwrap();
        assert!(val.payload_contains_valid_token(b"0000secret123456xxxx"));
        assert!(!val.payload_contains_valid_token(b"random ping data"));
    }
}
