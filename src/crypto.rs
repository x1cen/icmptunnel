use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::auth::{derive_handshake_key, SessionKeys};
use crate::config::EncryptionConfig;
use crate::error::{Result, TunnelError};

pub const AEAD_TAG_LEN: usize = 16;
pub const AEAD_NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMethod {
    None,
    Xor,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "xor" => Ok(Self::Xor),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(TunnelError::Crypto(format!(
                "unsupported encryption method '{other}'"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Xor => "xor",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    pub fn is_aead(&self) -> bool {
        matches!(self, Self::Aes256Gcm | Self::ChaCha20Poly1305)
    }

    /// Per-packet ciphertext overhead for established session packets (deterministic nonce).
    pub fn session_overhead(&self) -> usize {
        if self.is_aead() {
            AEAD_TAG_LEN
        } else {
            0
        }
    }

    /// Per-packet ciphertext overhead for handshake packets (explicit 12B random nonce + 16B tag).
    pub fn handshake_overhead(&self) -> usize {
        if self.is_aead() {
            AEAD_NONCE_LEN + AEAD_TAG_LEN
        } else {
            0
        }
    }
}

/// Base crypto configuration holding the PSK and handshake cipher.
#[derive(Clone)]
pub struct CryptoEngine {
    method: CipherMethod,
    psk: Vec<u8>,
    handshake_key: [u8; 32],
}

impl CryptoEngine {
    pub fn from_config(cfg: &EncryptionConfig) -> Result<Self> {
        if !cfg.enabled {
            return Ok(Self {
                method: CipherMethod::None,
                psk: Vec::new(),
                handshake_key: [0u8; 32],
            });
        }
        let method = CipherMethod::parse(&cfg.method)?;
        if method == CipherMethod::None {
            return Ok(Self {
                method,
                psk: Vec::new(),
                handshake_key: [0u8; 32],
            });
        }
        let psk = hex::decode(cfg.key.trim())
            .map_err(|e| TunnelError::Crypto(format!("invalid hex key: {e}")))?;
        match method {
            CipherMethod::Aes256Gcm | CipherMethod::ChaCha20Poly1305 => {
                if psk.len() != 32 {
                    return Err(TunnelError::Crypto(format!(
                        "{} requires 32-byte key, got {}",
                        method.as_str(),
                        psk.len()
                    )));
                }
            }
            CipherMethod::Xor => {
                if psk.is_empty() {
                    return Err(TunnelError::Crypto("xor requires non-empty key".into()));
                }
            }
            CipherMethod::None => {}
        }
        let handshake_key = derive_handshake_key(&psk);
        Ok(Self {
            method,
            psk,
            handshake_key,
        })
    }

    pub fn method(&self) -> CipherMethod {
        self.method
    }

    pub fn psk(&self) -> &[u8] {
        &self.psk
    }

    pub fn session_overhead(&self) -> usize {
        self.method.session_overhead()
    }

    pub fn handshake_overhead(&self) -> usize {
        self.method.handshake_overhead()
    }

    /// Encrypts a handshake/diagnostic packet using the HKDF-derived handshake key + random 96-bit nonce.
    pub fn encrypt_handshake(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        match self.method {
            CipherMethod::None => Ok(plaintext.to_vec()),
            CipherMethod::Xor => Ok(xor_transform(&self.psk, plaintext)),
            CipherMethod::Aes256Gcm => {
                let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
                OsRng.fill_bytes(&mut nonce_bytes);
                let cipher = Aes256Gcm::new_from_slice(&self.handshake_key)
                    .map_err(|e| TunnelError::Crypto(format!("aes init: {e}")))?;
                let ct = cipher
                    .encrypt(
                        AesNonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| TunnelError::Crypto(format!("aes encrypt: {e}")))?;
                let mut out = Vec::with_capacity(AEAD_NONCE_LEN + ct.len());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            CipherMethod::ChaCha20Poly1305 => {
                let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
                OsRng.fill_bytes(&mut nonce_bytes);
                let cipher = ChaCha20Poly1305::new_from_slice(&self.handshake_key)
                    .map_err(|e| TunnelError::Crypto(format!("chacha init: {e}")))?;
                let ct = cipher
                    .encrypt(
                        ChaChaNonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| TunnelError::Crypto(format!("chacha encrypt: {e}")))?;
                let mut out = Vec::with_capacity(AEAD_NONCE_LEN + ct.len());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    /// Decrypts a handshake/diagnostic packet.
    pub fn decrypt_handshake(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        match self.method {
            CipherMethod::None => Ok(ciphertext.to_vec()),
            CipherMethod::Xor => Ok(xor_transform(&self.psk, ciphertext)),
            CipherMethod::Aes256Gcm => {
                if ciphertext.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
                    return Err(TunnelError::Crypto("handshake ciphertext too short".into()));
                }
                let (nonce_bytes, ct) = ciphertext.split_at(AEAD_NONCE_LEN);
                let cipher = Aes256Gcm::new_from_slice(&self.handshake_key)
                    .map_err(|e| TunnelError::Crypto(format!("aes init: {e}")))?;
                cipher
                    .decrypt(AesNonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
                    .map_err(|_| TunnelError::Crypto("aes handshake auth tag failed".into()))
            }
            CipherMethod::ChaCha20Poly1305 => {
                if ciphertext.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
                    return Err(TunnelError::Crypto("handshake ciphertext too short".into()));
                }
                let (nonce_bytes, ct) = ciphertext.split_at(AEAD_NONCE_LEN);
                let cipher = ChaCha20Poly1305::new_from_slice(&self.handshake_key)
                    .map_err(|e| TunnelError::Crypto(format!("chacha init: {e}")))?;
                cipher
                    .decrypt(
                        ChaChaNonce::from_slice(nonce_bytes),
                        Payload { msg: ct, aad },
                    )
                    .map_err(|_| TunnelError::Crypto("chacha handshake auth tag failed".into()))
            }
        }
    }

    /// Creates a per-session directional cipher using HKDF-derived keys and deterministic nonces.
    pub fn session_cipher(&self, keys: &SessionKeys, is_server: bool) -> Result<SessionCipher> {
        SessionCipher::new(self.method, &self.psk, keys, is_server)
    }
}

/// Direction-separated per-session cipher with pre-expanded key schedules and deterministic 96-bit nonces.
pub struct SessionCipher {
    method: CipherMethod,
    xor_key: Vec<u8>,
    tx_aes: Option<Aes256Gcm>,
    rx_aes: Option<Aes256Gcm>,
    tx_chacha: Option<ChaCha20Poly1305>,
    rx_chacha: Option<ChaCha20Poly1305>,
    tx_iv: [u8; 12],
    rx_iv: [u8; 12],
    tx_dir_byte: u8,
    rx_dir_byte: u8,
}

impl SessionCipher {
    pub fn new(
        method: CipherMethod,
        psk: &[u8],
        keys: &SessionKeys,
        is_server: bool,
    ) -> Result<Self> {
        let (tx_key, rx_key, tx_iv, rx_iv, tx_dir_byte, rx_dir_byte) = if is_server {
            (
                &keys.s2c_key,
                &keys.c2s_key,
                keys.s2c_iv,
                keys.c2s_iv,
                1u8,
                0u8,
            )
        } else {
            (
                &keys.c2s_key,
                &keys.s2c_key,
                keys.c2s_iv,
                keys.s2c_iv,
                0u8,
                1u8,
            )
        };

        let (tx_aes, rx_aes, tx_chacha, rx_chacha) = match method {
            CipherMethod::Aes256Gcm => (
                Some(
                    Aes256Gcm::new_from_slice(tx_key)
                        .map_err(|e| TunnelError::Crypto(format!("tx aes init: {e}")))?,
                ),
                Some(
                    Aes256Gcm::new_from_slice(rx_key)
                        .map_err(|e| TunnelError::Crypto(format!("rx aes init: {e}")))?,
                ),
                None,
                None,
            ),
            CipherMethod::ChaCha20Poly1305 => (
                None,
                None,
                Some(
                    ChaCha20Poly1305::new_from_slice(tx_key)
                        .map_err(|e| TunnelError::Crypto(format!("tx chacha init: {e}")))?,
                ),
                Some(
                    ChaCha20Poly1305::new_from_slice(rx_key)
                        .map_err(|e| TunnelError::Crypto(format!("rx chacha init: {e}")))?,
                ),
            ),
            CipherMethod::Xor | CipherMethod::None => (None, None, None, None),
        };

        Ok(Self {
            method,
            xor_key: psk.to_vec(),
            tx_aes,
            rx_aes,
            tx_chacha,
            rx_chacha,
            tx_iv,
            rx_iv,
            tx_dir_byte,
            rx_dir_byte,
        })
    }

    #[inline]
    fn build_nonce(iv: &[u8; 12], dir_byte: u8, epoch: u32, pkt_num: u32) -> [u8; 12] {
        let mut nonce = *iv;
        nonce[3] ^= dir_byte;
        let eb = epoch.to_be_bytes();
        let pb = pkt_num.to_be_bytes();
        nonce[4] ^= eb[0];
        nonce[5] ^= eb[1];
        nonce[6] ^= eb[2];
        nonce[7] ^= eb[3];
        nonce[8] ^= pb[0];
        nonce[9] ^= pb[1];
        nonce[10] ^= pb[2];
        nonce[11] ^= pb[3];
        nonce
    }

    pub fn overhead(&self) -> usize {
        self.method.session_overhead()
    }

    pub fn encrypt(
        &self,
        epoch: u32,
        pkt_num: u32,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self.method {
            CipherMethod::None => Ok(plaintext.to_vec()),
            CipherMethod::Xor => Ok(xor_transform(&self.xor_key, plaintext)),
            CipherMethod::Aes256Gcm => {
                let cipher = self
                    .tx_aes
                    .as_ref()
                    .ok_or_else(|| TunnelError::Crypto("missing tx aes cipher".into()))?;
                let nonce = Self::build_nonce(&self.tx_iv, self.tx_dir_byte, epoch, pkt_num);
                cipher
                    .encrypt(
                        AesNonce::from_slice(&nonce),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| TunnelError::Crypto(format!("aes encrypt: {e}")))
            }
            CipherMethod::ChaCha20Poly1305 => {
                let cipher = self
                    .tx_chacha
                    .as_ref()
                    .ok_or_else(|| TunnelError::Crypto("missing tx chacha cipher".into()))?;
                let nonce = Self::build_nonce(&self.tx_iv, self.tx_dir_byte, epoch, pkt_num);
                cipher
                    .encrypt(
                        ChaChaNonce::from_slice(&nonce),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| TunnelError::Crypto(format!("chacha encrypt: {e}")))
            }
        }
    }

    pub fn decrypt(
        &self,
        epoch: u32,
        pkt_num: u32,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        match self.method {
            CipherMethod::None => Ok(ciphertext.to_vec()),
            CipherMethod::Xor => Ok(xor_transform(&self.xor_key, ciphertext)),
            CipherMethod::Aes256Gcm => {
                if ciphertext.len() < AEAD_TAG_LEN {
                    return Err(TunnelError::Crypto("ciphertext too short".into()));
                }
                let cipher = self
                    .rx_aes
                    .as_ref()
                    .ok_or_else(|| TunnelError::Crypto("missing rx aes cipher".into()))?;
                let nonce = Self::build_nonce(&self.rx_iv, self.rx_dir_byte, epoch, pkt_num);
                cipher
                    .decrypt(
                        AesNonce::from_slice(&nonce),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| TunnelError::Crypto("aes authentication failed".into()))
            }
            CipherMethod::ChaCha20Poly1305 => {
                if ciphertext.len() < AEAD_TAG_LEN {
                    return Err(TunnelError::Crypto("ciphertext too short".into()));
                }
                let cipher = self
                    .rx_chacha
                    .as_ref()
                    .ok_or_else(|| TunnelError::Crypto("missing rx chacha cipher".into()))?;
                let nonce = Self::build_nonce(&self.rx_iv, self.rx_dir_byte, epoch, pkt_num);
                cipher
                    .decrypt(
                        ChaChaNonce::from_slice(&nonce),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| TunnelError::Crypto("chacha authentication failed".into()))
            }
        }
    }
}

fn xor_transform(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let key_len = key.len();
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key_len])
        .collect()
}

/// Generates a cryptographically random hex key suitable for the requested method.
pub fn generate_key(method: CipherMethod) -> Result<String> {
    let size = match method {
        CipherMethod::Aes256Gcm | CipherMethod::ChaCha20Poly1305 => 32,
        CipherMethod::Xor => 16,
        CipherMethod::None => {
            return Err(TunnelError::Crypto(
                "cannot generate key for 'none' encryption".into(),
            ));
        }
    };
    let mut buf = vec![0u8; size];
    OsRng.fill_bytes(&mut buf);
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::derive_session_keys;

    #[test]
    fn roundtrip_all_ciphers_with_aad() {
        for method_str in ["aes-256-gcm", "chacha20-poly1305", "xor", "none"] {
            let method = CipherMethod::parse(method_str).unwrap();
            let key = if method == CipherMethod::None {
                String::new()
            } else {
                generate_key(method).unwrap()
            };
            let cfg = EncryptionConfig {
                enabled: method != CipherMethod::None,
                method: method_str.to_string(),
                key,
            };
            let engine = CryptoEngine::from_config(&cfg).unwrap();
            let aad = b"header-aad-12";
            let pt = b"hello high-throughput icmptunnel world";

            // Handshake encryption
            let hs_ct = engine.encrypt_handshake(aad, pt).unwrap();
            let hs_pt = engine.decrypt_handshake(aad, &hs_ct).unwrap();
            assert_eq!(hs_pt, pt);

            // Session directional encryption
            let keys = derive_session_keys(engine.psk(), b"tok", &[7u8; 32], &[9u8; 32], 123);
            let client_cipher = engine.session_cipher(&keys, false).unwrap();
            let server_cipher = engine.session_cipher(&keys, true).unwrap();

            let c2s = client_cipher.encrypt(0, 1, aad, pt).unwrap();
            assert_eq!(server_cipher.decrypt(0, 1, aad, &c2s).unwrap(), pt);

            let s2c = server_cipher.encrypt(0, 1, aad, pt).unwrap();
            assert_eq!(client_cipher.decrypt(0, 1, aad, &s2c).unwrap(), pt);

            if method.is_aead() {
                // Tampered AAD or wrong packet number must fail
                assert!(server_cipher.decrypt(0, 2, aad, &c2s).is_err());
                assert!(server_cipher.decrypt(0, 1, b"wrong-aad-123", &c2s).is_err());
            }
        }
    }
}
