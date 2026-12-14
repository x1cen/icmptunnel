use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{Result, TunnelError};

pub const DEFAULT_MAX_PACKET_SIZE: usize = 1472;
pub const MIN_PACKET_SIZE: usize = 256;
pub const MAX_ALLOWED_PACKET_SIZE: usize = 65000;
pub const DEFAULT_SOCKET_BUF_MB: usize = 16;
pub const DEFAULT_TTL: u8 = 64;
pub const DEFAULT_WINDOW_SIZE: usize = 512;
pub const DEFAULT_STREAM_WINDOW_BYTES: u64 = 1024 * 1024; // 1 MiB per stream
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;
pub const DEFAULT_MAX_STREAMS_PER_SESSION: usize = 4096;
pub const DEFAULT_MAX_PPS: u64 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen: String,
    pub auth_tokens: Vec<String>,
    pub logging: LoggingConfig,
    pub icmp: IcmpConfig,
    pub transport: TransportConfig,
    pub encryption: EncryptionConfig,
    pub evasion: EvasionConfig,
    pub limits: LimitsConfig,
    pub firewall: FirewallConfig,
    pub relay: ServerRelayConfig,
    pub egress: EgressPolicyConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0".to_string(),
            auth_tokens: Vec::new(),
            logging: LoggingConfig::default(),
            icmp: IcmpConfig::default(),
            transport: TransportConfig::default(),
            encryption: EncryptionConfig::default(),
            evasion: EvasionConfig::default(),
            limits: LimitsConfig::default(),
            firewall: FirewallConfig::default(),
            relay: ServerRelayConfig::default(),
            egress: EgressPolicyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server_addr: String,
    pub bind_addr: Option<String>,
    pub auth_token: String,
    pub logging: LoggingConfig,
    pub icmp: IcmpConfig,
    pub transport: TransportConfig,
    pub encryption: EncryptionConfig,
    pub evasion: EvasionConfig,
    #[serde(default)]
    pub socks5: Vec<Socks5Config>,
    #[serde(default, alias = "forward", alias = "forwards")]
    pub forwards: Vec<ForwardConfig>,
    pub spoof: SpoofConfig,
    pub recovery: RecoveryConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayServerConfig {
    pub listen: String,
    pub target_server: String,
    pub allowed_sources: Vec<String>,
    pub rate_limit: u64,
    pub max_tracked_sources: usize,
    pub logging: LoggingConfig,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0".to_string(),
            target_server: String::new(),
            allowed_sources: Vec::new(),
            rate_limit: 10_000,
            max_tracked_sources: 65_536,
            logging: LoggingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    pub output: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            output: "stdout".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IcmpConfig {
    pub max_packet_size: usize,
    pub socket_buf_mb: usize,
    pub ttl: u8,
    pub read_timeout: String,
    pub write_timeout: String,
    pub sequence_start: u16,
    pub id_range: [u16; 2],
}

impl Default for IcmpConfig {
    fn default() -> Self {
        Self {
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            socket_buf_mb: DEFAULT_SOCKET_BUF_MB,
            ttl: DEFAULT_TTL,
            read_timeout: "5s".to_string(),
            write_timeout: "5s".to_string(),
            sequence_start: 0,
            id_range: [1, 65535],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    pub window_size: usize,
    pub stream_window_bytes: u64,
    pub max_streams: usize,
    #[serde(alias = "retransmission_timeout")]
    pub retransmit_timeout: String,
    pub heartbeat_interval: String,
    pub session_timeout: String,
    #[serde(deserialize_with = "deserialize_compression")]
    pub compression: String,
    pub sender_workers: usize,
    pub aggregation_delay: String,
    pub enable_crc: bool,
    pub pacing_enabled: bool,
    pub max_pacing_mbps: f64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_WINDOW_SIZE,
            stream_window_bytes: DEFAULT_STREAM_WINDOW_BYTES,
            max_streams: DEFAULT_MAX_STREAMS_PER_SESSION,
            retransmit_timeout: "150ms".to_string(),
            heartbeat_interval: "5s".to_string(),
            session_timeout: "60s".to_string(),
            compression: "lz4".to_string(),
            sender_workers: 4,
            aggregation_delay: "500us".to_string(),
            enable_crc: true,
            pacing_enabled: true,
            max_pacing_mbps: 0.0, // 0 = auto from cwnd/srtt
        }
    }
}

/// Supports both `compression = "lz4"` / `"none"` AND legacy boolean `compression = true/false`.
fn deserialize_compression<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrString {
        Bool(bool),
        Str(String),
    }

    match BoolOrString::deserialize(deserializer)? {
        BoolOrString::Bool(true) => Ok("lz4".to_string()),
        BoolOrString::Bool(false) => Ok("none".to_string()),
        BoolOrString::Str(s) => Ok(s),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EncryptionConfig {
    pub enabled: bool,
    pub method: String,
    pub key: String,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            method: "aes-256-gcm".to_string(),
            key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EvasionConfig {
    pub enabled: bool,
    pub fragment: bool,
    pub fragment_size: usize,
    pub padding: bool,
    pub padding_min: usize,
    pub padding_max: usize,
    pub jitter: bool,
    pub jitter_min: String,
    pub jitter_max: String,
    pub mimicry: String,
    pub adaptive_size: bool,
    pub adaptive_min: usize,
    pub adaptive_max: usize,
    pub adaptive_step: usize,
    pub checksum_rotate: bool,
    pub traffic_shaping: bool,
    pub burst_min: usize,
    pub burst_max: usize,
}

impl Default for EvasionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fragment: false,
            fragment_size: 512,
            padding: false,
            padding_min: 8,
            padding_max: 64,
            jitter: false,
            jitter_min: "1ms".to_string(),
            jitter_max: "10ms".to_string(),
            mimicry: String::new(),
            adaptive_size: false,
            adaptive_min: 64,
            adaptive_max: 1200,
            adaptive_step: 64,
            checksum_rotate: false,
            traffic_shaping: false,
            burst_min: 1,
            burst_max: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Socks5Config {
    pub listen: String,
    pub username: String,
    pub password: String,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1080".to_string(),
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardConfig {
    pub listen: String,
    pub destination: String,
    pub protocol: String,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            listen: String::new(),
            destination: String::new(),
            protocol: "tcp".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SpoofConfig {
    pub enabled: bool,
    pub relay_addr: String,
    pub source_ip: String,
    pub route_via_relay: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServerRelayConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FirewallConfig {
    pub disable_echo_reply: bool,
    pub enable_forwarding: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_sessions: usize,
    pub max_streams_per_session: usize,
    pub max_pps: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_streams_per_session: DEFAULT_MAX_STREAMS_PER_SESSION,
            max_pps: DEFAULT_MAX_PPS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressPolicyConfig {
    /// If non-empty, only destinations matching one of these CIDRs are allowed.
    pub allow_cidrs: Vec<String>,
    /// Destinations matching any of these CIDRs are blocked.
    pub deny_cidrs: Vec<String>,
    /// Explicitly allow dialing private/loopback addresses (default true for backward compatibility with local forwarding).
    pub allow_private: bool,
}

impl Default for EgressPolicyConfig {
    fn default() -> Self {
        Self {
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            allow_private: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecoveryConfig {
    pub enabled: bool,
    pub max_reconnects: usize,
    pub reconnect_delay: String,
    pub max_reconnect_delay: String,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_reconnects: 100,
            reconnect_delay: "200ms".to_string(),
            max_reconnect_delay: "30s".to_string(),
        }
    }
}

/// Parses a human-readable duration string (supporting Go-style `us`, `ms`, `s`, `m`, `h`).
pub fn parse_duration(s: &str, fallback: Duration) -> Duration {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return fallback;
    }
    humantime::parse_duration(trimmed).unwrap_or(fallback)
}

/// Strictly parses a duration string, returning an error if invalid.
pub fn parse_duration_strict(s: &str, field: &str) -> Result<Duration> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(TunnelError::Config(format!("{field} cannot be empty")));
    }
    humantime::parse_duration(trimmed)
        .map_err(|e| TunnelError::Config(format!("invalid duration for {field} '{s}': {e}")))
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            TunnelError::Config(format!(
                "reading server config '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let cfg: Self = toml::from_str(&data)
            .map_err(|e| TunnelError::Config(format!("parsing server config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.listen.parse::<Ipv4Addr>().map_err(|e| {
            TunnelError::Config(format!("invalid listen IPv4 '{}': {e}", self.listen))
        })?;
        if self.auth_tokens.is_empty() || self.auth_tokens.iter().any(|t| t.trim().is_empty()) {
            return Err(TunnelError::Config(
                "auth_tokens must contain at least one non-empty token".into(),
            ));
        }
        validate_icmp(&self.icmp)?;
        validate_transport(&self.transport)?;
        validate_encryption(&self.encryption)?;
        validate_evasion(&self.evasion)?;
        validate_egress(&self.egress)?;
        if self.limits.max_sessions == 0 {
            return Err(TunnelError::Config(
                "limits.max_sessions must be > 0".into(),
            ));
        }
        if self.limits.max_streams_per_session == 0 {
            return Err(TunnelError::Config(
                "limits.max_streams_per_session must be > 0".into(),
            ));
        }
        Ok(())
    }
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            TunnelError::Config(format!(
                "reading client config '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let cfg: Self = toml::from_str(&data)
            .map_err(|e| TunnelError::Config(format!("parsing client config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server_addr.trim().is_empty() {
            return Err(TunnelError::Config("server_addr is required".into()));
        }
        if self.auth_token.trim().is_empty() {
            return Err(TunnelError::Config("auth_token is required".into()));
        }
        if let Some(ref bind) = self.bind_addr {
            if !bind.trim().is_empty() {
                bind.parse::<Ipv4Addr>().map_err(|e| {
                    TunnelError::Config(format!("invalid bind_addr IPv4 '{bind}': {e}"))
                })?;
            }
        }
        if self.spoof.enabled {
            if self.spoof.relay_addr.trim().is_empty() {
                return Err(TunnelError::Config(
                    "spoof.relay_addr is required when spoof.enabled = true".into(),
                ));
            }
            if !self.spoof.source_ip.trim().is_empty() {
                self.spoof.source_ip.parse::<Ipv4Addr>().map_err(|e| {
                    TunnelError::Config(format!(
                        "invalid spoof.source_ip IPv4 '{}': {e}",
                        self.spoof.source_ip
                    ))
                })?;
            }
        }
        validate_icmp(&self.icmp)?;
        validate_transport(&self.transport)?;
        validate_encryption(&self.encryption)?;
        validate_evasion(&self.evasion)?;
        for fwd in &self.forwards {
            if fwd.listen.trim().is_empty() || fwd.destination.trim().is_empty() {
                return Err(TunnelError::Config(
                    "forward rule requires both listen and destination".into(),
                ));
            }
            match fwd.protocol.to_ascii_lowercase().as_str() {
                "tcp" | "udp" => {}
                other => {
                    return Err(TunnelError::Config(format!(
                        "unsupported forward protocol '{other}' (expected 'tcp' or 'udp')"
                    )));
                }
            }
        }
        parse_duration_strict(&self.recovery.reconnect_delay, "recovery.reconnect_delay")?;
        parse_duration_strict(
            &self.recovery.max_reconnect_delay,
            "recovery.max_reconnect_delay",
        )?;
        Ok(())
    }
}

impl RelayServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            TunnelError::Config(format!(
                "reading relay config '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let cfg: Self = toml::from_str(&data)
            .map_err(|e| TunnelError::Config(format!("parsing relay config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.listen.parse::<Ipv4Addr>().map_err(|e| {
            TunnelError::Config(format!("invalid relay listen IPv4 '{}': {e}", self.listen))
        })?;
        if self.target_server.trim().is_empty() {
            return Err(TunnelError::Config(
                "target_server is required to prevent open ICMP reflection".into(),
            ));
        }
        self.target_server.parse::<Ipv4Addr>().map_err(|e| {
            TunnelError::Config(format!(
                "invalid relay target_server IPv4 '{}': {e}",
                self.target_server
            ))
        })?;
        for src in &self.allowed_sources {
            if src.parse::<IpNet>().is_err() && src.parse::<Ipv4Addr>().is_err() {
                return Err(TunnelError::Config(format!(
                    "invalid allowed_sources entry '{src}'"
                )));
            }
        }
        Ok(())
    }
}

fn validate_icmp(icmp: &IcmpConfig) -> Result<()> {
    if icmp.max_packet_size < MIN_PACKET_SIZE || icmp.max_packet_size > MAX_ALLOWED_PACKET_SIZE {
        return Err(TunnelError::Config(format!(
            "icmp.max_packet_size must be between {MIN_PACKET_SIZE} and {MAX_ALLOWED_PACKET_SIZE}, got {}",
            icmp.max_packet_size
        )));
    }
    if icmp.ttl == 0 {
        return Err(TunnelError::Config("icmp.ttl must be >= 1".into()));
    }
    parse_duration_strict(&icmp.read_timeout, "icmp.read_timeout")?;
    parse_duration_strict(&icmp.write_timeout, "icmp.write_timeout")?;
    Ok(())
}

fn validate_transport(t: &TransportConfig) -> Result<()> {
    if t.window_size == 0 || t.window_size > 65_536 {
        return Err(TunnelError::Config(format!(
            "transport.window_size must be in 1..=65536, got {}",
            t.window_size
        )));
    }
    if t.stream_window_bytes < 16 * 1024 {
        return Err(TunnelError::Config(
            "transport.stream_window_bytes must be >= 16384".into(),
        ));
    }
    match t.compression.to_ascii_lowercase().as_str() {
        "lz4" | "none" | "" => {}
        other => {
            return Err(TunnelError::Config(format!(
                "unsupported compression method '{other}' (supported: 'lz4', 'none')"
            )));
        }
    }
    parse_duration_strict(&t.retransmit_timeout, "transport.retransmit_timeout")?;
    parse_duration_strict(&t.heartbeat_interval, "transport.heartbeat_interval")?;
    parse_duration_strict(&t.session_timeout, "transport.session_timeout")?;
    parse_duration_strict(&t.aggregation_delay, "transport.aggregation_delay")?;
    Ok(())
}

fn validate_encryption(enc: &EncryptionConfig) -> Result<()> {
    if !enc.enabled {
        return Ok(());
    }
    match enc.method.to_ascii_lowercase().as_str() {
        "aes-256-gcm" | "chacha20-poly1305" => {
            let key_bytes = hex::decode(enc.key.trim()).map_err(|e| {
                TunnelError::Config(format!("encryption.key must be valid hex: {e}"))
            })?;
            if key_bytes.len() != 32 {
                return Err(TunnelError::Config(format!(
                    "{} requires a 32-byte (64 hex chars) key, got {} bytes",
                    enc.method,
                    key_bytes.len()
                )));
            }
        }
        "xor" => {
            let key_bytes = hex::decode(enc.key.trim()).map_err(|e| {
                TunnelError::Config(format!("encryption.key must be valid hex: {e}"))
            })?;
            if key_bytes.is_empty() {
                return Err(TunnelError::Config(
                    "xor encryption requires a non-empty key".into(),
                ));
            }
        }
        "none" => {}
        other => {
            return Err(TunnelError::Config(format!(
                "unsupported encryption method '{other}' (expected 'aes-256-gcm', 'chacha20-poly1305', 'xor', or 'none')"
            )));
        }
    }
    Ok(())
}

fn validate_evasion(ev: &EvasionConfig) -> Result<()> {
    if !ev.enabled {
        return Ok(());
    }
    if ev.fragment && ev.fragment_size < 32 {
        return Err(TunnelError::Config(
            "evasion.fragment_size must be >= 32".into(),
        ));
    }
    if ev.padding && (ev.padding_min > ev.padding_max || ev.padding_max > 255) {
        return Err(TunnelError::Config(
            "evasion.padding requires 0 <= padding_min <= padding_max <= 255".into(),
        ));
    }
    if ev.jitter {
        let min = parse_duration_strict(&ev.jitter_min, "evasion.jitter_min")?;
        let max = parse_duration_strict(&ev.jitter_max, "evasion.jitter_max")?;
        if min > max {
            return Err(TunnelError::Config(
                "evasion.jitter_min must be <= evasion.jitter_max".into(),
            ));
        }
    }
    if ev.adaptive_size && (ev.adaptive_min < 16 || ev.adaptive_min > ev.adaptive_max) {
        return Err(TunnelError::Config(
            "evasion.adaptive_size requires 16 <= adaptive_min <= adaptive_max".into(),
        ));
    }
    Ok(())
}

fn validate_egress(eg: &EgressPolicyConfig) -> Result<()> {
    for c in &eg.allow_cidrs {
        c.parse::<IpNet>()
            .map_err(|e| TunnelError::Config(format!("invalid egress allow_cidr '{c}': {e}")))?;
    }
    for c in &eg.deny_cidrs {
        c.parse::<IpNet>()
            .map_err(|e| TunnelError::Config(format!("invalid egress deny_cidr '{c}': {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_boolean_compression_parses() {
        let toml_str = r#"
server_addr = "1.2.3.4"
auth_token = "abc123"
[transport]
compression = true
window_size = 256
"#;
        let cfg: ClientConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.transport.compression, "lz4");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_packet_size() {
        let mut cfg = ServerConfig {
            auth_tokens: vec!["tok".into()],
            ..Default::default()
        };
        cfg.icmp.max_packet_size = 100;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn relay_requires_target_server() {
        let cfg = RelayServerConfig::default();
        assert!(cfg.validate().is_err());
    }
}
