use thiserror::Error;

/// Unified error type for all `icmptunnel` subsystems.
#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("evasion framing error: {0}")]
    Evasion(String),

    #[error("session error: {0}")]
    Session(String),

    #[error("stream {stream_id} error: {message}")]
    Stream { stream_id: u16, message: String },

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("access denied: {0}")]
    AccessDenied(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("service error: {0}")]
    Service(String),
}

pub type Result<T> = std::result::Result<T, TunnelError>;
