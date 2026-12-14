use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use bytes::Bytes;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::config::Socks5Config;
use crate::error::{Result, TunnelError};
use crate::protocol::StreamProto;
use crate::tunnel::client::StreamOpener;
use crate::tunnel::{StreamRxMsg, StreamTxMsg, TunnelStream};

/// RFC 1928 / RFC 1929 compliant async SOCKS5 proxy server.
///
/// Fixes all legacy Go bugs:
/// - Exact `read_exact` framing (handles fragmented TCP reads & up to 255-byte credentials/domains).
/// - Constant-time username/password verification.
/// - Proper bracketed IPv6 host formatting (`[addr]:port`).
/// - Clean bidirectional half-close without task/FD leaks.
/// - Transient `accept()` error resilience with backoff.
pub struct Socks5Server {
    listen_addr: String,
    username: String,
    password: String,
    opener: StreamOpener,
}

impl Socks5Server {
    pub fn new(cfg: &Socks5Config, opener: StreamOpener) -> Self {
        Self {
            listen_addr: cfg.listen.clone(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            opener,
        }
    }

    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let listener = TcpListener::bind(&self.listen_addr).await.map_err(|e| {
            TunnelError::Proxy(format!("binding SOCKS5 on '{}': {e}", self.listen_addr))
        })?;
        info!(listen = %self.listen_addr, auth = !self.username.is_empty(), "SOCKS5 proxy listening");

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((conn, peer)) => {
                            let _ = conn.set_nodelay(true);
                            let opener = self.opener.clone();
                            let user = self.username.clone();
                            let pass = self.password.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_socks5_conn(conn, &user, &pass, opener).await {
                                    debug!(%peer, error = %e, "SOCKS5 connection closed");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "SOCKS5 accept error; backing off");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_socks5_conn(
    mut conn: TcpStream,
    expected_user: &str,
    expected_pass: &str,
    opener: StreamOpener,
) -> Result<()> {
    // Handshake with 30-second deadline
    let dest = tokio::time::timeout(
        Duration::from_secs(30),
        socks5_handshake(&mut conn, expected_user, expected_pass),
    )
    .await
    .map_err(|_| TunnelError::Timeout("SOCKS5 handshake timed out".into()))??;

    // Open multiplexed tunnel stream
    let stream = match opener.open(StreamProto::Tcp, dest.clone()).await {
        Ok(s) => s,
        Err(e) => {
            let _ = conn
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // Reply success (0x00)
    conn.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    relay_tcp_stream(conn, stream).await;
    Ok(())
}

async fn socks5_handshake(
    conn: &mut TcpStream,
    expected_user: &str,
    expected_pass: &str,
) -> Result<String> {
    let mut hdr = [0u8; 2];
    conn.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(TunnelError::Proxy(format!(
            "unsupported SOCKS version {}",
            hdr[0]
        )));
    }
    let nmethods = usize::from(hdr[1]);
    let mut methods = vec![0u8; nmethods];
    conn.read_exact(&mut methods).await?;

    let require_auth = !expected_user.is_empty();
    if require_auth {
        if !methods.contains(&0x02) {
            let _ = conn.write_all(&[0x05, 0xFF]).await;
            return Err(TunnelError::Auth(
                "client did not offer user/pass auth".into(),
            ));
        }
        conn.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 username/password subnegotiation
        let mut ver_ulen = [0u8; 2];
        conn.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 0x01 {
            let _ = conn.write_all(&[0x01, 0x01]).await;
            return Err(TunnelError::Auth("invalid RFC 1929 auth version".into()));
        }
        let mut ubuf = vec![0u8; usize::from(ver_ulen[1])];
        conn.read_exact(&mut ubuf).await?;

        let mut plen = [0u8; 1];
        conn.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; usize::from(plen[0])];
        conn.read_exact(&mut pbuf).await?;

        let user_ok =
            ubuf.len() == expected_user.len() && bool::from(ubuf.ct_eq(expected_user.as_bytes()));
        let pass_ok =
            pbuf.len() == expected_pass.len() && bool::from(pbuf.ct_eq(expected_pass.as_bytes()));
        if !(user_ok && pass_ok) {
            let _ = conn.write_all(&[0x01, 0x01]).await;
            return Err(TunnelError::Auth("invalid SOCKS5 credentials".into()));
        }
        conn.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&0x00) {
            let _ = conn.write_all(&[0x05, 0xFF]).await;
            return Err(TunnelError::Proxy(
                "client did not offer NO-AUTH method".into(),
            ));
        }
        conn.write_all(&[0x05, 0x00]).await?;
    }

    // Read CONNECT request: [VER, CMD, RSV, ATYP]
    let mut req = [0u8; 4];
    conn.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = conn
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(TunnelError::Proxy(format!(
            "unsupported SOCKS5 cmd {}",
            req[1]
        )));
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            conn.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            conn.read_exact(&mut dlen).await?;
            let mut domain = vec![0u8; usize::from(dlen[0])];
            conn.read_exact(&mut domain).await?;
            String::from_utf8(domain)
                .map_err(|_| TunnelError::Proxy("invalid UTF-8 domain in SOCKS5".into()))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            conn.read_exact(&mut ip).await?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        atyp => {
            let _ = conn
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(TunnelError::Proxy(format!("unsupported ATYP {atyp}")));
        }
    };

    let mut port_buf = [0u8; 2];
    conn.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    Ok(format!("{host}:{port}"))
}

/// Relays bytes bidirectionally between a local TCP connection and a `TunnelStream`,
/// enforcing per-stream byte backpressure and clean task/FD cancellation on error or timeout.
pub async fn relay_tcp_stream(conn: TcpStream, stream: TunnelStream) {
    let (mut tcp_rd, mut tcp_wr) = conn.into_split();
    let TunnelStream {
        tx,
        tx_permits,
        mut rx,
        consumed_tx,
        stream_id,
    } = stream;

    let mut up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = tx.send(StreamTxMsg::Fin).await;
                    return;
                }
                Ok(n) => {
                    let Ok(permit) = tx_permits.acquire_many(n as u32).await else {
                        return;
                    };
                    permit.forget();
                    if tx
                        .send(StreamTxMsg::Data(Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.send(StreamTxMsg::Reset(1)).await;
                    return;
                }
            }
        }
    });

    let mut dn_task = tokio::spawn(async move {
        let mut consumed_acc: u64 = 0;
        while let Some(msg) = rx.recv().await {
            match msg {
                StreamRxMsg::Data(data) => {
                    let n = data.len() as u64;
                    if tcp_wr.write_all(&data).await.is_err() {
                        return false;
                    }
                    consumed_acc += n;
                    if consumed_acc >= 32 * 1024 || rx.is_empty() {
                        let _ = consumed_tx.send((stream_id, consumed_acc));
                        consumed_acc = 0;
                    }
                }
                StreamRxMsg::Fin => {
                    if consumed_acc > 0 {
                        let _ = consumed_tx.send((stream_id, consumed_acc));
                    }
                    let _ = tcp_wr.shutdown().await;
                    return true;
                }
                StreamRxMsg::Reset(_) => {
                    return false;
                }
            }
        }
        false
    });

    tokio::select! {
        res = &mut dn_task => {
            let clean_fin = res.unwrap_or(false);
            if !clean_fin {
                up_task.abort();
            } else {
                let _ = up_task.await;
            }
        }
        _ = &mut up_task => {
            // Local peer half-closed (EOF); wait cleanly for full remote response (or Reset/session close).
            let _ = dn_task.await;
        }
    }
}
