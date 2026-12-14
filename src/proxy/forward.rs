use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::config::ForwardConfig;
use crate::error::{Result, TunnelError};
use crate::protocol::StreamProto;
use crate::proxy::socks5::relay_tcp_stream;
use crate::tunnel::client::StreamOpener;
use crate::tunnel::{StreamRxMsg, StreamTxMsg};

/// TCP and UDP local port forwarder backed by the multiplexed ICMP tunnel.
pub struct PortForwarder {
    listen: String,
    destination: String,
    proto: StreamProto,
    opener: StreamOpener,
}

impl PortForwarder {
    pub fn new(cfg: &ForwardConfig, opener: StreamOpener) -> Result<Self> {
        let proto = StreamProto::parse_str(&cfg.protocol)?;
        Ok(Self {
            listen: cfg.listen.clone(),
            destination: cfg.destination.clone(),
            proto,
            opener,
        })
    }

    pub async fn run(self, shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        match self.proto {
            StreamProto::Tcp => self.run_tcp(shutdown_rx).await,
            StreamProto::Udp => self.run_udp(shutdown_rx).await,
        }
    }

    async fn run_tcp(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let listener = TcpListener::bind(&self.listen).await.map_err(|e| {
            TunnelError::Proxy(format!("binding TCP forward on '{}': {e}", self.listen))
        })?;
        info!(
            listen = %self.listen,
            destination = %self.destination,
            "TCP port forwarder listening"
        );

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
                            let dest = self.destination.clone();
                            tokio::spawn(async move {
                                match opener.open(StreamProto::Tcp, dest).await {
                                    Ok(stream) => relay_tcp_stream(conn, stream).await,
                                    Err(e) => debug!(%peer, error = %e, "TCP forward stream open failed"),
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "TCP forward accept error; backing off");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Real UDP port forwarder: maps each local UDP peer address to a dedicated
    /// length-framed UDP tunnel stream with automatic idle cleanup.
    async fn run_udp(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(&self.listen).await.map_err(|e| {
            TunnelError::Proxy(format!("binding UDP forward on '{}': {e}", self.listen))
        })?);
        info!(
            listen = %self.listen,
            destination = %self.destination,
            "UDP port forwarder listening"
        );

        struct UdpSession {
            tx: mpsc::Sender<StreamTxMsg>,
            tx_permits: Arc<tokio::sync::Semaphore>,
            last_seen: Instant,
        }

        enum UdpPeerState {
            Opening(Vec<Bytes>),
            Active(UdpSession),
        }

        let (opened_tx, mut opened_rx) =
            mpsc::channel::<(SocketAddr, Result<crate::tunnel::TunnelStream>)>(64);
        let mut peers: HashMap<SocketAddr, UdpPeerState> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        let mut prune = tokio::time::interval(Duration::from_secs(15));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        for (_, state) in peers.drain() {
                            if let UdpPeerState::Active(sess) = state {
                                let _ = sess.tx.try_send(StreamTxMsg::Fin);
                            }
                        }
                        break;
                    }
                }
                _ = prune.tick() => {
                    let stale: Vec<SocketAddr> = peers
                        .iter()
                        .filter_map(|(k, v)| match v {
                            UdpPeerState::Active(s) if s.last_seen.elapsed() >= Duration::from_secs(60) => Some(*k),
                            _ => None,
                        })
                        .collect();
                    for k in stale {
                        if let Some(UdpPeerState::Active(sess)) = peers.remove(&k) {
                            let _ = sess.tx.try_send(StreamTxMsg::Fin);
                        }
                    }
                }
                Some((peer, open_res)) = opened_rx.recv() => {
                    let queued = match peers.remove(&peer) {
                        Some(UdpPeerState::Opening(q)) => q,
                        _ => Vec::new(),
                    };
                    match open_res {
                        Ok(stream) => {
                            let tx = stream.tx.clone();
                            let tx_permits = Arc::clone(&stream.tx_permits);
                            for msg in queued {
                                if let Ok(p) = tx_permits.try_acquire_many(msg.len() as u32) {
                                    p.forget();
                                    let _ = tx.try_send(StreamTxMsg::Data(msg));
                                }
                            }
                            peers.insert(
                                peer,
                                UdpPeerState::Active(UdpSession {
                                    tx,
                                    tx_permits,
                                    last_seen: Instant::now(),
                                }),
                            );

                            let sock_out = Arc::clone(&sock);
                            let mut rx = stream.rx;
                            let consumed_tx = stream.consumed_tx;
                            let stream_id = stream.stream_id;
                            tokio::spawn(async move {
                                let mut acc = Vec::<u8>::new();
                                while let Some(m) = rx.recv().await {
                                    match m {
                                        StreamRxMsg::Data(data) => {
                                            let len = data.len() as u64;
                                            acc.extend_from_slice(&data);
                                            while acc.len() >= 2 {
                                                let dlen = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
                                                if acc.len() < 2 + dlen {
                                                    break;
                                                }
                                                let dgram = acc[2..2 + dlen].to_vec();
                                                acc.drain(..2 + dlen);
                                                let _ = sock_out.send_to(&dgram, peer).await;
                                            }
                                            let _ = consumed_tx.send((stream_id, len));
                                        }
                                        StreamRxMsg::Fin | StreamRxMsg::Reset(_) => break,
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            debug!(%peer, error = %e, "failed to open UDP tunnel stream");
                        }
                    }
                }
                res = sock.recv_from(&mut buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            warn!(error = %e, "UDP forward recv_from error");
                            continue;
                        }
                    };
                    let mut framed = Vec::with_capacity(2 + n);
                    framed.extend_from_slice(&(n as u16).to_be_bytes());
                    framed.extend_from_slice(&buf[..n]);
                    let msg = Bytes::from(framed);

                    let mut remove_closed = false;
                    match peers.get_mut(&peer) {
                        Some(UdpPeerState::Active(sess)) => {
                            sess.last_seen = Instant::now();
                            if let Ok(permit) = sess.tx_permits.try_acquire_many(msg.len() as u32) {
                                match sess.tx.try_send(StreamTxMsg::Data(msg)) {
                                    Ok(()) => {
                                        permit.forget();
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        // Backpressure: drop only this single UDP datagram (standard UDP semantics)
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        remove_closed = true;
                                    }
                                }
                            }
                        }
                        Some(UdpPeerState::Opening(q)) => {
                            if q.len() < 32 {
                                q.push(msg);
                            }
                        }
                        None => {
                            peers.insert(peer, UdpPeerState::Opening(vec![msg]));
                            let opener = self.opener.clone();
                            let dest = self.destination.clone();
                            let otx = opened_tx.clone();
                            tokio::spawn(async move {
                                let res = opener.open(StreamProto::Udp, dest).await;
                                let _ = otx.send((peer, res)).await;
                            });
                        }
                    }
                    if remove_closed {
                        peers.remove(&peer);
                    }
                }
            }
        }
        Ok(())
    }
}
