//! Local-only legacy mesh for development. Peer IDs in this transport are advisory.

use crate::registry::ImageRegistry;
use crate::transport::{Message, PeerConnection};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use std::collections::{hash_map::Entry, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use uuid::Uuid;

const MAX_LINKS: usize = 32;
const MAX_MESH_FRAME: usize = 1024 * 1024;
const LINK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAdvertisement {
    pub node_id: String,
    pub hostname: String,
    pub port: u16,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GossipMessage {
    Announce {
        image_ref: String,
        digest: String,
    },
    Request {
        image_ref: String,
    },
    Respond {
        image_ref: String,
        manifest: serde_json::Value,
    },
    Heartbeat {
        load: f32,
    },
}

pub struct MeshNode {
    pub id: String,
    port: u16,
    #[allow(dead_code)]
    registry: Arc<ImageRegistry>,
    peers: Mutex<HashMap<String, PeerState>>,
    tx: broadcast::Sender<Message>,
    initial_peers: Vec<String>,
}

struct PeerState {
    last_seen: std::time::Instant,
}

fn parse_loopback_peer(input: &str) -> anyhow::Result<SocketAddr> {
    let addr: SocketAddr = if let Some(port) = input.strip_prefix("localhost:") {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port.parse::<u16>()?))
    } else {
        input
            .parse()
            .context("legacy mesh requires a numeric loopback IP and port")?
    };
    ensure!(
        addr.ip().is_loopback(),
        "legacy mesh peers must use loopback"
    );
    ensure!(addr.port() != 0, "legacy mesh peer port must be nonzero");
    Ok(addr)
}

impl MeshNode {
    pub fn new(port: u16, registry: Arc<ImageRegistry>) -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            id: Uuid::new_v4().to_string(),
            port,
            registry,
            peers: Mutex::new(HashMap::new()),
            tx,
            initial_peers: Vec::new(),
        }
    }

    pub fn add_initial_peer(&mut self, addr: String) {
        self.initial_peers.push(addr);
    }

    pub async fn run(self) -> anyhow::Result<()> {
        ensure!(
            self.initial_peers.len() <= MAX_LINKS,
            "too many legacy mesh peers"
        );
        let initial_peers = self
            .initial_peers
            .iter()
            .map(|addr| parse_loopback_peer(addr))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, self.port)).await?;
        info!(
            "Local legacy HCP mesh listening on {}",
            listener.local_addr()?
        );

        let node = Arc::new(self);
        let slots = Arc::new(Semaphore::new(MAX_LINKS));
        let mut tasks = JoinSet::new();
        for addr in initial_peers {
            let permit = Arc::clone(&slots).try_acquire_owned()?;
            let node = Arc::clone(&node);
            tasks.spawn(async move {
                let _permit = permit;
                if let Err(e) = node.connect_to_peer(addr).await {
                    warn!("Local peer {} disconnected: {}", addr, e);
                }
            });
        }

        let gossip = Arc::clone(&node);
        tasks.spawn(async move { gossip.run_gossip().await });

        let shutdown = tokio::signal::ctrl_c();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                signal = &mut shutdown => {
                    signal?;
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, addr) = accepted?;
                    if !addr.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                        continue;
                    };
                    let node = Arc::clone(&node);
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(e) = node.handle_incoming(stream, addr).await {
                            warn!("Local peer {} disconnected: {}", addr, e);
                        }
                    });
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(e)) = joined {
                        warn!("Legacy mesh task ended: {}", e);
                    }
                }
            }
        }

        tasks.shutdown().await;
        info!("Shutting down mesh node {}...", node.id);
        Ok(())
    }

    async fn connect_to_peer(&self, addr: SocketAddr) -> anyhow::Result<()> {
        let mut conn = tokio::time::timeout(
            LINK_TIMEOUT,
            PeerConnection::connect(&addr.to_string(), "pending"),
        )
        .await??;
        self.send_hello(&mut conn).await?;
        let peer_id = Self::recv_hello(&mut conn).await?;
        self.run_peer(conn, peer_id, addr).await
    }

    async fn handle_incoming(&self, stream: TcpStream, addr: SocketAddr) -> anyhow::Result<()> {
        let mut conn = PeerConnection::from_stream(stream, "pending");
        let peer_id = Self::recv_hello(&mut conn).await?;
        self.send_hello(&mut conn).await?;
        self.run_peer(conn, peer_id, addr).await
    }

    async fn send_hello(&self, conn: &mut PeerConnection) -> anyhow::Result<()> {
        let hello = Message::new(
            &self.id,
            serde_json::json!({"type":"hello","node_id":self.id}),
        );
        tokio::time::timeout(LINK_TIMEOUT, conn.send(&hello)).await??;
        Ok(())
    }

    async fn recv_hello(conn: &mut PeerConnection) -> anyhow::Result<String> {
        let first = conn
            .recv_on_mesh(LINK_TIMEOUT, MAX_MESH_FRAME)
            .await?
            .context("legacy mesh hello deadline elapsed")?;
        ensure!(
            first.payload.get("type").and_then(|v| v.as_str()) == Some("hello")
                && first.payload.get("node_id").and_then(|v| v.as_str())
                    == Some(first.from.as_str())
                && !first.from.is_empty(),
            "invalid legacy mesh hello"
        );
        Ok(first.from)
    }

    async fn run_peer(
        &self,
        mut conn: PeerConnection,
        peer_id: String,
        addr: SocketAddr,
    ) -> anyhow::Result<()> {
        ensure!(peer_id != self.id, "legacy mesh cannot peer with itself");
        match self.peers.lock().await.entry(peer_id.clone()) {
            Entry::Occupied(_) => anyhow::bail!("legacy mesh peer ID is already connected"),
            Entry::Vacant(entry) => {
                entry.insert(PeerState {
                    last_seen: std::time::Instant::now(),
                });
            }
        }
        info!("Local peer {} connected from {}", peer_id, addr);
        let result = self.read_peer(&mut conn, &peer_id).await;
        self.peers.lock().await.remove(&peer_id);
        info!("Local peer {} disconnected", peer_id);
        result
    }

    async fn read_peer(&self, conn: &mut PeerConnection, peer_id: &str) -> anyhow::Result<()> {
        loop {
            match conn.recv_on_mesh(LINK_TIMEOUT, MAX_MESH_FRAME).await {
                Ok(None) => {
                    let heartbeat = Message::new(&self.id, serde_json::json!({"type":"heartbeat"}));
                    tokio::time::timeout(LINK_TIMEOUT, conn.send(&heartbeat)).await??;
                }
                Ok(Some(msg)) => {
                    ensure!(
                        msg.from == peer_id,
                        "legacy mesh peer ID changed on the connection"
                    );
                    if msg.payload.get("type").and_then(|v| v.as_str()) == Some("heartbeat") {
                        if let Some(peer) = self.peers.lock().await.get_mut(peer_id) {
                            peer.last_seen = std::time::Instant::now();
                        }
                    } else {
                        let _ = self.tx.send(msg);
                    }
                }
                Err(crate::transport::TransportError::Closed) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    async fn run_gossip(&self) {
        let mut rx = self.tx.subscribe();
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if msg.from != self.id && msg.ttl > 0 {
                        let peers = self.peers.lock().await;
                        for id in peers.keys() {
                            if msg.to.as_ref().map(|t| t == id).unwrap_or(true) {
                                debug!("Would route {} to {}", msg.id, id);
                            }
                        }
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
                Err(_) => continue,
            }
        }
    }

    pub async fn send_message(&self, to: &str, payload: serde_json::Value) -> anyhow::Result<()> {
        let msg = Message::directed(to, &self.id, payload);
        self.tx.send(msg)?;
        Ok(())
    }

    pub async fn list_peers(&self) -> Vec<String> {
        self.peers.lock().await.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_peer_addresses_are_local() {
        for local in ["localhost:8080", "127.0.0.1:8080", "[::1]:8080"] {
            assert!(parse_loopback_peer(local).unwrap().ip().is_loopback());
        }
        for invalid in [
            "0.0.0.0:8080",
            "192.0.2.1:8080",
            "127.0.0.1:0",
            "localhost:no-port",
        ] {
            assert!(parse_loopback_peer(invalid).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn loopback_nodes_exchange_their_reported_ids() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let dialer = Arc::new(MeshNode::new(0, Arc::new(ImageRegistry::new())));
        let receiver = Arc::new(MeshNode::new(0, Arc::new(ImageRegistry::new())));
        let outbound_node = Arc::clone(&dialer);
        let outbound = tokio::spawn(async move { outbound_node.connect_to_peer(address).await });
        let inbound_node = Arc::clone(&receiver);
        let inbound = tokio::spawn(async move {
            let (socket, address) = listener.accept().await.unwrap();
            inbound_node.handle_incoming(socket, address).await
        });

        let outbound_peers = [receiver.id.clone()];
        let inbound_peers = [dialer.id.clone()];
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if dialer.list_peers().await == outbound_peers
                    && receiver.list_peers().await == inbound_peers
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        outbound.abort();
        inbound.abort();
        assert!(outcome.is_ok(), "local hello exchange did not complete");
    }
}
