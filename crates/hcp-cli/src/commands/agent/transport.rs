use anyhow::{bail, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, Incoming, RecvStream, SendStream, TransportConfig};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{version::TLS13, RootCertStore};
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at, Instant};

use super::{ledger::Ledger, peer_id, unix_millis, PeerId, Reply, Request, TlsFiles};

const ALPN: &[u8] = b"hcp-agent/1";
const REQUEST_BYTES: usize = 1024;
const REPLY_BYTES: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_IDLE: Duration = Duration::from_secs(30);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
const MAX_CONNECTIONS: usize = 32;
const MAX_STREAMS: u32 = 8;

pub(super) fn stage_address(address: SocketAddr) -> Result<()> {
    let permitted = match address.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    };
    if !permitted {
        bail!("An HCP agent stage address must be loopback or a private IP address");
    }
    Ok(())
}

fn provider() -> Arc<CryptoProvider> {
    let mut crypto = default_provider();
    crypto.kx_groups = vec![kx_group::X25519MLKEM768];
    Arc::new(crypto)
}

fn credential_material(
    files: &TlsFiles,
) -> Result<(
    RootCertStore,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
)> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(
        fs::read(&files.ca).context("Read DER CA")?,
    ))?;
    let cert = CertificateDer::from(fs::read(&files.cert).context("Read DER certificate")?);
    let key = PrivatePkcs8KeyDer::from(fs::read(&files.key).context("Read DER PKCS#8 key")?);
    Ok((roots, cert, key.into()))
}

fn limits(inbound_bidi: u32) -> Result<Arc<TransportConfig>> {
    let mut config = TransportConfig::default();
    config
        .max_concurrent_bidi_streams(inbound_bidi.into())
        .max_concurrent_uni_streams(0u32.into())
        .max_idle_timeout(Some(CONNECTION_IDLE.try_into()?))
        .stream_receive_window((REPLY_BYTES as u32 + 1).into())
        .receive_window((MAX_STREAMS * (REPLY_BYTES as u32 + 1)).into())
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    Ok(Arc::new(config))
}

pub(super) fn server_endpoint(address: SocketAddr, tls: &TlsFiles) -> Result<Endpoint> {
    stage_address(address)?;
    let crypto = provider();
    let (roots, cert, key) = credential_material(tls)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto.clone()).build()?;
    let mut tls_config = rustls::ServerConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)?;
    tls_config.alpn_protocols = vec![ALPN.to_vec()];
    tls_config.max_early_data_size = 0;
    tls_config.send_tls13_tickets = 0;
    tls_config.session_storage = Arc::new(NoServerSessionStorage {});
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_config)?));
    config.transport_config(limits(MAX_STREAMS)?);
    config.migration(false);
    Ok(Endpoint::server(config, address)?)
}

pub(super) struct ClientCredentials {
    config: quinn::ClientConfig,
    local_peer: PeerId,
}

impl ClientCredentials {
    pub(super) fn load(tls: &TlsFiles) -> Result<Self> {
        let (roots, cert, key) = credential_material(tls)?;
        let local_peer = peer_id(cert.as_ref());
        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)?;
        tls_config.alpn_protocols = vec![ALPN.to_vec()];
        tls_config.enable_early_data = false;
        tls_config.resumption = rustls::client::Resumption::disabled();
        let mut config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_config)?));
        config.transport_config(limits(0)?);
        Ok(Self { config, local_peer })
    }
}

pub(super) fn validate_destination(address: SocketAddr) -> Result<()> {
    stage_address(address)?;
    if address.port() == 0 {
        bail!("An HCP agent destination needs a nonzero port");
    }
    Ok(())
}

fn client_endpoint(address: SocketAddr, credentials: &ClientCredentials) -> Result<Endpoint> {
    let local_ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(ip) if ip.is_loopback() => Ipv6Addr::LOCALHOST.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let mut endpoint = Endpoint::client(SocketAddr::new(local_ip, 0))?;
    endpoint.set_default_client_config(credentials.config.clone());
    Ok(endpoint)
}

fn authenticated_peer(connection: &Connection) -> Result<PeerId> {
    let chain = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("No validated TLS peer certificate")?;
    let leaf = chain.first().context("Missing TLS peer leaf certificate")?;
    Ok(peer_id(leaf.as_ref()))
}

async fn respond(
    mut send: SendStream,
    mut recv: RecvStream,
    peer: PeerId,
    ledger: Arc<Mutex<Ledger>>,
    connection_deadline: Instant,
) -> Result<()> {
    let read_deadline = connection_deadline.min(Instant::now() + STREAM_TIMEOUT);
    let bytes = timeout_at(read_deadline, recv.read_to_end(REQUEST_BYTES))
        .await
        .context("Request read timed out")??;
    if Instant::now() >= connection_deadline {
        bail!("HCP agent connection expired");
    }
    let request: Request = serde_json::from_slice(&bytes).context("Invalid HCP agent request")?;
    let reply = tokio::task::spawn_blocking(move || {
        let mut ledger = ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("Ledger unavailable"))?;
        // The ledger checks policy for each request using the TLS identity, including reused connections.
        match request {
            Request::Capacity => ledger.capacity(&peer, unix_millis),
            Request::Submit { id } => ledger.submit(&peer, id, unix_millis),
            Request::SubmitCompute { id } => ledger.submit_compute(&peer, id, unix_millis),
            Request::Status { id } => ledger.status(&peer, id, unix_millis),
            Request::ClaimCompute { claim } => ledger.claim_remote(&peer, claim, unix_millis),
            Request::FinishCompute {
                claim,
                lease,
                digest,
            } => ledger.finish_remote(&peer, claim, &lease, digest, unix_millis),
        }
    })
    .await??;
    let bytes = serde_json::to_vec(&reply)?;
    if bytes.len() > REPLY_BYTES {
        bail!("HCP agent reply exceeds its size limit");
    }
    timeout(STREAM_TIMEOUT, send.write_all(&bytes))
        .await
        .context("Reply write timed out")??;
    send.finish()?;
    Ok(())
}

async fn handle_connection(incoming: Incoming, ledger: Arc<Mutex<Ledger>>) -> Result<()> {
    let connection = timeout(HANDSHAKE_TIMEOUT, incoming)
        .await
        .context("HCP agent TLS handshake timed out")??;
    let peer = authenticated_peer(&connection)?;
    let deadline = Instant::now() + CONNECTION_LIFETIME;
    while Instant::now() < deadline {
        let Ok(Ok((send, recv))) = timeout_at(deadline, connection.accept_bi()).await else {
            break;
        };
        if let Err(error) = respond(send, recv, peer, ledger.clone(), deadline).await {
            connection.close(1u32.into(), b"request failed");
            return Err(error);
        }
    }
    connection.close(0u32.into(), b"connection closed");
    Ok(())
}

pub async fn serve(
    bind: SocketAddr,
    tls: &TlsFiles,
    ledger: Arc<Mutex<Ledger>>,
    show_address: bool,
) -> Result<()> {
    let endpoint = server_endpoint(bind, tls)?;
    if show_address {
        println!("HCP_AGENT_LISTEN={}", endpoint.local_addr()?);
    } else {
        println!("HCP agent is ready");
    }
    io::stdout().flush()?;
    accept(endpoint, ledger).await
}

pub(super) async fn accept(endpoint: Endpoint, ledger: Arc<Mutex<Ledger>>) -> Result<()> {
    let capacity = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            result = &mut shutdown => {
                result?;
                break;
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::debug!(%error, "HCP agent connection task ended");
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let ledger = ledger.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(incoming, ledger).await {
                        tracing::debug!(%error, "HCP agent connection ended");
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"server shutdown");
    connections.shutdown().await;
    Ok(())
}

pub struct Client {
    endpoint: Endpoint,
    connection: Connection,
    local_peer: PeerId,
}

impl Client {
    pub async fn connect(address: SocketAddr, server_name: &str, tls: &TlsFiles) -> Result<Self> {
        validate_destination(address)?;
        let credentials = ClientCredentials::load(tls)?;
        Self::connect_prepared(address, server_name, &credentials).await
    }

    pub(super) async fn connect_prepared(
        address: SocketAddr,
        server_name: &str,
        credentials: &ClientCredentials,
    ) -> Result<Self> {
        let endpoint = client_endpoint(address, credentials)?;
        let connection = timeout(HANDSHAKE_TIMEOUT, endpoint.connect(address, server_name)?)
            .await
            .context("HCP agent TLS handshake timed out")??;
        authenticated_peer(&connection)?;
        Ok(Self {
            endpoint,
            connection,
            local_peer: credentials.local_peer,
        })
    }

    pub(super) fn local_peer(&self) -> PeerId {
        self.local_peer
    }

    pub(super) async fn close(self) {
        self.endpoint.close(0u32.into(), b"request finished");
        // Let the endpoint send CONNECTION_CLOSE before the CLI drops its runtime.
        let _ = timeout(CLOSE_TIMEOUT, self.endpoint.wait_idle()).await;
    }

    pub async fn request(&self, request: &Request) -> Result<Reply> {
        let bytes = serde_json::to_vec(request)?;
        if bytes.len() > REQUEST_BYTES {
            bail!("HCP agent request exceeds its size limit");
        }
        timeout(STREAM_TIMEOUT, async {
            let (mut send, mut recv) = self.connection.open_bi().await?;
            send.write_all(&bytes).await?;
            send.finish()?;
            let bytes = recv.read_to_end(REPLY_BYTES).await?;
            serde_json::from_slice(&bytes).context("Invalid HCP agent reply")
        })
        .await
        .context("HCP agent request timed out")?
    }
}
