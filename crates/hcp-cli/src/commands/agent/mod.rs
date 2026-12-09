//! Explicitly enrolled HCP peers can queue a bounded local diagnostic.

use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod ledger;
mod transport;

use ledger::Ledger;

type PeerId = [u8; 32];

#[derive(Args, Debug)]
struct TlsFiles {
    /// Trusted certificate authority in DER format.
    #[arg(long)]
    ca: PathBuf,
    /// This node's leaf certificate in DER format.
    #[arg(long)]
    cert: PathBuf,
    /// This node's private key in PKCS#8 DER format.
    #[arg(long)]
    key: PathBuf,
}

#[derive(Subcommand, Debug)]
pub enum AgentCmd {
    /// Listen for enrolled peers on an explicit staging address.
    Serve(ServeArgs),
    /// Enroll an exact peer certificate in the local state database.
    Enroll(PeerArgs),
    /// Revoke an exact peer certificate and fence its outstanding work.
    Revoke(PeerArgs),
    /// Submit or query a diagnostic owned by this peer.
    Request(RequestArgs),
    /// Claim and complete one local diagnostic.
    Work(WorkArgs),
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    #[arg(long)]
    bind: SocketAddr,
    #[arg(long)]
    state: PathBuf,
    #[command(flatten)]
    tls: TlsFiles,
}

#[derive(Args, Debug)]
pub struct PeerArgs {
    #[arg(long)]
    state: PathBuf,
    /// The peer leaf certificate in DER format.
    #[arg(long)]
    peer_cert: PathBuf,
}

#[derive(Args, Debug)]
pub struct RequestArgs {
    #[arg(long)]
    address: SocketAddr,
    /// Certificate DNS name expected for the remote peer.
    #[arg(long)]
    server_name: String,
    #[command(flatten)]
    tls: TlsFiles,
    #[arg(long)]
    job: Uuid,
    #[arg(long, value_enum)]
    op: Operation,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Operation {
    Submit,
    Status,
}

#[derive(Args, Debug)]
pub struct WorkArgs {
    #[arg(long)]
    state: PathBuf,
    /// Delay this synthetic diagnostic to exercise the active lease in staging.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(..=3000))]
    diagnostic_delay_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Submit { id: Uuid },
    Status { id: Uuid },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Denied,
    AtCapacity,
    NotFound,
    Queued,
    Running { epoch: i64 },
    Revoked,
    Expired,
    Completed { epoch: i64, digest: String },
}

fn unix_millis() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()
        .context("clock exceeds the ledger timestamp range")
}

fn peer_id(cert_der: &[u8]) -> PeerId {
    Sha256::digest(cert_der).into()
}

fn read_peer_id(path: &Path) -> Result<PeerId> {
    let cert = std::fs::read(path).context("read peer's DER leaf certificate")?;
    anyhow::ensure!(!cert.is_empty(), "peer certificate file is empty");
    Ok(peer_id(&cert))
}

pub fn run(cmd: AgentCmd) -> Result<()> {
    match cmd {
        AgentCmd::Serve(args) => {
            let state = Arc::new(Mutex::new(Ledger::open(&args.state)?));
            tokio::runtime::Runtime::new()?
                .block_on(transport::serve(args.bind, &args.tls, state))?;
        }
        AgentCmd::Enroll(args) => {
            let peer = read_peer_id(&args.peer_cert)?;
            Ledger::open(&args.state)?.enroll(&peer)?;
        }
        AgentCmd::Revoke(args) => {
            let peer = read_peer_id(&args.peer_cert)?;
            Ledger::open(&args.state)?.revoke(&peer)?;
        }
        AgentCmd::Request(args) => {
            let request = match args.op {
                Operation::Submit => Request::Submit { id: args.job },
                Operation::Status => Request::Status { id: args.job },
            };
            let reply = tokio::runtime::Runtime::new()?.block_on(async {
                let client =
                    transport::Client::connect(args.address, &args.server_name, &args.tls).await?;
                client.request(&request).await
            })?;
            println!("{}", serde_json::to_string(&reply)?);
        }
        AgentCmd::Work(args) => {
            let mut ledger = Ledger::open(&args.state)?;
            let Some(lease) = ledger.claim(unix_millis()?)? else {
                println!("HCP_AGENT_WORK=idle");
                return Ok(());
            };
            println!("HCP_AGENT_CLAIMED={}", lease.id);
            std::thread::sleep(Duration::from_millis(args.diagnostic_delay_ms));
            let outcome = if ledger.finish(&lease, unix_millis()?)? {
                "completed"
            } else {
                "fenced"
            };
            println!("HCP_AGENT_WORK={outcome}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
