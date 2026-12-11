//! Enrolled HCP peers can queue diagnostics and explicitly approved compute work.

use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod compute;
mod dispatch;
mod ledger;
mod reconnect;
mod tool_run;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod tool_sandbox;
mod transport;
mod usage;
mod worker;

use ledger::{JobKind, Lease, Ledger};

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
    /// Continuously run bounded compute leases from one authoritative receiver.
    Worker(worker::WorkerArgs),
    /// Place a bounded compute job on an approved private receiver.
    Dispatch(dispatch::DispatchArgs),
    /// Export local records of completed compute reservations.
    Usage(UsageArgs),
    /// Run an operator-approved local tool inside the Linux sandbox.
    ToolRun(tool_run::ToolArgs),
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Private local endpoint to listen on.
    #[arg(long, value_name = "IP:PORT")]
    bind: String,
    #[arg(long)]
    state: PathBuf,
    /// Include the listener address in the readiness line for local automation.
    #[arg(long)]
    show_address: bool,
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
    /// Grant compute admission as well as ordinary diagnostic access.
    #[arg(long)]
    allow_compute: bool,
    /// Enroll a dedicated remote compute worker identity.
    #[arg(long, conflicts_with = "allow_compute")]
    allow_worker: bool,
}

#[derive(Args, Debug)]
pub struct RequestArgs {
    /// Private endpoint of the receiver.
    #[arg(long, value_name = "IP:PORT")]
    address: String,
    /// Certificate DNS name expected for the remote peer.
    #[arg(long)]
    server_name: String,
    #[command(flatten)]
    tls: TlsFiles,
    #[arg(long)]
    job: Option<Uuid>,
    #[arg(long, value_enum)]
    op: Operation,
    /// Reconnect to this receiver and wait this long for a terminal job result.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=120))]
    wait_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Operation {
    Capacity,
    Submit,
    SubmitCompute,
    Status,
}

#[derive(Args, Debug)]
pub struct WorkArgs {
    #[arg(long)]
    state: PathBuf,
    /// Run one approved fixed CPU/RAM workload instead of a diagnostic.
    #[arg(long)]
    compute: bool,
    /// Delay this synthetic diagnostic to exercise the active lease in staging.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(..=3000))]
    diagnostic_delay_ms: u64,
}

#[derive(Args, Debug)]
pub struct UsageArgs {
    /// Receiver's existing local state database.
    #[arg(long)]
    state: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Capacity,
    Submit {
        id: Uuid,
    },
    SubmitCompute {
        id: Uuid,
    },
    Status {
        id: Uuid,
    },
    ClaimCompute {
        claim: Uuid,
    },
    FinishCompute {
        claim: Uuid,
        lease: Lease,
        digest: String,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Denied,
    AtCapacity,
    Conflict,
    Capacity {
        available: bool,
        cpu_threads: u8,
        memory_bytes: usize,
    },
    NotFound,
    Queued,
    Running {
        epoch: i64,
    },
    Revoked,
    Expired,
    Completed {
        epoch: i64,
        digest: String,
    },
    ComputeCompleted {
        epoch: i64,
        digest: String,
        cpu_threads: u8,
        memory_bytes: usize,
    },
    WorkerIdle,
    WorkerLease {
        lease: Lease,
    },
    WorkerFenced,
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
    let cert = rustls::pki_types::CertificateDer::from(
        std::fs::read(path).context("read peer's DER leaf certificate")?,
    );
    rustls::server::ParsedCertificate::try_from(&cert)
        .context("parse peer's DER leaf certificate")?;
    Ok(peer_id(cert.as_ref()))
}

pub fn run(cmd: AgentCmd) -> Result<()> {
    match cmd {
        AgentCmd::Serve(args) => {
            let bind: SocketAddr = args.bind.parse().context("invalid --bind IP:port")?;
            let state = Arc::new(Mutex::new(Ledger::open(&args.state)?));
            tokio::runtime::Runtime::new()?.block_on(transport::serve(
                bind,
                &args.tls,
                state,
                args.show_address,
            ))?;
        }
        AgentCmd::Enroll(args) => {
            let peer = read_peer_id(&args.peer_cert)?;
            let mut ledger = Ledger::open(&args.state)?;
            if args.allow_worker {
                ledger.enroll_worker(&peer)?;
            } else {
                ledger.enroll_with_scope(&peer, args.allow_compute)?;
            }
        }
        AgentCmd::Revoke(args) => {
            anyhow::ensure!(
                !args.allow_compute && !args.allow_worker,
                "--allow-compute and --allow-worker are only valid for enroll"
            );
            let peer = read_peer_id(&args.peer_cert)?;
            Ledger::open(&args.state)?.revoke(&peer)?;
        }
        AgentCmd::Request(args) => {
            let address: SocketAddr = args.address.parse().context("invalid --address IP:port")?;
            let request = match (args.op, args.job) {
                (Operation::Capacity, None) => Request::Capacity,
                (Operation::Capacity, Some(_)) => anyhow::bail!("capacity does not take --job"),
                (Operation::Submit, Some(id)) => Request::Submit { id },
                (Operation::SubmitCompute, Some(id)) => Request::SubmitCompute { id },
                (Operation::Status, Some(id)) => Request::Status { id },
                (_, None) => anyhow::bail!("this operation requires --job"),
            };
            let reply = tokio::runtime::Runtime::new()?.block_on(async {
                if let Some(seconds) = args.wait_seconds {
                    return worker::request_and_wait(
                        address,
                        &args.server_name,
                        &args.tls,
                        request,
                        args.job,
                        Duration::from_secs(seconds),
                    )
                    .await;
                }
                let client =
                    transport::Client::connect(address, &args.server_name, &args.tls).await?;
                let reply = client.request(&request).await;
                client.close().await;
                reply
            })?;
            println!("{}", serde_json::to_string(&reply)?);
        }
        AgentCmd::Work(args) => {
            let mut ledger = Ledger::open(&args.state)?;
            let (kind, _worker_slot) = if args.compute {
                let Some(slot) = compute::try_worker_slot(&args.state)? else {
                    println!("HCP_AGENT_WORK=busy");
                    return Ok(());
                };
                (JobKind::Compute, Some(slot))
            } else {
                (JobKind::Diagnostic, None)
            };
            let Some(lease) = ledger.claim_kind(kind, unix_millis)? else {
                println!("HCP_AGENT_WORK=idle");
                return Ok(());
            };
            println!("HCP_AGENT_CLAIMED={}", lease.id);
            let delay = Duration::from_millis(args.diagnostic_delay_ms);
            let finished = match kind {
                JobKind::Diagnostic => {
                    std::thread::sleep(delay);
                    ledger.finish(&lease, unix_millis)?
                }
                JobKind::Compute => {
                    let digest = compute::execute(&lease, delay)?;
                    ledger.finish_compute(&lease, digest, unix_millis)?
                }
            };
            let outcome = if finished { "completed" } else { "fenced" };
            println!("HCP_AGENT_WORK={outcome}");
        }
        AgentCmd::Worker(args) => worker::run(args)?,
        AgentCmd::Dispatch(args) => dispatch::run(args)?,
        AgentCmd::Usage(args) => {
            println!("{}", serde_json::to_string(&usage::read(&args.state)?)?);
        }
        AgentCmd::ToolRun(args) => tool_run::run(args)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests;
