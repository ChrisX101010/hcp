//! Supervised compute workers use a single receiver as the job authority.

use super::ledger::LEASE_MS;
use super::reconnect::{retryable, ReconnectingClient};
use super::{compute, Reply, Request, TlsFiles};
use anyhow::{bail, Context, Result};
use clap::Args;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::{sleep, sleep_until, Instant};
use uuid::Uuid;

const IDLE_POLL: Duration = Duration::from_millis(500);
const LEASE_WINDOW: Duration = Duration::from_millis(LEASE_MS as u64);
const FINISH_WINDOW: Duration = Duration::from_secs(30);

#[derive(Args, Debug)]
pub struct WorkerArgs {
    /// Private endpoint of the authoritative receiver.
    #[arg(long, value_name = "IP:PORT")]
    address: String,
    /// Certificate DNS name expected for the receiver.
    #[arg(long)]
    server_name: String,
    #[command(flatten)]
    tls: TlsFiles,
}

pub(super) fn run(args: WorkerArgs) -> Result<()> {
    let address: SocketAddr = args.address.parse().context("invalid --address IP:port")?;
    tokio::runtime::Runtime::new()?.block_on(async {
        let mut client = ReconnectingClient::new(address, &args.server_name, &args.tls)?;
        let result = tokio::select! {
            result = run_worker(&mut client) => result,
            result = tokio::signal::ctrl_c() => result.context("listen for worker shutdown"),
        };
        client.close().await;
        result
    })
}

async fn run_worker(client: &mut ReconnectingClient<'_>) -> Result<()> {
    let mut ready = false;
    loop {
        let claim = Uuid::new_v4();
        let claim_deadline = Instant::now() + LEASE_WINDOW;
        let result = client
            .request(&Request::ClaimCompute { claim }, claim_deadline)
            .await;
        let reply = match result {
            Ok(reply) => reply,
            Err(error) if retryable(&error) => {
                tracing::warn!("worker waiting for its receiver");
                sleep(IDLE_POLL).await;
                continue;
            }
            Err(error) => return Err(error).context("claim remote compute lease"),
        };
        if !ready && matches!(reply, Reply::WorkerIdle | Reply::WorkerLease { .. }) {
            println!("HCP_AGENT_WORKER=ready");
            ready = true;
        }
        let lease = match reply {
            Reply::WorkerLease { lease } => lease,
            Reply::WorkerIdle | Reply::WorkerFenced => {
                sleep(IDLE_POLL).await;
                continue;
            }
            Reply::Denied => bail!("receiver denied this worker identity"),
            _ => bail!("unexpected reply to compute claim"),
        };
        if Instant::now() >= claim_deadline {
            continue;
        }
        println!("HCP_AGENT_CLAIMED={}", lease.id);
        let (lease, digest) = tokio::task::spawn_blocking(move || {
            let digest = compute::execute(&lease, Duration::ZERO)?;
            Ok::<_, anyhow::Error>((lease, digest))
        })
        .await??;
        let request = Request::FinishCompute {
            claim,
            lease,
            digest,
        };
        match client
            .request(&request, Instant::now() + FINISH_WINDOW)
            .await
        {
            Ok(Reply::ComputeCompleted { .. }) => println!("HCP_AGENT_WORK=completed"),
            Ok(Reply::WorkerFenced) => println!("HCP_AGENT_WORK=fenced"),
            Ok(Reply::Denied) => bail!("receiver revoked this worker identity"),
            Ok(_) => bail!("unexpected reply to compute completion"),
            Err(error) if retryable(&error) => {
                tracing::warn!("worker could not confirm completion with its receiver");
            }
            Err(error) => return Err(error).context("finish remote compute lease"),
        }
    }
}

pub(super) async fn request_and_wait(
    address: SocketAddr,
    server_name: &str,
    tls: &TlsFiles,
    request: Request,
    job: Option<Uuid>,
    wait: Duration,
) -> Result<Reply> {
    let deadline = Instant::now() + wait;
    let mut client = ReconnectingClient::new(address, server_name, tls)?;
    let result = async {
        let mut reply = client.request(&request, deadline).await?;
        if let Some(id) = job {
            while matches!(reply, Reply::Queued | Reply::Running { .. }) {
                sleep_until(deadline.min(Instant::now() + IDLE_POLL)).await;
                reply = client.request(&Request::Status { id }, deadline).await?;
            }
        }
        Ok(reply)
    }
    .await;
    client.close().await;
    result
}
