//! Durable placement of the built-in compute workload across private receivers.

use super::{read_peer_id, transport, PeerId, Reply, Request, TlsFiles};
use anyhow::{bail, ensure, Context, Result};
use clap::Args;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::ops::AsyncFnMut;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

const MAX_NODES: usize = u64::BITS as usize;
const MAX_INTENTS: i64 = 10_000;

#[derive(Args, Debug)]
pub struct DispatchArgs {
    /// Private, persistent SQLite route journal shared by the dispatch client.
    #[arg(long)]
    journal: PathBuf,
    /// Approved private receiver as DNS_NAME=IP:PORT. Repeat for each receiver.
    #[arg(long = "node", value_name = "DNS_NAME=IP:PORT", required = true)]
    nodes: Vec<String>,
    /// Unique compute job ID. A repeated ID queries the previously selected receiver.
    #[arg(long)]
    job: Uuid,
    /// Include the receiver address in JSON output for local automation.
    #[arg(long)]
    show_address: bool,
    #[command(flatten)]
    tls: TlsFiles,
}

#[derive(Clone, Debug, Serialize)]
struct Node {
    server_name: String,
    address: SocketAddr,
}

impl FromStr for Node {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (name, address) = value.split_once('=').context("expected DNS_NAME=IP:PORT")?;
        let server_name = name.to_ascii_lowercase();
        rustls::pki_types::DnsName::try_from(server_name.as_str())
            .context("invalid receiver DNS name")?;
        let address: SocketAddr = address.parse().context("invalid receiver IP:port")?;
        transport::stage_address(address)?;
        ensure!(address.port() != 0, "receiver port must be nonzero");
        Ok(Self {
            server_name,
            address,
        })
    }
}

fn binding(nodes: &[Node], peer: &PeerId) -> Result<[u8; 32]> {
    ensure!(
        (1..=MAX_NODES).contains(&nodes.len()),
        "provide between 1 and {MAX_NODES} private receivers"
    );
    let mut addresses = HashSet::with_capacity(nodes.len());
    let mut names = HashSet::with_capacity(nodes.len());
    for node in nodes {
        ensure!(
            addresses.insert(node.address) && names.insert(node.server_name.as_str()),
            "receiver addresses and DNS names must both be unique"
        );
    }
    let mut digest = Sha256::new();
    digest.update(b"hcp.agent.dispatch/compute-v1\0");
    digest.update(peer);
    digest.update(serde_json::to_vec(nodes)?);
    Ok(digest.finalize().into())
}

struct Journal(Connection);

impl Journal {
    fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path).context("open dispatch route journal")?;
        connection.busy_timeout(Duration::from_secs(1))?;
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        ensure!(
            mode == "wal",
            "dispatch route journal requires SQLite WAL mode"
        );
        connection.execute_batch(
            "PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS dispatch_intents (
                 id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16),
                 binding BLOB NOT NULL CHECK (length(binding) = 32),
                 route INTEGER CHECK (route BETWEEN 0 AND 63)
             );",
        )?;
        Ok(Self(connection))
    }

    /// Only the invocation that durably creates the intent may send a submit.
    fn start(&self, job: Uuid, binding: &[u8; 32], route: u32) -> Result<bool> {
        let inserted = self.0.execute(
            "INSERT INTO dispatch_intents (id, binding, route)
             SELECT ?1, ?2, ?3 WHERE (SELECT count(*) FROM dispatch_intents) < ?4
             ON CONFLICT (id) DO NOTHING",
            params![
                job.as_bytes().as_slice(),
                binding.as_slice(),
                route,
                MAX_INTENTS
            ],
        )?;
        Ok(inserted == 1)
    }

    fn route(&self, job: Uuid, binding: &[u8; 32]) -> Result<Option<u32>> {
        let outcome = self
            .0
            .query_row(
                "SELECT binding, route FROM dispatch_intents WHERE id = ?1",
                [job.as_bytes().as_slice()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get(1)?)),
            )
            .optional()?;
        let (stored_binding, route) = outcome.context("dispatch route journal is full")?;
        ensure!(
            stored_binding.as_slice() == binding,
            "job ID is already bound to a different receiver list or client certificate"
        );
        Ok(route)
    }

    fn advance(
        &self,
        job: Uuid,
        binding: &[u8; 32],
        current: u32,
        next: Option<u32>,
    ) -> Result<()> {
        let updated = self.0.execute(
            "UPDATE dispatch_intents SET route = ?1
             WHERE id = ?2 AND binding = ?3 AND route = ?4",
            params![next, job.as_bytes().as_slice(), binding.as_slice(), current],
        )?;
        ensure!(updated == 1, "dispatch route changed unexpectedly");
        Ok(())
    }
}

// The dense word tracks the candidates that have yet to reject this placement.
fn next_receiver(candidates: u64, start: u32) -> Option<u32> {
    let rotated = candidates.rotate_right(start);
    (rotated != 0).then(|| (start + rotated.trailing_zeros()) % u64::BITS)
}

#[derive(Debug)]
struct Outcome<'a> {
    job: Uuid,
    node: Option<&'a Node>,
    reply: Reply,
}

impl Outcome<'_> {
    fn output(&self, show_address: bool) -> serde_json::Value {
        let node = self.node.map(|node| {
            if show_address {
                serde_json::json!(node)
            } else {
                serde_json::json!({ "server_name": node.server_name })
            }
        });
        serde_json::json!({ "job": self.job, "node": node, "reply": self.reply })
    }
}

async fn place<'a>(
    journal: &Journal,
    job: Uuid,
    nodes: &'a [Node],
    peer: &PeerId,
    mut exchange: impl AsyncFnMut(&Node, Request) -> Result<Reply>,
) -> Result<Outcome<'a>> {
    let binding = binding(nodes, peer)?;
    let mut candidates = u64::MAX >> (MAX_NODES - nodes.len());
    let start = u32::from(Sha256::digest(job.as_bytes())[0]) % u64::BITS;
    let first = next_receiver(candidates, start).context("no eligible receiver")?;
    let new = journal.start(job, &binding, first)?;
    let mut route = journal.route(job, &binding)?;
    while let Some(current) = route {
        let node = nodes
            .get(current as usize)
            .context("invalid journaled receiver index")?;
        let request = if new {
            Request::SubmitCompute { id: job }
        } else {
            Request::Status { id: job }
        };
        let reply = exchange(node, request)
            .await
            .with_context(|| format!("job {job} is journaled on {}", node.server_name))?;
        if new && reply == Reply::AtCapacity {
            candidates &= !(1 << current);
            route = next_receiver(candidates, current + 1);
            journal.advance(job, &binding, current, route)?;
            continue;
        }
        ensure!(
            journal.route(job, &binding)? == route,
            "dispatch route changed during status lookup, retry the same job ID"
        );
        match reply {
            Reply::Capacity { .. } | Reply::AtCapacity => bail!("unexpected dispatch reply"),
            Reply::NotFound if new => bail!("no status returned for new compute dispatch"),
            Reply::Completed { .. } => {
                return Ok(Outcome {
                    job,
                    node: Some(node),
                    reply: Reply::Conflict,
                })
            }
            reply => {
                return Ok(Outcome {
                    job,
                    node: Some(node),
                    reply,
                })
            }
        }
    }
    Ok(Outcome {
        job,
        node: None,
        reply: Reply::AtCapacity,
    })
}

async fn exchange(node: &Node, request: Request, tls: &TlsFiles, peer: PeerId) -> Result<Reply> {
    let client = transport::Client::connect(node.address, &node.server_name, tls).await?;
    let reply = if client.local_peer() == peer {
        client.request(&request).await
    } else {
        Err(anyhow::anyhow!(
            "client certificate changed during dispatch"
        ))
    };
    client.close().await;
    reply
}

pub(super) fn run(args: DispatchArgs) -> Result<()> {
    let nodes = args
        .nodes
        .iter()
        .map(|node| node.parse::<Node>())
        .collect::<Result<Vec<_>>>()?;
    let peer = read_peer_id(&args.tls.cert)?;
    let journal = Journal::open(&args.journal)?;
    let outcome = tokio::runtime::Runtime::new()?.block_on(place(
        &journal,
        args.job,
        &nodes,
        &peer,
        async |node, request| exchange(node, request, &args.tls, peer).await,
    ))?;
    println!("{}", outcome.output(args.show_address));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::agent::{
        compute,
        ledger::{JobKind, Ledger},
        tests::{certificate, test_ca},
        unix_millis,
    };
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    fn test_nodes() -> Result<[Node; 2]> {
        Ok([
            "node-a.test=127.0.0.1:7443".parse()?,
            "node-b.test=127.0.0.1:7444".parse()?,
        ])
    }

    #[test]
    fn dispatch_output_omits_receiver_address_unless_requested() -> Result<()> {
        let nodes = test_nodes()?;
        let outcome = Outcome {
            job: Uuid::nil(),
            node: Some(&nodes[0]),
            reply: Reply::Queued,
        };
        let ordinary = outcome.output(false);
        let automation = outcome.output(true);
        assert_eq!(ordinary["node"]["server_name"], "node-a.test");
        assert!(ordinary["node"].get("address").is_none());
        assert_eq!(automation["node"]["address"], "127.0.0.1:7443");
        assert_eq!(automation["job"], ordinary["job"]);
        assert_eq!(automation["reply"], ordinary["reply"]);
        Ok(())
    }

    #[test]
    fn mask_wraps_without_considering_removed_receivers() {
        assert_eq!(next_receiver((1 << 63) | 1, 1), Some(63));
        assert_eq!(next_receiver(1, 64), Some(0));
        assert_eq!(next_receiver(0, 0), None);
    }

    #[test]
    fn endpoints_require_private_addresses_and_distinct_identities() -> Result<()> {
        assert!("node-a.test=192.0.2.1:7443".parse::<Node>().is_err());
        assert!("node-a.test=127.0.0.1:0".parse::<Node>().is_err());
        let nodes = [
            "node-a.test=127.0.0.1:7443".parse()?,
            "NODE-A.TEST=127.0.0.1:7444".parse()?,
        ];
        assert!(binding(&nodes, &[1; 32]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn ambiguous_submit_never_replays_or_falls_back_after_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("routes.sqlite");
        let journal = Journal::open(&path)?;
        let nodes = test_nodes()?;
        let job = Uuid::new_v4();
        let peer = [1; 32];
        let mut sent_to = None;
        let error = place(&journal, job, &nodes, &peer, async |node, request| {
            assert!(matches!(request, Request::SubmitCompute { id } if id == job));
            assert!(sent_to.replace(node.address).is_none());
            bail!("receive timed out")
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("is journaled on"));
        assert!(!error.to_string().contains("127.0.0.1"));
        drop(journal);
        let journal = Journal::open(&path)?;
        let result = place(&journal, job, &nodes, &peer, async |node, request| {
            assert_eq!(Some(node.address), sent_to);
            assert!(matches!(request, Request::Status { id } if id == job));
            Ok(Reply::NotFound)
        })
        .await?;
        assert_eq!(result.reply, Reply::NotFound);
        assert!(place(&journal, job, &nodes, &[2; 32], async |_, _| {
            unreachable!("a different identity cannot use this route")
        })
        .await
        .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn denied_response_does_not_try_another_receiver() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = Journal::open(&dir.path().join("routes.sqlite"))?;
        let nodes = test_nodes()?;
        let mut sends = 0;
        let result = place(
            &journal,
            Uuid::new_v4(),
            &nodes,
            &[1; 32],
            async |_, request| {
                assert!(matches!(request, Request::SubmitCompute { .. }));
                sends += 1;
                Ok(Reply::Denied)
            },
        )
        .await?;
        assert_eq!(sends, 1);
        assert_eq!(result.reply, Reply::Denied);
        Ok(())
    }

    #[tokio::test]
    async fn capacity_exhaustion_is_persistent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("routes.sqlite");
        let nodes = test_nodes()?;
        let journal = Journal::open(&path)?;
        let job = Uuid::new_v4();
        let peer = [1; 32];
        let mut seen = HashSet::new();
        let result = place(&journal, job, &nodes, &peer, async |node, request| {
            assert!(matches!(request, Request::SubmitCompute { id } if id == job));
            assert!(seen.insert(node.address));
            Ok(Reply::AtCapacity)
        })
        .await?;
        assert_eq!(seen.len(), nodes.len());
        assert!(result.node.is_none());
        assert_eq!(result.reply, Reply::AtCapacity);
        drop(journal);
        let reopened = Journal::open(&path)?;
        let recovered = place(&reopened, job, &nodes, &peer, async |_, _| {
            unreachable!("an exhausted job must not query or submit to a receiver")
        })
        .await?;
        assert!(recovered.node.is_none());
        assert_eq!(recovered.reply, Reply::AtCapacity);
        Ok(())
    }

    #[tokio::test]
    async fn a_second_controller_only_queries_the_inflight_route() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("routes.sqlite");
        let primary = Journal::open(&path)?;
        let second = Journal::open(&path)?;
        let nodes = test_nodes()?;
        let job = Uuid::new_v4();
        let peer = [1; 32];
        let (sent, sent_to) = tokio::sync::oneshot::channel();
        let (received, received_ack) = tokio::sync::oneshot::channel();
        let mut sender = Some(sent);
        let mut ack = Some(received_ack);
        let (submit, status) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                place(&primary, job, &nodes, &peer, async |node, request| {
                    assert!(matches!(request, Request::SubmitCompute { id } if id == job));
                    sender.take().unwrap().send(node.address).unwrap();
                    ack.take().unwrap().await?;
                    Ok(Reply::Queued)
                }),
                async {
                    let first = sent_to.await?;
                    let result = place(&second, job, &nodes, &peer, async |node, request| {
                        assert!(matches!(request, Request::Status { id } if id == job));
                        assert_eq!(node.address, first);
                        Ok(Reply::Queued)
                    })
                    .await;
                    received.send(()).unwrap();
                    result
                }
            )
        })
        .await?;
        assert_eq!(submit?.node.unwrap().address, status?.node.unwrap().address);
        Ok(())
    }

    #[tokio::test]
    async fn live_quic_places_compute_on_second_receiver_after_capacity_rejection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        test_ca(dir.path())?;
        let caller = certificate(dir.path(), "dispatch-client.test")?;
        let peer = read_peer_id(&caller.cert)?;
        let mut nodes = Vec::new();
        let mut ledgers = Vec::new();
        let mut servers = tokio::task::JoinSet::new();
        for name in ["first-receiver.test", "second-receiver.test"] {
            let tls = certificate(dir.path(), name)?;
            let path = dir.path().join(format!("{name}.sqlite"));
            let mut admin = Ledger::open(&path)?;
            admin.enroll_with_scope(&peer, true)?;
            let listener = transport::server_endpoint((Ipv4Addr::LOCALHOST, 0).into(), &tls)?;
            nodes.push(Node {
                server_name: name.to_owned(),
                address: listener.local_addr()?,
            });
            ledgers.push(admin);
            servers.spawn(transport::accept(
                listener,
                Arc::new(Mutex::new(Ledger::open(&path)?)),
            ));
        }

        let job = Uuid::new_v4();
        let preferred = next_receiver(3, u32::from(Sha256::digest(job.as_bytes())[0]) % u64::BITS)
            .unwrap() as usize;
        let alternate = 1 - preferred;
        let blocking_job = Uuid::new_v4();
        assert_eq!(
            ledgers[preferred].submit_compute(&peer, blocking_job, unix_millis)?,
            Reply::Queued
        );
        let path = dir.path().join("routes.sqlite");
        let journal = Journal::open(&path)?;
        let result = place(&journal, job, &nodes, &peer, async |node, request| {
            exchange(node, request, &caller, peer).await
        })
        .await?;
        assert_eq!(result.reply, Reply::Queued);
        assert_eq!(result.node.unwrap().address, nodes[alternate].address);
        assert_eq!(
            ledgers[preferred].status(&peer, job, unix_millis)?,
            Reply::NotFound
        );

        let lease = ledgers[alternate]
            .claim_kind(JobKind::Compute, unix_millis)?
            .context("compute lease")?;
        assert_eq!(lease.id, job);
        let digest = compute::execute(&lease, Duration::ZERO)?;
        assert!(ledgers[alternate].finish_compute(&lease, digest.clone(), unix_millis)?);
        drop(journal);
        let journal = Journal::open(&path)?;
        let recovered = place(&journal, job, &nodes, &peer, async |node, request| {
            assert!(matches!(request, Request::Status { .. }));
            exchange(node, request, &caller, peer).await
        })
        .await?;
        assert_eq!(recovered.node.unwrap().address, nodes[alternate].address);
        assert_eq!(
            recovered.reply,
            Reply::ComputeCompleted {
                epoch: 1,
                digest,
                cpu_threads: compute::CPU_THREADS,
                memory_bytes: compute::MEMORY_BYTES,
            }
        );
        servers.shutdown().await;
        Ok(())
    }
}
