use super::{compute, usage, PeerId, Reply};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use uuid::Uuid;

pub(super) const LEASE_MS: i64 = 10_000;
pub(super) const JOB_TTL_MS: i64 = 60_000;
const LANES: i64 = 64;
const MAX_JOBS: i64 = 10_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JobKind {
    Diagnostic,
    Compute,
}

impl JobKind {
    fn name(self) -> &'static str {
        match self {
            Self::Diagnostic => "diagnostic",
            Self::Compute => "compute_v1",
        }
    }
}

pub(super) struct Ledger {
    connection: Connection,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    pub(super) peer: PeerId,
    pub(super) id: Uuid,
    pub(super) epoch: i64,
}

impl Ledger {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path).context("open agent ledger")?;
        connection.busy_timeout(Duration::from_secs(1))?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        ensure!(journal == "wal", "agent ledger requires SQLite WAL mode");
        connection.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS agent_peers (
                 peer BLOB PRIMARY KEY NOT NULL CHECK (length(peer) = 32),
                 revoked INTEGER NOT NULL CHECK (revoked IN (0, 1))
             );
             CREATE TABLE IF NOT EXISTS agent_compute_peers (
                 peer BLOB PRIMARY KEY NOT NULL REFERENCES agent_peers(peer)
             );
             CREATE TABLE IF NOT EXISTS agent_worker_peers (
                 peer BLOB PRIMARY KEY NOT NULL CHECK (length(peer) = 32),
                 revoked INTEGER NOT NULL CHECK (revoked IN (0, 1))
             );
             CREATE TABLE IF NOT EXISTS agent_jobs (
                 peer BLOB NOT NULL REFERENCES agent_peers(peer),
                 id BLOB NOT NULL CHECK (length(id) = 16),
                 lane INTEGER NOT NULL CHECK (lane BETWEEN 0 AND 63),
                 created_at INTEGER NOT NULL CHECK (created_at >= 0),
                 expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
                 state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'completed', 'revoked', 'expired')),
                 epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
                 lease_until INTEGER,
                 digest TEXT,
                 kind TEXT NOT NULL DEFAULT 'diagnostic' CHECK (kind IN ('diagnostic', 'compute_v1')),
                 PRIMARY KEY (peer, id),
                 CHECK ((state = 'running') = (lease_until IS NOT NULL)),
                 CHECK ((state = 'completed') = (digest IS NOT NULL))
             );
             CREATE TABLE IF NOT EXISTS agent_worker_grants (
                 worker BLOB NOT NULL REFERENCES agent_worker_peers(peer),
                 claim BLOB NOT NULL CHECK (length(claim) = 16),
                 peer BLOB NOT NULL,
                 id BLOB NOT NULL,
                 epoch INTEGER NOT NULL CHECK (epoch > 0),
                 PRIMARY KEY (worker, claim),
                 UNIQUE (peer, id, epoch),
                 FOREIGN KEY (peer, id) REFERENCES agent_jobs(peer, id)
             );
             CREATE INDEX IF NOT EXISTS agent_ready_jobs
                 ON agent_jobs(lane, created_at, peer, id) WHERE state = 'queued';
             CREATE INDEX IF NOT EXISTS agent_lease_deadlines
                 ON agent_jobs(lease_until) WHERE state = 'running';
             CREATE INDEX IF NOT EXISTS agent_job_deadlines
                 ON agent_jobs(expires_at) WHERE state IN ('queued', 'running');
             CREATE TABLE IF NOT EXISTS agent_clock (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 floor_ms INTEGER NOT NULL CHECK (floor_ms >= 0),
                 next_lane INTEGER NOT NULL CHECK (next_lane BETWEEN 0 AND 63)
             );
             INSERT INTO agent_clock (singleton, floor_ms, next_lane) VALUES (1, 0, 0)
                 ON CONFLICT (singleton) DO NOTHING;
             CREATE TABLE IF NOT EXISTS agent_limits (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 job_count INTEGER NOT NULL CHECK (job_count >= 0)
             );
             INSERT INTO agent_limits (singleton, job_count)
                 SELECT 1, (SELECT count(*) FROM agent_jobs)
                 WHERE NOT EXISTS (SELECT 1 FROM agent_limits WHERE singleton = 1);",
        )?;
        let kind_exists = connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('agent_jobs') WHERE name = 'kind')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if !kind_exists {
            connection.execute_batch(
                "ALTER TABLE agent_jobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'diagnostic'
                 CHECK (kind IN ('diagnostic', 'compute_v1'));",
            )?;
        }
        usage::install(&connection)?;
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS agent_compute_reservations
             ON agent_jobs(expires_at) WHERE kind = 'compute_v1' AND state IN ('queued', 'running');
             COMMIT;",
        )?;
        Ok(Self { connection })
    }

    #[cfg(test)]
    pub(super) fn enroll(&mut self, peer: &PeerId) -> Result<()> {
        self.enroll_with_scope(peer, false)
    }

    pub(super) fn enroll_with_scope(&mut self, peer: &PeerId, allow_compute: bool) -> Result<()> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            !permits_worker(&tx, peer)?,
            "worker certificate cannot be enrolled as a submitter"
        );
        tx.execute(
            "INSERT INTO agent_peers (peer, revoked) VALUES (?1, 0)
             ON CONFLICT (peer) DO NOTHING",
            [peer.as_slice()],
        )?;
        ensure!(
            is_trusted(&tx, peer)?,
            "revoked peer cannot be enrolled again"
        );
        if allow_compute {
            tx.execute(
                "INSERT INTO agent_compute_peers (peer)
                 SELECT peer FROM agent_peers WHERE peer = ?1 AND revoked = 0
                 ON CONFLICT (peer) DO NOTHING",
                [peer.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn revoke(&mut self, peer: &PeerId) -> Result<()> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO agent_peers (peer, revoked) VALUES (?1, 1)
             ON CONFLICT (peer) DO UPDATE SET revoked = 1",
            [peer.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO agent_worker_peers (peer, revoked) VALUES (?1, 1)
             ON CONFLICT (peer) DO UPDATE SET revoked = 1",
            [peer.as_slice()],
        )?;
        tx.execute(
            "UPDATE agent_jobs SET state = 'revoked', lease_until = NULL
             WHERE peer = ?1 AND state IN ('queued', 'running')",
            [peer.as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn enroll_worker(&mut self, peer: &PeerId) -> Result<()> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let submitter_record: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM agent_peers WHERE peer = ?1)",
            [peer.as_slice()],
            |row| row.get(0),
        )?;
        ensure!(
            !submitter_record,
            "submitter or revoked certificate cannot be enrolled as a worker"
        );
        tx.execute(
            "INSERT INTO agent_worker_peers (peer, revoked) VALUES (?1, 0)
             ON CONFLICT (peer) DO NOTHING",
            [peer.as_slice()],
        )?;
        ensure!(
            permits_worker(&tx, peer)?,
            "revoked worker cannot be enrolled again"
        );
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn trusted(&self, peer: &PeerId) -> Result<bool> {
        is_trusted(&self.connection, peer)
    }

    pub(super) fn submit(
        &mut self,
        peer: &PeerId,
        id: Uuid,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        self.submit_kind(peer, id, JobKind::Diagnostic, clock)
    }

    pub(super) fn submit_compute(
        &mut self,
        peer: &PeerId,
        id: Uuid,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        self.submit_kind(peer, id, JobKind::Compute, clock)
    }

    pub(super) fn capacity(
        &mut self,
        peer: &PeerId,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !permits_compute(&tx, peer)? {
            return Ok(Reply::Denied);
        }
        let now = observe_time(&tx, clock()?)?;
        let available = compute_available(&tx, now)?;
        tx.commit()?;
        Ok(Reply::Capacity {
            available,
            cpu_threads: compute::CPU_THREADS,
            memory_bytes: compute::MEMORY_BYTES,
        })
    }

    fn submit_kind(
        &mut self,
        peer: &PeerId,
        id: Uuid,
        kind: JobKind,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let authorized = match kind {
            JobKind::Diagnostic => is_trusted(&tx, peer)?,
            JobKind::Compute => permits_compute(&tx, peer)?,
        };
        if !authorized {
            return Ok(Reply::Denied);
        }
        let now = observe_time(&tx, clock()?)?;
        let existing = read_job(&tx, peer, id, now)?;
        if !matches!(existing, Reply::NotFound) {
            let stored_kind: String = tx.query_row(
                "SELECT kind FROM agent_jobs WHERE peer = ?1 AND id = ?2",
                params![peer.as_slice(), id.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            tx.commit()?;
            return Ok(if stored_kind == kind.name() {
                existing
            } else {
                Reply::Conflict
            });
        }
        if kind == JobKind::Compute && !compute_available(&tx, now)? {
            tx.commit()?;
            return Ok(Reply::AtCapacity);
        }
        let room = tx.execute(
            "UPDATE agent_limits SET job_count = job_count + 1
             WHERE singleton = 1 AND job_count < ?1",
            [MAX_JOBS],
        )?;
        if room == 0 {
            tx.commit()?;
            return Ok(Reply::AtCapacity);
        }
        let expires_at = now
            .checked_add(JOB_TTL_MS)
            .context("job deadline overflow")?;
        tx.execute(
            "INSERT INTO agent_jobs (peer, id, lane, created_at, expires_at, state, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6)",
            params![
                peer.as_slice(),
                id.as_bytes().as_slice(),
                lane(id),
                now,
                expires_at,
                kind.name()
            ],
        )?;
        tx.commit()?;
        Ok(Reply::Queued)
    }

    pub(super) fn status(
        &mut self,
        peer: &PeerId,
        id: Uuid,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !is_trusted(&tx, peer)? {
            return Ok(Reply::Denied);
        }
        // Persist the time used to observe expiration before returning it.
        let now = observe_time(&tx, clock()?)?;
        let reply = read_job(&tx, peer, id, now)?;
        tx.commit()?;
        Ok(reply)
    }

    #[cfg(test)]
    pub(super) fn claim(&mut self, clock: impl FnOnce() -> Result<i64>) -> Result<Option<Lease>> {
        self.claim_kind(JobKind::Diagnostic, clock)
    }

    pub(super) fn claim_kind(
        &mut self,
        kind: JobKind,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Option<Lease>> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = observe_time(&tx, clock()?)?;
        let lease = claim_ready(&tx, kind, now)?;
        tx.commit()?;
        Ok(lease)
    }

    pub(super) fn claim_remote(
        &mut self,
        worker: &PeerId,
        claim: Uuid,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !permits_worker(&tx, worker)? {
            return Ok(Reply::Denied);
        }
        let now = observe_time(&tx, clock()?)?;
        let reply = if let Some(lease) = worker_grant(&tx, worker, claim)? {
            match read_job(&tx, &lease.peer, lease.id, now)? {
                Reply::Running { epoch } if epoch == lease.epoch => Reply::WorkerLease { lease },
                _ => Reply::WorkerFenced,
            }
        } else if let Some(lease) = claim_ready(&tx, JobKind::Compute, now)? {
            tx.execute(
                "INSERT INTO agent_worker_grants (worker, claim, peer, id, epoch)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    worker.as_slice(),
                    claim.as_bytes().as_slice(),
                    lease.peer.as_slice(),
                    lease.id.as_bytes().as_slice(),
                    lease.epoch
                ],
            )?;
            Reply::WorkerLease { lease }
        } else {
            Reply::WorkerIdle
        };
        tx.commit()?;
        Ok(reply)
    }

    pub(super) fn finish(
        &mut self,
        lease: &Lease,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<bool> {
        let mut digest = Sha256::new();
        digest.update(b"hcp.agent.diagnostic.digest/v1\0");
        digest.update(lease.peer);
        digest.update(lease.id.as_bytes());
        self.finish_kind(
            lease,
            format!("{:x}", digest.finalize()),
            JobKind::Diagnostic,
            clock,
        )
    }

    pub(super) fn finish_compute(
        &mut self,
        lease: &Lease,
        digest: String,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<bool> {
        self.finish_kind(lease, digest, JobKind::Compute, clock)
    }

    pub(super) fn finish_remote(
        &mut self,
        worker: &PeerId,
        claim: Uuid,
        lease: &Lease,
        digest: String,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !permits_worker(&tx, worker)? {
            return Ok(Reply::Denied);
        }
        let valid_digest = digest.len() == 64
            && digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_digest
            || worker_grant(&tx, worker, claim)?.as_ref() != Some(lease)
            || !permits_compute(&tx, &lease.peer)?
        {
            return Ok(Reply::WorkerFenced);
        }
        let now = observe_time(&tx, clock()?)?;
        let state = read_job(&tx, &lease.peer, lease.id, now)?;
        let reply = match &state {
            Reply::ComputeCompleted {
                epoch,
                digest: committed_digest,
                ..
            } if *epoch == lease.epoch && committed_digest == &digest => state,
            Reply::Running { epoch } if *epoch == lease.epoch => {
                if commit_result(&tx, lease, &digest, JobKind::Compute, now)? {
                    read_job(&tx, &lease.peer, lease.id, now)?
                } else {
                    Reply::WorkerFenced
                }
            }
            _ => Reply::WorkerFenced,
        };
        tx.commit()?;
        Ok(reply)
    }

    fn finish_kind(
        &mut self,
        lease: &Lease,
        digest: String,
        kind: JobKind,
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<bool> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = observe_time(&tx, clock()?)?;
        let remote = tx.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM agent_worker_grants WHERE peer = ?1 AND id = ?2 AND epoch = ?3
             )",
            params![
                lease.peer.as_slice(),
                lease.id.as_bytes().as_slice(),
                lease.epoch
            ],
            |row| row.get::<_, bool>(0),
        )?;
        let completed = !remote && commit_result(&tx, lease, &digest, kind, now)?;
        tx.commit()?;
        Ok(completed)
    }
}

fn claim_ready(tx: &Transaction<'_>, kind: JobKind, now: i64) -> Result<Option<Lease>> {
    tx.execute(
        "UPDATE agent_jobs SET state = 'expired', lease_until = NULL
         WHERE state IN ('queued', 'running') AND expires_at <= ?1",
        [now],
    )?;
    tx.execute(
        "UPDATE agent_jobs SET state = 'queued', lease_until = NULL
         WHERE state = 'running' AND lease_until <= ?1",
        [now],
    )?;
    let next_lane = tx.query_row(
        "SELECT next_lane FROM agent_clock WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    let selected = match find_ready(tx, next_lane, kind)? {
        None if next_lane != 0 => find_ready(tx, 0, kind)?,
        selected => selected,
    };
    let lease = if let Some(job) = selected {
        let peer =
            PeerId::try_from(job.peer.as_slice()).context("invalid ledger peer fingerprint")?;
        let id = Uuid::from_slice(&job.id).context("invalid ledger job ID")?;
        let epoch = job.epoch.checked_add(1).context("lease epoch overflow")?;
        let lease_until = now
            .checked_add(LEASE_MS)
            .context("lease deadline overflow")?
            .min(job.expires_at);
        tx.execute(
            "UPDATE agent_jobs SET state = 'running', epoch = ?1, lease_until = ?2
             WHERE peer = ?3 AND id = ?4",
            params![
                epoch,
                lease_until,
                peer.as_slice(),
                id.as_bytes().as_slice()
            ],
        )?;
        tx.execute(
            "UPDATE agent_clock SET next_lane = ?1 WHERE singleton = 1",
            [(job.lane + 1) % LANES],
        )?;
        Some(Lease { peer, id, epoch })
    } else {
        None
    };
    Ok(lease)
}

fn commit_result(
    tx: &Transaction<'_>,
    lease: &Lease,
    digest: &str,
    kind: JobKind,
    now: i64,
) -> Result<bool> {
    let changed = tx.execute(
        "UPDATE agent_jobs SET state = 'completed', lease_until = NULL, digest = ?1
         WHERE peer = ?2 AND id = ?3 AND state = 'running' AND epoch = ?4
           AND lease_until > ?5 AND expires_at > ?5
           AND kind = ?6
           AND EXISTS (SELECT 1 FROM agent_peers WHERE peer = ?2 AND revoked = 0)",
        params![
            digest,
            lease.peer.as_slice(),
            lease.id.as_bytes().as_slice(),
            lease.epoch,
            now,
            kind.name()
        ],
    )?;
    if changed == 1 && kind == JobKind::Compute {
        usage::record_completed(tx, lease, digest, now)?;
    }
    Ok(changed == 1)
}

fn lane(id: Uuid) -> i64 {
    i64::from(Sha256::digest(id.as_bytes())[0]) % LANES
}

struct ReadyJob {
    peer: Vec<u8>,
    id: Vec<u8>,
    lane: i64,
    epoch: i64,
    expires_at: i64,
}

fn find_ready(tx: &Transaction<'_>, from_lane: i64, kind: JobKind) -> Result<Option<ReadyJob>> {
    tx.query_row(
        "SELECT j.peer, j.id, j.lane, j.epoch, j.expires_at
         FROM agent_jobs j JOIN agent_peers p ON j.peer = p.peer
         WHERE j.state = 'queued' AND j.lane >= ?1 AND p.revoked = 0 AND j.kind = ?2
         ORDER BY j.lane, j.created_at, j.peer, j.id
         LIMIT 1",
        params![from_lane, kind.name()],
        |row| {
            Ok(ReadyJob {
                peer: row.get(0)?,
                id: row.get(1)?,
                lane: row.get(2)?,
                epoch: row.get(3)?,
                expires_at: row.get(4)?,
            })
        },
    )
    .optional()
    .context("select ready job")
}

fn observe_time(tx: &Transaction<'_>, now: i64) -> Result<i64> {
    ensure!(
        now >= 0,
        "agent ledger requires nonnegative UTC milliseconds"
    );
    tx.execute(
        "UPDATE agent_clock SET floor_ms = ?1 WHERE singleton = 1 AND floor_ms < ?1",
        [now],
    )?;
    read_clock(tx)
}

fn read_clock(connection: &Connection) -> Result<i64> {
    connection
        .query_row(
            "SELECT floor_ms FROM agent_clock WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .context("read agent ledger clock")
}

fn is_trusted(connection: &Connection, peer: &PeerId) -> Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM agent_peers WHERE peer = ?1 AND revoked = 0)",
            [peer.as_slice()],
            |row| row.get(0),
        )
        .context("read agent enrollment")
}

fn permits_compute(connection: &Connection, peer: &PeerId) -> Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS (
                SELECT 1 FROM agent_compute_peers AS scope
                JOIN agent_peers AS peers ON peers.peer = scope.peer
                WHERE scope.peer = ?1 AND peers.revoked = 0
             )",
            [peer.as_slice()],
            |row| row.get(0),
        )
        .context("read compute authorization")
}

fn permits_worker(connection: &Connection, worker: &PeerId) -> Result<bool> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM agent_worker_peers WHERE peer = ?1 AND revoked = 0)",
            [worker.as_slice()],
            |row| row.get(0),
        )
        .context("read remote worker authorization")
}

fn worker_grant(connection: &Connection, worker: &PeerId, claim: Uuid) -> Result<Option<Lease>> {
    let stored = connection
        .query_row(
            "SELECT peer, id, epoch FROM agent_worker_grants WHERE worker = ?1 AND claim = ?2",
            params![worker.as_slice(), claim.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    stored
        .map(|(peer, id, epoch)| {
            Ok(Lease {
                peer: PeerId::try_from(peer.as_slice())
                    .context("invalid ledger peer fingerprint")?,
                id: Uuid::from_slice(&id).context("invalid ledger job ID")?,
                epoch,
            })
        })
        .transpose()
}

fn compute_available(connection: &Connection, now: i64) -> Result<bool> {
    connection
        .query_row(
            "SELECT NOT EXISTS (
                SELECT 1 FROM agent_jobs
                WHERE kind = 'compute_v1' AND state IN ('queued', 'running') AND expires_at > ?1
             ) AND EXISTS (
                SELECT 1 FROM agent_limits WHERE singleton = 1 AND job_count < ?2
             )",
            params![now, MAX_JOBS],
            |row| row.get(0),
        )
        .context("read compute reservation")
}

fn read_job(connection: &Connection, peer: &PeerId, id: Uuid, now: i64) -> Result<Reply> {
    let state = connection
        .query_row(
            "SELECT state, epoch, digest, expires_at, lease_until, kind
             FROM agent_jobs WHERE peer = ?1 AND id = ?2",
            params![peer.as_slice(), id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((state, epoch, digest, expires_at, lease_until, kind)) = state else {
        return Ok(Reply::NotFound);
    };
    Ok(match state.as_str() {
        "queued" | "running" if expires_at <= now => Reply::Expired,
        "queued" => Reply::Queued,
        "running" if lease_until.is_some_and(|deadline| deadline <= now) => Reply::Queued,
        "running" => Reply::Running { epoch },
        "revoked" => Reply::Revoked,
        "expired" => Reply::Expired,
        "completed" if kind == JobKind::Compute.name() => Reply::ComputeCompleted {
            epoch,
            digest: digest.context("missing completed compute digest")?,
            cpu_threads: compute::CPU_THREADS,
            memory_bytes: compute::MEMORY_BYTES,
        },
        "completed" => Reply::Completed {
            epoch,
            digest: digest.context("missing completed job digest")?,
        },
        value => anyhow::bail!("unknown agent job state {value}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    const FIRST: PeerId = [0x11; 32];
    const SECOND: PeerId = [0x22; 32];
    const THIRD: PeerId = [0x33; 32];

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Result<Self> {
            let path = std::env::temp_dir().join(format!("hcp-ledger-{}", Uuid::new_v4()));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }

        fn open(&self) -> Result<Ledger> {
            Ledger::open(&self.0.join("ledger.sqlite3"))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            for name in ["ledger.sqlite3", "ledger.sqlite3-wal", "ledger.sqlite3-shm"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn remote_failover_commits_and_meters_exactly_one_receipt() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll_with_scope(&FIRST, true)?;
        ledger.enroll_worker(&SECOND)?;
        ledger.enroll_worker(&THIRD)?;
        let job = Uuid::from_u128(1);
        let first_claim = Uuid::from_u128(2);
        let second_claim = Uuid::from_u128(3);
        assert_eq!(
            ledger.submit_compute(&FIRST, job, || Ok(1_000))?,
            Reply::Queued
        );
        let Reply::WorkerLease { lease: initial } =
            ledger.claim_remote(&SECOND, first_claim, || Ok(1_000))?
        else {
            panic!("first worker did not receive the compute lease");
        };
        assert_eq!(initial.epoch, 1);
        assert_eq!(initial.id, job);
        drop(ledger);

        let mut ledger = database.open()?;
        assert!(matches!(
            ledger.claim_remote(&SECOND, first_claim, || Ok(1_001))?,
            Reply::WorkerLease { lease } if lease == initial
        ));
        assert_eq!(
            ledger.claim_remote(&THIRD, second_claim, || Ok(1_001))?,
            Reply::WorkerIdle
        );
        let digest = compute::execute(&initial, Duration::ZERO)?;
        assert!(!ledger.finish_compute(&initial, digest.clone(), || Ok(1_001))?);
        assert_eq!(
            ledger.finish_remote(&THIRD, first_claim, &initial, digest.clone(), || Ok(1_001))?,
            Reply::WorkerFenced
        );
        let takeover = 1_000 + LEASE_MS;
        let Reply::WorkerLease { lease: replacement } =
            ledger.claim_remote(&THIRD, second_claim, || Ok(takeover))?
        else {
            panic!("second worker did not take over the abandoned lease");
        };
        assert_eq!(replacement.id, job);
        assert_eq!(replacement.epoch, 2);
        assert_eq!(
            ledger.finish_remote(&SECOND, first_claim, &initial, digest.clone(), || Ok(
                takeover
            ))?,
            Reply::WorkerFenced
        );
        let winner =
            ledger.finish_remote(&THIRD, second_claim, &replacement, digest.clone(), || {
                Ok(takeover + 1)
            })?;
        assert!(matches!(winner, Reply::ComputeCompleted { epoch: 2, .. }));
        drop(ledger);

        let mut ledger = database.open()?;
        assert_eq!(
            ledger.finish_remote(&THIRD, second_claim, &replacement, digest, || Ok(
                takeover + 2
            ))?,
            winner
        );
        assert_eq!(
            ledger.submit_compute(&FIRST, job, || Ok(takeover + 2))?,
            winner
        );
        let next = Uuid::from_u128(4);
        assert_eq!(
            ledger.submit_compute(&FIRST, next, || Ok(takeover + 2))?,
            Reply::Queued
        );
        assert_eq!(
            ledger.claim_remote(&SECOND, first_claim, || Ok(takeover + 2))?,
            Reply::WorkerFenced
        );
        assert_eq!(
            ledger.claim_remote(&THIRD, second_claim, || Ok(takeover + 2))?,
            Reply::WorkerFenced
        );
        assert_eq!(
            ledger.status(&FIRST, next, || Ok(takeover + 2))?,
            Reply::Queued
        );
        let usage_count: i64 =
            ledger
                .connection
                .query_row("SELECT count(*) FROM agent_compute_usage", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(usage_count, 1);
        Ok(())
    }

    #[test]
    fn worker_role_is_exclusive_and_revocation_fences_an_active_grant() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll_with_scope(&FIRST, true)?;
        ledger.enroll_worker(&SECOND)?;
        assert!(ledger.enroll_worker(&FIRST).is_err());
        assert!(ledger.enroll_with_scope(&SECOND, true).is_err());
        // Revocations written before worker enrollment existed are still binding.
        ledger.connection.execute(
            "INSERT INTO agent_peers (peer, revoked) VALUES (?1, 1)",
            [THIRD.as_slice()],
        )?;
        assert!(ledger.enroll_worker(&THIRD).is_err());
        let job = Uuid::from_u128(1);
        let claim = Uuid::from_u128(2);
        assert_eq!(ledger.submit(&SECOND, job, || Ok(1_000))?, Reply::Denied);
        assert_eq!(
            ledger.submit_compute(&SECOND, job, || Ok(1_000))?,
            Reply::Denied
        );
        assert_eq!(
            ledger.claim_remote(&FIRST, claim, || Ok(1_000))?,
            Reply::Denied
        );
        assert_eq!(
            ledger.submit_compute(&FIRST, job, || Ok(1_000))?,
            Reply::Queued
        );
        let Reply::WorkerLease { lease } = ledger.claim_remote(&SECOND, claim, || Ok(1_000))?
        else {
            panic!("worker did not receive a lease");
        };
        assert_eq!(
            ledger.finish_remote(&SECOND, claim, &lease, "A".repeat(64), || Ok(1_001))?,
            Reply::WorkerFenced
        );
        ledger.revoke(&SECOND)?;
        drop(ledger);

        let mut ledger = database.open()?;
        assert!(ledger.enroll_worker(&SECOND).is_err());
        assert!(ledger.enroll_with_scope(&SECOND, false).is_err());
        assert_eq!(
            ledger.claim_remote(&SECOND, claim, || Ok(1_002))?,
            Reply::Denied
        );
        assert_eq!(
            ledger.finish_remote(&SECOND, claim, &lease, "a".repeat(64), || Ok(1_002))?,
            Reply::Denied
        );
        assert!(ledger.claim_kind(JobKind::Compute, || Ok(1_002))?.is_none());
        let reclaimed = ledger
            .claim_kind(JobKind::Compute, || Ok(1_000 + LEASE_MS))?
            .context("local worker must be able to reclaim a revoked remote worker's lease")?;
        assert_eq!(reclaimed.epoch, 2);
        assert_eq!(reclaimed.id, job);
        Ok(())
    }

    #[test]
    fn transaction_samples_time_with_the_write_lock_held() -> Result<()> {
        let database = TestDir::new()?;
        let mut writer = database.open()?;
        let observer = database.open()?;
        observer.connection.busy_timeout(Duration::ZERO)?;
        writer.enroll(&FIRST)?;

        let id = Uuid::from_u128(1);
        let reply = writer.submit(&FIRST, id, || {
            let error = observer
                .connection
                .execute_batch("BEGIN IMMEDIATE")
                .expect_err("ledger callback must run with the write lock held");
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            Ok(1000)
        })?;
        assert!(matches!(reply, Reply::Queued));
        Ok(())
    }

    #[test]
    fn compute_reservation_expires_and_stale_worker_cannot_finish() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        ledger.enroll(&FIRST)?;
        assert_eq!(
            ledger.submit_compute(&FIRST, first, || Ok(1000))?,
            Reply::Denied
        );
        ledger.enroll_with_scope(&FIRST, true)?;
        assert_eq!(
            ledger.submit_compute(&FIRST, first, || Ok(1000))?,
            Reply::Queued
        );
        assert_eq!(
            ledger.submit_compute(&FIRST, second, || Ok(1000))?,
            Reply::AtCapacity
        );
        assert!(ledger.claim(|| Ok(1000))?.is_none());
        let lease = ledger
            .claim_kind(JobKind::Compute, || Ok(1000))?
            .context("compute lease")?;
        assert!(!ledger.finish(&lease, || Ok(1000))?);
        let expired = 1000 + JOB_TTL_MS;
        assert_eq!(
            ledger.submit_compute(&FIRST, first, || Ok(expired))?,
            Reply::Expired
        );
        assert_eq!(
            ledger.submit_compute(&FIRST, second, || Ok(expired))?,
            Reply::Queued
        );
        assert!(!ledger.finish_compute(&lease, "a".repeat(64), || Ok(expired))?);
        Ok(())
    }

    #[test]
    fn revoked_while_running_and_reopen_preserves_revocation() -> Result<()> {
        let database = TestDir::new()?;
        let mut worker = database.open()?;
        let mut admin = database.open()?;
        admin.enroll(&FIRST)?;
        let id = Uuid::from_u128(1);
        assert!(matches!(
            worker.submit(&FIRST, id, || Ok(1000))?,
            Reply::Queued
        ));
        let lease = worker.claim(|| Ok(1000))?.context("job was not claimed")?;
        assert!(matches!(
            worker.status(&FIRST, id, || Ok(1000))?,
            Reply::Running { epoch: 1 }
        ));
        admin.revoke(&FIRST)?;
        assert!(matches!(
            read_job(&worker.connection, &FIRST, id, 1001)?,
            Reply::Revoked
        ));
        assert!(!worker.finish(&lease, || Ok(1001))?);
        drop(worker);
        drop(admin);

        let mut restarted = database.open()?;
        assert!(restarted.enroll_with_scope(&FIRST, true).is_err());
        assert!(!restarted.trusted(&FIRST)?);
        assert!(matches!(
            restarted.status(&FIRST, id, || Ok(1002))?,
            Reply::Denied
        ));
        assert!(matches!(
            restarted.submit(&FIRST, id, || Ok(1002))?,
            Reply::Denied
        ));
        assert!(restarted.claim(|| Ok(1002))?.is_none());
        Ok(())
    }

    #[test]
    fn consistent_snapshot_preserves_revocation_and_completed_receipts() -> Result<()> {
        let database = TestDir::new()?;
        let restored_database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll(&FIRST)?;
        ledger.enroll_with_scope(&SECOND, true)?;

        let revoked_id = Uuid::from_u128(1);
        assert_eq!(
            ledger.submit(&FIRST, revoked_id, || Ok(1000))?,
            Reply::Queued
        );
        let revoked_lease = ledger.claim(|| Ok(1000))?.context("revoked peer's claim")?;
        ledger.revoke(&FIRST)?;

        let completed_id = Uuid::from_u128(2);
        assert_eq!(
            ledger.submit_compute(&SECOND, completed_id, || Ok(1001))?,
            Reply::Queued
        );
        let finished_lease = ledger
            .claim_kind(JobKind::Compute, || Ok(1001))?
            .context("compute claim")?;
        let digest = "a".repeat(64);
        assert!(ledger.finish_compute(&finished_lease, digest.clone(), || Ok(1002))?);

        // A SQLite snapshot includes committed changes in WAL. Keep the source
        // connection live while exercising the restored database.
        let snapshot = restored_database.0.join("ledger.sqlite3");
        let snapshot = snapshot.to_str().context("snapshot path is not UTF-8")?;
        ledger.connection.execute("VACUUM INTO ?1", [snapshot])?;
        let mut restored = restored_database.open()?;
        let integrity: String = restored
            .connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        assert_eq!(integrity, "ok");

        assert!(!restored.trusted(&FIRST)?);
        assert!(restored.enroll(&FIRST).is_err());
        assert_eq!(
            restored.submit(&FIRST, revoked_id, || Ok(1003))?,
            Reply::Denied
        );
        assert!(!restored.finish(&revoked_lease, || Ok(1003))?);
        assert_eq!(
            restored.submit_compute(&SECOND, completed_id, || Ok(1003))?,
            Reply::ComputeCompleted {
                epoch: finished_lease.epoch,
                digest,
                cpu_threads: compute::CPU_THREADS,
                memory_bytes: compute::MEMORY_BYTES,
            }
        );
        assert!(restored
            .claim_kind(JobKind::Compute, || Ok(1003))?
            .is_none());
        assert!(matches!(
            restored.capacity(&SECOND, || Ok(1003))?,
            Reply::Capacity {
                available: true,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn expired_lease_is_recovered_at_a_new_epoch() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll(&FIRST)?;
        let id = Uuid::from_u128(1);
        ledger.submit(&FIRST, id, || Ok(1000))?;
        let first = ledger.claim(|| Ok(1000))?.context("initial lease")?;
        assert_eq!(first.epoch, 1);
        assert!(ledger.claim(|| Ok(1000 + LEASE_MS - 1))?.is_none());
        drop(ledger);

        let mut restarted = database.open()?;
        assert!(matches!(
            restarted.status(&FIRST, id, || Ok(1000 + LEASE_MS))?,
            Reply::Queued
        ));
        let second = restarted
            .claim(|| Ok(1000 + LEASE_MS))?
            .context("retry lease")?;
        assert_eq!(second.id, first.id);
        assert_eq!(second.epoch, 2);
        assert!(!restarted.finish(&first, || Ok(1000))?);
        assert!(restarted.finish(&second, || Ok(1000 + LEASE_MS))?);
        assert!(!restarted.finish(&second, || Ok(1000 + LEASE_MS))?);
        assert!(
            matches!(restarted.status(&FIRST, id, || Ok(1000 + LEASE_MS))?, Reply::Completed { epoch: 2, digest } if digest.len() == 64)
        );
        Ok(())
    }

    #[test]
    fn idempotency_and_visibility_are_scoped_to_fingerprints() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        let id = Uuid::from_u128(1);
        ledger.enroll(&FIRST)?;
        assert!(matches!(
            ledger.submit(&SECOND, id, || Ok(1000))?,
            Reply::Denied
        ));
        ledger.enroll(&SECOND)?;
        assert!(matches!(
            ledger.submit(&FIRST, id, || Ok(1000))?,
            Reply::Queued
        ));
        assert!(matches!(
            ledger.status(&SECOND, id, || Ok(1000))?,
            Reply::NotFound
        ));
        assert!(matches!(
            ledger.submit(&FIRST, id, || Ok(1000))?,
            Reply::Queued
        ));
        let first = ledger.claim(|| Ok(1000))?.context("first owner's job")?;
        assert_eq!(first.peer, FIRST);
        assert!(ledger.finish(&first, || Ok(1000))?);
        assert!(matches!(
            ledger.submit(&FIRST, id, || Ok(1000))?,
            Reply::Completed { epoch: 1, .. }
        ));
        assert!(ledger.claim(|| Ok(1000))?.is_none());
        assert!(matches!(
            ledger.submit(&SECOND, id, || Ok(1000))?,
            Reply::Queued
        ));
        assert_eq!(
            ledger
                .claim(|| Ok(1000))?
                .context("second owner's job")?
                .peer,
            SECOND
        );
        Ok(())
    }

    #[test]
    fn expired_job_is_never_readmitted_even_when_receiver_time_rolls_back() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll(&FIRST)?;
        let id = Uuid::from_u128(1);
        ledger.submit(&FIRST, id, || Ok(1000))?;
        assert!(matches!(
            ledger.status(&FIRST, id, || Ok(1000 + JOB_TTL_MS))?,
            Reply::Expired
        ));
        drop(ledger);

        let mut restarted = database.open()?;
        assert!(matches!(
            restarted.submit(&FIRST, id, || Ok(1))?,
            Reply::Expired
        ));
        assert!(restarted.claim(|| Ok(1))?.is_none());
        Ok(())
    }

    #[test]
    fn full_ledger_retains_duplicates_without_admitting_new_ids() -> Result<()> {
        let database = TestDir::new()?;
        let mut ledger = database.open()?;
        ledger.enroll_with_scope(&FIRST, true)?;
        ledger.connection.execute(
            "UPDATE agent_limits SET job_count = ?1 WHERE singleton = 1",
            [MAX_JOBS - 1],
        )?;
        let first = Uuid::from_u128(1);
        let second = Uuid::from_u128(2);
        assert!(matches!(
            ledger.capacity(&FIRST, || Ok(1000))?,
            Reply::Capacity {
                available: true,
                ..
            }
        ));
        assert!(matches!(
            ledger.submit(&FIRST, first, || Ok(1000))?,
            Reply::Queued
        ));
        assert!(matches!(
            ledger.capacity(&FIRST, || Ok(1000))?,
            Reply::Capacity {
                available: false,
                ..
            }
        ));
        assert_eq!(
            ledger.submit_compute(&FIRST, second, || Ok(1000))?,
            Reply::AtCapacity
        );
        assert!(matches!(
            ledger.submit(&FIRST, second, || Ok(1000))?,
            Reply::AtCapacity
        ));
        assert!(matches!(
            ledger.submit(&FIRST, first, || Ok(1000))?,
            Reply::Queued
        ));
        drop(ledger);

        let mut restarted = database.open()?;
        assert!(matches!(
            restarted.submit(&FIRST, first, || Ok(1000 + JOB_TTL_MS))?,
            Reply::Expired
        ));
        assert!(matches!(
            restarted.submit(&FIRST, second, || Ok(1000 + JOB_TTL_MS))?,
            Reply::AtCapacity
        ));
        Ok(())
    }

    #[test]
    fn active_lane_does_not_hide_another_connections_ready_job() -> Result<()> {
        let database = TestDir::new()?;
        let mut worker = database.open()?;
        let mut sender = database.open()?;
        sender.enroll(&FIRST)?;
        let first = Uuid::from_u128(1);
        let hot_lane = lane(first);
        sender.submit(&FIRST, first, || Ok(1000))?;
        let hot_jobs: Vec<_> = (2..8192)
            .map(Uuid::from_u128)
            .filter(|id| lane(*id) == hot_lane)
            .take(20)
            .collect();
        assert_eq!(hot_jobs.len(), 20);
        for id in hot_jobs {
            sender.submit(&FIRST, id, || Ok(1000))?;
        }
        let initial = worker.claim(|| Ok(1000))?.context("initial hot job")?;
        assert_eq!(lane(initial.id), hot_lane);
        let cold = (8192..16384)
            .map(Uuid::from_u128)
            .find(|id| lane(*id) != hot_lane)
            .context("cold lane ID")?;
        sender.submit(&FIRST, cold, || Ok(1000))?;
        assert_eq!(worker.claim(|| Ok(1000))?.context("cold job")?.id, cold);
        Ok(())
    }
}
