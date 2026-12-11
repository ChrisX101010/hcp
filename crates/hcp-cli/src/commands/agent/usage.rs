//! Receiver-local, non-monetary metering for completed compute reservations.

use super::{compute, ledger::Lease};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, types::Type, Connection, OpenFlags, Transaction};
use serde::Serialize;
use std::{path::Path, time::Duration};
use uuid::Uuid;

const REPORT_SCHEMA: &str = "hcp.agent.compute-usage/v1";

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct Report {
    schema: &'static str,
    meter_installed: bool,
    entries: Vec<Entry>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Entry {
    peer_fingerprint: String,
    job_id: Uuid,
    epoch: i64,
    digest: String,
    profile: String,
    reservation_units: u8,
    cpu_threads: u8,
    memory_bytes: i64,
    completed_at_ms: i64,
}

pub(super) fn install(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_compute_usage (
            peer BLOB NOT NULL CHECK (length(peer) = 32),
            id BLOB NOT NULL CHECK (length(id) = 16),
            epoch INTEGER NOT NULL CHECK (epoch > 0),
            digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
            profile TEXT NOT NULL,
            reservation_units INTEGER NOT NULL CHECK (reservation_units = 1),
            cpu_threads INTEGER NOT NULL CHECK (cpu_threads > 0),
            memory_bytes INTEGER NOT NULL CHECK (memory_bytes > 0),
            completed_at_ms INTEGER NOT NULL CHECK (completed_at_ms >= 0),
            PRIMARY KEY (peer, id),
            FOREIGN KEY (peer, id) REFERENCES agent_jobs(peer, id)
        );",
    )?;
    Ok(())
}

pub(super) fn record_completed(
    tx: &Transaction<'_>,
    lease: &Lease,
    digest: &str,
    completed_at_ms: i64,
) -> Result<()> {
    let memory_bytes = i64::try_from(compute::MEMORY_BYTES)
        .context("compute memory exceeds SQLite integer range")?;
    tx.execute(
        "INSERT INTO agent_compute_usage
            (peer, id, epoch, digest, profile, reservation_units, cpu_threads, memory_bytes, completed_at_ms)
         VALUES (?1, ?2, ?3, ?4, 'compute_v1', 1, ?5, ?6, ?7)",
        params![
            lease.peer.as_slice(),
            lease.id.as_bytes().as_slice(),
            lease.epoch,
            digest,
            compute::CPU_THREADS,
            memory_bytes,
            completed_at_ms
        ],
    )?;
    Ok(())
}

pub(super) fn read(path: &Path) -> Result<Report> {
    let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("open existing agent ledger for usage export")?;
    connection.busy_timeout(Duration::from_secs(1))?;
    let tx = connection.transaction()?;
    let (ledger_exists, meter_installed): (bool, bool) = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'agent_jobs'),
                EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'agent_compute_usage')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(ledger_exists, "state file is not an agent ledger");
    let entries = if meter_installed {
        let mut statement = tx.prepare(
            "SELECT lower(hex(peer)), id, epoch, digest, profile, reservation_units, cpu_threads,
                    memory_bytes, completed_at_ms
             FROM agent_compute_usage ORDER BY completed_at_ms, peer, id",
        )?;
        let rows = statement.query_map([], |row| {
            let id: Vec<u8> = row.get(1)?;
            let job_id = Uuid::from_slice(&id).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(1, Type::Blob, Box::new(error))
            })?;
            Ok(Entry {
                peer_fingerprint: row.get(0)?,
                job_id,
                epoch: row.get(2)?,
                digest: row.get(3)?,
                profile: row.get(4)?,
                reservation_units: row.get(5)?,
                cpu_threads: row.get(6)?,
                memory_bytes: row.get(7)?,
                completed_at_ms: row.get(8)?,
            })
        })?;
        rows.collect::<rusqlite::Result<_>>()?
    } else {
        Vec::new()
    };
    tx.commit()?;
    Ok(Report {
        schema: REPORT_SCHEMA,
        meter_installed,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::agent::{
        ledger::{JobKind, Ledger, LEASE_MS},
        Reply,
    };
    use std::sync::Barrier;

    const FIRST: [u8; 32] = [0x11; 32];
    const SECOND: [u8; 32] = [0x22; 32];

    fn claim_compute(ledger: &mut Ledger, now: i64) -> Result<Lease> {
        ledger
            .claim_kind(JobKind::Compute, || Ok(now))?
            .context("expected a compute lease")
    }

    #[test]
    fn concurrent_completion_records_once_and_survives_reopen_for_each_peer() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.sqlite");
        let mut receiver = Ledger::open(&path)?;
        receiver.enroll_with_scope(&FIRST, true)?;
        receiver.enroll_with_scope(&SECOND, true)?;
        let id = Uuid::from_u128(42);
        assert_eq!(
            receiver.submit_compute(&FIRST, id, || Ok(10))?,
            Reply::Queued
        );
        let lease = claim_compute(&mut receiver, 10)?;
        let mut first_worker = Ledger::open(&path)?;
        let mut second_worker = Ledger::open(&path)?;
        let digest = "a".repeat(64);
        let ready = Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                ready.wait();
                first_worker.finish_compute(&lease, digest.clone(), || Ok(11))
            });
            let second = scope.spawn(|| {
                ready.wait();
                second_worker.finish_compute(&lease, digest.clone(), || Ok(11))
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_ne!(first?, second?);
        drop((receiver, first_worker, second_worker));

        let mut restarted = Ledger::open(&path)?;
        assert!(matches!(
            restarted.submit_compute(&FIRST, id, || Ok(12))?,
            Reply::ComputeCompleted { digest: value, .. } if value == digest
        ));
        assert_eq!(
            restarted.submit_compute(&SECOND, id, || Ok(12))?,
            Reply::Queued
        );
        let second_lease = claim_compute(&mut restarted, 12)?;
        assert!(restarted.finish_compute(&second_lease, "b".repeat(64), || Ok(13))?);

        let report = read(&path)?;
        assert_eq!(report.entries.len(), 2);
        assert_eq!(
            report.entries[0],
            Entry {
                peer_fingerprint: "11".repeat(32),
                job_id: id,
                epoch: lease.epoch,
                digest,
                profile: "compute_v1".to_owned(),
                reservation_units: 1,
                cpu_threads: 1,
                memory_bytes: 8 * 1024 * 1024,
                completed_at_ms: 11,
            }
        );
        assert_eq!(report.entries[1].peer_fingerprint, "22".repeat(32));
        assert_eq!(report.entries[1].job_id, id);
        assert_eq!(report.entries[1].digest, "b".repeat(64));
        assert_eq!(
            serde_json::to_vec(&report)?,
            serde_json::to_vec(&read(&path)?)?
        );
        Ok(())
    }

    #[test]
    fn diagnostics_stale_leases_and_revocations_record_no_usage() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.sqlite");
        let mut ledger = Ledger::open(&path)?;
        ledger.enroll_with_scope(&FIRST, true)?;
        ledger.submit(&FIRST, Uuid::from_u128(1), || Ok(10))?;
        let diagnostic = ledger
            .claim(|| Ok(10))?
            .context("expected a diagnostic lease")?;
        assert!(ledger.finish(&diagnostic, || Ok(10))?);
        ledger.submit_compute(&FIRST, Uuid::from_u128(2), || Ok(10))?;
        let stale = claim_compute(&mut ledger, 10)?;
        let now = 10 + LEASE_MS;
        let current = claim_compute(&mut ledger, now)?;
        assert!(!ledger.finish_compute(&stale, "a".repeat(64), || Ok(now))?);
        ledger.revoke(&FIRST)?;
        assert!(!ledger.finish_compute(&current, "b".repeat(64), || Ok(now))?);
        assert!(read(&path)?.entries.is_empty());
        Ok(())
    }

    #[test]
    fn usage_insert_failure_rolls_back_completion() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.sqlite");
        let mut ledger = Ledger::open(&path)?;
        let storage = Connection::open(&path)?;
        storage.execute_batch(
            "CREATE TRIGGER fail_usage BEFORE INSERT ON agent_compute_usage BEGIN
                 SELECT RAISE(ABORT, 'test usage write failure');
             END;",
        )?;
        ledger.enroll_with_scope(&FIRST, true)?;
        let id = Uuid::from_u128(1);
        ledger.submit_compute(&FIRST, id, || Ok(10))?;
        let lease = claim_compute(&mut ledger, 10)?;
        assert!(ledger
            .finish_compute(&lease, "a".repeat(64), || Ok(11))
            .is_err());
        assert_eq!(
            ledger.status(&FIRST, id, || Ok(11))?,
            Reply::Running { epoch: lease.epoch }
        );
        assert!(read(&path)?.entries.is_empty());
        storage.execute_batch("DROP TRIGGER fail_usage;")?;
        assert!(ledger.finish_compute(&lease, "a".repeat(64), || Ok(12))?);
        assert_eq!(read(&path)?.entries.len(), 1);
        Ok(())
    }

    #[test]
    fn read_only_snapshot_export_and_restored_replay_preserve_usage() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.sqlite");
        let snapshot = directory.path().join("snapshot.sqlite");
        let mut ledger = Ledger::open(&path)?;
        let id = Uuid::from_u128(1);
        ledger.enroll_with_scope(&FIRST, true)?;
        ledger.submit_compute(&FIRST, id, || Ok(10))?;
        let lease = claim_compute(&mut ledger, 10)?;
        assert!(ledger.finish_compute(&lease, "a".repeat(64), || Ok(11))?);
        let before = read(&path)?;
        Connection::open(&path)?.execute(
            "VACUUM INTO ?1",
            [snapshot
                .to_str()
                .context("snapshot path must be valid UTF-8")?],
        )?;

        let original_permissions = std::fs::metadata(&snapshot)?.permissions();
        let mut read_only = original_permissions.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&snapshot, read_only)?;
        let exported = read(&snapshot);
        std::fs::set_permissions(&snapshot, original_permissions)?;
        assert_eq!(exported?, before);

        let mut restored = Ledger::open(&snapshot)?;
        assert!(matches!(
            restored.submit_compute(&FIRST, id, || Ok(12))?,
            Reply::ComputeCompleted { .. }
        ));
        assert!(!restored.finish_compute(&lease, "b".repeat(64), || Ok(12))?);
        assert_eq!(read(&snapshot)?, before);
        Ok(())
    }

    #[test]
    fn legacy_export_does_not_migrate_or_backfill() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node.sqlite");
        assert!(read(&path).is_err());
        assert!(!path.exists());

        let mut original = Ledger::open(&path)?;
        original.enroll_with_scope(&FIRST, true)?;
        let id = Uuid::from_u128(1);
        original.submit_compute(&FIRST, id, || Ok(10))?;
        let lease = claim_compute(&mut original, 10)?;
        assert!(original.finish_compute(&lease, "a".repeat(64), || Ok(10))?);
        drop(original);
        Connection::open(&path)?.execute_batch("DROP TABLE agent_compute_usage;")?;

        for _ in 0..2 {
            let report = read(&path)?;
            assert!(!report.meter_installed);
            assert!(report.entries.is_empty());
        }
        let mut upgraded = Ledger::open(&path)?;
        assert!(matches!(
            upgraded.submit_compute(&FIRST, id, || Ok(11))?,
            Reply::ComputeCompleted { .. }
        ));
        let report = read(&path)?;
        assert!(report.meter_installed);
        assert!(report.entries.is_empty());
        Ok(())
    }
}
