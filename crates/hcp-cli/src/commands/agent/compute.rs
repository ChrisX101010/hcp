//! A fixed workload for verifying one bounded CPU/RAM reservation.

use super::ledger::Lease;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::time::Duration;

pub(super) const CPU_THREADS: u8 = 1;
pub(super) const MEMORY_BYTES: usize = 8 * 1024 * 1024;

pub(super) fn try_worker_slot(state: &Path) -> Result<Option<File>> {
    let mut lock_path = state.canonicalize()?.into_os_string();
    lock_path.push(".compute.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .context("open compute worker lock")?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error).context("lock compute worker slot"),
    }
}

pub(super) fn execute(lease: &Lease, delay: Duration) -> Result<String> {
    let mut seed = Sha256::new();
    seed.update(b"hcp.agent.compute.memory-sha256/v1\0");
    seed.update(lease.peer);
    seed.update(lease.id.as_bytes());
    let seed = seed.finalize();
    let mut memory = Vec::new();
    memory
        .try_reserve_exact(MEMORY_BYTES)
        .context("reserve bounded compute memory")?;
    memory.resize(MEMORY_BYTES, 0);
    for block in memory.chunks_exact_mut(seed.len()) {
        block.copy_from_slice(&seed);
    }
    std::thread::sleep(delay);
    Ok(format!("{:x}", Sha256::digest(&memory)))
}
