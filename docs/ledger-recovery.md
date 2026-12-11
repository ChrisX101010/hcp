# Agent ledger backup and restore

The QUIC receiver and its local worker share one SQLite ledger. Remote workers use that receiver over QUIC and have no database access. The ledger holds enrollment, revocation, job receipts, request deduplication, lease epochs, remote worker grants, and the receiver's nondecreasing clock. A backup covers the state committed at the snapshot point.

## Take a consistent snapshot

Use SQLite's online backup mechanism or `VACUUM INTO` with a fresh destination in operator-controlled storage. The receiver uses WAL mode. Copying just the main database file while it is open can omit committed WAL records. Restrict the backup to the service and operators who already have access to the ledger. [SQLite snapshots](https://sqlite.org/lang_vacuum.html) · [SQLite write-ahead logging](https://www.sqlite.org/wal.html)

Record the receiver identity, the build digest, the snapshot time and the application-level reconciliation checkpoint. Check the snapshot with SQLite's `PRAGMA quick_check` and preserve a digest in the backup inventory. Run this check again on an isolated restore.

## Restore with the receiver offline

1. Stop the receiver and its workers before restoring. Keep the receiver off the client network until reconciliation finishes.
2. Restore to a fresh, service-owned database path. Open the snapshot with the intended HCP build and check its integrity.
3. Reconcile every enrollment change and revocation after the snapshot with an authoritative source. Reconcile job outcomes since the snapshot before accepting retries. Unknown outcomes remain blocked pending reconciliation. The HCP receiver currently stores these decisions locally, so loss of the only copy can block a safe restore.
4. Confirm that revoked identities are denied, a previously completed request returns its original receipt, and a stale worker lease cannot commit. Bring up one receiver and its worker under the intended service account, then reopen client access.

The automated snapshot test covers committed revocations, stale lease rejection and completed receipts already present in the snapshot. Later decisions require a separate authoritative record. Exercise the reconciliation and rollback procedure on the target deployment before relying on a restore for availability.

The V2 ledger has a durable limit of 10,000 accepted job IDs per database. Historical IDs retain their replay meaning after expiry, including after a restart or restore. Set an operational volume budget for a pilot. Long-running operation requires a retention design that preserves replay and revocation guarantees.

Upgrade the receiver and any processes that share its ledger before enrolling remote workers. Use the same upgraded operator CLI for worker enrollment and revocation. Keep one authoritative receiver per ledger. If that host is offline, resume against the same state after it recovers.
