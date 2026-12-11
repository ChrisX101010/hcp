# HCP architecture

HCP has a private agent execution path and a hardware tooling path. The agent path is a staging release candidate for a bounded workload. The hardware crates also expose independently testable components for packaging, transport experiments and FPGA admission.

## Private agent execution

| Process | Entry point | Responsibility |
| --- | --- | --- |
| Operator | `hcp agent enroll`, `hcp agent revoke` | Authorize a CA-issued leaf certificate in the receiver's local database. Compute requires explicit `--allow-compute`. Revocation fences publication of outstanding results. |
| Client | `hcp agent request` | Connect to a specified private endpoint. Read capacity, submit a diagnostic or compute request by UUID, or read that job's status. |
| Placement client | `hcp agent dispatch` | Choose an operator-listed private receiver for the fixed compute job. Persist the route before submitting, and reuse it for status recovery. |
| Receiver | `hcp agent serve` | Terminate QUIC, verify the peer and its authorization, apply request limits, and accept reservations in a local SQLite transaction. |
| Worker | `hcp agent work [--compute]` | Claim one job under a bounded lease, run the built-in workload, and conditionally commit its receipt. A compute worker uses one thread and an 8 MiB buffer on its host. |
| Remote worker | `hcp agent worker` | Reconnect to an authoritative receiver, claim compute leases and submit fenced receipts over mutual TLS. |

The same machine can run a client and a receiver. The worker uses its own receiver's state database, which is writable only by the local service account. Each database admits one outstanding compute reservation. Capacity is a snapshot. Admission is decided when the receiver commits the reservation.

```mermaid
sequenceDiagram
    participant C as Client
    participant R as Receiver
    participant L as Local ledger
    participant W as Worker
    C->>R: Authorized capacity and job request
    R->>L: Reserve slot and record job
    R-->>C: Queued or explicit rejection
    W->>L: Claim lease
    W->>L: Commit receipt for current epoch
    C->>R: Query the same job UUID
    R-->>C: Status or completed receipt
```

The receiver deduplicates by the peer certificate fingerprint and job UUID within its database. A client can try another node after an explicit capacity rejection. After an ambiguous disconnect, query the original receiver using the same UUID. A timeout can occur after a successful commit, and separate receivers do not share a deduplication ledger.

The placement client considers up to 64 configured receivers using a bitset with a stable, job-derived starting point. Each receiver still checks the client's compute grant and admits the reservation in its own transaction. One durable journal insert authorizes a single invocation to dispatch a given job UUID. It can advance only after an authenticated capacity rejection. Repeated invocations use the same certificate, ordered receiver list and journal to query the recorded receiver. The journal records intent before any network request, so recovery can return `not_found` if a crash occurred before submission. Resolve an uncertain outcome on its recorded receiver before issuing a new job. Keep the journal and its SQLite sidecar files in a local directory writable only by the service account. Use fresh UUIDs reserved for this placement client and the same journal on every invocation for those UUIDs. The receiver allocator still owns the per-node 64-lane ready queue, leases and results.

### Recovery on one authoritative receiver

Enrol dedicated worker certificates with `hcp agent enroll --allow-worker`. A worker certificate grants lease operations only. A separate client certificate with `--allow-compute` submits and reads its own jobs. Give each worker process its own key and certificate. Workers are trusted to execute the fixed compute workload and return its digest. They can change hosts without having file access to the receiver's database.

Use `hcp agent request --op submit-compute --job UUID --wait-seconds 60` against the authoritative receiver. The client retries a transient network failure against that receiver under the same identity and submits the same UUID, then polls its status. Reuse the same UUID when restarting a client whose result was uncertain. A continuous worker reconnects to the same receiver and retries a completion using its original lease. Replaying a claim recovers its original assignment while the lease is live.

When a worker goes offline, a different worker can claim the same job after the lease expires, provided the job is still live. The receiver accepts a completion only for the authorized worker and current lease epoch. A fenced computation may already have started, and its digest is discarded. The guarantee is one durable completed result and usage entry per job. Recomputing the bounded workload is safe because it has no external effects.

Run the receiver and workers under a service supervisor with restart on failure. Keep the authoritative database on one service-owned host. During receiver downtime, clients and workers resume against that same durable state when it recovers. Multiple independent receiver databases provide separate job namespaces. This path does not promote a second database during an outage.

The direct network path uses QUIC, ALPN `hcp-agent/1`, TLS 1.3, hybrid `X25519MLKEM768` key establishment and mutual certificate authentication. The client verifies the receiver's DNS name and CA. The receiver checks local enrollment for the validated leaf. Early data is disabled. The test certificates use conventional signature algorithms. Network ACLs and private key management are deployment responsibilities.

The receiver prints `HCP agent is ready` after binding. Dispatch reports the receiver's DNS name. A launcher that supplies a fixed endpoint can watch for the readiness message without printing the endpoint. Local automation can opt in with `--show-address` on `hcp agent serve` to read `HCP_AGENT_LISTEN=IP:PORT`, or on `hcp agent dispatch` to receive `node.address` in the JSON result. Keep these streams private. Socket addresses remain visible in command arguments and network traffic. Network access is controlled by private binding and mutual TLS.

On x86-64 Linux, `hcp agent tool-run` is a local entry point for [running operator-approved tools](agent-tools.md). Authorization covers the invoking OS user, tool name and executable digest. The sandbox handles only bounded streams. Its input remains outside the QUIC job schema.

## Hardware and local development

| Component | Responsibility |
| --- | --- |
| `hcp compile`, `hcp simulate`, `hcp package` | Generate ECC-protected RTL for the supported built-in counter, run local simulation and build content-addressed packages. |
| `hcp serve` | Loopback TCP JSON-RPC for `hcp.ping` and `hcp.list` in the hardware registry. |
| `hcp node start` | Loopback legacy mesh for development. Peer IDs in this path are advisory. |
| `hcp-mesh`, `hcp-link`, `hcp-identity`, `hcp-fabric`, `hcp-admit` | Topology and path calculation, FEC, signed identities, consent, and admission components for hardware experiments. |

The QUIC path addresses receivers directly. Graph routing and local legacy mesh are separate runtime paths. Native MCP support would require an adapter for MCP clients. Physical FPGA deployment, remote dispatch of approved tools, and payment settlement each require their own implementation and evidence.

## Verification

Use the [private compute walkthrough](../README.md#bounded-agent-compute-on-a-private-node) to try a bounded job. For release review, record the Git tree, lockfile digest, platform and binary digest. Keep one-host loopback evidence separate from multi-host evidence. A prior binary's two-host results apply to that prior binary.

For two existing staging hosts, use the same verified Linux ELF on both, independent private keys, and a peer-only private UDP route. Reproduce bidirectional jobs, one-slot contention, explicit fallback, recovery after receiver interruption, and worker revocation. Record the host topology, the same binary digest on both hosts, and each outcome. Run hardware and payment experiments under their separate test scopes.
