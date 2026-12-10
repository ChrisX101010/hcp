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

The direct network path uses QUIC, ALPN `hcp-agent/1`, TLS 1.3, hybrid `X25519MLKEM768` key establishment and mutual certificate authentication. The client verifies the receiver's DNS name and CA. The receiver checks local enrollment for the validated leaf. Early data is disabled. The test certificates use conventional signature algorithms. Network ACLs and private key management are deployment responsibilities.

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
