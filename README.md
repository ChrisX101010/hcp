# HCP — Hardware Context Protocol

HCP combines local hardware design tooling with a private staging path for
authorized agent jobs. The candidate implements bounded CPU/RAM diagnostics
across authenticated QUIC endpoints. Hardware compilation, packaging,
encryption, FEC, topology and FPGA admission can be tested as separate components.

HCP is dedicated to Zoran Modli, who broadcast software over FM radio from
Belgrade in 1983.

## Architecture

The [architecture guide](docs/architecture.md) describes the operator, client,
receiver and worker, the transport and state boundaries, and the separate
hardware and legacy mesh paths.

## Crates

| Crate | Role | Verified against |
| --- | --- | --- |
| `hcp-core`, `hcp-hdl`, `hcp-ecc` | Rust → Verilog compiler with automatic Hamming SEC-DED ECC | — |
| `hcp-package` | OCI hardware images, SHA-256 content addressing, `hcp.json` | — |
| `hcp-protocol` | JSON-RPC 2.0 server / client / registry | — |
| `hcp-crypto` | AES-128 hardware core + Rust generator | **FIPS-197** known-answer vectors |
| `hcp-gcm` | AES-128-GCM authenticated encryption | **NIST/McGrew-Viega** GCM vectors |
| `hcp-identity` | Ed25519 node identity + trust store | signed-offer round trips |
| `hcp-fabric` | Consent-based capability / offer / decision protocol | 22 protocol tests |
| `hcp-link` | Reed-Solomon FEC framing for lossy links | exhaustive loss-recovery |
| `hcp-mesh` | Consent-based topology model and path calculation | 14 topology tests |
| `hcp-admit` | Bitstream admission control (the FaaS-security gap) | 9 policy tests |

## Release candidate

See the [0.5.0-rc.1 notes](docs/release-0.5.0-rc.1.md) for the changes and
verification scope.

## Quick start

```bash
cargo build --locked --workspace
cargo test --locked --workspace

# See the pieces work:
cargo run -p hcp-crypto --example emit          # generate the AES core
cargo run -p hcp-gcm    --example encrypt_image # encrypt a design, bound to its digest
cargo run -p hcp-link   --example lossy_link    # ship it over a 25%-loss link
cargo run -p hcp-identity --example paired_handshake  # signed placement, spoof rejected
cargo run -p hcp-mesh   --example mesh_map      # simulated topology and routing
```

Optional hardware verification (needs `iverilog` + `yosys`):

```bash
just aes-sim     # simulate the AES core against FIPS-197
just aes-synth   # synthesize for iCE40, print resource usage
```

### Bounded agent compute on a private node

Use separate CA-issued certificates for the receiver and each client. Keep the
state database, its sidecar files, and the receiver key in a directory writable
only by the local operator. The loopback example assumes the receiver certificate
has the DNS name `node.hcp.test`.

```bash
# Receiver: explicitly permit one client to reserve the compute slot.
hcp agent enroll --state node.sqlite --peer-cert client.der --allow-compute
hcp agent serve --state node.sqlite --bind 127.0.0.1:7443 \
  --ca ca.der --cert node.der --key node-key.der

# Client: query authenticated capacity and place a job on that receiver.
hcp agent request --address 127.0.0.1:7443 --server-name node.hcp.test \
  --ca ca.der --cert client.der --key client-key.der --op capacity
hcp agent request --address 127.0.0.1:7443 --server-name node.hcp.test \
  --ca ca.der --cert client.der --key client-key.der \
  --op submit-compute --job 7f2bc040-b705-4ce3-93e2-b07c174003fc

# Receiver: process one approved job with the built-in workload.
hcp agent work --state node.sqlite --compute

# Client: read the result of the same job.
hcp agent request --address 127.0.0.1:7443 --server-name node.hcp.test \
  --ca ca.der --cert client.der --key client-key.der \
  --op status --job 7f2bc040-b705-4ce3-93e2-b07c174003fc
```

This profile processes an 8 MiB buffer on one worker thread. The receiver admits
one outstanding compute reservation per state database. A completed receipt
includes the digest and profile. The authenticated status query and an identical
resubmission return that same receipt. Compute workers share a receiver-local file
lock. The profile is a fixed diagnostic, with OS scheduling and application-level
reservation semantics. Arbitrary payloads, GPU execution, and FPGA deployment
require their own execution backends and verification.

To place that same compute job across separately enrolled private receivers, use
the native placement client with a dedicated route journal.

```bash
hcp agent dispatch --journal routes.sqlite --job 90ede791-eb87-4b1c-ac36-c8fc927c02ea \
  --ca ca.der --cert client.der --key client-key.der \
  --node node-a.hcp.test=10.0.1.10:7443 --node node-b.hcp.test=10.0.1.11:7443
```

Review the private receiver list and enroll the client for compute on each of
those receivers. When the first receiver explicitly rejects the reservation for
lack of capacity, the client tries the next eligible receiver. The JSON response
includes the selected receiver and its reply. Repeating the same command with
the same UUID queries the recorded receiver after a disconnect or restart. See
the [placement and recovery rules](docs/architecture.md#private-agent-execution).

On the receiver, `hcp agent usage --state node.sqlite` exports a read-only JSON
report using the operator's filesystem access. Each successful compute
completion records one reservation unit in the same transaction as its receipt.
The record includes the peer fingerprint, job UUID, epoch, result digest and
fixed CPU/RAM profile. The upgraded receiver starts recording at migration time.
These local units represent completed reservations and carry no monetary value.

Use the [agent ledger recovery procedure](docs/ledger-recovery.md) for snapshots and restore.

## Roadmap

| Phase | What | Status |
| --- | --- | --- |
| 1–3 | HDL compiler, ECC pass, OCI images, JSON-RPC server | ✅ done |
| 4 | Crypto + identity + AEAD (`hcp-crypto`, `hcp-gcm`, `hcp-identity`) | ✅ done |
| 5 | Fabric consent + FEC framing + topology modeling (`hcp-fabric`, `hcp-link`, `hcp-mesh`) | ✅ done |
| 6 | Admission control (`hcp-admit`) | ✅ done |
| 7 | Real transports (BLE / LoRa via GNU Radio / URH); placement executor (Verilator) | next |
| 8 | `crypto_pass` into `hcp-hdl` (`#[encrypt(Aes128)]` like `#[ecc(...)]`) | planned |

## Heritage — Zoran Modli & Galaksija

In autumn 1983, Zoran Modli broadcast computer programs over FM on *Ventilator
202*, Radio Beograd. Listeners taped the tones and loaded them into their
Galaksija, ZX Spectrum, or C64. Over three years, 150 programs went out — and
came back modified for re-broadcast: collaborative software distribution a
decade before the web.

| 1983 Belgrade | 2026 HCP |
| --- | --- |
| Software as FSK audio over FM | Content-addressed hardware designs |
| 280 bits/second | Enough — because we ship designs, not streams |
| No error correction | Separate ECC, FEC and AEAD components |
| Tape recorder as download client | `hcp pull`, signed and verified |
| Listeners modify and re-broadcast | Git-style versioning + consent-based mesh |

The hardware design goal follows the same principle: encode instructions, transmit through a medium,
rebuild functional computation on the receiver. Modli sent software that tells
hardware what to do. HCP sends the hardware definitions themselves.

Dedicated to Zoran Modli (d. 23 Feb 2020) and the communitarian spirit of the
Galaksija movement — the belief that powerful technology belongs to everyone.

## License

Apache-2.0.
