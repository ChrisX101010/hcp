# HCP 0.5.0-rc.1

This release candidate extends the private QUIC diagnostic route introduced by
draft PR #2. The package version identifies the candidate. The version of the
private wire protocol remains `hcp-agent/1`.

## Changes

- An explicitly authorized peer can query and reserve a bounded CPU/RAM slot.
  The receiver applies local ledger capacity, deadline, lease and replay rules.
  A completed request returns the same receipt on replay at that receiver.
- The CLI validates DER certificate input. A revoked identity cannot be
  re-enrolled through the ordinary enrollment command.
- Built-in counter compilation produces real SystemVerilog with SEC-DED
  protection and rejects unsupported compiler inputs. The local demo runs
  compilation, packaging and simulation.
- The repository [architecture guide](architecture.md) specifies the agent
  processes and distinguishes the direct QUIC path, local JSON-RPC registry,
  legacy mesh, and hardware design components.

## Release gates

Record the exact source tree and binary digest for the locked Rust workspace,
strict dependency audit and local CLI/RTL results. The Linux gate adds a repeat
under Linux or WSL. The two-host gate requires matching Linux binaries and
records direct jobs, retries, reservation boundaries and revocation on the
actual private network. Earlier EC2 results are evidence for the earlier binary.

The Dense Scheduler and synthetic billing proofs exercise a separate harness.
The scheduler, cloud broker, worker isolation and live settlement paths need
their own integration and deployment evidence. Physical GPU and FPGA execution
need supported hardware and device-specific verification.
