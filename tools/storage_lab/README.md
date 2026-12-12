# HCP storage verification

These opt-in tests use synthetic bytes, ephemeral identities and local sockets.
They run separately from normal agent sessions. No AWS account, phone or
administrator permissions are required. The [recorded results](observations.json)
describe a Linux run based on PR #4 at `72fbec4`. See also the
[physical phone pilot](../../docs/usb-smb-drive-pilot.md#physical-smoke-result).

## What passed locally

| Check | Observation | Scope |
| --- | --- | --- |
| SHA-256 integrity | Six checks passed on 32 MiB. A replacement with a new digest passed the mock receiver but failed comparison with the independent reference. | HTTP mock and offline four-part calculation. No S3 request. |
| TLS relay | 100,000,000,000 bytes matched at both ends in 518.51 seconds. | Both HCP relay endpoints on one host, in-memory receiver. No SMB or USB throughput claim. |
| Interrupted write | A socket abort left a verified 16 MiB prefix. A separate session completed 32 MiB. | Fresh file and session, no automatic resume. |
| Writer failure | Killing a disposable child after 8 MiB left no valid completion manifest. | Temporary filesystem, no power cut. |
| Admission | USB proof, explicit compute enrollment and revocation were exercised using the same key. | QUIC loopback. Only explicit compute authorization allowed queuing. |
| Signed archive | A 32 MiB object survived encrypted relay transfer. Altered content and an incorrect recovery password were rejected. | Experimental adapter with disposable keys. |

The capacity checker now rejects empty files as proof of in-progress data.
The three additional regression tests cover zero length, a completed file and
a corrupted partial prefix. The local USB suite passed 39 tests. Earlier CI
results apply to the baseline only. Re-run CI for this update.

## Reproduce on Linux

Use Python 3.12 and OpenSSL 3 in a disposable checkout. From the repository root run

```bash
python3 -I -B -m unittest discover -s tools -p 'test_hcp_usb_*.py'
python3 -I -B tools/storage_lab/hcp_checksum.py
python3 -I -B tools/storage_lab/writer_recovery.py
python3 -I -B tools/storage_lab/relay_interrupt.py
python3 -I -B tools/storage_lab/tls_observe.py
```

The TLS observer uses a CPython test hook. On the tested build the default
group was X25519MLKEM768 (4588). A separate P-256-only server also succeeded
(23). USB mutual TLS therefore does not enforce hybrid key exchange. Do not
infer the negotiated group of an earlier hardware session from these results.

The following commands are optional. The integration test requires a matching
HCP executable. The load test consumes substantial CPU and uses a hashing
sink. Run it locally outside routine CI.

```bash
python3 -I -B tools/test_hcp_usb_integration.py --hcp "$HCP_BINARY"
python3 -I -B tools/storage_lab/relay_load.py --100gb
```

## Archive experiments

Use an isolated Python environment with `cryptography==50.0.0`. The regular
HCP runtime and USB checks do not import this optional dependency.

```bash
python3 -I -B tools/storage_lab/archive_probe.py
python3 -I -B tools/storage_lab/encrypted_relay.py
python3 -I -B tools/storage_lab/archive_restore.py
```

The test uses HPKE with ML-KEM-768 and X25519, HKDF-SHA384, AES-256-GCM
and an ML-DSA-65 signature over the encrypted envelope. The trusted parent
retains the signer public key and a random wrapping secret across child
processes. The archive fits in memory. Use synthetic data only. No persistent
key custody, trusted version store, streaming archive format or rollback
protection is supplied.

## Outstanding verification

Test a physical USB interruption during an active write, a separate 100 GB
write and readback with independent allocation checks after a controlled
restart, and abrupt power loss on a dedicated expendable rig. Repeat the
two-host Linux gate on the final binary. The archive experiments require
a separate design and key management review before production use.
