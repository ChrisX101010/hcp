# Standalone HCP USB peer pilot

## Hybrid key agreement

Use CPython linked against OpenSSL 3.5 or newer with X25519MLKEM768
enabled. Verify the library linked to Python rather than relying on the
version of the openssl executable. Run the loopback test from the source
tree with `python -I -B tools/storage_lab/tls_observe.py`. It needs the
OpenSSL CLI for temporary certificates. Rebuild both pilot bundles from
the same revision and reapprove current peer identities before use.

The probe, block and SMB relay check both endpoints before application
data or backend access. On Python 3.15+ the native group API restricts
negotiation and checks the result. Older CPython uses its private TLS
message callback to inspect the final ServerHello for each connection.
On those builds a classical TLS handshake may finish and expose a peer
certificate to the authenticated endpoint before application access is
denied. Missing or unrecognized group evidence blocks access. Require the
native API for production qualification. No automatic compatibility retry.

Key exchange does not upgrade certificate signatures, encryption at rest
or the identity of USB hardware. Use an isolated lab for untrusted devices.
Device and driver behavior prior to HCP authentication is outside this
policy. A valid certificate still requires explicit authorization.

## Setup

This pilot runs without the HCP runtime. Windows correlates a present USB
network device with an active IPv4 interface and checks the direct route to the
phone. The probe binds its outgoing socket to that interface and source address.
Termux listens on the exact phone-side USB tether address.

Create fresh, short-lived, self-signed P-256 certificates. Use critical
`CA:FALSE` and `digitalSignature`. The Termux certificate uses DNS SAN
`phone.hcp-usb.test` and `serverAuth`. The Windows certificate uses DNS SAN
`windows.hcp-usb.test` and `clientAuth`. Keep keys private. Exchange only public
certificates and confirm their SHA-256 fingerprints over a trusted channel.
The pilot uses its own keys and enrollment.
On Windows, put the independently verified peer certificate's SHA-256
fingerprint in `peer.sha256` beside the approved certificate. Use one line of
64 hexadecimal characters, with no separators. Obtain the fingerprint over a
trusted channel separate from the certificate file being approved.

The Termux bundle provides `bash HCP_USB_Termux.sh`, which generates or reuses
the phone's pilot identity and prints only its public certificate as
`PHONE_CERT=`. The `serve` subcommand takes the phone address, Windows address
and link prefix in that order. Run `bash HCP_USB_Termux.sh approve SHA256`
with the independently verified fingerprint of the Windows certificate first.
`bash HCP_USB_Termux.sh revoke` removes only that local approval.

From the repository root in PowerShell 7, obtain the exact USB link tuple.

```powershell
& .\tools\Get-HcpUsbPeerLink.ps1 | ConvertFrom-Json
```

With the script and both public certificates available, start the phone peer
using the detector's phone IPv4, Windows IPv4, and prefix length.

```bash
python -I -B hcp_usb_peer.py serve --bind PHONE_USB_IP --peer WINDOWS_USB_IP \
  --prefix-length USB_PREFIX --cert phone-cert.pem --key phone-key.pem \
  --peer-cert windows-cert.pem --approval peer.sha256
```

Use a fresh detector result when connecting. A missing or ambiguous USB route
stops the probe before it dials.

```powershell
& .\tools\Start-HcpUsbPeerProbe.ps1 -CertificateDirectory C:\path\to\pairing
```

Each peer verifies the pinned leaf via TLS 1.3 and negotiates `hcp-usb-probe/2`
before accepting the fixed 32-byte challenge and 32-byte response. The receiver
checks current approval again after receiving the challenge and before replying.
Each listener permits at most eight attempts in its bounded run. Rejected
attempts introduce a delay that doubles from 250 ms to a cap of two seconds.
The listener exits after the first successful exchange or when its budget ends.
The limit is per process. Repeated operator restarts begin a new test window.

The Windows launcher accepts `-ServerName` for another approved DNS identity.
The protocol checks the enrolled key and the selected certificate name, using
the observed USB VID/PID only for interface selection. Another device requires
a supported network adapter and a peer that implements the same protocol; USB
charging alone provides no data interface. A certificate authenticates key
possession. Evaluating a device's hardware and software posture requires a
separate attestation policy. Windows plug-and-play and drivers handle USB
attachment independently of the application-level probe.

The probe grants zero resources. Existing HCP agent QUIC, enrollment, storage
and compute admission continue to use their own controls. The probe does not
enroll a mesh peer or prove resource sharing or Android hardware attestation.

```text
python -I -B -m unittest discover -s tools -p test_hcp_usb_peer.py -v
```

## Integration with the HCP runtime

Build `hcp` from the staging commit, then pass the absolute path of the binary
to the integration test. OpenSSL 3 is used to generate temporary lab certificates.

```text
python -I -B tools/test_hcp_usb_integration.py --hcp ABSOLUTE_BINARY_PATH
```

The test uses a temporary SQLite database and local TCP and QUIC sockets. It
uses the same client key in the USB and QUIC certificates. A compute request
must be denied before the USB proof, after the USB proof and after enrollment
without compute scope. Explicit compute enrollment must allow the request to
queue. Revocation must restore denial.

## Candidate checks

Keep the approval file in a private, operator-controlled directory on a
local filesystem. Approvals must be regular, single-link files. The reader
rejects reparse points, changes of file identity during the read and extra
records. This does not defend against compromise of the operator account.

Run `python -I -B -W error tools/check_usb_suite.py` on Linux and Windows.
Review changes to `tools/usb-tests.txt` alongside test changes. Each ID must
be discovered and executed exactly once. The QUIC integration test and
the physical pilot are separate checks outside that inventory.

The candidate CI uses native TLS group APIs and reports Python's linked
OpenSSL version. On Ubuntu review the updated distro package revision for
backports. On Windows review the bundled version when updating Python.
A successful loopback run on an older interpreter is only a rehearsal.

Both Linux audits verify the SHA-256 of the RustSec cargo-audit binary
before use. Update its release URL, digest and version check together.
A download or advisory database failure blocks verification.
