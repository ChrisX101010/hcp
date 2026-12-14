# HCP file-backed block-storage pilot

Both endpoints must meet the [hybrid TLS requirements](usb-peer-pilot.md#hybrid-key-agreement).
Rebuild both bundles together. Legacy classical-only peers cannot connect.

A Windows client can read and write numbered 4 KiB blocks in one explicitly
provisioned file on the serving device. The file and the capacity it uses stay
on that device. The pilot uses the USB peer's TLS 1.3 certificate pinning with
its own `hcp-block/1` protocol and explicit local approval file.

## Start with a disposable volume

Create a new 16 MiB logical volume. `init` refuses an existing destination.
The pilot supports up to 64 MiB per managed file. The filesystem may allocate
data blocks as they are written.

```text
python hcp_usb_block.py init lab.hcpblock --blocks 4096
```

Keep the volume in private application storage on the serving device. Supply
the lab certificates and an approval file containing the independently
verified SHA-256 fingerprint of the opposite certificate. Use a dedicated
approval for this service. The server opens the volume read-only unless the
operator explicitly supplies `--allow-write`.

```text
python hcp_usb_block.py serve lab.hcpblock --bind SERVER_USB_IP --peer WINDOWS_USB_IP --prefix-length USB_PREFIX --cert server.pem --key server-key.pem --peer-cert client.pem --approval block-peer.sha256
```

On Windows, obtain a fresh USB route from `Get-HcpUsbPeerLink.ps1`. The client
binds the socket to the route's interface and source address.

```powershell
$link = & .\tools\Get-HcpUsbPeerLink.ps1
$link | python -I -B .\tools\hcp_usb_block.py info --link - `
    --cert client.pem --key client-key.pem --peer-cert server.pem --approval block-peer.sha256
```

The `info` response includes the volume UUID and geometry. Use that UUID as
`--volume-id` for `read`, `write`, and `flush`. A `write` requires `--lba`
and an exactly 4 KiB local `--file`. A `read` takes `--lba` and writes to
an exclusively created local `--file`.

## Disposable Samsung test

The Termux launcher is opt-in. A verified V2 lab pairing must already exist,
and the launcher bundle must contain its matching public `windows-cert.pem`.
Each invocation generates a fresh volume UUID and a 256 KiB volume in a new
Termux-private directory, with approval specific to that session. It prints
`created` followed by `ready`. Keep the terminal open for the Windows test.
Press Ctrl+C to end the demo or revoke its own `block-peer.sha256` approval.
Changing the V2 probe approval alone does not revoke an already running demo.

```bash
bash HCP_Block_Termux.sh serve-demo PHONE_USB_IP WINDOWS_USB_IP USB_PREFIX
```

The Windows live check requires the UUID printed by `created`, the matching
local certificate directory containing the separately approved `block-peer.sha256`,
and a fresh verified USB route. The test verifies blank blocks before writing,
then compares the test block before and after reconnecting.

```powershell
$link = & .\tools\Get-HcpUsbPeerLink.ps1
$link | python -I -B .\tools\hcp_usb_block_live.py --link - `
    --volume-id TEST_VOLUME_UUID --certificate-directory C:\path\to\pairing
```

## Safety and evidence

Only regular, single-link files with the managed volume header and exact
declared length are opened. The server holds an exclusive lock and processes
one session at a time. Each request carries the intended volume UUID. The
peer cannot supply a host file path, change geometry or issue commands outside
the volume. Local approval is checked before access, again before a write,
and before any successful response.

The full block must arrive before any write occurs. A successful write reply
is sent only after the backing file is synced. If a reply is lost, reopen the
same volume and verify the block before deciding to write again. An interrupted
or unacknowledged write is not a crash-atomic transaction. A backing-file I/O
failure stops the server so the operator can check the volume. This pilot has no
OS block-device adapter, and its tests do not establish crash recovery for a
mounted filesystem.

```text
python -I -B -m unittest discover -s tools -p test_hcp_usb_block.py -v
```

The tests use temporary files and real local mTLS connections. A Windows drive
attachment (for example through an iSCSI bridge), or a Linux NBD attachment,
needs its own implementation and verification. HCP compute grants, RAM
pooling and cloud capacity are separate from this storage service.
