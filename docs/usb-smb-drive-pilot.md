# HCP USB storage as a Windows network drive

Both endpoints must meet the [hybrid TLS requirements](usb-peer-pilot.md#hybrid-key-agreement).
Rebuild both bundles together. Legacy classical-only peers cannot connect.

This opt-in pilot presents one disposable Termux directory as a Windows drive
letter using the built-in SMB client. The backing files stay on the phone.
Windows connects to a local HCP process. The HCP peer connection pins both
certificates, uses TLS 1.3 and negotiates `hcp-usb-smb/1`. Termux Samba listens
on its own loopback and requires SMB 3.1.1 encryption and a separate lab
password. SMB access grants no agent privileges.

The Windows client needs alternate-port SMB mapping, available starting in
Windows 11 24H2. Run the mapping command in the Windows logon session that
will use the drive. An elevated mapping may be visible only in the elevated
session. The pilot uses no global mappings, persistent credentials, driver
installation or changes to Windows SMB policy.

## Start the small test

Install Samba from the Termux package repository. Put the phone launcher,
capacity checker, relay, USB peer code and the enrolled Windows public
certificate together in a new Termux directory. The previous V2 USB pilot
pairing must still exist and be valid. The launcher creates a separate
approval for the storage relay after matching that existing approval.
Run `testparm --version` before starting the share. If the Android loader
reports a missing ICU library, resolve the Samba package dependencies first.
Keep any isolated dependency overlay scoped to the pilot process.

```bash
bash HCP_SMB_Termux.sh start smoke PHONE_USB_IP WINDOWS_USB_IP USB_PREFIX 900
```

Choose a fresh SMB password at the Termux prompt and keep the launcher open.
Keep the printed run ID, directory and username available locally. Start the
Windows relay in a separate PowerShell window. The certificate directory must
include both peer certificates, the local private key, and an explicitly
approved `smb-peer.sha256` for the phone certificate.

```powershell
& .\tools\Start-HcpUsbSmbPilot.ps1 -Mode Tunnel -CertificateDirectory PATH_TO_PAIRING -Seconds 900
```

In an elevated PowerShell window, choose an unused drive letter. The mount
checks the encrypted SMB 3.1.1 session and the exact phone run marker.

```powershell
& .\tools\Start-HcpUsbSmbPilot.ps1 -Mode Mount -DriveLetter H -PhoneUser TERMUX_USER -RunId RUN_UUID
```

The capacity checker writes an exclusively created file and saves a small
manifest on Windows. Specify a fresh Windows path for that manifest.

```powershell
python -I -B .\tools\hcp_usb_smb_capacity.py write --drive H: --run-id RUN_UUID --size smoke --manifest LOCAL_MANIFEST
```

After the write completes, disconnect the USB cable, reconnect, and re-enable
tethering. Obtain a fresh USB route. Restart the HCP relays if the link tuple
changed. Resume the same phone directory with `resume RUN_DIRECTORY` in
place of `start smoke`. Remount the same run ID if the mapping no longer
works. Verify every byte against the same Windows manifest.

```powershell
& .\tools\Start-HcpUsbSmbPilot.ps1 -Mode Check -DriveLetter H -RunId RUN_UUID
python -I -B .\tools\hcp_usb_smb_capacity.py verify --drive H: --run-id RUN_UUID --size smoke --manifest LOCAL_MANIFEST
```

## Capacity and failure evidence

After the small test passes, select a new lab run with `start full` and
`--size full`. The test transfers exactly 100,000,000,000 bytes. The phone
launcher checks actual usable space and stops serving if its periodic free-space
check falls below 20 GB. It applies a per-file size limit. The test does
not stage a second copy on Windows. Give the full write and the full readback
separate relay sessions of up to 14,400 seconds each. Resume the same phone
run and keep the same Windows manifest for readback. At a sustained 10 MB/s,
one full pass takes about 2 hours and 47 minutes before setup overhead. Use
the validated run directory for an offline allocation and content check
after stopping both services.

```bash
python -I -B hcp_usb_smb_capacity.py inspect --data-directory RUN_SHARE_DIR --run-id RUN_UUID --size full
```

Record the client write and readback results and the independent phone
allocation result. Record a real USB interruption separately. A successful
reconnect after a completed write proves recovery of committed data in that
experiment. An interrupted write can leave a partial lab file. After stopping the lab, run
`inspect-unfinished` with the original run ID, share and size. Only a
nonempty, byte-verified prefix shorter than the target qualifies. A valid
prefix alone cannot establish what interrupted the write. Also check the
client failure and absence of a completed manifest. A fresh run is required for
a new write. This is a network
drive milestone. Raw block mounts, application data safety under arbitrary
power loss, production deployment and other device families require their own
verification.

## Physical smoke result

Samsung Termux with Samba 4.25.3 and the native Windows SMB client completed
an encrypted SMB 3.1.1 mapping over the HCP USB relay. Windows wrote a
33,554,432-byte synthetic file. The USB route disappeared for about 46 seconds
and returned. Windows then read and verified the entire file. After the
phone service stopped, Termux independently confirmed the same SHA-256 and
33,591,296 allocated bytes. The experiment used local devices and no AWS
resources. The USB interruption occurred after the write completed.

See the [offline storage checks](../tools/storage_lab/README.md) for reproducible local experiments.
