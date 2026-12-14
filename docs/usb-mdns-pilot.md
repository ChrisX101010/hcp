# Optional HCP probe discovery

Disabled unless explicitly invoked. This Python sidecar uses DNS-SD over
IPv4 mDNS. It requires no Apple service and opens no HCP TCP listener.
It checks for a service on a known link. It cannot enroll a device or
discover arbitrary LAN devices. The service type is experimental.

## Local check

Use an isolated CPython 3.13 x86-64 Linux environment with glibc.
Run from the repository root.

    python -I -m pip install --require-hashes --only-binary=:all: -r tools/requirements-mdns-wsl.txt
    python -I -B tools/check_mdns_loopback.py

## Manual interoperability check

Use an isolated lab network with multicast enabled. Install zeroconf in
the test environment. The WSL wheel hashes only cover the platform above.
Run the publisher alongside a separately authorized probe for 30 seconds.

    python -I -B tools/hcp_mdns.py --announce-ip <local-private-IPv4>

On a Mac run dns-sd -B _hcp-probe._tcp local. and resolve the returned
instance with dns-sd -L <instance> _hcp-probe._tcp local.
Confirm port 47443, the expected address, v=2 and role=probe.
Check withdrawal after exit. Repeat with Avahi and a compatible publisher
in the reverse direction. On Windows use a newly generated local USB link
file from the existing route check.

    python -I -B tools/hcp_mdns.py --windows-link <link.json>

A matching untrusted_hint remains unauthenticated. Revalidate the current
route and use the normal approved, pinned TLS probe separately. Never
accept a certificate, grant access or start a transfer from a DNS record.
A link file alone cannot prove the current interface or packet origin.

## Limits

An observer can see the IP, service and timing. A peer can forge records
or suppress discovery. The random label reduces stable metadata. The
16-entry application queue, 16 resolutions and six-second browse budget
do not bound the underlying multicast parser or its caches. Verify actual
interface isolation on each OS before enabling this on shared networks.
Keep discovery off on untrusted networks. Test unrelated adapters,
link changes, multicast contention, spoofed records and denial of service
in an isolated lab before wider use. No driver or firewall changes.

## Release evidence still required

Record the final commit and CI, cross-vendor discovery results, and both
sides of the 100 GB readback against the original digest. An interrupted
write with a verified partial prefix does not establish resume support.
Record controlled restart separately from abrupt power loss. Use dedicated
test hardware for power-fault validation. This pilot does not authorize
a production release or cleanup of user data.
