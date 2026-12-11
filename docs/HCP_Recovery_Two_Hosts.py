#!/usr/bin/env python3
"""Verify pinned HCP recovery on two authorized Linux hosts over private QUIC."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone

from HCP_Rust_Stage_Verify import OwnedProcess, VerificationFailure, require


ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
ELF_LIMIT = 128 * 1024 * 1024
MEMORY_BYTES = 8 * 1024 * 1024
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
TLS = ("--ca", "ca.der")
STATE = ("--state", "stage.sqlite")

# Close an exact owned process even if its original SSH session disconnected.
STOP_PROCESS = """
import os, select, signal, sys
from pathlib import Path

marker = Path(sys.argv[1] + '.pid')
try:
    pid = int(marker.read_text(encoding='ascii'))
    if pid <= 1:
        sys.exit(2)
    fd = os.pidfd_open(pid)
except (FileNotFoundError, ProcessLookupError):
    sys.exit(0)
try:
    process = Path('/proc') / str(pid)
    expected = b'HCP_HARNESS_PROCESS=' + sys.argv[1].encode('ascii')
    if process.joinpath('cwd').resolve(strict=True) != Path.cwd():
        sys.exit(3)
    if expected not in process.joinpath('environ').read_bytes().split(b'\\0'):
        sys.exit(3)
    signal.pidfd_send_signal(fd, signal.SIGTERM)
    watcher = select.poll()
    watcher.register(fd, select.POLLIN)
    if not watcher.poll(6000):
        sys.exit(4)
except (FileNotFoundError, ProcessLookupError):
    pass
finally:
    os.close(fd)
"""

KILL_FIRST_CLAIM = """
import selectors, subprocess, sys

job = sys.argv[1]
with subprocess.Popen(
    ['./hcp', 'agent', 'work', '--state', 'stage.sqlite', '--compute',
     '--diagnostic-delay-ms', '3000'],
    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
) as worker:
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=5):
                sys.exit(2)
            line = worker.stdout.readline()
        if line.strip() != ('HCP_AGENT_CLAIMED=' + job).encode('ascii'):
            sys.exit(3)
        worker.kill()
        if worker.wait(timeout=5) != -9:
            sys.exit(4)
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait(timeout=5)
print('CLAIMED_AND_KILLED')
"""


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def private_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise VerificationFailure("Use a private IPv4 or unique-local IPv6 interface address") from None
    require(not getattr(address, "scope_id", None) and any(address in net for net in PRIVATE),
            "Use a private IPv4 or unique-local IPv6 interface address")
    return address


def cli(operation, *args):
    return ("./hcp", "agent", operation, *args)


def identity(role):
    return (*TLS, "--cert", f"{role}.der", "--key", f"{role}-key.der")


def wait_marker(child, marker, timeout):
    try:
        return child.wait_value(marker, timeout=timeout)
    except VerificationFailure:
        raise VerificationFailure(f"Missing {marker} marker from {child.description}") from None


class Host:
    def __init__(self, label, alias, address, port, run_id, ssh_config=None):
        require(ALIAS.fullmatch(alias), "Supply an SSH hostname or configured alias")
        self.alias = alias
        self.ssh_config = ssh_config
        self.address = private_address(address)
        self.endpoint = f"[{self.address}]:{port}" if self.address.version == 6 else f"{self.address}:{port}"
        self.label = label
        self.name = f"hcp-{label}.test"
        self.run_id = run_id
        self.directory = f"/var/tmp/hcp-recovery-{run_id}"
        self.created = False
        self.services = []

    def command(self, script):
        config = ("-F", str(self.ssh_config)) if self.ssh_config is not None else ()
        return [
            "ssh", *config, "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes", "-o", "ControlMaster=no",
            "-o", "ControlPath=none", "-o", "PermitLocalCommand=no", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", self.alias,
            shlex.join(("sh", "-c", script)),
        ]

    def run(self, script, operation, *, timeout=20, data=None):
        # With no PTY and no text-mode conversion, the reviewed ELF crosses stdin byte for byte.
        io = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
        result = subprocess.run(self.command(script), **io, capture_output=True, timeout=timeout,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        require(result.returncode == 0, f"{operation} failed on host {self.label} (exit {result.returncode})")
        return result.stdout.decode("utf-8").strip()

    def preflight(self):
        # Validate the exact operator-supplied address with no active network discovery.
        check = """
import ipaddress, json, os, signal, subprocess, sys
address = ipaddress.ip_address(sys.argv[1])
interfaces = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show']))
if not any(ipaddress.ip_address(row['local']) == address
           for interface in interfaces for row in interface.get('addr_info', [])):
    sys.exit(2)
fd = os.pidfd_open(os.getpid())
signal.pidfd_send_signal(fd, 0)
os.close(fd)
"""
        probe = shlex.join(("python3", "-c", check, str(self.address)))
        raw = self.run(f"""set -eu
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ]
for tool in ip python3 openssl timeout sha256sum; do command -v "$tool" >/dev/null; done
{probe}
cat /etc/machine-id /proc/sys/kernel/random/boot_id
""", "Verify Linux and private interface over known-host SSH")
        lines = raw.splitlines()
        require(len(lines) == 2 and re.fullmatch(r"[a-f0-9]{32}", lines[0]),
                "Could not verify host and boot identity")
        return lines[0], uuid.UUID(lines[1])

    def scoped(self, body):
        return (
            f'set -eu\numask 077\ncd -P {self.directory}\n[ "$PWD" = {self.directory} ]\n'
            f'[ "$(cat .owner)" = {self.run_id} ]\n{body}\n'
        )

    def create(self):
        self.created = True
        self.run(f"""set -eu
umask 077
mkdir -m 700 -- {self.directory}
cd -P {self.directory}
[ "$PWD" = {self.directory} ]
printf '%s\\n' {self.run_id} >.owner
""", "Create dedicated staging directory")

    def put(self, name, data, *, timeout=20):
        require(re.fullmatch(r"hcp|[a-z-]+\.der", name), "Unexpected staged file name")
        self.run(self.scoped(f"set -C\ncat >{name}"), "Transfer dedicated staging data",
                 timeout=timeout, data=data)

    def key_request(self, role, name):
        pem = self.run(self.scoped(f"""openssl genpkey -algorithm ED25519 -out {role}-key.pem
openssl pkcs8 -topk8 -nocrypt -in {role}-key.pem -outform DER -out {role}-key.der
openssl req -new -key {role}-key.pem -subj {shlex.quote(f'/CN={name}')}
"""), "Generate local test key and certificate request")
        require(len(pem) <= 16000 and pem.startswith("-----BEGIN CERTIFICATE REQUEST-----\n")
                and pem.endswith("\n-----END CERTIFICATE REQUEST-----"), "Invalid certificate request")
        return pem

    def call(self, description, operation, *args):
        return self.run(self.scoped(shlex.join(cli(operation, *args))), description)

    def start(self, description, operation, *args):
        marker = uuid.uuid4().hex
        command = shlex.join(("timeout", "--signal=TERM", "--kill-after=2s", "90s", *cli(operation, *args)))
        script = self.scoped(f"""export HCP_HARNESS_PROCESS={marker}
printf '%s\\n' "$$" >{marker}.pid
printf 'HCP_HARNESS_STARTED=%s\\n' {marker}
exec {command}
""")
        child = OwnedProcess(self.command(script), description)
        self.services.append((marker, child))
        require(wait_marker(child, "HCP_HARNESS_STARTED=", 12) == marker, "Remote launcher did not start")
        return child

    def stop(self, child):
        marker, _ = next(item for item in self.services if item[1] is child)
        stop = shlex.join(("python3", "-c", STOP_PROCESS, marker))
        try:
            self.run(self.scoped(stop), "Stop marked staging process")
        finally:
            child.stop()
        self.services.remove((marker, child))

    def cleanup(self):
        if not self.created:
            return
        for _, child in self.services[:]:
            self.stop(child)
        remove = shlex.join(("python3", "-c", "import pathlib,shutil; shutil.rmtree(pathlib.Path.cwd())"))
        self.run(f"if [ -e {self.directory} ]; then\n{self.scoped(remove)}fi", "Remove verified owned staging directory")


def read_binary(path, expected):
    require(re.fullmatch(r"[a-f0-9]{64}", expected), "Supply the expected lowercase binary SHA-256")
    with path.open("rb") as stream:
        data = stream.read(ELF_LIMIT + 1)
    require(64 <= len(data) <= ELF_LIMIT and data[:7] == b"\x7fELF\x02\x01\x01"
            and data[16:18] in (b"\x02\x00", b"\x03\x00") and data[18:20] == b"\x3e\x00",
            "Expected a Linux x86-64 ELF executable")
    require(hashlib.sha256(data).hexdigest() == expected, "Binary SHA-256 differs from the expected build")
    return data


def stage_material(hosts, binary, expected):
    certificates = {}
    with tempfile.TemporaryDirectory(prefix="hcp-recovery-ca-") as temporary:
        folder = Path(temporary)

        def issue(*args):
            result = subprocess.run(["openssl", *args], cwd=folder, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=20)
            require(result.returncode == 0, "Could not issue ephemeral staging identity")

        issue("req", "-new", "-x509", "-newkey", "ED25519", "-nodes", "-days", "1",
              "-subj", "/CN=HCP temporary two-host recovery CA", "-keyout", "ca.key", "-out", "ca.pem",
              "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        issue("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
        for host in hosts:
            host.put("hcp", binary, timeout=120)
            host.put("ca.der", (folder / "ca.der").read_bytes())
            for role in ("server", "client", "worker"):
                name = host.name if role == "server" else f"{role}-{host.label}.hcp.test"
                eku = "serverAuth" if role == "server" else "clientAuth"
                (folder / "request.pem").write_text(host.key_request(role, name) + "\n", encoding="ascii")
                (folder / "extension.cnf").write_text(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    f"extendedKeyUsage={eku}\nsubjectAltName=DNS:{name}\n", encoding="ascii",
                )
                issue("x509", "-req", "-in", "request.pem", "-CA", "ca.pem", "-CAkey", "ca.key",
                      "-CAcreateserial", "-days", "1", "-extfile", "extension.cnf", "-outform", "DER", "-out", "leaf.der")
                certificate = (folder / "leaf.der").read_bytes()
                certificates[host.label, role] = certificate
                host.put(f"{role}.der", certificate)
        versions = []
        for host, peer in (hosts, hosts[::-1]):
            verify = host.scoped(f"[ \"$(sha256sum hcp)\" = '{expected}  hcp' ]\nchmod u+x hcp\n./hcp --version")
            versions.append(host.run(verify, "Verify staged binary and version"))
            for role, scope in (("client", "--allow-compute"), ("worker", "--allow-worker")):
                filename = f"peer-{role}.der"
                host.put(filename, certificates[peer.label, role])
                host.call(f"Enroll dedicated {role} identity", "enroll", *STATE, "--peer-cert", filename, scope)
        require(versions[0] == versions[1] and re.fullmatch(r"hcp [0-9A-Za-z.+-]+", versions[0]),
                "Expected the same HCP version on both hosts")
    return certificates, versions[0]


def serve(host):
    process = host.start(f"host {host.label} receiver", "serve", *STATE, "--bind", host.endpoint, *identity("server"))
    require(wait_marker(process, "HCP agent is ready", 12) == "", "Unexpected receiver readiness line")
    return process


def verify_direction(authority, peer, certificate):
    service = serve(authority)
    route = ("--address", authority.endpoint, "--server-name", authority.name)
    job = str(uuid.uuid4())

    def request(operation, *, use_job=True):
        target_job = ("--job", job) if use_job else ()
        return json.loads(peer.call(f"Request {operation}", "request", *route, *identity("client"),
                                    "--op", operation, *target_job))

    available = {"state": "capacity", "available": True, "cpu_threads": 1, "memory_bytes": MEMORY_BYTES}
    require(request("capacity", use_job=False) == available, "Unexpected initial capacity")
    require(request("submit-compute") == {"state": "queued"}, "Could not queue test job")
    claim = shlex.join(("python3", "-c", KILL_FIRST_CLAIM, job))
    require(authority.run(authority.scoped(claim), "Terminate the first worker immediately after claim")
            == "CLAIMED_AND_KILLED", "Did not observe interrupted first lease")
    worker = peer.start(f"host {peer.label} compute worker", "worker", *route, *identity("worker"))
    require(wait_marker(worker, "HCP_AGENT_WORKER=", 8) == "ready", "Remote worker did not authenticate")
    require(request("status") == {"state": "running", "epoch": 1}, "First lease was not held before outage")
    authority.stop(service)
    waiter = peer.start(f"host {peer.label} recovery request", "request", *route, *identity("client"),
                        "--op", "status", "--job", job, "--wait-seconds", "45")
    # Keep the receiver absent beyond one complete QUIC handshake deadline.
    started = time.monotonic()
    time.sleep(11)
    require(waiter.process.poll() is None, "Waiting request exited during receiver outage")
    require(worker.process.poll() is None, "Remote worker exited during receiver outage")
    downtime = time.monotonic() - started
    restarted = serve(authority)
    require(waiter.process.wait(timeout=45) == 0, "Recovery request failed after receiver restart")
    waiter.reader.join(timeout=2)
    replies = [json.loads(line) for line in waiter.output if line.startswith("{")]
    fingerprint = hashlib.sha256(certificate).digest()
    seed = hashlib.sha256(b"hcp.agent.compute.memory-sha256/v1\0" + fingerprint + uuid.UUID(job).bytes).digest()
    digest = hashlib.sha256(seed * (MEMORY_BYTES // len(seed))).hexdigest()
    receipt = {"state": "compute_completed", "epoch": 2, "digest": digest,
               "cpu_threads": 1, "memory_bytes": MEMORY_BYTES}
    require(replies == [receipt], "Recovered request did not return the expected epoch-2 receipt")
    require(wait_marker(worker, "HCP_AGENT_CLAIMED=", 8) == job, "Remote worker claimed another job")
    require(wait_marker(worker, "HCP_AGENT_WORK=", 8) == "completed", "Remote worker did not receive completion")
    require(request("submit-compute") == receipt, "Replay changed the original result")
    require(request("capacity", use_job=False) == available, "Capacity did not recover after completion")
    usage = json.loads(authority.call("Read authoritative compute usage", "usage", *STATE))
    rows = usage.get("entries", [])
    expected_row = {"job_id": job, "peer_fingerprint": fingerprint.hex(), "epoch": 2, "digest": digest,
                    "profile": "compute_v1", "reservation_units": 1, "cpu_threads": 1, "memory_bytes": MEMORY_BYTES}
    require(usage.get("schema") == "hcp.agent.compute-usage/v1" and usage.get("meter_installed") is True
            and len(rows) == 1 and all(rows[0].get(key) == value for key, value in expected_row.items()),
            "Expected exactly one matching authoritative usage row after replay")
    for host, child in ((peer, waiter), (peer, worker), (authority, restarted)):
        host.stop(child)
    return {"authority": authority.label, "replacement_worker_host": peer.label,
            "job": job, "interrupted_epoch": 1, "outage_seconds_at_least": downtime,
            "same_request_reconnected": True, "identical_replay": True, "receipt": receipt, "usage": rows[0]}


def verify(args, report):
    require(re.fullmatch(r"[a-f0-9]{40}", args.source_tree), "Supply the exact lowercase Git tree digest")
    require(1024 <= args.port <= 65535, "Use an unprivileged port from 1024 through 65535")
    binary = read_binary(args.artifact, args.sha256)
    run_id = uuid.uuid4().hex
    config = args.ssh_config.resolve() if args.ssh_config is not None else None
    require(config is None or config.is_file(), "SSH configuration must be an existing local file")
    hosts = (Host("a", args.host_a, args.ip_a, args.port, run_id, config),
             Host("b", args.host_b, args.ip_b, args.port, run_id, config))
    first, other = hosts
    require(first.alias.casefold() != other.alias.casefold() and first.address != other.address,
            "Supply two distinct host aliases and private addresses")
    first_id, first_boot = first.preflight()
    other_id, other_boot = other.preflight()
    require(first_id != other_id and first_boot != other_boot, "Aliases do not identify separate Linux boots and machines")
    report.update(binary_sha256=args.sha256, source_tree=args.source_tree,
                  distinct_linux_hosts_verified=True, staging_run_id=run_id)
    try:
        for host in hosts:
            host.create()
        certificates, version = stage_material(hosts, binary, args.sha256)
        report.update(same_binary_on_both_hosts=True, binary_version=version)
        results = report.setdefault("directions", [])
        for authority, peer in (hosts, hosts[::-1]):
            results.append(verify_direction(authority, peer, certificates[peer.label, "client"]))
    finally:
        cleanup = report.setdefault("temporary_state_cleanup", {})
        for host in reversed(hosts):
            try:
                host.cleanup()
                cleanup[host.label] = "removed" if host.created else "not_created"
            except (OSError, ValueError, VerificationFailure, subprocess.SubprocessError):
                cleanup[host.label] = "unconfirmed"
    require(all(result == "removed" for result in cleanup.values()), "Could not confirm dedicated staging cleanup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("a", "b"):
        parser.add_argument(f"--host-{label}", required=True, help=f"Known-host SSH alias for Linux host {label.upper()}")
        parser.add_argument(f"--ip-{label}", required=True, help=f"Private interface address on Linux host {label.upper()}")
    parser.add_argument("--ssh-config", type=Path, help="Dedicated OpenSSH configuration with pinned lab host keys")
    parser.add_argument("--port", type=int, default=7443, metavar="1024..65535")
    parser.add_argument("--artifact", required=True, type=Path, help="Exact Linux x86-64 release binary")
    parser.add_argument("--sha256", required=True, help="Expected binary SHA-256 from build evidence")
    parser.add_argument("--source-tree", required=True, help="Exact Git tree from build evidence")
    parser.add_argument("--evidence", required=True, type=Path, help="New JSON destination")
    args = parser.parse_args()
    report = {"scope": "two Linux x86-64 hosts and one durable authority ledger per direction",
              "started_utc": timestamp(), "result": "FAIL"}
    with args.evidence.open("x", encoding="utf-8") as output:
        try:
            verify(args, report)
            report["result"] = "PASS"
        except subprocess.TimeoutExpired:
            report["error"] = "An owned staging operation exceeded its deadline"
        except (OSError, ValueError, VerificationFailure, subprocess.SubprocessError) as error:
            report["error"] = str(error)
        finally:
            report["finished_utc"] = timestamp()
            json.dump(report, output, indent=2)
            output.write("\n")
    print(f"HCP_RECOVERY_TWO_HOSTS={report['result']}")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
