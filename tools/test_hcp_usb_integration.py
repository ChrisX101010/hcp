#!/usr/bin/env python3
"""Exercise USB authentication and scoped HCP QUIC authorization on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid


SCHEMA = "hcp.usb-quic-integration.v1"
RECEIVER_NAME = "hcp-integration-receiver.test"
CALLER_NAME = "hcp-integration-caller.test"
LOOPBACK = "127.0.0.1"
GIT_OPENSSL = Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe")
READY = re.compile(rb"(?m)^HCP_AGENT_LISTEN=127\.0\.0\.1:([0-9]{1,5})\r?\n")


class TestFailure(Exception):
    """A fixed diagnostic that contains no fixture data."""


def run(directory, command):
    result = subprocess.run(
        command, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
    )
    if result.returncode:
        raise TestFailure("command_failed")
    return result.stdout


def load_probe():
    source = Path(__file__).resolve().with_name("hcp_usb_peer.py")
    spec = importlib.util.spec_from_file_location("hcp_usb_peer", source)
    if spec is None or spec.loader is None:
        raise TestFailure("probe_unavailable")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    return probe


def make_fixtures(openssl, directory, usb_server_name):
    def openssl_run(*args):
        return run(directory, [openssl, *args])

    openssl_run(
        "req", "-x509", "-newkey", "ed25519", "-noenc", "-days", "1", "-subj", "/CN=Integration CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    )
    openssl_run("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")

    for label, name, role in (("receiver", RECEIVER_NAME, "serverAuth"), ("caller", CALLER_NAME, "clientAuth")):
        openssl_run("genpkey", "-algorithm", "ed25519", "-out", f"{label}.key")
        openssl_run(
            "req", "-new", "-key", f"{label}.key", "-subj", f"/CN={name}",
            "-addext", f"subjectAltName=DNS:{name}", "-addext", f"extendedKeyUsage={role}",
            "-out", f"{label}.csr",
        )
        openssl_run(
            "x509", "-req", "-in", f"{label}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-copy_extensions", "copy", "-days", "1", "-outform", "DER",
            "-out", f"{label}.der",
        )
        openssl_run("pkcs8", "-topk8", "-nocrypt", "-in", f"{label}.key", "-outform", "DER",
                    "-out", f"{label}-key.der")

    openssl_run("genpkey", "-algorithm", "ed25519", "-out", "usb-receiver.key")
    for label, key, name, role in (
        ("usb-receiver", "usb-receiver.key", usb_server_name, "serverAuth"),
        ("usb-caller", "caller.key", "usb-integration-caller.test", "clientAuth"),
    ):
        openssl_run(
            "req", "-x509", "-new", "-key", key, "-days", "1", "-subj", f"/CN={name}",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
            "-addext", f"subjectAltName=DNS:{name}", "-addext", f"extendedKeyUsage={role}",
            "-out", f"{label}.pem",
        )
        pem = (directory / f"{label}.pem").read_text(encoding="ascii")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        (directory / f"{label}.approval").write_text(fingerprint + "\n", encoding="ascii")

    usb_key = openssl_run("x509", "-in", "usb-caller.pem", "-pubkey", "-noout")
    quic_key = openssl_run("x509", "-inform", "DER", "-in", "caller.der", "-pubkey", "-noout")
    if usb_key != quic_key:
        raise TestFailure("fixture_key_mismatch")


def prove_usb_pair(probe, directory):
    caller_approval = directory / "usb-caller.approval"
    receiver_approval = directory / "usb-receiver.approval"
    server_context, caller_pin = probe.tls_context(
        True, directory / "usb-receiver.pem", directory / "usb-receiver.key",
        directory / "usb-caller.pem", caller_approval,
    )
    client_context, receiver_pin = probe.tls_context(
        False, directory / "usb-caller.pem", directory / "caller.key", directory / "usb-receiver.pem",
        receiver_approval,
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((LOOPBACK, 0))
        listener.listen(2)
        with ThreadPoolExecutor(max_workers=1) as worker:
            server = worker.submit(probe.listen, listener, LOOPBACK, server_context, caller_pin, 7, caller_approval)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                probe.run_probe(client, listener.getsockname(), client_context, receiver_pin, receiver_approval)
            if server.result(timeout=8) != (True, 0):
                raise TestFailure("usb_proof_incomplete")


@contextmanager
def active_receiver(hcp, directory):
    log = directory / "receiver.log"
    command = [
        hcp, "agent", "serve", "--bind", f"{LOOPBACK}:0", "--show-address", "--state", "node.sqlite",
        "--ca", "ca.der", "--cert", "receiver.der", "--key", "receiver-key.der",
    ]
    with log.open("wb") as output:
        process = subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with log.open("rb") as snapshot:
                match = READY.search(snapshot.read(4096))
            if match and 1 <= int(match[1]) <= 65535:
                yield f"{LOOPBACK}:{int(match[1])}"
                return
            if process.poll() is not None:
                raise TestFailure("receiver_exited_before_ready")
            time.sleep(0.05)
        raise TestFailure("receiver_startup_timeout")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=4)


def check_request(hcp, directory, address, request_id, expected):
    value = run(directory, [
        hcp, "agent", "request", "--address", address, "--server-name", RECEIVER_NAME, "--ca", "ca.der",
        "--cert", "caller.der", "--key", "caller-key.der", "--op", "submit-compute", "--job", request_id,
    ])
    try:
        reply = json.loads(value)
    except (ValueError, UnicodeError):
        raise TestFailure("invalid_hcp_reply") from None
    if reply != {"state": expected}:
        raise TestFailure("unexpected_hcp_reply")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hcp", type=Path, required=True, help="absolute path to the HCP release binary")
    parser.add_argument("--openssl", type=Path, help="absolute path to OpenSSL 3 if it is not on PATH")
    args = parser.parse_args()
    if not args.hcp.is_absolute() or not args.hcp.is_file():
        parser.error("--hcp must point to an existing absolute path")
    if args.openssl is not None and (not args.openssl.is_absolute() or not args.openssl.is_file()):
        parser.error("--openssl must point to an existing absolute path")
    openssl = args.openssl or (GIT_OPENSSL if sys.platform == "win32" and GIT_OPENSSL.is_file() else shutil.which("openssl"))
    if not openssl:
        parser.error("OpenSSL executable was not found")

    checks = {}
    stage = "prepare_fixtures"
    try:
        probe = load_probe()
        with tempfile.TemporaryDirectory(prefix="hcp-usb-quic-") as temp:
            directory = Path(temp)
            make_fixtures(openssl, directory, probe.SERVER_NAME)
            hcp = args.hcp
            request_id = str(uuid.uuid4())
            peer_args = ["--state", "node.sqlite", "--peer-cert", "caller.der"]
            stage = "start_quic_receiver"
            with active_receiver(hcp, directory) as address:
                stage = "quic_before_usb_denied"
                check_request(hcp, directory, address, request_id, "denied")
                checks[stage] = True
                stage = "usb_same_key_proof"
                prove_usb_pair(probe, directory)
                checks[stage] = True
                stage = "quic_after_usb_denied"
                check_request(hcp, directory, address, request_id, "denied")
                checks[stage] = True
                stage = "quic_without_compute_scope_denied"
                run(directory, [hcp, "agent", "enroll", *peer_args])
                check_request(hcp, directory, address, request_id, "denied")
                checks[stage] = True
                stage = "quic_explicit_compute_scope_queued"
                run(directory, [hcp, "agent", "enroll", *peer_args, "--allow-compute"])
                check_request(hcp, directory, address, request_id, "queued")
                checks[stage] = True
                stage = "quic_revoked_denied"
                run(directory, [hcp, "agent", "revoke", *peer_args])
                check_request(hcp, directory, address, request_id, "denied")
                checks[stage] = True
    except Exception as error:
        reason = str(error) if isinstance(error, TestFailure) else type(error).__name__
        print(json.dumps({"schema": SCHEMA, "result": "incomplete", "stage": stage,
                          "reason": reason, "checks": checks}))
        return 1
    print(json.dumps({"schema": SCHEMA, "result": "pass", "scope": "loopback", "checks": checks}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
