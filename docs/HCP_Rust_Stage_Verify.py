#!/usr/bin/env python3
"""Verify one HCP Rust stage binary through two owned loopback processes."""

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


class VerificationFailure(RuntimeError):
    pass


class VerificationBlocked(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise VerificationFailure(message)


def sha256_file(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def run(command, *, timeout=15, cwd=None):
    return subprocess.run(
        [str(item) for item in command],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def checked_run(command, description, *, timeout=15, cwd=None):
    result = run(command, timeout=timeout, cwd=cwd)
    detail = (result.stderr or result.stdout).strip()[-800:]
    require(result.returncode == 0, f"{description} exited with {result.returncode}: {detail}")
    return result.stdout.strip()


class OwnedProcess:
    def __init__(self, command, description):
        self.description = description
        self.output = []
        self.lines = queue.Queue()
        self.process = subprocess.Popen(
            [str(item) for item in command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.reader = threading.Thread(target=self.read_lines, daemon=True)
        self.reader.start()

    def read_lines(self):
        for raw_line in self.process.stdout:
            line = raw_line.rstrip("\r\n")
            self.output.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def wait_value(self, prefix, timeout):
        deadline = time.monotonic() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty as error:
                raise VerificationFailure(f"No {prefix} marker from {self.description}") from error
            require(line is not None, f"{self.description} stopped before {prefix}: {self.log_tail()}")
            if line.startswith(prefix):
                return line.removeprefix(prefix)

    def log_tail(self):
        return "\n".join(self.output)[-800:]

    def wait_success(self, timeout=10):
        code = self.process.wait(timeout=timeout)
        self.reader.join(timeout=2)
        require(code == 0, f"{self.description} exited with {code}: {self.log_tail()}")

    def stop(self):
        active = self.process.poll() is None
        if active:
            self.process.kill()
        code = self.process.wait(timeout=5)
        self.reader.join(timeout=2)
        self.process.stdout.close()
        return active, code


class Node:
    def __init__(self, folder, label):
        self.name = f"{label}.hcp.test"
        self.state = folder / f"{label}.sqlite"
        self.cert = folder / f"{label}.der"
        self.key = folder / f"{label}-key.der"
        self.ca = folder / "ca.der"
        self.bind = "127.0.0.1:0"
        self.server = None

    def identity_args(self):
        return ["--ca", self.ca, "--cert", self.cert, "--key", self.key]


def create_identities(openssl, folder, nodes):
    def issue(*args):
        checked_run([openssl, *args], "ephemeral certificate generation", cwd=folder)

    issue(
        "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=HCP stage test CA", "-keyout", "ca.pem.key", "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    issue("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    for node in nodes:
        config = folder / f"{node.name}.ext"
        config.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth,clientAuth\n"
            f"subjectAltName=DNS:{node.name}\n",
            encoding="ascii",
        )
        key_pem = f"{node.name}.key"
        request_pem = f"{node.name}.csr"
        issue(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={node.name}",
            "-keyout", key_pem, "-out", request_pem,
        )
        issue(
            "x509", "-req", "-in", request_pem, "-CA", "ca.pem", "-CAkey", "ca.pem.key",
            "-CAcreateserial", "-days", "1", "-extfile", config, "-outform", "DER", "-out", node.cert,
        )
        issue("pkcs8", "-topk8", "-nocrypt", "-in", key_pem, "-outform", "DER", "-out", node.key)


class Stage:
    def __init__(self, binary, folder):
        self.binary = binary
        self.nodes = Node(folder, "node-a"), Node(folder, "node-b")
        self.children = []

    def args(self, operation, *args):
        return [self.binary, "agent", operation, *args]

    def enroll(self, host, peer):
        checked_run(self.args("enroll", "--state", host.state, "--peer-cert", peer.cert), "enroll peer")

    def revoke(self, host, peer):
        checked_run(self.args("revoke", "--state", host.state, "--peer-cert", peer.cert), "revoke peer")

    def start(self, node):
        node.server = OwnedProcess(
            self.args(
                "serve", "--bind", node.bind, "--state", node.state,
                "--show-address", *node.identity_args(),
            ),
            f"{node.name} receiver",
        )
        self.children.append(node.server)
        address = node.server.wait_value("HCP_AGENT_LISTEN=", timeout=8)
        port_match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address)
        require(port_match and int(port_match[1]) <= 65535, "the receiver must bind only to IPv4 loopback")
        if node.bind != "127.0.0.1:0":
            require(address == node.bind, "the restarted receiver must use its previous address")
        node.bind = address

    def stop_receiver(self, node):
        stopped, code = node.server.stop()
        require(stopped and code != 0, f"{node.name} was not running at the interruption")

    def request_args(self, receiver, sender, job, operation):
        return self.args(
            "request", "--address", receiver.bind, "--server-name", receiver.name,
            *sender.identity_args(), "--job", job, "--op", operation,
        )

    def request(self, receiver, sender, job, operation, *expected):
        output = checked_run(self.request_args(receiver, sender, job, operation), f"{operation} to {receiver.name}")
        try:
            receipt = json.loads(output)
        except ValueError as error:
            raise VerificationFailure(f"{operation} did not return JSON") from error
        require(isinstance(receipt, dict), f"{operation} JSON must be an object")
        require(receipt.get("state") in expected, f"{operation} expected {expected}, got {receipt}")
        return receipt

    def work(self, node, delay_ms=0):
        worker = OwnedProcess(
            self.args("work", "--state", node.state, "--diagnostic-delay-ms", str(delay_ms)),
            f"{node.name} diagnostic worker",
        )
        self.children.append(worker)
        return worker

    def work_once(self, node, *expected):
        worker = self.work(node)
        result = worker.wait_value("HCP_AGENT_WORK=", timeout=8)
        worker.wait_success()
        require(result in expected, f"worker expected {expected}, returned {result!r}")
        return result

    def cleanup(self):
        for child in reversed(self.children):
            child.stop()


def fresh_job():
    return str(uuid.uuid4())


def completed_receipt(stage, receiver, sender, job, epoch):
    receipt = stage.request(receiver, sender, job, "status", "completed")
    require(receipt.get("epoch") == epoch, f"expected finished lease epoch {epoch}, got {receipt}")
    digest = receipt.get("digest")
    require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest), "missing diagnostic result digest")
    return receipt


def bidirectional_dispatch(stage):
    a, b = stage.nodes
    jobs = []
    for receiver, sender in [(a, b), (b, a)]:
        job = fresh_job()
        stage.request(receiver, sender, job, "submit", "queued")
        stage.work_once(receiver, "completed")
        receipt = completed_receipt(stage, receiver, sender, job, epoch=1)
        jobs.append({"job": job, "receiver": receiver.name, "receipt": receipt})
    return {"jobs": jobs}


def revocation_survives_restart(stage):
    receiver, sender = stage.nodes
    job = fresh_job()
    stage.request(receiver, sender, job, "submit", "queued")
    worker = stage.work(receiver, delay_ms=2500)
    require(worker.wait_value("HCP_AGENT_CLAIMED=", timeout=8) == job, "worker claimed a different job")
    stage.revoke(receiver, sender)
    require(worker.wait_value("HCP_AGENT_WORK=", timeout=8) == "fenced", "revoked lease was not fenced")
    worker.wait_success()
    stage.request(receiver, sender, fresh_job(), "submit", "denied", "revoked")
    stage.stop_receiver(receiver)
    stage.start(receiver)
    stage.request(receiver, sender, fresh_job(), "submit", "denied", "revoked")
    stage.work_once(receiver, "idle")
    return {"job": job, "active_lease_fenced": True, "denied_after_restart": True}


def lost_receiver_and_replay(stage):
    sender, receiver = stage.nodes
    job = fresh_job()
    stage.request(receiver, sender, job, "submit", "queued")
    stage.stop_receiver(receiver)
    result = run(stage.request_args(receiver, sender, job, "status"), timeout=20)
    require(result.returncode != 0, "request succeeded while its owned receiver was stopped")
    error = (result.stdout + "\n" + result.stderr).strip()
    require(re.search(r"timed?\s*out|timeout|connection|closed|refused", error, re.IGNORECASE),
            "stopped receiver returned an unrelated error")
    stage.start(receiver)
    stage.request(receiver, sender, job, "submit", "queued")
    stage.work_once(receiver, "completed")
    receipt = completed_receipt(stage, receiver, sender, job, epoch=1)
    duplicate = stage.request(receiver, sender, job, "submit", "completed")
    require(duplicate == receipt, "replay must return the same completed receipt")
    stage.work_once(receiver, "idle")
    return {"job": job, "receipt": receipt, "new_request_failed_during_receiver_stop": True,
            "queue_receipt_preceded_stop": True, "replay_duplicated_work": False}


def crash_owned_worker(stage):
    sender, receiver = stage.nodes
    job = fresh_job()
    stage.request(receiver, sender, job, "submit", "queued")
    worker = stage.work(receiver, delay_ms=2500)
    require(worker.wait_value("HCP_AGENT_CLAIMED=", timeout=8) == job, "owned worker claimed a different job")
    claimed = stage.request(receiver, sender, job, "status", "running")
    require(claimed.get("epoch") == 1, f"expected initial lease epoch 1, got {claimed}")
    stopped, code = worker.stop()
    require(stopped and code != 0, "worker must be alive at the abrupt termination")
    stage.work_once(receiver, "idle")
    deadline = time.monotonic() + 15
    while stage.work_once(receiver, "idle", "completed") == "idle":
        require(time.monotonic() < deadline, "worker did not recover after the expected lease expiry")
        time.sleep(0.25)
    receipt = completed_receipt(stage, receiver, sender, job, epoch=2)
    stage.work_once(receiver, "idle")
    return {"job": job, "receipt": receipt, "old_worker_exit": code, "early_reclaim_blocked": True}


def read_candidate(args):
    binary = args.binary.resolve()
    lockfile = args.lockfile.resolve()
    tool = shutil.which(args.openssl)
    if not binary.is_file() or not lockfile.is_file() or not tool:
        raise VerificationBlocked("an HCP CLI executable, its Cargo.lock and OpenSSL are required")
    candidate = {
        "binary_sha256": sha256_file(binary),
        "cargo_lock_sha256": sha256_file(lockfile),
    }
    if args.expected_binary_sha256:
        require(candidate["binary_sha256"] == args.expected_binary_sha256, "unexpected HCP binary digest")
    if args.repo:
        repo = args.repo.resolve()
        revision = checked_run(["git", "rev-parse", "HEAD"], "git revision", cwd=repo)
        require(re.fullmatch(r"[a-f0-9]{40,64}", revision), "unexpected Git revision format")
        status = checked_run(["git", "status", "--porcelain", "--untracked-files=all"], "git status", cwd=repo)
        require(not status, "candidate checkout is dirty")
        require(lockfile == repo / "Cargo.lock", "the lockfile must belong to the supplied checkout")
        candidate["clean_source_revision"] = revision
    candidate["binary_version"] = checked_run([binary, "--version"], "HCP CLI version")
    return binary, lockfile, tool, candidate


def run_stage(binary, openssl, evidence):
    with tempfile.TemporaryDirectory(prefix="hcp-owned-rust-stage-") as temporary:
        folder = Path(temporary)
        stage = Stage(binary, folder)
        try:
            create_identities(openssl, folder, stage.nodes)
            a, b = stage.nodes
            stage.enroll(a, b)
            stage.enroll(b, a)
            stage.start(a)
            stage.start(b)
            for check in [bidirectional_dispatch, revocation_survives_restart,
                          lost_receiver_and_replay, crash_owned_worker]:
                print(f"RUN {check.__name__}", flush=True)
                evidence["active_check"] = check.__name__
                details = check(stage)
                evidence["checks"].append({"check": check.__name__, "result": "PASS", **details})
                del evidence["active_check"]
                print(f"PASS {check.__name__}", flush=True)
        finally:
            stage.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--lockfile", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True, help="a new JSON path")
    parser.add_argument("--repo", type=Path, help="validate a clean Git checkout and record HEAD")
    parser.add_argument("--expected-binary-sha256", help="require a known binary digest")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    if args.expected_binary_sha256 and not re.fullmatch(r"[a-f0-9]{64}", args.expected_binary_sha256):
        parser.error("--expected-binary-sha256 must be 64 lowercase hexadecimal characters")
    try:
        report = args.report.open("x", encoding="utf-8")
    except OSError as error:
        parser.error(str(error))
    with report:
        evidence = {
            "scope": "one host, two owned HCP Rust receiver processes on IPv4 loopback and independent state files",
            "release_readiness": "NOT_ASSESSED",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "platform": sys.platform,
            "checks": [],
        }
        try:
            binary, lockfile, openssl, candidate = read_candidate(args)
            evidence["candidate"] = candidate
            run_stage(binary, openssl, evidence)
            require(candidate["binary_sha256"] == sha256_file(binary), "the HCP binary changed during verification")
            require(candidate["cargo_lock_sha256"] == sha256_file(lockfile), "the lockfile changed during verification")
        except (VerificationBlocked, FileNotFoundError) as error:
            evidence.update(result="BLOCKED", error=str(error))
            exit_code = 2
        except (VerificationFailure, OSError, subprocess.SubprocessError) as error:
            evidence.update(result="FAIL", error=str(error))
            exit_code = 1
        else:
            evidence["result"] = "PASS"
            exit_code = 0
        if "active_check" in evidence:
            evidence["failed_check"] = evidence.pop("active_check")
        evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
        json.dump(evidence, report, indent=2)
        report.write("\n")
    print(f"HCP_RUST_LOOPBACK={evidence['result']} RELEASE_READINESS=NOT_ASSESSED")
    if "error" in evidence:
        print(evidence["error"], file=sys.stderr)
    print(f"RESULTS={args.report.resolve()}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
