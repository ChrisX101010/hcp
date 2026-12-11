#!/usr/bin/env python3
"""Run bounded synthetic jobs against two HCP CLI processes on IPv4 loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import time
import uuid


def load_verifier(path):
    spec = importlib.util.spec_from_file_location("hcp_native_stage", path)
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier


def work_once(verifier, stage, node):
    output = verifier.checked_run(
        stage.args("work", "--state", node.state), "local worker claim"
    )
    lines = output.splitlines()
    outcomes = [line.removeprefix("HCP_AGENT_WORK=") for line in lines if line.startswith("HCP_AGENT_WORK=")]
    verifier.require(len(outcomes) == 1, "expected one local worker outcome")
    return outcomes[0]


def receipt(verifier, stage, receiver, sender, job):
    received = verifier.completed_receipt(stage, receiver, sender, job, 1)
    peer = hashlib.sha256(sender.cert.read_bytes()).digest()
    digest = hashlib.sha256(b"hcp.agent.diagnostic.digest/v1\0" + peer + uuid.UUID(job).bytes).hexdigest()
    verifier.require(received["digest"] == digest, "diagnostic receipt differs from expected digest")
    return received


def execute(verifier, stage, waves):
    sender, receiver = stage.nodes
    for host, peer in ((receiver, sender), (sender, receiver)):
        stage.enroll(host, peer)
        stage.start(host)
    start = time.monotonic()
    single_job = verifier.fresh_job()
    stage.request(receiver, sender, single_job, "submit", "queued")
    with ThreadPoolExecutor(max_workers=4) as pool:
        workers = [pool.submit(work_once, verifier, stage, receiver) for _ in range(2)]
        outcomes = sorted(worker.result() for worker in workers)
        verifier.require(outcomes == ["completed", "idle"], f"two workers handled one job: {outcomes}")
        receipt(verifier, stage, receiver, sender, single_job)
        elapsed_by_wave = []
        for _ in range(waves):
            start_wave = time.monotonic()
            tasks = [(receiver, sender, verifier.fresh_job()) for _ in range(4)]
            tasks += [(sender, receiver, verifier.fresh_job()) for _ in range(4)]

            def enqueue(task):
                host, peer, job = task
                stage.request(host, peer, job, "submit", "queued")
                stage.request(host, peer, job, "submit", "queued")

            def verify(task):
                host, peer, job = task
                actual = receipt(verifier, stage, host, peer, job)
                replay = stage.request(host, peer, job, "submit", "completed")
                verifier.require(replay == actual, "replay did not return identical completed receipt")

            list(pool.map(enqueue, tasks))
            queue_hosts = [host for host, _, _ in tasks]
            completions = list(pool.map(lambda host: work_once(verifier, stage, host), queue_hosts))
            verifier.require(completions == ["completed"] * 8, f"unexpected worker outcomes: {completions}")
            list(pool.map(verify, tasks))
            elapsed_by_wave.append(round(time.monotonic() - start_wave, 3))
        for node in stage.nodes:
            verifier.require(work_once(verifier, stage, node) == "idle", "queue still contains work")
    jobs_in_waves = waves * 8
    return {
        "contention_claim_outcomes": outcomes,
        "distinct_completed_jobs": jobs_in_waves + 1,
        "concurrent_clients": 4,
        "replays_before_execution": jobs_in_waves,
        "replays_after_execution": jobs_in_waves,
        "completed_epoch": 1,
        "wave_seconds": elapsed_by_wave,
        "elapsed_seconds": round(time.monotonic() - start, 3),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--waves", type=int, choices=range(1, 33), default=6, metavar="1..32")
    args = parser.parse_args()
    openssl = shutil.which("openssl")
    if not openssl:
        parser.error("OpenSSL CLI is required for ephemeral test identities")
    verifier = load_verifier(args.verifier.resolve())
    binary = args.binary.resolve(strict=True)
    result = {
        "scope": "two local Rust QUIC CLI receivers and synthetic diagnostics",
        "binary_sha256": verifier.sha256_file(binary),
        "verifier_sha256": verifier.sha256_file(args.verifier),
    }
    with tempfile.TemporaryDirectory(prefix="hcp-owned-queue-load-") as directory:
        folder = Path(directory)
        stage = verifier.Stage(binary, folder)
        try:
            verifier.create_identities(openssl, folder, stage.nodes)
            result.update(execute(verifier, stage, args.waves), result="PASS")
        except Exception as error:
            result.update(result="FAIL", error=str(error))
        finally:
            stage.cleanup()
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(json.dumps(result, indent=2))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
