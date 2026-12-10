#!/usr/bin/env python3
"""Run the fixed HCP CPU/RAM workload through two owned QUIC nodes."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import time
from uuid import UUID


MEMORY_BYTES = 8 * 1024 * 1024


def load_verifier(path):
    spec = importlib.util.spec_from_file_location("hcp_native_stage", path)
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    return source


def expected_digest(sender, job):
    key = sha256(sender.cert.read_bytes()).digest()
    seed = sha256(b"hcp.agent.compute.memory-sha256/v1\0" + key + UUID(job).bytes).digest()
    return sha256(seed * (MEMORY_BYTES // len(seed))).hexdigest()


class ComputeStage:
    def __init__(self, module, binary, folder):
        self.native = module.Stage(binary, folder)
        self.client = module.Node(folder, "external-client")
        self.module = module
        self.checks = {}

    def request(self, host, sender, verb, job=None):
        base = self.native.args(
            "request", "--address", host.bind, "--server-name", host.name,
            *sender.identity_args(), "--op", verb,
        )
        if job:
            base += ["--job", job]
        return json.loads(self.module.checked_run(base, f"{verb} to {host.name}"))

    def require_reply(self, result, state):
        self.module.require(result.get("state") == state, f"expected {state}: {result}")
        return result

    def grant_compute(self, host, peer):
        self.module.checked_run(
            self.native.args(
                "enroll", "--state", host.state, "--peer-cert", peer.cert, "--allow-compute",
            ),
            "grant compute scope",
        )

    def available(self, host, sender, available):
        result = self.require_reply(self.request(host, sender, "capacity"), "capacity")
        self.module.require(
            result == {
                "state": "capacity", "available": available,
                "cpu_threads": 1, "memory_bytes": MEMORY_BYTES,
            },
            f"unexpected capacity: {result}",
        )

    def worker(self, host, delay=0):
        child = self.module.OwnedProcess(
            self.native.args(
                "work", "--state", host.state, "--compute", "--diagnostic-delay-ms", delay,
            ),
            "bounded compute worker",
        )
        self.native.children.append(child)
        return child

    def outcome(self, worker, expected):
        actual = worker.wait_value("HCP_AGENT_WORK=", timeout=10)
        worker.wait_success()
        self.module.require(actual == expected, f"expected worker {expected}, got {actual}")

    def check_receipt(self, host, sender, job, epoch):
        outcome = self.require_reply(self.request(host, sender, "status", job), "compute_completed")
        self.module.require(
            outcome == {
                "state": "compute_completed", "epoch": epoch,
                "cpu_threads": 1, "memory_bytes": MEMORY_BYTES,
                "digest": expected_digest(sender, job),
            },
            f"receipt does not prove the expected fixed computation: {outcome}",
        )
        self.module.require(
            self.request(host, sender, "submit-compute", job) == outcome,
            "replay changed the result or reserved a second slot",
        )

    def execute(self, baseline_binary):
        a, b = self.native.nodes
        client = self.client
        legacy = None
        if baseline_binary:
            original = self.native.binary
            self.native.binary = baseline_binary
            try:
                self.native.enroll(b, a)
                self.native.start(b)
                legacy = self.module.fresh_job()
                self.native.request(b, a, legacy, "submit", "queued")
                self.native.stop_receiver(b)
            finally:
                self.native.binary = original
        self.native.enroll(a, b)
        self.native.enroll(b, a)
        self.native.start(a)
        self.native.start(b)
        if legacy:
            self.require_reply(self.request(b, a, "status", legacy), "queued")
            self.native.work_once(b, "completed")
            self.module.completed_receipt(self.native, b, a, legacy, 1)
            self.checks["existing_ledger_upgrades_and_keeps_queued_diagnostic"] = "PASS"
        first, second = self.module.fresh_job(), self.module.fresh_job()
        self.require_reply(self.request(b, client, "capacity"), "denied")
        self.require_reply(self.request(b, a, "capacity"), "denied")
        self.require_reply(self.request(b, a, "submit-compute", first), "denied")
        wrong_name = self.module.run(
            self.native.args(
                "request", "--address", b.bind, "--server-name", "wrong.hcp.test",
                *a.identity_args(), "--op", "capacity",
            )
        )
        self.module.require(wrong_name.returncode != 0, "server name check did not enforce identity")
        self.checks["diagnostic_only_peers_cannot_reserve"] = "PASS"
        self.checks["unenrolled_client_and_wrong_server_name_denied"] = "PASS"

        self.grant_compute(b, a)
        self.grant_compute(b, client)
        self.grant_compute(a, b)
        self.grant_compute(a, client)
        self.available(b, a, True)
        self.available(a, b, True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = ((a, first), (client, second))
            results = list(pool.map(lambda entry: self.request(b, entry[0], "submit-compute", entry[1]), requests))
        states = [item["state"] for item in results]
        self.module.require(sorted(states) == ["at_capacity", "queued"], f"double reservation: {results}")
        choice = states.index("queued")
        sender, selected = requests[choice]
        other, _ = requests[1 - choice]
        self.available(b, a, False)
        self.require_reply(self.request(b, other, "status", selected), "not_found")
        self.require_reply(self.request(b, sender, "submit", selected), "conflict")
        self.require_reply(self.request(b, sender, "submit-compute", selected), "queued")
        self.module.require(self.native.work_once(b, "idle") == "idle", "diagnostic took a compute lease")
        self.checks["authenticated_offer_and_single_reservation_under_contention"] = "PASS"

        fallback = self.module.fresh_job()
        self.require_reply(self.request(b, client, "submit-compute", fallback), "at_capacity")
        self.available(a, client, True)
        self.require_reply(self.request(a, client, "submit-compute", fallback), "queued")
        self.outcome(self.worker(a), "completed")
        self.check_receipt(a, client, fallback, 1)
        self.require_reply(self.request(b, client, "status", fallback), "not_found")
        self.available(a, client, True)
        self.checks["client_selects_second_receiver_after_explicit_capacity_denial"] = "PASS"

        primary = self.worker(b, delay=3000)
        self.module.require(primary.wait_value("HCP_AGENT_CLAIMED=", timeout=8) == selected,
                            "worker claimed the wrong reservation")
        self.outcome(self.worker(b), "busy")
        self.outcome(primary, "completed")
        self.check_receipt(b, sender, selected, 1)
        self.available(b, a, True)
        self.checks["exclusive_worker_verified_receipt_replay_and_release"] = "PASS"

        recovered = self.module.fresh_job()
        self.require_reply(self.request(a, b, "submit-compute", recovered), "queued")
        interrupted = self.worker(a, delay=3000)
        interrupted.wait_value("HCP_AGENT_CLAIMED=", timeout=8)
        self.module.require(interrupted.stop()[0], "worker was not active at interruption")
        self.outcome(self.worker(a), "idle")
        deadline = time.monotonic() + 14
        while self.request(a, b, "status", recovered)["state"] == "running":
            self.module.require(time.monotonic() < deadline, "compute lease did not expire")
            time.sleep(0.25)
        self.outcome(self.worker(a), "completed")
        self.check_receipt(a, b, recovered, 2)
        self.available(a, b, True)
        self.checks["reverse_direction_worker_loss_lease_expiry_and_reclaim"] = "PASS"

        fenced = self.module.fresh_job()
        self.require_reply(self.request(b, a, "submit-compute", fenced), "queued")
        in_flight = self.worker(b, delay=3000)
        in_flight.wait_value("HCP_AGENT_CLAIMED=", timeout=8)
        self.native.revoke(b, a)
        self.outcome(in_flight, "fenced")
        self.native.stop_receiver(b)
        self.native.start(b)
        reenroll = self.module.run(self.native.args(
            "enroll", "--state", b.state, "--peer-cert", a.cert, "--allow-compute",
        ))
        self.module.require(
            reenroll.returncode != 0 and "revoked peer cannot be enrolled again" in reenroll.stderr,
            "revoked certificate was not explicitly rejected on re-enrollment",
        )
        self.require_reply(self.request(b, a, "capacity"), "denied")
        self.require_reply(self.request(b, a, "status", fenced), "denied")
        self.checks["live_revocation_fences_result_and_survives_restart"] = "PASS"


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--baseline-binary", type=Path)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    verifier = load_verifier(args.verifier.resolve(strict=True))
    binary = args.binary.resolve(strict=True)
    baseline = args.baseline_binary.resolve(strict=True) if args.baseline_binary else None
    openssl = shutil.which("openssl")
    if not openssl:
        parser.error("OpenSSL is required for ephemeral test certificates")
    result = {
        "scope": "one host, two owned loopback QUIC receivers, separate client identity, fixed CPU/RAM profile",
        "binary_sha256": verifier.sha256_file(binary),
        "verifier_sha256": verifier.sha256_file(args.verifier),
    }
    with tempfile.TemporaryDirectory(prefix="hcp-owned-compute-") as directory:
        test_path = Path(directory)
        stage = ComputeStage(verifier, binary, test_path)
        try:
            verifier.create_identities(openssl, test_path, (*stage.native.nodes, stage.client))
            stage.execute(baseline)
            result["result"] = "PASS"
        except Exception as error:
            result.update(result="FAIL", error=str(error))
        finally:
            stage.native.cleanup()
        result["checks"] = stage.checks
    result["temporary_test_state_removed"] = not test_path.exists()
    if not result["temporary_test_state_removed"]:
        result["result"] = "FAIL"
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(json.dumps(result, indent=2))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
