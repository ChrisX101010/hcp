"""Bounded, read-only intake for two physical runs. No automatic releases."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import hcp_usb_smb_capacity as cap

SIZE = cap.SIZES["full"]
EVENTS = {
    "interrupted": ("inspect-unfinished", "partial_allocation_verified"),
    "write": ("write", "capacity_written"),
    "read": ("verify", "capacity_verified"),
    "phone": ("inspect", "allocation_verified"),
}


def need(value):
    if not value:
        raise ValueError("invalid evidence")


def bounded_read(path):
    with cap.open_regular(path, "rb") as f:
        raw = f.read(4097)
    need(0 < len(raw) <= 4096)
    return raw


def document(raw):
    obj = json.loads(raw.decode("ascii"), object_pairs_hook=cap.unique_keys)
    need(type(obj) is dict)
    return obj


def check_completion_state(folder):
    for name in ("aborted.json", "full.json.pending"):
        try:
            (folder / name).lstat()
        except FileNotFoundError:
            continue
        raise ValueError("ambiguous manifest state")


def snapshot(folder):
    cap.path_info(folder, stat.S_IFDIR)
    check_completion_state(folder)
    files = [label + ".json" for label in EVENTS] + ["full.json", "aborted.json.pending"]
    data = {name: bounded_read(folder / name) for name in files}
    check_completion_state(folder)
    return data


def review(folder):
    # Use a private, quiescent directory. Two snapshots detect persistent
    # changes during hashing, but cannot establish device provenance.
    inputs = snapshot(folder)
    records = {}
    for label, (mode, event) in EVENTS.items():
        row = document(inputs[label + ".json"])
        fields = {"schema", "mode", "event", "target_bytes", "run_id", "bytes", "sha256"}
        if label in ("interrupted", "phone"):
            fields.add("allocated_bytes")
        need(set(row) == fields)
        need(row["schema"] == cap.SCHEMA and row["mode"] == mode and row["event"] == event)
        need(type(row["target_bytes"]) is int and row["target_bytes"] == SIZE)
        need(type(row["run_id"]) is str)
        uid = cap.parse_run_id(row["run_id"])
        size = row["bytes"]
        need(type(size) is int)
        need(0 < size < SIZE if label == "interrupted" else size == SIZE)
        if label in ("interrupted", "phone"):
            need(type(row["allocated_bytes"]) is int and row["allocated_bytes"] >= size)
        need(type(row["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]))
        records[label] = (uid, size, row["sha256"])
    short, full = records["interrupted"], records["write"]
    need(short[0] != full[0] and full == records["read"] == records["phone"])
    plan = cap.manifest_start(full[0], SIZE, SIZE)
    need(cap.parse_manifest(inputs["full.json"], plan) == {"bytes": SIZE, "sha256": full[2]})
    expected = b'{"plan":' + json.dumps(cap.manifest_start(short[0], SIZE, SIZE),
                                        sort_keys=True).encode("ascii") + b',\n'
    need(inputs["aborted.json.pending"] == expected)
    # Independent recomputation streams into a hash. Never create a 100 GB copy.
    for uid, n, digest in (short, full):
        h = hashlib.sha256()
        for block in cap.data_chunks(uid, n):
            h.update(block)
        need(h.hexdigest() == digest)
    need(snapshot(folder) == inputs)
    return {"event": "manual_review_required", "release": False, "bytes": SIZE,
            "prefix_bytes": short[1], "physical_origin_verified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.folder)))
    except (OSError, KeyError, RecursionError, TypeError, ValueError, cap.CapacityError):
        raise SystemExit("BLOCKED missing or inconsistent evidence") from None
