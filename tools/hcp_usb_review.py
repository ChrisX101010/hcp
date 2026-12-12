"""Bounded, read-only intake for two physical runs. No automatic releases."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import hcp_usb_smb_capacity as cap

SIZE = 100_000_000_000
EVENTS = {
    "interrupted": ("inspect-unfinished", "partial_allocation_verified"),
    "write": ("write", "capacity_written"),
    "read": ("verify", "capacity_verified"),
    "phone": ("inspect", "allocation_verified"),
}


def need(value):
    if not value:
        raise ValueError("invalid evidence")


def document(path):
    with cap.open_regular(path, "rb") as f:
        raw = f.read(4097)
    need(0 < len(raw) <= 4096)
    obj = json.loads(raw.decode("ascii"), object_pairs_hook=cap.unique_keys)
    need(type(obj) is dict)
    return obj


def review(folder):
    cap.path_info(folder, stat.S_IFDIR)
    try:
        (folder / "aborted.json").lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError("unexpected final manifest")
    records = {}
    for label, (mode, event) in EVENTS.items():
        row = document(folder / (label + ".json"))
        need(row["schema"] == cap.SCHEMA and row["mode"] == mode and row["event"] == event)
        need(type(row["target_bytes"]) is int and row["target_bytes"] == SIZE)
        need(type(row["run_id"]) is str)
        uid = cap.parse_run_id(row["run_id"])
        size = row["bytes"]
        need(type(size) is int)
        need(0 < size < SIZE if label == "interrupted" else size == SIZE)
        if label in ("interrupted", "phone"):
            need(type(row["allocated_bytes"]) is int and row["allocated_bytes"] >= size)
        records[label] = (uid, size, row["sha256"])
    short, full = records["interrupted"], records["write"]
    need(short[0] != full[0] and full == records["read"] == records["phone"])
    plan = cap.manifest_start(full[0], SIZE, SIZE)
    need(cap.read_manifest(folder / "full.json", plan) == {"bytes": SIZE, "sha256": full[2]})
    expected = b'{"plan":' + json.dumps(cap.manifest_start(short[0], SIZE, SIZE),
                                        sort_keys=True).encode("ascii") + b',\n'
    with cap.open_regular(folder / "aborted.json.pending", "rb") as f:
        need(f.read(len(expected) + 1) == expected)
    # Independent recomputation streams into a hash. Never create a 100 GB copy.
    for uid, n, digest in (short, full):
        h = hashlib.sha256()
        for block in cap.data_chunks(uid, n):
            h.update(block)
        need(h.hexdigest() == digest)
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
