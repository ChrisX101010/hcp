"""Write and verify synthetic data in an operator-provisioned HCP SMB lab."""

import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid


SCHEMA = "hcp.usb-smb.capacity/v1"
MARKER_NAME = ".hcp-smb-volume-v1"
PAYLOAD_NAME = "hcp-capacity-payload.bin"
SIZES = {"smoke": 32 * 1024**2, "full": 100_000_000_000}
PARTIAL_BYTES = 8 * 1024**2
CHUNK_BYTES = 4 * 1024**2
MANIFEST_LIMIT = 1024
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
WINDOWS_MODES = {"write", "verify", "interrupt", "verify-partial"}
PARTIAL_MODES = {"interrupt", "verify-partial", "inspect-partial"}


class CapacityError(Exception):
    """An error with a fixed reason safe to display."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CapacityError("invalid_arguments")


def parse_run_id(value):
    try:
        run_id = uuid.UUID(value)
    except ValueError:
        raise CapacityError("invalid_run_id") from None
    if run_id.version != 4 or str(run_id) != value:
        raise CapacityError("invalid_run_id")
    return run_id


def path_info(path, file_type):
    info = path.lstat()
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if reparse or stat.S_IFMT(info.st_mode) != file_type:
        raise CapacityError("unexpected_file_type")
    if file_type == stat.S_IFREG and os.name != "nt" and info.st_nlink != 1:
        raise CapacityError("unexpected_file_type")
    return info


def open_regular(path, mode):
    before = path_info(path, stat.S_IFREG) if mode == "rb" else None

    def opener(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)

    stream = open(path, mode, opener=opener)
    try:
        opened = os.fstat(stream.fileno())
        current = path_info(path, stat.S_IFREG)
        if not os.path.samestat(opened, current) or (
            before is not None and not os.path.samestat(before, opened)
        ):
            raise CapacityError("file_identity_changed")
    except BaseException:
        stream.close()
        raise
    return stream


def check_share(root, run_id, has_payload):
    path_info(root, stat.S_IFDIR)
    names = {MARKER_NAME, PAYLOAD_NAME} if has_payload else {MARKER_NAME}
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in names:
                raise CapacityError("unexpected_share_contents")
            names.remove(entry.name)
    if names:
        raise CapacityError("unexpected_share_contents")
    marker = (str(run_id) + "\n").encode("ascii")
    with open_regular(root / MARKER_NAME, "rb") as stream:
        if stream.read(len(marker) + 1) != marker:
            raise CapacityError("run_marker_mismatch")


def drive_type(root):
    return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))


def windows_share(drive):
    if os.name != "nt" or not re.fullmatch(r"[A-Za-z]:", drive):
        raise CapacityError("mapped_drive_required")
    root = drive.upper() + "\\"
    if drive_type(root) != DRIVE_REMOTE:
        raise CapacityError("mapped_drive_required")
    return Path(root)


def windows_manifest(value):
    path = Path(value)
    if (
        not path.is_absolute()
        or not re.fullmatch(r"[A-Za-z]:", path.drive)
        or path.suffix.lower() != ".json"
        or any(part.rstrip(" .") != part or ":" in part for part in path.parts[1:])
        or drive_type(path.anchor) != DRIVE_FIXED
    ):
        raise CapacityError("local_manifest_required")
    for parent in path.parents:
        path_info(parent, stat.S_IFDIR)
    return path


def inspection_share(value):
    path = Path(value)
    if os.name == "nt" or not path.is_absolute() or ".." in path.parts or path.name != "share":
        raise CapacityError("local_lab_share_required")
    path_info(path.parent, stat.S_IFDIR)
    return path


@contextmanager
def inspection_lock(root, size):
    import fcntl

    with open_regular(root.parent / "run.lock", "rb") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CapacityError("lab_still_serving") from None
        mode = (size + "\n").encode("ascii")
        with open_regular(root.parent / "mode", "rb") as marker:
            if marker.read(len(mode) + 1) != mode:
                raise CapacityError("run_mode_mismatch")
        yield


def data_chunks(run_id, total_bytes):
    seed = b"HCP SMB capacity v1\0" + run_id.bytes
    for offset in range(0, total_bytes, CHUNK_BYTES):
        length = min(CHUNK_BYTES, total_bytes - offset)
        yield hashlib.shake_256(seed + offset.to_bytes(8, "big")).digest(length)


def sync(stream):
    stream.flush()
    os.fsync(stream.fileno())


def save_manifest_part(stream, prefix, record, suffix):
    data = prefix + json.dumps(record, sort_keys=True).encode("ascii") + suffix
    if stream.write(data) != len(data):
        raise CapacityError("short_manifest_write")
    sync(stream)


def manifest_start(run_id, target_bytes, planned_bytes):
    return {
        "schema": SCHEMA,
        "run_id": str(run_id),
        "target_bytes": target_bytes,
        "planned_bytes": planned_bytes,
    }


def write_capacity(root, manifest, run_id, target_bytes, planned_bytes):
    check_share(root, run_id, has_payload=False)
    digest = hashlib.sha256()
    pending = manifest.with_name(manifest.name + ".pending")
    try:
        manifest.lstat()
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError("manifest_exists")
    with open_regular(pending, "xb") as evidence:
        original = os.fstat(evidence.fileno())
        start = manifest_start(run_id, target_bytes, planned_bytes)
        save_manifest_part(evidence, b'{"plan":', start, b",\n")
        with open_regular(root / PAYLOAD_NAME, "xb") as stream:
            for chunk in data_chunks(run_id, planned_bytes):
                if stream.write(chunk) != len(chunk):
                    raise CapacityError("short_write")
                digest.update(chunk)
            sync(stream)
            if os.fstat(stream.fileno()).st_size != planned_bytes:
                raise CapacityError("payload_size_mismatch")
        check_share(root, run_id, has_payload=True)
        done = {"bytes": planned_bytes, "sha256": digest.hexdigest()}
        save_manifest_part(evidence, b'"result":', done, b"}\n")
    # Never publish failing or interrupted final syncs. No overwrite on collision.
    if not os.path.samestat(original, path_info(pending, stat.S_IFREG)):
        raise CapacityError("file_identity_changed")
    if os.name == "nt":
        os.rename(pending, manifest)  # Windows rejects an existing destination.
    else:
        os.link(pending, manifest, follow_symlinks=False)
        pending.unlink()
        fd = os.open(manifest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return done


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def read_manifest(manifest, expected):
    if manifest.name.endswith(".pending"):
        raise CapacityError("invalid_manifest")
    try:
        manifest.lstat()
    except FileNotFoundError:
        raise CapacityError("invalid_manifest") from None
    try:
        manifest.with_name(manifest.name + ".pending").lstat()
    except FileNotFoundError:
        pass
    else:
        raise CapacityError("invalid_manifest")
    with open_regular(manifest, "rb") as evidence:
        raw = evidence.read(MANIFEST_LIMIT + 1)
    return parse_manifest(raw, expected)


def parse_manifest(raw, expected):
    if len(raw) > MANIFEST_LIMIT or not raw.endswith(b"\n"):
        raise CapacityError("invalid_manifest")
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise CapacityError("invalid_manifest") from None
    if not isinstance(record, dict) or set(record) != {"plan", "result"}:
        raise CapacityError("invalid_manifest")
    done = record["result"]
    if (
        record["plan"] != expected
        or type(record["plan"]["target_bytes"]) is not int
        or type(record["plan"]["planned_bytes"]) is not int
        or not isinstance(done, dict)
        or set(done) != {"bytes", "sha256"}
        or type(done["bytes"]) is not int
        or done["bytes"] != expected["planned_bytes"]
        or not isinstance(done["sha256"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", done["sha256"])
    ):
        raise CapacityError("invalid_manifest")
    return done


def read_capacity(root, run_id, planned_bytes, inspect=False, unfinished=False):
    check_share(root, run_id, has_payload=True)
    digest = hashlib.sha256()
    with open_regular(root / PAYLOAD_NAME, "rb") as stream:
        before = os.fstat(stream.fileno())
        size = before.st_size
        valid_size = 0 < size < planned_bytes if unfinished else size == planned_bytes
        if not valid_size:
            raise CapacityError("payload_size_mismatch")
        for expected in data_chunks(run_id, size):
            actual = stream.read(len(expected))
            if actual != expected:
                raise CapacityError("payload_content_mismatch")
            digest.update(actual)
        if stream.read(1):
            raise CapacityError("payload_size_mismatch")
        after = os.fstat(stream.fileno())
        current = path_info(root / PAYLOAD_NAME, stat.S_IFREG)
        if not os.path.samestat(after, current) or (
            before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise CapacityError("file_identity_changed")
        result = {"bytes": size, "sha256": digest.hexdigest()}
        if inspect:
            allocated = getattr(after, "st_blocks", -1) * 512
            if allocated < size:
                raise CapacityError("payload_allocation_unverified")
            result["allocated_bytes"] = allocated
    check_share(root, run_id, has_payload=True)
    return result


def run(args):
    run_id = parse_run_id(args.run_id)
    if args.mode in PARTIAL_MODES:
        if args.size not in (None, "smoke"):
            raise CapacityError("invalid_arguments")
        target_bytes, planned_bytes = SIZES["smoke"], PARTIAL_BYTES
    else:
        if args.size is None:
            raise CapacityError("invalid_arguments")
        target_bytes = planned_bytes = SIZES[args.size]

    if args.mode in WINDOWS_MODES:
        if not args.drive or not args.manifest or args.data_directory:
            raise CapacityError("invalid_arguments")
        root = windows_share(args.drive)
        manifest = windows_manifest(args.manifest)
        if args.mode in {"write", "interrupt"}:
            result = write_capacity(root, manifest, run_id, target_bytes, planned_bytes)
            event = "partial_checkpoint_written" if args.mode == "interrupt" else "capacity_written"
            return event, result
        plan = manifest_start(run_id, target_bytes, planned_bytes)
        expected = read_manifest(manifest, plan)
        result = read_capacity(root, run_id, planned_bytes)
        if result != expected or read_manifest(manifest, plan) != expected:
            raise CapacityError("manifest_payload_mismatch")
        event = "partial_checkpoint_verified" if args.mode == "verify-partial" else "capacity_verified"
        return event, result

    if not args.data_directory or args.drive or args.manifest:
        raise CapacityError("invalid_arguments")
    root = inspection_share(args.data_directory)
    with inspection_lock(root, args.size or "smoke"):
        result = read_capacity(root, run_id, planned_bytes, inspect=True, unfinished=args.mode == "inspect-unfinished")
    if args.mode == "inspect":
        return "allocation_verified", result
    return "partial_allocation_verified", result


def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("mode", choices=sorted(WINDOWS_MODES | {"inspect", "inspect-partial", "inspect-unfinished"}))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--size", choices=tuple(SIZES))
    parser.add_argument("--drive")
    parser.add_argument("--manifest")
    parser.add_argument("--data-directory")
    try:
        args = parser.parse_args(argv)
        event, result = run(args)
        result["run_id"] = args.run_id
        result["mode"] = args.mode
        result["target_bytes"] = SIZES[args.size or "smoke"]
        print(json.dumps({"schema": SCHEMA, "event": event, **result}))
        return 0
    except CapacityError as error:
        reason = str(error)
    except (OSError, OverflowError, ValueError):
        reason = "local_or_transport_io_failed"
    except KeyboardInterrupt:
        reason = "interrupted"
    print(json.dumps({"schema": SCHEMA, "event": "capacity_incomplete", "reason": reason}))
    return 1


if __name__ == "__main__":
    sys.exit(main())
