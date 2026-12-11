"""Stream a verified Debian cloud disk archive into a new fixed VHD."""

import argparse
import hashlib
import lzma
import re
import struct
import tarfile
import time
import uuid
from pathlib import Path


SECTOR_BYTES = 512
COPY_BYTES = 1024 * 1024
MAX_DISK_BYTES = 8 * 1024**3
VHD_EPOCH = 946684800  # 2000-01-01T00:00:00Z


def geometry(size):
    sectors = min(size // SECTOR_BYTES, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        return sectors // (255 * 16), 16, 255

    per_track = 17
    tracks = sectors // per_track
    heads = max(4, (tracks + 1023) // 1024)
    if tracks >= heads * 1024 or heads > 16:
        per_track = 31
        heads = 16
        tracks = sectors // per_track
    if tracks >= heads * 1024:
        per_track = 63
        tracks = sectors // per_track
    return tracks // heads, heads, per_track


def fixed_footer(size):
    # Microsoft Virtual Hard Disk Image Format, fixed disk footer.
    footer = bytearray(struct.pack(
        ">8sIIQI4sI4sQQHBBII16sB427x",
        b"conectix", 2, 0x00010000, 0xFFFFFFFFFFFFFFFF,
        int(time.time()) - VHD_EPOCH, b"HCP ", 0x00010000, b"Wi2k",
        size, size, *geometry(size), 2, 0, uuid.uuid4().bytes, 0,
    ))
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
    return footer


def write_vhd(archive_path, sha512, output_path):
    if not re.fullmatch(r"[0-9a-fA-F]{128}", sha512):
        raise ValueError("expected a 128-digit archive SHA-512")
    with archive_path.open("rb") as source:
        if hashlib.file_digest(source, "sha512").hexdigest() != sha512.lower():
            raise ValueError("archive SHA-512 differs from the expected value")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r|xz") as archive:
            disk = archive.next()
            if disk is None or disk.name not in {"disk.raw", "./disk.raw"} or not disk.isfile():
                raise ValueError("expected one regular disk.raw member")
            if not COPY_BYTES <= disk.size <= MAX_DISK_BYTES or disk.size % SECTOR_BYTES:
                raise ValueError("disk.raw must be sector-aligned and between 1 MiB and 8 GiB")
            output = output_path.open("xb")
            try:
                with output, archive.extractfile(disk) as payload:
                    remaining = disk.size
                    while remaining:
                        chunk = payload.read(min(remaining, COPY_BYTES))
                        if not chunk:
                            raise ValueError("disk.raw is truncated")
                        output.write(chunk)
                        remaining -= len(chunk)
                    if archive.next() is not None:
                        raise ValueError("archive contains an unexpected additional member")
                    output.write(fixed_footer(disk.size))
            except BaseException:
                output_path.unlink(missing_ok=True)
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha512", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        write_vhd(args.archive, args.sha512, args.output)
    except (OSError, ValueError, lzma.LZMAError, tarfile.TarError) as error:
        parser.exit(1, f"VHD conversion failed: {error}\n")


if __name__ == "__main__":
    main()
