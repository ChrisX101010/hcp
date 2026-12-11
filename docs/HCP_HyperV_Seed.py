#!/usr/bin/env python3
"""Write a Hyper-V cloud-init NoCloud seed disc using only Python's stdlib."""

import argparse
import struct
from pathlib import Path


BLOCK_SIZE = 2048
SEED_FILES = {
    "meta-data": b"META_DAT.;1",
    "network-config": b"NETWORK_.CFG;1",
    "user-data": b"USER_DAT.;1",
}


def both_endian(value, width):
    return value.to_bytes(width, "little") + value.to_bytes(width, "big")


def directory_entry(name, location, size, is_directory=False):
    record = bytearray(33 + len(name) + (len(name) % 2 == 0))
    record[0] = len(record)
    record[2:10] = both_endian(location, 4)
    record[10:18] = both_endian(size, 4)
    record[18:25] = bytes((100, 1, 1, 0, 0, 0, 0))  # 2000-01-01 UTC
    record[25] = 2 if is_directory else 0
    record[28:32] = both_endian(1, 2)
    record[32] = len(name)
    record[33 : 33 + len(name)] = name
    return bytes(record)


def pad_block(data):
    return data + bytes(-len(data) % BLOCK_SIZE)


def path_table(root, byte_order):
    # The only path-table entry is the root with itself as its parent.
    return pad_block(struct.pack(f"{byte_order}BBIHBB", 1, 0, root, 1, 0, 0))


def descriptor(sectors, little_path, big_path, root, joliet=False):
    data = bytearray(BLOCK_SIZE)
    data[:7] = bytes((2 if joliet else 1,)) + b"CD001\x01"
    if joliet:
        data[8:40] = (" " * 16).encode("utf-16-be")
        data[40:72] = "CIDATA".ljust(16).encode("utf-16-be")
        data[88:91] = b"%/E"  # Joliet escape sequence for UCS-2 level 3.
        data[190:702] = (" " * 256).encode("utf-16-be")
        for start in (702, 739, 776):
            data[start : start + 37] = (" " * 18).encode("utf-16-be") + b"\x00"
    else:
        data[8:40] = b" " * 32
        data[40:72] = b"CIDATA".ljust(32)
        data[190:813] = b" " * 623
    data[80:88] = both_endian(sectors, 4)
    data[120:124] = both_endian(1, 2)
    data[124:128] = both_endian(1, 2)
    data[128:132] = both_endian(BLOCK_SIZE, 2)
    data[132:140] = both_endian(10, 4)
    data[140:144] = little_path.to_bytes(4, "little")
    data[148:152] = big_path.to_bytes(4, "big")
    data[156:190] = directory_entry(b"\x00", root, BLOCK_SIZE, is_directory=True)
    data[813:847] = (b"2000010100000000\x00") * 2
    data[847:881] = (b"0000000000000000\x00") * 2
    data[881] = 1
    return bytes(data)


def write_seed(input_dir, output_path):
    primary_root, joliet_root = 23, 24
    next_sector = 25
    primary_entries = []
    joliet_entries = []
    file_blocks = []
    for filename, primary_name in SEED_FILES.items():
        content = (input_dir / filename).read_bytes()
        primary_entries.append(directory_entry(primary_name, next_sector, len(content)))
        joliet_name = (filename + ";1").encode("utf-16-be")
        joliet_entries.append(directory_entry(joliet_name, next_sector, len(content)))
        file_blocks.append(pad_block(content))
        next_sector += len(file_blocks[-1]) // BLOCK_SIZE

    def directory_table(root, entries):
        return pad_block(
            directory_entry(b"\x00", root, BLOCK_SIZE, is_directory=True)
            + directory_entry(b"\x01", root, BLOCK_SIZE, is_directory=True)
            + b"".join(entries)
        )

    with output_path.open("xb") as image:
        image.write(bytes(16 * BLOCK_SIZE))  # ISO9660 reserves the system area.
        image.write(descriptor(next_sector, 19, 20, primary_root))
        image.write(descriptor(next_sector, 21, 22, joliet_root, joliet=True))
        image.write(pad_block(b"\xffCD001\x01"))
        for root in (primary_root, joliet_root):
            image.write(path_table(root, "<"))
            image.write(path_table(root, ">"))
        image.write(directory_table(primary_root, primary_entries))
        image.write(directory_table(joliet_root, joliet_entries))
        for content in file_blocks:
            image.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        write_seed(args.input_dir, args.output)
    except (OSError, OverflowError) as error:
        parser.exit(1, f"Could not create seed image: {error}\n")


if __name__ == "__main__":
    main()
