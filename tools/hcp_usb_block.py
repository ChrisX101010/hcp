#!/usr/bin/env python3
"""One explicitly provisioned, file-backed block volume over pinned TLS 1.3."""

import argparse
from collections import namedtuple
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import socket
import ssl
import stat
import struct
import sys
import time
import uuid

if __name__ == "__main__":
    # The standalone command also works with Python's isolated mode (-I).
    peer_file = Path(__file__).resolve().with_name("hcp_usb_peer.py")
    peer_spec = importlib.util.spec_from_file_location("hcp_usb_peer", peer_file)
    peer_module = importlib.util.module_from_spec(peer_spec)
    sys.modules[peer_spec.name] = peer_module
    peer_spec.loader.exec_module(peer_module)

from hcp_usb_peer import (
    HANDSHAKE_SECONDS, SERVER_NAME, WINDOWS_IP_UNICAST_IF, ProbeError, authenticate,
    link_peer, pace_rejection, read_bounded, read_windows_link, receive_exact,
    require_peer_approval, set_deadline, tls_context, validate_server_name,
)


ALPN = "hcp-block/1"
SCHEMA = "hcp.usb-block-pilot.v1"
PORT = 47444
BLOCK_SIZE = 4096
MAX_BLOCKS = 16_384
MAX_REQUESTS = 128
MAX_SESSIONS = 8
MAGIC = b"HCPBLK1\0"
HEADER = struct.Struct("!8s16sQ")
REQUEST = struct.Struct("!B16sQ")
RESPONSE = struct.Struct("!BH")
INFO = struct.Struct("!16sIQB")
ZERO_ID = bytes(16)
OP_INFO, OP_READ, OP_WRITE, OP_FLUSH = range(4)
OK, BAD_REQUEST, WRONG_VOLUME, OUT_OF_RANGE, WRITE_DENIED, STORAGE_ERROR = range(6)
FAILURES = {
    BAD_REQUEST: "invalid_request", WRONG_VOLUME: "wrong_volume", OUT_OF_RANGE: "out_of_range",
    WRITE_DENIED: "write_denied", STORAGE_ERROR: "storage_error",
}
VolumeInfo = namedtuple("VolumeInfo", "volume_id blocks writable")


class BlockError(Exception):
    """Fixed error code for the block pilot's report."""


class StorageError(BlockError):
    """Local storage failed and the serving loop must stop."""


def volume_path(path):
    path = Path(path)
    reserved = ntpath.isreserved(path.name) if hasattr(ntpath, "isreserved") else PureWindowsPath(path.name).is_reserved()
    if path.suffix != ".hcpblock" or reserved or ":" in path.name or str(path).startswith(("\\\\", "/dev/")):
        raise BlockError("managed_volume_path_required")
    return path


def check_regular(metadata):
    reparse = getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if not stat.S_ISREG(metadata.st_mode) or reparse or metadata.st_nlink != 1:
        raise BlockError("managed_volume_must_be_regular")


def write_full(file, data):
    view = memoryview(data)
    while view:
        size = file.write(view)
        if not size:
            raise BlockError("short_file_write")
        view = view[size:]


def create_volume(path, blocks):
    path = volume_path(path)
    if type(blocks) is not int or not 1 <= blocks <= MAX_BLOCKS:
        raise BlockError("invalid_volume_size")
    volume_id = uuid.uuid4()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb", buffering=0) as file:
        check_regular(os.fstat(file.fileno()))
        write_full(file, HEADER.pack(MAGIC, volume_id.bytes, blocks).ljust(BLOCK_SIZE, b"\0"))
        file.truncate(BLOCK_SIZE * (1 + blocks))
        os.fsync(file.fileno())
    return volume_id


def lock_volume(file):
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise BlockError("volume_already_open") from None


class BlockVolume:
    def __init__(self, path, writable=False):
        self.path = volume_path(path)
        self.writable = writable

    def __enter__(self):
        original = self.path.lstat()
        check_regular(original)
        flags = os.O_RDWR if self.writable else os.O_RDONLY
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        self.file = os.fdopen(os.open(self.path, flags), "r+b" if self.writable else "rb", buffering=0)
        try:
            metadata = os.fstat(self.file.fileno())
            check_regular(metadata)
            if not os.path.samestat(original, metadata):
                raise BlockError("volume_changed_during_open")
            lock_volume(self.file)
            self.file.seek(0)
            header = self.file.read(BLOCK_SIZE)
            if len(header) != BLOCK_SIZE or any(header[HEADER.size:]):
                raise BlockError("invalid_volume_header")
            magic, volume_id, self.blocks = HEADER.unpack_from(header)
            if magic != MAGIC or volume_id == ZERO_ID or not 1 <= self.blocks <= MAX_BLOCKS:
                raise BlockError("invalid_volume_header")
            if os.fstat(self.file.fileno()).st_size != BLOCK_SIZE * (1 + self.blocks):
                raise BlockError("invalid_volume_length")
            self.volume_id = uuid.UUID(bytes=volume_id)
        except BaseException:
            self.file.close()
            raise
        return self

    def __exit__(self, *_):
        self.file.close()

    def select_block(self, lba):
        if type(lba) is not int or not 0 <= lba < self.blocks:
            raise BlockError("out_of_range")
        self.file.seek(BLOCK_SIZE * (1 + lba))

    def read(self, lba):
        self.select_block(lba)
        data = self.file.read(BLOCK_SIZE)
        if len(data) != BLOCK_SIZE:
            raise BlockError("short_file_read")
        return data

    def write(self, lba, data):
        if not self.writable:
            raise BlockError("write_denied")
        if len(data) != BLOCK_SIZE:
            raise BlockError("invalid_block_length")
        self.select_block(lba)
        write_full(self.file, data)
        self.flush()

    def flush(self):
        if not self.writable:
            raise BlockError("write_denied")
        os.fsync(self.file.fileno())


def respond(stream, status, deadline, payload=b""):
    set_deadline(stream, deadline)
    stream.sendall(RESPONSE.pack(status, len(payload)) + payload)


def authorize_request(volume, command, volume_id, lba):
    if command == OP_INFO:
        return OK if volume_id == ZERO_ID and lba == 0 else BAD_REQUEST
    if command not in (OP_READ, OP_WRITE, OP_FLUSH):
        return BAD_REQUEST
    if volume_id != volume.volume_id.bytes:
        return WRONG_VOLUME
    if command == OP_FLUSH and lba != 0:
        return BAD_REQUEST
    if command in (OP_WRITE, OP_FLUSH) and not volume.writable:
        return WRITE_DENIED
    return OK if lba < volume.blocks else OUT_OF_RANGE


def serve_connection(raw, volume, context, pin, approval, deadline):
    require_peer_approval(approval, pin)
    with context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as stream:
        authenticate(stream, pin, min(deadline, time.monotonic() + HANDSHAKE_SECONDS), alpn=ALPN)
        for _ in range(MAX_REQUESTS):
            limit = min(deadline, time.monotonic() + HANDSHAKE_SECONDS)
            set_deadline(stream, limit)
            prefix = stream.recv(1)
            if not prefix:
                return
            command, volume_id, lba = REQUEST.unpack(prefix + receive_exact(stream, REQUEST.size - 1, limit))
            require_peer_approval(approval, pin)
            status = authorize_request(volume, command, volume_id, lba)
            if status != OK:
                respond(stream, status, limit)
                return
            if command == OP_WRITE:
                data = receive_exact(stream, BLOCK_SIZE, limit)
                require_peer_approval(approval, pin)
                set_deadline(stream, limit)
            payload = b""
            try:
                if command == OP_INFO:
                    payload = INFO.pack(volume.volume_id.bytes, BLOCK_SIZE, volume.blocks, volume.writable)
                elif command == OP_READ:
                    payload = volume.read(lba)
                elif command == OP_WRITE:
                    volume.write(lba, data)
                else:
                    volume.flush()
            except (OSError, BlockError):
                try:
                    respond(stream, STORAGE_ERROR, limit)
                finally:
                    raise StorageError("volume_io_failed") from None
            require_peer_approval(approval, pin)
            respond(stream, OK, limit, payload)


class BlockClient:
    def __init__(self, stream, pin, approval):
        self.stream = stream
        self.pin = pin
        self.approval = approval

    def exchange(self, command, identity, lba, response_size, data=b""):
        if type(lba) is not int or not 0 <= lba <= (1 << 64) - 1:
            raise BlockError("out_of_range")
        require_peer_approval(self.approval, self.pin)
        deadline = time.monotonic() + HANDSHAKE_SECONDS
        set_deadline(self.stream, deadline)
        self.stream.sendall(REQUEST.pack(command, identity, lba) + data)
        status, count = RESPONSE.unpack(receive_exact(self.stream, RESPONSE.size, deadline))
        if status != OK:
            raise BlockError(FAILURES.get(status, "invalid_response") if count == 0 else "invalid_response")
        if count != response_size:
            raise BlockError("invalid_response")
        return receive_exact(self.stream, count, deadline)

    def info(self):
        volume_id, block_size, blocks, writable = INFO.unpack(self.exchange(OP_INFO, ZERO_ID, 0, INFO.size))
        if volume_id == ZERO_ID or block_size != BLOCK_SIZE or not 1 <= blocks <= MAX_BLOCKS or writable not in (0, 1):
            raise BlockError("invalid_volume_geometry")
        return VolumeInfo(uuid.UUID(bytes=volume_id), blocks, bool(writable))

    def read(self, volume_id, lba):
        return self.exchange(OP_READ, volume_id.bytes, lba, BLOCK_SIZE)

    def write(self, volume_id, lba, data):
        if len(data) != BLOCK_SIZE:
            raise BlockError("invalid_block_length")
        self.exchange(OP_WRITE, volume_id.bytes, lba, 0, data)

    def flush(self, volume_id):
        self.exchange(OP_FLUSH, volume_id.bytes, 0, 0)


@contextmanager
def open_client(raw, target, context, pin, approval, *, server_name=SERVER_NAME):
    require_peer_approval(approval, pin)
    deadline = time.monotonic() + HANDSHAKE_SECONDS
    set_deadline(raw, deadline)
    raw.connect(target)
    with context.wrap_socket(raw, server_hostname=server_name, do_handshake_on_connect=False) as stream:
        authenticate(stream, pin, deadline, alpn=ALPN)
        require_peer_approval(approval, pin)
        yield BlockClient(stream, pin, approval)


def report(event, **fields):
    print(json.dumps({"schema": SCHEMA, "event": event, **fields}, separators=(",", ":")), flush=True)


def serve(args):
    host, peer = link_peer(args.bind, args.peer, args.prefix_length)
    context, pin = tls_context(True, args.cert, args.key, args.peer_cert, args.approval, alpn=ALPN)
    with BlockVolume(args.volume, args.allow_write) as volume, socket.socket() as listener:
        listener.bind((host, PORT))
        listener.listen(2)
        deadline = time.monotonic() + args.seconds
        report("ready", writable=volume.writable, block_bytes=BLOCK_SIZE, blocks=volume.blocks)
        rejections = 0
        for _ in range(MAX_SESSIONS):
            if time.monotonic() >= deadline:
                break
            require_peer_approval(args.approval, pin)
            try:
                set_deadline(listener, deadline)
                raw, address = listener.accept()
            except TimeoutError:
                break
            with raw:
                try:
                    if address[0] != peer:
                        raise BlockError("unexpected_link_peer")
                    serve_connection(raw, volume, context, pin, args.approval, deadline)
                    continue
                except ProbeError as error:
                    if str(error).startswith("peer_approval_"):
                        raise
                    reason = "session_rejected"
                except ssl.SSLCertVerificationError:
                    reason = "peer_certificate_rejected"
                except StorageError:
                    raise
                except (OSError, BlockError):
                    reason = "session_rejected"
            rejections += 1
            report("peer_rejected", reason=reason)
            pace_rejection(rejections, deadline)
    report("serve_complete", rejected_peers=rejections)


def client_command(args):
    index, host, peer = read_windows_link(args.link)
    validate_server_name(args.server_name)
    context, pin = tls_context(False, args.cert, args.key, args.peer_cert, args.approval, alpn=ALPN)
    with socket.socket() as raw:
        raw.setsockopt(socket.IPPROTO_IP, WINDOWS_IP_UNICAST_IF, struct.pack("!I", index))
        raw.bind((host, 0))
        with open_client(raw, (peer, PORT), context, pin, args.approval, server_name=args.server_name) as client:
            if args.command == "info":
                info = client.info()
                report("info", volume=str(info.volume_id), blocks=info.blocks, block_bytes=BLOCK_SIZE, writable=info.writable)
            elif args.command == "read":
                data = client.read(args.volume_id, args.lba)
                with args.file.open("xb") as file:
                    file.write(data)
                report("read", bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            elif args.command == "write":
                data = read_bounded(args.file, BLOCK_SIZE)
                client.write(args.volume_id, args.lba, data)
                report("write_committed", bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            else:
                client.flush(args.volume_id)
                report("flush_complete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="exclusively create a managed volume file")
    init.add_argument("volume", type=Path)
    init.add_argument("--blocks", type=int, default=4096)
    server = commands.add_parser("serve", help="serve one managed volume, read-only by default")
    server.add_argument("volume", type=Path)
    server.add_argument("--bind", required=True)
    server.add_argument("--peer", required=True)
    server.add_argument("--prefix-length", type=int, choices=range(16, 32), required=True, metavar="16..31")
    server.add_argument("--seconds", type=int, choices=range(1, 181), default=120, metavar="1..180")
    server.add_argument("--allow-write", action="store_true")
    peer_arguments = ("--cert", "--key", "--peer-cert", "--approval")
    for arg in peer_arguments:
        server.add_argument(arg, type=Path, required=True)
    for name in ("info", "read", "write", "flush"):
        command = commands.add_parser(name)
        command.add_argument("--link", type=Path, required=True)
        command.add_argument("--server-name", default=SERVER_NAME)
        for arg in peer_arguments:
            command.add_argument(arg, type=Path, required=True)
        if name != "info":
            command.add_argument("--volume-id", type=uuid.UUID, required=True)
        if name in ("read", "write"):
            command.add_argument("--lba", type=int, required=True)
            command.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "init":
            volume_id = create_volume(args.volume, args.blocks)
            report("created", volume=str(volume_id), blocks=args.blocks, block_bytes=BLOCK_SIZE)
        elif args.command == "serve":
            serve(args)
        else:
            client_command(args)
    except (BlockError, ProbeError) as error:
        report("failed", reason=str(error))
    except ssl.SSLError:
        report("failed", reason="tls_rejected")
    except (OSError, ValueError):
        report("failed", reason="local_io_or_transport_failed")
    except KeyboardInterrupt:
        return 130
    else:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
