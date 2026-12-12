#!/usr/bin/env python3
"""Check one explicitly selected, fresh 64-block USB lab volume from Windows."""

import argparse
from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import secrets
import socket
import ssl
import struct
import sys
import uuid

if __name__ == "__main__":
    # Load only the adjacent pilot modules when started with Python -I.
    for name in ("hcp_usb_peer", "hcp_usb_block"):
        spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(name + ".py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)

import hcp_usb_block as block
import hcp_usb_peer as peer


SCHEMA = "hcp.usb-block-live.v1"
BLOCKS = 64
TEST_LBA = 31
GUARDS = (0, BLOCKS - 1)
ZERO = bytes(block.BLOCK_SIZE)
MARKER = b"HCP-BLOCK-LIVE-TEST-v1\0"


def report(event, **fields):
    print(json.dumps({"schema": SCHEMA, "event": event, **fields}, separators=(",", ":")), flush=True)


class LiveParser(argparse.ArgumentParser):
    def error(self, message):
        report("failed", reason="invalid_arguments")
        self.exit(2)


def require_lab(client, volume_id):
    info = client.info()
    if info.volume_id != volume_id or info.blocks != BLOCKS:
        raise block.BlockError("requested_lab_volume_required")
    return info


def check_guards(client, volume_id):
    for lba in GUARDS:
        if client.read(volume_id, lba) != ZERO:
            raise block.BlockError("lab_guard_not_zero")


def verify_volume(connect, volume_id):
    with connect() as client:
        if not require_lab(client, volume_id).writable:
            raise block.BlockError("lab_volume_is_read_only")
        check_guards(client, volume_id)
        if client.read(volume_id, TEST_LBA) != ZERO:
            raise block.BlockError("lab_block_not_empty")
        payload = MARKER + secrets.token_bytes(block.BLOCK_SIZE - len(MARKER))
        client.write(volume_id, TEST_LBA, payload)
        client.flush(volume_id)
        if client.read(volume_id, TEST_LBA) != payload:
            raise block.BlockError("readback_mismatch")

    with connect() as client:
        require_lab(client, volume_id)
        if client.read(volume_id, TEST_LBA) != payload:
            raise block.BlockError("reconnect_readback_mismatch")
        check_guards(client, volume_id)


def main():
    parser = LiveParser(description=__doc__)
    parser.add_argument("--link", required=True, type=Path, help="fresh Windows USB detector JSON, or - for stdin")
    parser.add_argument("--volume-id", required=True, type=uuid.UUID, help="UUID printed by the lab server")
    parser.add_argument("--certificate-directory", required=True, type=Path)
    parser.add_argument("--server-name", default=peer.SERVER_NAME)
    args = parser.parse_args()

    try:
        index, source, remote = peer.read_windows_link(args.link)
        peer.validate_server_name(args.server_name)
        directory = args.certificate_directory
        approval = directory / "block-peer.sha256"
        context, pin = peer.tls_context(
            False, directory / "windows-cert.pem", directory / "windows-key.pem", directory / "phone-cert.pem",
            approval, alpn=block.ALPN,
        )

        @contextmanager
        def connect():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.setsockopt(socket.IPPROTO_IP, peer.WINDOWS_IP_UNICAST_IF, struct.pack("!I", index))
                raw.bind((source, 0))
                with block.open_client(raw, (remote, block.PORT), context, pin, approval,
                                       server_name=args.server_name) as client:
                    yield client

        verify_volume(connect, args.volume_id)
    except (block.BlockError, peer.ProbeError) as error:
        report("failed", reason=str(error))
    except ssl.SSLError:
        report("failed", reason="tls_rejected")
    except (OSError, ValueError):
        report("failed", reason="local_io_or_transport_failed")
    except KeyboardInterrupt:
        report("stopped")
        return 130
    else:
        report("pass", volume_blocks=BLOCKS, block_bytes=block.BLOCK_SIZE,
               flushed=True, reconnect_verified=True, guards_unchanged=True)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
