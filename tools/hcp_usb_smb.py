#!/usr/bin/env python3
"""Relay a dedicated local SMB share across one approved USB link."""

import argparse
import asyncio
from collections import deque
from contextlib import asynccontextmanager
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import struct
import sys
import time

if __name__ == "__main__":
    peer_spec = importlib.util.spec_from_file_location(
        "hcp_usb_peer", Path(__file__).resolve().with_name("hcp_usb_peer.py"),
    )
    peer_module = importlib.util.module_from_spec(peer_spec)
    sys.modules[peer_spec.name] = peer_module
    peer_spec.loader.exec_module(peer_module)

from hcp_usb_peer import (
    HANDSHAKE_SECONDS, SERVER_NAME, WINDOWS_IP_UNICAST_IF, ProbeError, link_peer, read_windows_link,
    require_peer_approval, tls_context, validate_server_name, verify_tls_peer,
)


SCHEMA = "hcp.usb-smb-pilot.v1"
ALPN = "hcp-usb-smb/1"
LOOPBACK = "127.0.0.1"
USB_PORT = 47445
SMB_PORT = 47446
MAX_CONNECTIONS = 4
BUFFER_BYTES = 64 * 1024
CHECK_SECONDS = 0.5
IDLE_SECONDS = 30
CLOSE_SECONDS = 1
AUTH_FAILURE_LIMIT = 4
AUTH_COOLDOWN_SECONDS = 5
AUTH_FAILURE_REASONS = frozenset(("peer_certificate_rejected", "peer_pin_mismatch",
                                  "tls_rejected", "unexpected_tls_session", "hybrid_tls_required"))


def report(event, **fields):
    print(json.dumps({"schema": SCHEMA, "event": event, **fields}, separators=(",", ":")), flush=True)


class RelayParser(argparse.ArgumentParser):
    def error(self, message):
        report("failed", reason="invalid_arguments")
        self.exit(2)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise ProbeError("listener_deadline")
    return seconds


async def close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), CLOSE_SECONDS)
    except (OSError, asyncio.TimeoutError):
        writer.transport.abort()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise


@asynccontextmanager
async def accepted_stream(raw, deadline, *, context=None):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=BUFFER_BYTES)
    protocol = asyncio.StreamReaderProtocol(reader)
    options = {"ssl": context, "ssl_handshake_timeout": HANDSHAKE_SECONDS} if context is not None else {}
    transport, _ = await asyncio.wait_for(
        loop.connect_accepted_socket(lambda: protocol, raw, **options),
        min(HANDSHAKE_SECONDS, remaining(deadline)),
    )
    writer = asyncio.StreamWriter(transport, protocol, reader, loop)
    try:
        yield reader, writer
    finally:
        await close_writer(writer)


async def relay(first, second, pin, approval, deadline):
    for _, writer in (first, second):
        writer.transport.set_write_buffer_limits(high=BUFFER_BYTES, low=BUFFER_BYTES // 2)

    activity = time.monotonic()
    next_check = 0.0

    def check_approval():
        nonlocal next_check
        now = time.monotonic()
        if now >= next_check:
            require_peer_approval(approval, pin)
            next_check = now + CHECK_SECONDS

    async def copy(reader, writer):
        nonlocal activity
        while data := await reader.read(BUFFER_BYTES):
            remaining(deadline)
            check_approval()
            writer.write(data)
            await writer.drain()
            activity = time.monotonic()

    async def supervise():
        while True:
            await asyncio.sleep(min(CHECK_SECONDS, remaining(deadline)))
            check_approval()
            if time.monotonic() - activity >= IDLE_SECONDS:
                raise ProbeError("idle_timeout")

    check_approval()
    tasks = (
        asyncio.create_task(copy(first[0], second[1])),
        asyncio.create_task(copy(second[0], first[1])),
        asyncio.create_task(supervise()),
    )
    try:
        finished, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in finished:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def phone_session(raw, context, pin, approval, deadline):
    require_peer_approval(approval, pin)
    async with accepted_stream(raw, deadline, context=context) as remote:
        verify_tls_peer(remote[1].get_extra_info("ssl_object"), pin, alpn=ALPN)
        require_peer_approval(approval, pin)
        local = await asyncio.wait_for(
            asyncio.open_connection(LOOPBACK, SMB_PORT, limit=BUFFER_BYTES),
            min(HANDSHAKE_SECONDS, remaining(deadline)),
        )
        try:
            await relay(remote, local, pin, approval, deadline)
        finally:
            await close_writer(local[1])


def windows_usb_socket(index, source):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.setsockopt(socket.IPPROTO_IP, WINDOWS_IP_UNICAST_IF, struct.pack("!I", index))
        raw.bind((source, 0))
        raw.setblocking(False)
    except BaseException:
        raw.close()
        raise
    return raw


async def windows_session(raw, link, context, pin, approval, name, deadline):
    require_peer_approval(approval, pin)
    index, source, peer = link
    with windows_usb_socket(index, source) as usb:
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(loop.sock_connect(usb, (peer, USB_PORT)), min(HANDSHAKE_SECONDS, remaining(deadline)))
        remote = await asyncio.wait_for(
            asyncio.open_connection(sock=usb, ssl=context, server_hostname=name,
                                    ssl_handshake_timeout=HANDSHAKE_SECONDS, limit=BUFFER_BYTES),
            min(HANDSHAKE_SECONDS, remaining(deadline)),
        )
        try:
            verify_tls_peer(remote[1].get_extra_info("ssl_object"), pin, alpn=ALPN)
            require_peer_approval(approval, pin)
            async with accepted_stream(raw, deadline) as local:
                await relay(local, remote, pin, approval, deadline)
        finally:
            await close_writer(remote[1])


async def listen(role, endpoint, allowed_peer, pin, approval, seconds, handle):
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + seconds
    tasks = {}
    rejected = 0
    auth_failures = deque(maxlen=AUTH_FAILURE_LIMIT)
    retry_at = 0.0

    async def session(raw):
        nonlocal rejected, retry_at
        try:
            await handle(raw, deadline)
            return
        except ProbeError as error:
            reason = str(error)
        except ssl.SSLCertVerificationError:
            reason = "peer_certificate_rejected"
        except ssl.SSLError:
            reason = "tls_rejected"
        except (OSError, asyncio.TimeoutError):
            reason = "local_io_or_transport_failed"
        if reason in AUTH_FAILURE_REASONS:
            now = time.monotonic()
            auth_failures.append(now)
            if len(auth_failures) == AUTH_FAILURE_LIMIT and now - auth_failures[0] <= AUTH_COOLDOWN_SECONDS:
                retry_at = now + AUTH_COOLDOWN_SECONDS
        rejected += 1
        if rejected <= 8:
            report("session_stopped", role=role, reason=reason)
        raw.close()
        if reason in AUTH_FAILURE_REASONS:
            await asyncio.sleep(CHECK_SECONDS)

    def close_session(task):
        tasks.pop(task).close()
        if not task.cancelled() and task.exception() is not None:
            report("session_stopped", role=role, reason="internal_session_failure")

    require_peer_approval(approval, pin)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(endpoint)
        listener.listen(MAX_CONNECTIONS)
        listener.setblocking(False)
        report("ready", role=role)
        try:
            while True:
                now = time.monotonic()
                if now >= deadline:
                    break
                require_peer_approval(approval, pin)
                try:
                    raw, address = await asyncio.wait_for(
                        loop.sock_accept(listener), min(CHECK_SECONDS, deadline - now),
                    )
                except asyncio.TimeoutError:
                    continue
                if address[0] != allowed_peer or len(tasks) >= MAX_CONNECTIONS or time.monotonic() < retry_at:
                    raw.close()
                    await asyncio.sleep(0.05)
                    continue
                task = asyncio.create_task(session(raw))
                tasks[task] = raw
                task.add_done_callback(close_session)
        finally:
            pending = tuple(tasks)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
    report("complete", role=role, rejected_sessions=rejected)


def lab_seconds(value):
    seconds = int(value)
    if not 1 <= seconds <= 14400:
        raise argparse.ArgumentTypeError("expected 1..14400 seconds")
    return seconds


async def run(args):
    if args.command == "serve":
        source, peer = link_peer(args.bind, args.peer, args.prefix_length)
        context, pin = tls_context(True, args.cert, args.key, args.peer_cert, args.approval, alpn=ALPN)
        await listen("serve", (source, USB_PORT), peer, pin, args.approval, args.seconds,
                     lambda raw, deadline: phone_session(raw, context, pin, args.approval, deadline))
    else:
        link = read_windows_link(args.link)
        validate_server_name(args.server_name)
        certs = args.certificate_directory
        approval = certs / "smb-peer.sha256"
        context, pin = tls_context(False, certs / "windows-cert.pem", certs / "windows-key.pem",
                                   certs / "phone-cert.pem", approval, alpn=ALPN)
        await listen("client", (LOOPBACK, SMB_PORT), LOOPBACK, pin, approval, args.seconds,
                     lambda raw, deadline: windows_session(raw, link, context, pin, approval,
                                                          args.server_name, deadline))


def main():
    parser = RelayParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    server.add_argument("--bind", required=True)
    server.add_argument("--peer", required=True)
    server.add_argument("--prefix-length", type=int, choices=range(16, 32), required=True, metavar="16..31")
    client = commands.add_parser("client")
    client.add_argument("--link", type=Path, required=True)
    client.add_argument("--certificate-directory", type=Path, required=True)
    client.add_argument("--server-name", default=SERVER_NAME)
    for argument in ("--cert", "--key", "--peer-cert", "--approval"):
        server.add_argument(argument, type=Path, required=True)
    for command in (server, client):
        command.add_argument("--seconds", type=lab_seconds, default=180, metavar="1..14400")
    args = parser.parse_args()
    try:
        asyncio.run(run(args))
        return 0
    except ProbeError as error:
        report("failed", reason=str(error))
    except ssl.SSLError:
        report("failed", reason="tls_rejected")
    except (OSError, ValueError):
        report("failed", reason="local_io_or_transport_failed")
    except KeyboardInterrupt:
        report("stopped")
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
