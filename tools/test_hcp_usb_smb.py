"""Exercise the SMB relay on ephemeral loopback ports with generated identities."""

import asyncio
import hashlib
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest import mock

import hcp_usb_smb as smb
import test_hcp_usb_peer as peer_tests


def listener():
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.bind((smb.LOOPBACK, 0))
    raw.listen()
    raw.setblocking(False)
    return raw


def loopback_usb_socket(_index, source):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.bind((source, 0))
    raw.setblocking(False)
    return raw


class SmbRelayTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = peer_tests.UsbPeerTests
        cls.addClassCleanup(cls.identities.doClassCleanups)
        cls.identities.setUpClass()

    async def asyncSetUp(self):
        identities = self.identities
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.approval = Path(directory) / "smb-peer.sha256"
        self.approval.write_bytes(identities.host_approval.read_bytes())
        self.server_context, self.host_pin = smb.tls_context(
            True, *identities.phone, identities.host[0], self.approval, alpn=smb.ALPN,
        )
        self.phone_approval = identities.phone_approval
        self.client_context, self.phone_pin = self.client_identity(identities.host)
        self.backend_connections = 0
        self.backend = await asyncio.start_server(self.echo, smb.LOOPBACK, 0)
        self.addAsyncCleanup(self.close_backend)
        self.enterContext(mock.patch.object(smb, "SMB_PORT", self.backend.sockets[0].getsockname()[1]))

    def client_identity(self, identity, alpn=smb.ALPN):
        return smb.tls_context(False, *identity, self.identities.phone[0], self.phone_approval, alpn=alpn)

    async def close_backend(self):
        self.backend.close()
        await self.backend.wait_closed()

    async def echo(self, reader, writer):
        self.backend_connections += 1
        try:
            while data := await reader.read(smb.BUFFER_BYTES):
                writer.write(data)
                await writer.drain()
        finally:
            await smb.close_writer(writer)

    async def one_session(self, entrance, handle):
        raw, _ = await asyncio.get_running_loop().sock_accept(entrance)
        with raw:
            await handle(raw, time.monotonic() + 15)

    def phone_session(self, entrance):
        return asyncio.create_task(self.one_session(
            entrance, lambda raw, deadline: smb.phone_session(
                raw, self.server_context, self.host_pin, self.approval, deadline,
            ),
        ))

    async def test_bidirectional_binary_stream_and_reconnect_after_disconnect(self):
        payload = os.urandom(1024 * 1024)
        with listener() as phone, listener() as windows:
            self.enterContext(mock.patch.object(smb, "USB_PORT", phone.getsockname()[1]))
            self.enterContext(mock.patch.object(smb, "windows_usb_socket", loopback_usb_socket))
            for _ in range(2):
                phone_task = self.phone_session(phone)
                windows_task = asyncio.create_task(self.one_session(
                    windows, lambda raw, deadline: smb.windows_session(
                        raw, (1, smb.LOOPBACK, smb.LOOPBACK), self.client_context, self.phone_pin,
                        self.phone_approval, smb.SERVER_NAME, deadline,
                    ),
                ))
                reader, writer = await asyncio.open_connection(*windows.getsockname())
                try:
                    writer.write(payload)
                    await writer.drain()
                    reply = await asyncio.wait_for(reader.readexactly(len(payload)), 5)
                    self.assertEqual(hashlib.sha256(reply).digest(), hashlib.sha256(payload).digest())
                finally:
                    await smb.close_writer(writer)
                    await asyncio.wait_for(asyncio.gather(windows_task, phone_task), 5)
        self.assertEqual(self.backend_connections, 2)

    async def test_classical_exchange_cannot_reach_backend(self):
        peer_tests.classical_only(self.client_context)
        with listener() as phone:
            task = self.phone_session(phone)
            try:
                reader, writer = await asyncio.open_connection(
                    *phone.getsockname(), ssl=self.client_context, server_hostname=smb.SERVER_NAME,
                )
                try:
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 3), b"")
                finally:
                    await smb.close_writer(writer)
            except (smb.ssl.SSLError, ConnectionResetError):
                pass
            with self.assertRaises((smb.ProbeError, smb.ssl.SSLError)) as caught:
                await asyncio.wait_for(task, 3)
            if isinstance(caught.exception, smb.ProbeError):
                self.assertEqual(str(caught.exception), "hybrid_tls_required")
        self.assertEqual(self.backend_connections, 0)

    async def test_unapproved_certificate_never_opens_backend(self):
        rogue, _ = self.client_identity(self.identities.unknown)
        with listener() as phone:
            server = self.phone_session(phone)
            try:
                reader, writer = await asyncio.open_connection(
                    *phone.getsockname(), ssl=rogue, server_hostname=smb.SERVER_NAME,
                )
                try:
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 3), b"")
                finally:
                    await smb.close_writer(writer)
            except (smb.ssl.SSLError, ConnectionResetError):
                pass
            with self.assertRaises(smb.ssl.SSLCertVerificationError):
                await asyncio.wait_for(server, 3)
        self.assertEqual(self.backend_connections, 0)

    async def test_revocation_closes_open_connection(self):
        with listener() as phone:
            server = self.phone_session(phone)
            reader, writer = await asyncio.open_connection(
                *phone.getsockname(), ssl=self.client_context, server_hostname=smb.SERVER_NAME,
            )
            try:
                writer.write(b"authorized")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(10), 3), b"authorized")
                self.approval.unlink()
                self.assertEqual(await asyncio.wait_for(reader.read(1), 3), b"")
                with self.assertRaisesRegex(smb.ProbeError, "peer_approval_missing"):
                    await asyncio.wait_for(server, 3)
            finally:
                await smb.close_writer(writer)
        self.assertEqual(self.backend_connections, 1)

    async def test_listener_caps_sessions_and_reaccepts_after_one_closes(self):
        ready = asyncio.Event()
        authenticated = asyncio.Queue()
        with listener() as reservation:
            endpoint = reservation.getsockname()

        def record(event, **_fields):
            if event == "ready":
                ready.set()

        async def handle(raw, deadline):
            async with smb.accepted_stream(raw, deadline, context=self.server_context) as connection:
                reader, writer = connection
                smb.verify_tls_peer(writer.get_extra_info("ssl_object"), self.host_pin, alpn=smb.ALPN)
                authenticated.put_nowait(None)
                await reader.read()

        async def open_peer():
            stream = await asyncio.open_connection(*endpoint, ssl=self.client_context, server_hostname=smb.SERVER_NAME)
            await asyncio.wait_for(authenticated.get(), 3)
            return stream

        self.enterContext(mock.patch.object(smb, "report", record))
        service = asyncio.create_task(smb.listen("serve", endpoint, smb.LOOPBACK, self.host_pin,
                                                self.approval, 10, handle))
        connections = []
        try:
            await asyncio.wait_for(ready.wait(), 3)
            for _ in range(smb.MAX_CONNECTIONS):
                connections.append(await open_peer())
            excess_reader, excess_writer = await asyncio.open_connection(*endpoint)
            try:
                self.assertEqual(await asyncio.wait_for(excess_reader.read(1), 3), b"")
            finally:
                await smb.close_writer(excess_writer)
            await smb.close_writer(connections.pop()[1])
            connections.append(await open_peer())
        finally:
            for _, writer in connections:
                await smb.close_writer(writer)
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
