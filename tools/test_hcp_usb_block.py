"""Regression tests for a disposable HCP volume over TLS 1.3 loopback."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from uuid import uuid4

import hcp_usb_block as block
import hcp_usb_peer as peer


LOOPBACK = "127.0.0.1"
SERVER_NAME = "block.hcp.test"
GIT_OPENSSL = Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe")
LINK_FAILURE = (block.BlockError, peer.ProbeError, OSError)


class BlockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = os.environ.get("HCP_TEST_OPENSSL") or (
            str(GIT_OPENSSL) if sys.platform == "win32" and GIT_OPENSSL.is_file() else shutil.which("openssl")
        )
        if not cls.openssl:
            raise RuntimeError("OpenSSL is required for temporary test identities")
        directory = tempfile.TemporaryDirectory(prefix="hcp-block-test-")
        cls.addClassCleanup(directory.cleanup)
        cls.fixtures = Path(directory.name)
        cls.server_identity = cls.make_certificate("server", SERVER_NAME, "serverAuth")
        cls.client_identity = cls.make_certificate("client", "client.hcp.test", "clientAuth")
        cls.unknown_identity = cls.make_certificate("unknown", "client.hcp.test", "clientAuth")

    @classmethod
    def make_certificate(cls, label, name, usage):
        cert = cls.fixtures / f"{label}.crt.pem"
        key = cls.fixtures / f"{label}.key.pem"
        subprocess.run(
            [cls.openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-noenc", "-x509", "-days", "1", "-sha256", "-subj", f"/CN={name}",
             "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
             "-addext", f"extendedKeyUsage={usage}", "-addext", f"subjectAltName=DNS:{name}",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        return cert, key

    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=self.fixtures)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.image = self.directory / "scratch.hcpblock"
        self.server_approval = self.approve("server", self.client_identity[0])
        self.client_approval = self.approve("client", self.server_identity[0])

    def approve(self, label, cert):
        der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
        approval = self.directory / f"{label}.sha256"
        approval.write_bytes(hashlib.sha256(der).hexdigest().encode("ascii") + b"\n")
        return approval

    def client_context(self, identity, alpn=block.ALPN):
        return peer.tls_context(
            False, *identity, self.server_identity[0], self.client_approval, alpn=alpn,
        )

    @contextmanager
    def server(self, volume):
        context, pin = peer.tls_context(
            True, *self.server_identity, self.client_identity[0], self.server_approval, alpn=block.ALPN,
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            listener.settimeout(3)

            def serve_once():
                incoming, _ = listener.accept()
                with incoming:
                    block.serve_connection(incoming, volume, context, pin, self.server_approval, time.monotonic() + 5)

            with ThreadPoolExecutor(max_workers=1) as worker:
                yield listener.getsockname(), worker.submit(serve_once)

    @contextmanager
    def connect(self, target, identity=None):
        context, pin = self.client_context(identity or self.client_identity)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            with block.open_client(raw, target, context, pin, self.client_approval, server_name=SERVER_NAME) as client:
                yield client

    @contextmanager
    def authenticated_wire(self, target):
        context, pin = self.client_context(self.client_identity)
        with socket.create_connection(target, timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=SERVER_NAME, do_handshake_on_connect=False) as tls:
                peer.authenticate(tls, pin, time.monotonic() + 5, alpn=block.ALPN)
                yield tls

    def test_existing_file_is_not_reused_or_overwritten(self):
        original = b"A file that did not come from HCP."
        self.image.write_bytes(original)
        with self.assertRaises((block.BlockError, FileExistsError)):
            block.create_volume(self.image, 4)
        with self.assertRaises(block.BlockError):
            with block.BlockVolume(self.image, writable=True):
                self.fail("unrecognized backing file was opened for writing")
        self.assertEqual(self.image.read_bytes(), original)

    def test_invalid_geometry_does_not_create_file(self):
        for size in (0, -1, block.MAX_BLOCKS + 1):
            with self.subTest(size=size), self.assertRaises(block.BlockError):
                block.create_volume(self.image, size)
            self.assertFalse(self.image.exists())

    def test_device_names_and_alternate_streams_are_refused(self):
        for name in ("NUL.hcpblock", "COM1.hcpblock", "ordinary:stream.hcpblock"):
            with self.subTest(name=name), self.assertRaisesRegex(block.BlockError, "managed_volume_path_required"):
                block.volume_path(self.directory / name)

    def test_default_read_only_export_rejects_wire_write(self):
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image) as volume:
            with self.server(volume) as (address, finished):
                with self.connect(address) as client:
                    self.assertFalse(client.info().writable)
                    self.assertEqual(client.read(volume_id, 0), bytes(block.BLOCK_SIZE))
                finished.result(timeout=7)
            with self.server(volume) as (address, finished):
                with self.authenticated_wire(address) as tls:
                    tls.sendall(block.REQUEST.pack(block.OP_WRITE, volume_id.bytes, 0))
                    frame = peer.receive_exact(tls, block.RESPONSE.size, time.monotonic() + 3)
                    status, length = block.RESPONSE.unpack(frame)
                    self.assertNotEqual(status, 0)
                    self.assertEqual(length, 0)
                finished.result(timeout=7)
            self.assertEqual(volume.read(0), bytes(block.BLOCK_SIZE))

    def test_server_rejects_wrong_volume_and_out_of_range_requests(self):
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            for requested_id, lba in ((uuid4(), 0), (volume_id, 4), (volume_id, (1 << 64) - 1)):
                with self.subTest(requested_id=requested_id, lba=lba):
                    with self.server(volume) as (address, finished):
                        with self.authenticated_wire(address) as tls:
                            tls.sendall(block.REQUEST.pack(block.OP_READ, requested_id.bytes, lba))
                            frame = peer.receive_exact(tls, block.RESPONSE.size, time.monotonic() + 3)
                            status, length = block.RESPONSE.unpack(frame)
                            self.assertNotEqual(status, 0)
                            self.assertEqual(length, 0)
                        finished.result(timeout=7)

    def test_classical_only_client_denied_before_block_access(self):
        from test_hcp_usb_peer import classical_only
        block.create_volume(self.image, 4)
        before = self.image.read_bytes()
        context, pin = self.client_context(self.client_identity)
        classical_only(context)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    with self.assertRaises((ssl.SSLError, peer.ProbeError, ConnectionResetError)):
                        with block.open_client(raw, address, context, pin, self.client_approval,
                                               server_name=SERVER_NAME):
                            self.fail("classical client admitted")
                error = finished.exception(timeout=7)
                self.assertIsInstance(error, (ssl.SSLError, peer.ProbeError))
                if isinstance(error, peer.ProbeError):
                    self.assertEqual(str(error), "hybrid_tls_required")
        self.assertEqual(before, self.image.read_bytes())

    def test_different_certificate_with_same_subject_cannot_read_volume(self):
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with self.assertRaises(LINK_FAILURE):
                    with self.connect(address, self.unknown_identity) as client:
                        client.read(volume_id, 0)
                self.assertIsInstance(finished.exception(timeout=7), (ssl.SSLError, peer.ProbeError))

    def test_probe_protocol_cannot_open_block_session_with_approved_identity(self):
        volume_id = block.create_volume(self.image, 4)
        context, pin = self.client_context(self.client_identity, alpn=peer.ALPN)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    with self.assertRaises((ssl.SSLError, peer.ProbeError)):
                        with block.open_client(raw, address, context, pin, self.client_approval,
                                               server_name=SERVER_NAME) as client:
                            client.read(volume_id, 0)
                self.assertIsInstance(finished.exception(timeout=7), (ssl.SSLError, peer.ProbeError))

    def test_truncated_wire_write_preserves_the_existing_block(self):
        original = b"A" * block.BLOCK_SIZE
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            volume.write(1, original)
            with self.server(volume) as (address, finished):
                with self.authenticated_wire(address) as tls:
                    tls.sendall(block.REQUEST.pack(block.OP_WRITE, volume_id.bytes, 1) + b"B" * (block.BLOCK_SIZE // 2))
                self.assertIsInstance(finished.exception(timeout=7), LINK_FAILURE)
        with block.BlockVolume(self.image) as reopened:
            self.assertEqual(reopened.read(1), original)

    def test_successful_remote_write_survives_volume_and_server_restart(self):
        payload = bytes(range(256)) * (block.BLOCK_SIZE // 256)
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with self.connect(address) as client:
                    info = client.info()
                    self.assertEqual(info.volume_id, volume_id)
                    self.assertEqual(info.blocks, 4)
                    self.assertTrue(info.writable)
                    client.write(info.volume_id, 2, payload)
                    client.flush(info.volume_id)
                    self.assertEqual(client.read(info.volume_id, 2), payload)
                finished.result(timeout=7)
        with block.BlockVolume(self.image) as reopened:
            with self.server(reopened) as (address, finished):
                with self.connect(address) as client:
                    info = client.info()
                    self.assertEqual(info.volume_id, volume_id)
                    self.assertEqual(info.blocks, 4)
                    self.assertFalse(info.writable)
                    self.assertEqual(client.read(info.volume_id, 2), payload)
                    self.assertEqual(client.read(info.volume_id, 3), bytes(block.BLOCK_SIZE))
                finished.result(timeout=7)

    def test_storage_sync_failure_never_acknowledges_the_write(self):
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with self.connect(address) as client:
                    with mock.patch.object(block.os, "fsync", side_effect=OSError("test sync failure")):
                        with self.assertRaisesRegex(block.BlockError, "storage_error"):
                            client.write(volume_id, 0, bytes(block.BLOCK_SIZE))
                with self.assertRaisesRegex(block.StorageError, "volume_io_failed"):
                    finished.result(timeout=7)

    def test_open_volume_cannot_be_opened_by_a_second_server(self):
        block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True):
            with self.assertRaises((block.BlockError, OSError)):
                with block.BlockVolume(self.image, writable=True):
                    self.fail("second writer obtained the backing volume")

    def test_revocation_after_authentication_prevents_writes(self):
        volume_id = block.create_volume(self.image, 4)
        with block.BlockVolume(self.image, writable=True) as volume:
            with self.server(volume) as (address, finished):
                with self.connect(address) as client:
                    self.assertTrue(client.info().writable)
                    self.server_approval.unlink()
                    with self.assertRaises(LINK_FAILURE):
                        client.write(volume_id, 1, b"B" * block.BLOCK_SIZE)
                self.assertIsInstance(finished.exception(timeout=7), LINK_FAILURE)
            self.assertEqual(volume.read(1), bytes(block.BLOCK_SIZE))


if __name__ == "__main__":
    unittest.main()
