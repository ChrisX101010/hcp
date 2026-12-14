"""Run with python -I -B -m unittest discover -s tools -p test_hcp_usb_peer.py."""

import contextlib
import hashlib
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import hcp_usb_peer as probe


GIT_OPENSSL = Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe")


def classical_only(ctx):
    if hasattr(ctx, "set_groups"):
        ctx.set_groups("P-256")
    else:
        ctx.set_ecdh_curve("prime256v1")


class UsbPeerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        openssl = os.environ.get("HCP_TEST_OPENSSL")
        if not openssl:
            if sys.platform == "win32" and GIT_OPENSSL.is_file():
                openssl = str(GIT_OPENSSL)
            else:
                openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("OpenSSL is required for temporary test identities")

        fixture_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(fixture_dir.cleanup)
        cls.openssl = openssl
        cls.fixtures = Path(fixture_dir.name)
        cls.phone = cls.certificate("phone", probe.SERVER_NAME, "serverAuth")
        cls.host = cls.certificate("host", "windows.hcp-usb.test", "clientAuth")
        cls.unknown = cls.certificate("unknown", "windows.hcp-usb.test", "clientAuth")
        cls.other_phone = cls.certificate("other", "other.hcp-usb.test", "serverAuth")
        cls.host_approval = cls.approve_certificate("host", cls.host[0])
        cls.phone_approval = cls.approve_certificate("phone", cls.phone[0])
        cls.other_phone_approval = cls.approve_certificate("other-phone", cls.other_phone[0])

    @classmethod
    def approve_certificate(cls, label, certificate):
        der = ssl.PEM_cert_to_DER_cert(certificate.read_text(encoding="ascii"))
        approval = cls.fixtures / f"{label}.approval"
        approval.write_bytes(hashlib.sha256(der).hexdigest().encode("ascii") + b"\n")
        return approval

    @classmethod
    def certificate(cls, label, name, usage):
        cert = cls.fixtures / f"{label}.pem"
        key = cls.fixtures / f"{label}.key"
        subprocess.run(
            [cls.openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-noenc", "-x509", "-days", "1", "-sha256", "-subj", f"/CN={name}",
             "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
             "-addext", f"extendedKeyUsage={usage}", "-addext", f"subjectAltName=DNS:{name}",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        return cert, key

    def contexts(self, phone=None, host=None):
        phone_identity = phone or self.phone
        host_identity = host or self.host
        phone_approval = self.other_phone_approval if phone else self.phone_approval
        server, host_pin = probe.tls_context(True, *phone_identity, self.host[0], self.host_approval)
        client, phone_pin = probe.tls_context(False, *host_identity, phone_identity[0], phone_approval)
        return server, host_pin, client, phone_pin, self.host_approval, phone_approval

    def exchange(self, server, host_pin, client, phone_pin, host_approval, phone_approval,
                 expected_failure=None, server_name=probe.SERVER_NAME):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            with contextlib.redirect_stdout(io.StringIO()), ThreadPoolExecutor(max_workers=1) as worker:
                service = worker.submit(probe.listen, listener, "127.0.0.1", server, host_pin, 2, host_approval)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    if expected_failure is None:
                        probe.run_probe(raw, listener.getsockname(), client, phone_pin, phone_approval,
                                        server_name=server_name)
                    else:
                        error, reason = expected_failure
                        with self.assertRaisesRegex(error, reason) as caught:
                            probe.run_probe(raw, listener.getsockname(), client, phone_pin, phone_approval,
                                            server_name=server_name)
                        if error == (OSError, probe.ProbeError) and isinstance(caught.exception, probe.ProbeError):
                            self.assertEqual(str(caught.exception), "incomplete_probe")
                return service.result(timeout=3)

    def assert_probe_rejected(self, contexts, error, reason):
        with mock.patch.object(probe, "digest", wraps=probe.digest) as digest:
            result = self.exchange(*contexts, expected_failure=(error, reason))
        self.assertEqual(result, (False, 1))
        digest.assert_not_called()

    def test_classical_only_peer_is_denied_in_both_roles(self):
        for side in (0, 2):
            with self.subTest(side=side):
                contexts = self.contexts()
                classical_only(contexts[side])
                with mock.patch.object(probe, "digest", wraps=probe.digest) as digest:
                    self.assertEqual(self.exchange(
                        *contexts, expected_failure=((ssl.SSLError, probe.ProbeError, ConnectionResetError), "hybrid_tls_required|SSL|TLS|alert|reset")
                    ), (False, 1))
                    digest.assert_not_called()

    def test_group_unavailable_is_denied(self):
        from types import SimpleNamespace
        conn = SimpleNamespace(version=lambda: "TLSv1.3")
        with self.assertRaisesRegex(probe.ProbeError, "hybrid_tls_required"):
            probe.require_hybrid(conn)
        conn._hcp_group = probe.HYBRID_ID
        for name in (None, "X25519", "prime256v1", 4588):
            conn.group = lambda: name
            with self.assertRaisesRegex(probe.ProbeError, "hybrid_tls_required"):
                probe.require_hybrid(conn)
        conn.group = lambda: "X25519MLKEM768"
        probe.require_hybrid(conn)
        conn.version = lambda: "TLSv1.2"
        with self.assertRaises(probe.ProbeError):
            probe.require_hybrid(conn)

    def test_unsupported_runtime_is_denied(self):
        with mock.patch.object(ssl, "OPENSSL_VERSION_INFO", (3, 0, 0)):
            with self.assertRaisesRegex(probe.ProbeError, "hybrid_tls_unavailable"):
                self.contexts()

    def test_hello_bounds_and_stale_observation(self):
        from types import SimpleNamespace
        def hello(extensions):
            body = b"\x03\x03" + bytes(32) + b"\x00\x13\x01\x00"
            body += len(extensions).to_bytes(2, "big") + extensions
            return b"\x02" + len(body).to_bytes(3, "big") + body

        share = b"\x00\x33\x04\x64\x11\xec\x04\x60" + bytes(1120)
        valid = hello(share)
        self.assertEqual(probe.server_group(valid), probe.HYBRID_ID)
        for end in range(len(valid)):
            self.assertIsNone(probe.server_group(valid[:end]))
        for ext in (b"", share + share, share[:-1], share + b"x", share[:6],
                    b"\x00\x33\x00\x05\x11\xec\x00\x01x"):
            self.assertIsNone(probe.server_group(hello(ext)))
        stream = SimpleNamespace(server_side=False)
        probe.observe_group(stream, "read", None, 22, 2, valid)
        self.assertEqual(stream._hcp_group, probe.HYBRID_ID)
        probe.observe_group(stream, "read", None, 22, 2, hello(b""))
        self.assertIsNone(stream._hcp_group)
        probe.observe_group(stream, "write", None, 22, 2, valid)
        self.assertIsNone(stream._hcp_group)

    def test_matching_peers_complete_the_proof(self):
        with mock.patch.object(probe, "digest", wraps=probe.digest) as digest:
            result = self.exchange(*self.contexts())
        self.assertEqual(result, (True, 0))
        self.assertEqual(digest.call_count, 2)

    def test_unknown_client_with_same_subject_is_rejected(self):
        # TLS rejection may surface as EOF on Windows. Require the server's
        # certificate verdict as well as the failed client exchange.
        with mock.patch.object(probe, "output", wraps=probe.output) as output:
            self.assert_probe_rejected(
                self.contexts(host=self.unknown), (OSError, probe.ProbeError), ".+"
            )
        output.assert_called_once_with(
            "peer_rejected", reason="peer_certificate_rejected", resource_grants=0
        )

    def test_server_pin_is_enforced_even_when_certificate_is_trusted(self):
        server, host_pin, client, _, host_approval, _ = self.contexts()
        wrong_pin = b"\0" * 32
        wrong_approval = self.fixtures / "wrong-pin-check.approval"
        wrong_approval.write_bytes(wrong_pin.hex().encode("ascii") + b"\n")
        self.assert_probe_rejected(
            (server, host_pin, client, wrong_pin, host_approval, wrong_approval),
            probe.ProbeError, "peer_pin_mismatch",
        )

    def test_wrong_server_name_is_rejected_even_when_certificate_is_trusted(self):
        self.assert_probe_rejected(self.contexts(phone=self.other_phone), ssl.SSLCertVerificationError, "Hostname mismatch")

    def test_other_device_name_succeeds_with_explicit_name_and_matching_approval(self):
        self.assertEqual(
            self.exchange(*self.contexts(phone=self.other_phone), server_name="other.hcp-usb.test"),
            (True, 0),
        )

    def test_expired_certificate_is_rejected_even_if_approved(self):
        expired = self.fixtures / "expired-phone.pem"
        request = self.fixtures / "expired-phone.csr"
        config = self.fixtures / "expired-phone.cnf"
        (self.fixtures / "expired.index").write_text("", encoding="ascii")
        (self.fixtures / "expired.serial").write_text("01\n", encoding="ascii")
        config.write_text(
            "[ca]\ndefault_ca = fixture\n"
            "[fixture]\ndatabase = expired.index\nnew_certs_dir = .\nserial = expired.serial\n"
            "default_md = sha256\npolicy = subject\nx509_extensions = server\n"
            "[subject]\ncommonName = supplied\n"
            "[server]\nbasicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n"
            f"subjectAltName = DNS:{probe.SERVER_NAME}\n",
            encoding="ascii",
        )
        subprocess.run(
            [self.openssl, "req", "-new", "-key", str(self.phone[1]),
             "-subj", f"/CN={probe.SERVER_NAME}", "-out", str(request)],
            check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        subprocess.run(
            [self.openssl, "ca", "-batch", "-notext", "-selfsign", "-config", str(config),
             "-keyfile", str(self.phone[1]), "-cert", str(self.phone[0]), "-in", str(request),
             "-startdate", "20000101000000Z", "-enddate", "20000102000000Z", "-out", str(expired)],
            cwd=self.fixtures, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        approval = self.approve_certificate("expired-phone", expired)
        server, host_pin = probe.tls_context(True, expired, self.phone[1], self.host[0], self.host_approval)
        client, phone_pin = probe.tls_context(False, *self.host, expired, approval)
        self.assert_probe_rejected(
            (server, host_pin, client, phone_pin, self.host_approval, approval),
            ssl.SSLCertVerificationError, "certificate has expired",
        )

    def test_wrong_alpn_is_rejected(self):
        contexts = self.contexts()
        client = contexts[2]
        client.set_alpn_protocols(["another/1"])
        self.assert_probe_rejected(contexts, probe.ProbeError, "unexpected_tls_session")

    def test_revoked_peer_approval_prevents_connection(self):
        approval = self.fixtures / "revoked-peer.approval"
        approval.write_bytes(self.phone_approval.read_bytes())
        client, phone_pin = probe.tls_context(False, *self.host, self.phone[0], approval)
        approval.unlink()
        raw = mock.Mock(spec=socket.socket)
        with self.assertRaisesRegex(probe.ProbeError, "peer_approval_missing"):
            probe.run_probe(raw, ("127.0.0.1", 12345), client, phone_pin, approval)
        raw.connect.assert_not_called()

    def test_revocation_after_handshake_prevents_server_response(self):
        approval = self.fixtures / "revoked-after-handshake.approval"
        approval.write_bytes(self.host_approval.read_bytes())
        _, host_pin = probe.tls_context(True, *self.phone, self.host[0], approval)
        context = mock.Mock(spec=ssl.SSLContext)
        stream = context.wrap_socket.return_value = mock.MagicMock(spec=ssl.SSLSocket)
        stream.__enter__.return_value = stream

        def revoke_after_read(*_args):
            approval.unlink()
            return bytes(probe.CHALLENGE_LENGTH)

        with mock.patch.object(probe, "authenticate"), \
                mock.patch.object(probe, "receive_exact", side_effect=revoke_after_read):
            with self.assertRaisesRegex(probe.ProbeError, "peer_approval_missing"):
                probe.reply(mock.Mock(spec=socket.socket), context, host_pin, 0, approval)
        stream.sendall.assert_not_called()

    def test_tls_context_refuses_peer_without_matching_operator_approval(self):
        missing = self.fixtures / "missing-peer.approval"
        with self.assertRaisesRegex(probe.ProbeError, "peer_approval_missing"):
            probe.tls_context(False, *self.host, self.phone[0], missing)
        with self.assertRaisesRegex(probe.ProbeError, "peer_approval_mismatch"):
            probe.tls_context(False, *self.host, self.phone[0], self.other_phone_approval)

    def test_approval_rejects_malformed_or_extra_records(self):
        approval = self.fixtures / "malformed.approval"
        pin = hashlib.sha256(b"only the approved fingerprint matches").digest()
        correct = pin.hex().encode("ascii") + b"\n"
        bad_records = (b"", b"x" * 64 + b"\n", correct + correct, correct + b"\0", b"0" * 513)
        for record in bad_records:
            with self.subTest(size=len(record)):
                approval.write_bytes(record)
                with self.assertRaisesRegex(probe.ProbeError, "peer_approval_invalid"):
                    probe.require_peer_approval(approval, pin)

    def test_rejection_budget_is_global_to_listener_and_caps_attempts(self):
        server, host_pin, _, _, host_approval, _ = self.contexts()
        listener = mock.Mock(spec=socket.socket)
        listener.accept.return_value = mock.MagicMock(spec=socket.socket), ("127.0.0.2", 12345)
        report = io.StringIO()
        with mock.patch.object(probe, "pace_rejection") as pace, contextlib.redirect_stdout(report):
            result = probe.listen(listener, "127.0.0.1", server, host_pin, 2, host_approval)
        self.assertEqual(probe.MAX_ATTEMPTS, 8)
        self.assertEqual(listener.accept.call_count, probe.MAX_ATTEMPTS)
        self.assertEqual(result, (False, probe.MAX_ATTEMPTS))
        self.assertEqual(len(report.getvalue().splitlines()), probe.MAX_ATTEMPTS)
        self.assertEqual(pace.call_args_list[0].args[0], 1)

    def test_rejection_pacing_backs_off_with_a_cap_and_respects_deadline(self):
        with mock.patch.object(probe.time, "monotonic", return_value=10), \
                mock.patch.object(probe.time, "sleep") as sleep:
            for rejection in range(1, 6):
                probe.pace_rejection(rejection, 20)
            probe.pace_rejection(5, 10.125)
            probe.pace_rejection(5, 9)
        self.assertEqual(sleep.call_args_list, [mock.call(delay) for delay in (0.25, 0.5, 1, 2, 2, 0.125)])

    def test_rejection_log_reports_a_code_without_peer_or_exception_details(self):
        server, host_pin, _, _, host_approval, _ = self.contexts()
        listener = mock.Mock(spec=socket.socket)
        listener.accept.side_effect = [(mock.MagicMock(spec=socket.socket), ("127.0.0.1", 12345)), TimeoutError()]
        report = io.StringIO()
        with mock.patch.object(probe, "reply", side_effect=OSError("private detail at 127.0.0.1")), \
                mock.patch.object(probe, "pace_rejection"), contextlib.redirect_stdout(report):
            result = probe.listen(listener, "127.0.0.1", server, host_pin, 2, host_approval)
        self.assertEqual(result, (False, 1))
        log = report.getvalue()
        message = json.loads(log)
        self.assertEqual(message["event"], "peer_rejected")
        self.assertEqual(message["resource_grants"], 0)
        self.assertRegex(message["reason"], r"\A[a-z_]+\Z")
        self.assertNotIn("private detail", log)
        self.assertNotIn("127.0.0.1", log)
        self.assertNotIn("12345", log)
        self.assertNotIn(host_pin.hex(), log)
        self.assertNotIn(host_approval.name, log)

    def test_private_on_link_endpoints(self):
        self.assertEqual(probe.link_peer("192.168.5.7", "192.168.5.9", 24), ("192.168.5.7", "192.168.5.9"))
        self.assertEqual(probe.link_peer("10.20.30.0", "10.20.30.1", 31), ("10.20.30.0", "10.20.30.1"))

    def test_link_checks_reject_unsafe_or_invalid_addresses(self):
        cases = (
            ("192.168.5.7", "8.8.8.8", "private_ipv4_required"),
            ("192.168.5.7", "192.168.6.1", "peer_must_be_on_local_subnet"),
            ("192.168.5.7", "192.168.5.7", "peer_must_be_on_local_subnet"),
            ("192.168.5.7", "192.168.5.0", "invalid_link_address"),
            ("192.168.5.7", "192.168.5.255", "invalid_link_address"),
            ("192.168.5.7", "phone.local", "invalid_link_address"),
        )
        for source, target, reason in cases:
            with self.subTest(target=target), self.assertRaisesRegex(probe.ProbeError, reason):
                probe.link_peer(source, target, 24)


if __name__ == "__main__":
    unittest.main()
