"""Local policy tests with temporary data only."""
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import check_usb_suite as suite
import hcp_usb_peer as peer


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "approval"
        self.pin = bytes(range(32))
        self.path.write_bytes(self.pin.hex().encode("ascii"))

    def test_single_file_crlf(self):
        self.path.write_bytes(self.path.read_bytes() + b"\r\n")
        peer.require_peer_approval(self.path, self.pin)

    def test_reject_hard_link(self):
        os.link(self.path, self.path.with_suffix(".copy"))
        with self.assertRaisesRegex(peer.ProbeError, "peer_approval_invalid"):
            peer.require_peer_approval(self.path, self.pin)

    def test_reject_special_files_before_open(self):
        for mode, flags in [(stat.S_IFLNK, 0), (stat.S_IFIFO, 0),
                            (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT)]:
            info = SimpleNamespace(st_mode=mode, st_nlink=1, st_size=64, st_file_attributes=flags)
            with patch.object(os, "lstat", return_value=info), patch.object(os, "open") as opener:
                with self.assertRaisesRegex(peer.ProbeError, "peer_approval_invalid"):
                    peer.require_peer_approval(self.path, self.pin)
                opener.assert_not_called()

    def test_changed_identity(self):
        other = self.path.with_suffix(".other")
        other.write_bytes(self.path.read_bytes())
        with patch.object(os, "fstat", return_value=other.stat()):
            with self.assertRaisesRegex(peer.ProbeError, "peer_approval_invalid"):
                peer.require_peer_approval(self.path, self.pin)


class InventoryTests(unittest.TestCase):
    def test_replace_test_same_count(self):
        with self.assertRaises(SystemExit):
            suite.require_inventory(["a", "b"], ["a", "c"])

    def test_duplicate_and_empty(self):
        for expected, found in [([], []), (["a", "a"], ["a", "a"]), (["a", "b"], ["a", "a"])]:
            with self.assertRaises(SystemExit):
                suite.require_inventory(expected, found)


class CandidateRuntimeTests(unittest.TestCase):
    def test_windows_openssl_floors(self):
        from check_ci_tls import windows_library_allowed
        for major, minor, patch in [(3, 5, 10), (3, 6, 5), (4, 0, 4), (4, 1, 1)]:
            self.assertTrue(windows_library_allowed((major, minor, 0, patch, 0)))
            self.assertFalse(windows_library_allowed((major, minor, 0, patch - 1, 0)))
        self.assertFalse(windows_library_allowed((5, 0, 0, 10, 0)))

    def test_windows_openssl_cpython_layout(self):
        from check_ci_tls import windows_library_allowed
        # CPython 3.15.3 linked to OpenSSL 3.5.10 on windows-2025.
        self.assertTrue(windows_library_allowed((3, 5, 0, 10, 0)))
        self.assertFalse(windows_library_allowed((3, 5, 0, 9, 0)))

    def test_windows_openssl_ambiguous_versions_rejected(self):
        from check_ci_tls import windows_library_allowed
        for version in ((3, 5, 10), (3, 5, 10, 0, 0), (3, 5, 0, 10, 1),
                        (3, 5, 0, 10), (3, 5, 0, 10, 0, 0)):
            with self.subTest(version=version):
                self.assertFalse(windows_library_allowed(version))
