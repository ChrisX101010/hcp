"""Offline checks for the mounted-share capacity workload."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from uuid import uuid4

import hcp_usb_smb_capacity as capacity


class CapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hcp-smb-capacity-")
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.share = directory / "share"
        self.share.mkdir()
        self.manifest = directory / "run.json"
        self.run_id = uuid4()
        (self.share / capacity.MARKER_NAME).write_bytes(f"{self.run_id}\n".encode("ascii"))
        self.payload = self.share / capacity.PAYLOAD_NAME
        self.size = 8195
        chunk_size = mock.patch.object(capacity, "CHUNK_BYTES", 4096)
        chunk_size.start()
        self.addCleanup(chunk_size.stop)

    def write(self):
        return capacity.write_capacity(self.share, self.manifest, self.run_id, self.size, self.size)

    def test_exact_size_digest_and_readback(self):
        expected = self.write()
        self.assertEqual(self.payload.stat().st_size, self.size)
        self.assertEqual(expected["sha256"], hashlib.sha256(self.payload.read_bytes()).hexdigest())
        start = capacity.manifest_start(self.run_id, self.size, self.size)
        self.assertEqual(capacity.read_manifest(self.manifest, start), expected)
        self.assertEqual(capacity.read_capacity(self.share, self.run_id, self.size), expected)
        with self.payload.open("r+b") as stream:
            stream.seek(self.size - 1)
            original = stream.read(1)
            stream.seek(self.size - 1)
            stream.write(bytes([original[0] ^ 1]))
        with self.assertRaisesRegex(capacity.CapacityError, "payload_content_mismatch"):
            capacity.read_capacity(self.share, self.run_id, self.size)

    def test_existing_files_and_wrong_marker_cannot_start_a_write(self):
        with self.assertRaisesRegex(capacity.CapacityError, "run_marker_mismatch"):
            capacity.write_capacity(self.share, self.manifest, uuid4(), self.size, self.size)
        self.assertFalse(self.manifest.exists())
        existing = b"existing data"
        self.manifest.write_bytes(existing)
        with self.assertRaises(FileExistsError):
            self.write()
        self.assertEqual(self.manifest.read_bytes(), existing)
        self.assertFalse(self.payload.exists())
        self.payload.write_bytes(existing)
        with self.assertRaisesRegex(capacity.CapacityError, "unexpected_share_contents"):
            self.write()
        self.assertEqual(self.payload.read_bytes(), existing)

    def test_sync_failure_cannot_finish_manifest(self):
        real_fsync = os.fsync

        def fail_payload_sync(descriptor):
            if os.fstat(descriptor).st_size == self.size:
                raise OSError("injected sync failure")
            real_fsync(descriptor)

        with mock.patch.object(capacity.os, "fsync", side_effect=fail_payload_sync):
            with self.assertRaisesRegex(OSError, "injected sync failure"):
                self.write()
        start = capacity.manifest_start(self.run_id, self.size, self.size)
        with self.assertRaisesRegex(capacity.CapacityError, "invalid_manifest"):
            capacity.read_manifest(self.manifest, start)
        with self.assertRaisesRegex(capacity.CapacityError, "unexpected_share_contents"):
            self.write()

    def test_empty_file_cannot_prove_interruption_during_write(self):
        self.payload.touch()
        with self.assertRaisesRegex(capacity.CapacityError, "payload_size_mismatch"):
            capacity.read_capacity(self.share, self.run_id, self.size, unfinished=True)

    def test_completed_file_cannot_prove_interruption_during_write(self):
        self.write()
        with self.assertRaisesRegex(capacity.CapacityError, "payload_size_mismatch"):
            capacity.read_capacity(self.share, self.run_id, self.size, unfinished=True)

    def test_unfinished_full_run_checks_nonempty_prefix_and_rejects_corruption(self):
        total = capacity.SIZES["full"]
        count = self.size - 2
        self.payload.write_bytes(b"".join(capacity.data_chunks(self.run_id, count)))
        prefix = capacity.read_capacity(self.share, self.run_id, total, unfinished=True)
        self.assertEqual(prefix["bytes"], count)
        with self.payload.open("r+b") as stream:
            byte = stream.read(1)
            stream.seek(0)
            stream.write(bytes([byte[0] ^ 1]))
        with self.assertRaisesRegex(capacity.CapacityError, "payload_content_mismatch"):
            capacity.read_capacity(self.share, self.run_id, total, unfinished=True)

    def test_partial_prefix_can_be_reconciled_without_writes(self):
        prefix_size = self.size - 2
        expected = capacity.write_capacity(self.share, self.manifest, self.run_id, self.size, prefix_size)
        self.assertEqual(capacity.read_capacity(self.share, self.run_id, self.size, unfinished=True), expected)
        with self.assertRaisesRegex(capacity.CapacityError, "payload_size_mismatch"):
            capacity.read_capacity(self.share, self.run_id, self.size)
        start = capacity.manifest_start(self.run_id, self.size, prefix_size)
        self.assertEqual(capacity.read_manifest(self.manifest, start), expected)


if __name__ == "__main__":
    unittest.main()
