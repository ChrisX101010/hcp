"""Failure injection on disposable files. No USB device required."""
from pathlib import Path
from unittest import TestCase, mock
import json
import os
import tempfile
import uuid
import hcp_usb_smb_capacity as c


class Commit(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.share = self.base / "share"
        self.share.mkdir()
        self.uid = uuid.uuid4()
        self.manifest = self.base / "run.json"
        self.pending = self.base / "run.json.pending"
        self.start = c.manifest_start(self.uid, 8195, 8195)
        (self.share / c.MARKER_NAME).write_bytes((str(self.uid)+"\n").encode())

    def write(self):
        return c.write_capacity(self.share, self.manifest, self.uid, 8195, 8195)

    def test_failed_final_sync(self):
        fsync = os.fsync
        calls = []
        def fail(fd):
            calls.append(fd)
            if len(calls) == 3:
                raise OSError("manifest sync failed")
            fsync(fd)
        with mock.patch.object(c.os, "fsync", side_effect=fail):
            with self.assertRaisesRegex(OSError, "manifest sync failed"):
                self.write()
        self.assertFalse(self.manifest.exists())
        self.assertTrue(self.pending.is_file())
        for path in (self.manifest, self.pending):
            with self.assertRaises(c.CapacityError):
                c.read_manifest(path, self.start)

    def test_pending_is_never_overwritten(self):
        self.pending.write_bytes(b"old")
        with self.assertRaises(FileExistsError):
            self.write()
        self.assertEqual(self.pending.read_bytes(), b"old")
        self.assertFalse((self.share / c.PAYLOAD_NAME).exists())

    def test_racing_manifest(self):
        sync = c.sync
        def race(file):
            sync(file)
            if not self.manifest.exists():
                self.manifest.write_bytes(b"unrelated")
        with mock.patch.object(c, "sync", side_effect=race):
            with self.assertRaises(FileExistsError):
                self.write()
        self.assertEqual(self.manifest.read_bytes(), b"unrelated")

    def test_duplicate_or_float(self):
        self.write()
        raw = self.manifest.read_bytes()
        for changed in (raw.replace(b'"result":', b'"result":null,"result":'),
                        raw.replace(b'8195', b'8195.0', 1)):
            self.manifest.write_bytes(changed)
            with self.assertRaises(c.CapacityError):
                c.read_manifest(self.manifest, self.start)

    def test_short_manifest_write(self):
        out = mock.Mock()
        out.write.return_value = 1
        with self.assertRaisesRegex(c.CapacityError, 'short_manifest_write'):
            c.save_manifest_part(out, b'', {}, b'')

    def test_final_with_pending_is_ambiguous(self):
        self.write()
        self.pending.touch()
        with self.assertRaises(c.CapacityError):
            c.read_manifest(self.manifest, self.start)

    def test_pending_appears_during_verify(self):
        from argparse import Namespace
        self.write()
        args = Namespace(mode="verify", size="smoke", drive="X:", manifest="result.json",
                         run_id=str(self.uid), data_directory=None)
        original = c.read_capacity

        def late(*params):
            result = original(*params)
            self.pending.touch()
            return result

        with (mock.patch.dict(c.SIZES, smoke=8195),
              mock.patch.object(c, "windows_share", return_value=self.share),
              mock.patch.object(c, "windows_manifest", return_value=self.manifest),
              mock.patch.object(c, "read_capacity", late)):
            with self.assertRaisesRegex(c.CapacityError, "invalid_manifest"):
                c.run(args)
