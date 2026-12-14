import hashlib
import json
import tempfile
from pathlib import Path
from unittest import TestCase, mock
from uuid import uuid4
import hcp_usb_review as gate
import hcp_usb_smb_capacity as c


class Review(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patch = mock.patch.object(gate, "SIZE", 8195)
        patch.start()
        self.addCleanup(patch.stop)
        self.full = uuid4()
        self.short = uuid4()
        for label, (mode, event) in gate.EVENTS.items():
            uid, n = (self.short, 123) if label == 'interrupted' else (self.full, 8195)
            digest = hashlib.sha256(b''.join(c.data_chunks(uid, n))).hexdigest()
            row = dict(schema=c.SCHEMA, mode=mode, run_id=str(uid), event=event,
                       bytes=n, sha256=digest, target_bytes=8195)
            if label in ("phone", "interrupted"):
                row["allocated_bytes"] = 12288
            self.put(label, row)
        self.put("full", dict(plan=c.manifest_start(self.full,8195,8195),
                              result=dict(bytes=8195,sha256=digest)))
        self.pending = self.root / "aborted.json.pending"
        with self.pending.open("xb") as f:
            c.save_manifest_part(f, b'{"plan":', c.manifest_start(self.short,8195,8195), b',\n')

    def put(self, label, value):
        (self.root / (label + ".json")).write_bytes((json.dumps(value)+"\n").encode())

    def test_review_only(self):
        self.assertIs(gate.review(self.root)["release"],False)

    def test_wrong_runs_and_types(self):
        for label, key, value in [('read','run_id',str(uuid4())), ('interrupted','bytes',0),
                                  ('interrupted','run_id',str(self.full)), ('write','bytes',8195.0),
                                  ('phone','allocated_bytes',12),('read','sha256','f'*64),
                                  ('interrupted','mode','inspect-partial')]:
            row = json.loads((self.root/(label+'.json')).read_bytes())
            self.put(label,{**row,key:value})
            with self.subTest(label=label,key=key), self.assertRaises(ValueError):
                gate.review(self.root)
            self.put(label,row)

    def test_forged_matching_hashes(self):
        for label in ('full','write','phone','read'):
            row = json.loads((self.root/(label+'.json')).read_bytes())
            row.get('result',row)['sha256']='a'*64
            self.put(label,row)
        with self.assertRaises(ValueError):
            gate.review(self.root)

    def test_final_after_interruption(self):
        self.put("aborted", {})
        with self.assertRaises(ValueError):
            gate.review(self.root)

    def test_completed_pending(self):
        self.pending.write_bytes(self.pending.read_bytes()+b'"result":{} }')
        with self.assertRaises(ValueError):
            gate.review(self.root)

    def test_conflicting_full_pending(self):
        (self.root / "full.json.pending").touch()
        with self.assertRaises(ValueError):
            gate.review(self.root)

    def test_bad_prefix_digest_before_streaming(self):
        row = json.loads((self.root / "interrupted.json").read_bytes())
        self.put("interrupted", {**row, "sha256": "invalid"})
        with mock.patch.object(c, "data_chunks") as chunks:
            with self.assertRaises(ValueError):
                gate.review(self.root)
            chunks.assert_not_called()

    def test_late_manifest_conflict(self):
        original = c.data_chunks

        def late(uid, size):
            yield from original(uid, size)
            (self.root / "aborted.json").touch()

        with mock.patch.object(c, "data_chunks", late), self.assertRaises(ValueError):
            gate.review(self.root)

    def test_unexpected_release_flag(self):
        row = json.loads((self.root / "read.json").read_bytes())
        self.put("read", {**row, "release": True})
        with self.assertRaises(ValueError):
            gate.review(self.root)

    def test_changed_evidence_during_hash(self):
        original = c.data_chunks
        for path in self.root.iterdir():
            before = path.read_bytes()

            def late(uid, size):
                yield from original(uid, size)
                path.write_bytes(before + b' ')

            with self.subTest(path=path.name), mock.patch.object(c, "data_chunks", late):
                with self.assertRaises(ValueError):
                    gate.review(self.root)
            path.write_bytes(before)

    def test_oversized_input(self):
        (self.root / "write.json").write_bytes(b' ' * 4097)
        with self.assertRaises(ValueError):
            gate.review(self.root)


class Rehearsal(TestCase):
    def test_fixed_drive_cannot_be_used_as_remote_share(self):
        import sys
        from types import SimpleNamespace

        # Exercise the real policy on every host, outside the CLI fixture.
        with (mock.patch.object(c, "os", SimpleNamespace(name="nt")),
              mock.patch.object(c, "drive_type", return_value=c.DRIVE_FIXED) as lookup):
            with self.assertRaisesRegex(c.CapacityError, "mapped_drive_required"):
                c.windows_share("x:")
            lookup.assert_called_once_with("X:\\")

        if sys.platform == "win32":
            with tempfile.TemporaryDirectory() as tmp:
                drive = Path(tmp).resolve().drive
                self.assertEqual(c.drive_type(drive + "\\"), c.DRIVE_FIXED)
                with self.assertRaisesRegex(c.CapacityError, "mapped_drive_required"):
                    c.windows_share(drive)


    def test_local_interruption_then_fresh_run(self):
        import contextlib
        import io
        import sys
        linux = sys.platform.startswith("linux")

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            original = c.data_chunks

            def broken(uid, n):
                yield next(original(uid, n))
                raise OSError("injected interruption")

            for name in ("aborted", "full"):
                root = folder / name
                share = root / "share"
                share.mkdir(parents=True)
                (root / "mode").write_bytes(b"smoke\n")
                (root / "run.lock").touch()
                uid = uuid4()
                (share / c.MARKER_NAME).write_bytes((str(uid) + "\n").encode())
                manifest = folder / (name + ".json")

                def record(mode, label=None):
                    args = [mode, "--run-id", str(uid), "--size", "smoke"]
                    if mode in c.WINDOWS_MODES:
                        args.extend(["--drive", "X:", "--manifest", str(manifest)])
                    else:
                        args.extend(["--data-directory", str(share)])
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        code = c.main(args)
                    if label is None:
                        self.assertEqual(code, 1)
                        self.assertEqual(json.loads(output.getvalue())["event"], "capacity_incomplete")
                    else:
                        self.assertEqual(code, 0, output.getvalue())
                        (folder / (label + ".json")).write_bytes(output.getvalue().encode("ascii"))

                # Redirect Windows path resolution only. Exercise the actual CLI,
                # manifest lifecycle, inspection lock and local payload writes.
                with (mock.patch.object(c, "windows_share", return_value=share),
                      mock.patch.object(c, "windows_manifest", return_value=manifest)):
                    if name == "aborted":
                        with mock.patch.object(c, "data_chunks", broken):
                            record("write")
                        record("verify")
                        self.assertFalse(manifest.exists())
                        self.assertTrue(manifest.with_suffix(".json.pending").is_file())
                        self.assertEqual((share / c.PAYLOAD_NAME).stat().st_size, c.CHUNK_BYTES)
                        record("write")  # Cannot overwrite an interrupted run.
                        if linux:
                            record("inspect-unfinished", "interrupted")
                        elif sys.platform == "win32":
                            with self.assertRaisesRegex(c.CapacityError, "local_lab_share_required"):
                                c.inspection_share(str(share))
                    else:
                        record("write", "write")
                        record("verify", "read")
                        written = json.loads((folder / "write.json").read_bytes())
                        verified = json.loads((folder / "read.json").read_bytes())
                        self.assertEqual(verified["bytes"], c.SIZES["smoke"])
                        self.assertEqual(verified["sha256"], written["sha256"])
                        if linux:
                            record("inspect", "phone")
                        else:
                            # Client evidence alone cannot qualify physical storage.
                            with self.assertRaises((ValueError, OSError)):
                                gate.review(folder)
                            with (share / c.PAYLOAD_NAME).open("r+b") as payload:
                                payload.truncate(c.SIZES["smoke"] - 1)
                            record("verify")
                            return

            with self.assertRaises(ValueError):
                gate.review(folder)  # Real gate must never accept a smoke run.
            with mock.patch.object(gate, "SIZE", c.SIZES["smoke"]):
                report = gate.review(folder)
            self.assertEqual(report["prefix_bytes"], c.CHUNK_BYTES)
            self.assertFalse(report["release"])
            self.assertFalse(report["physical_origin_verified"])
