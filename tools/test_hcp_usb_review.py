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
            self.put(label, dict(schema=c.SCHEMA, mode=mode, run_id=str(uid), event=event,
                                 bytes=n, sha256=digest, target_bytes=8195, allocated_bytes=12288))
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
