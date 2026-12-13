"""Synthetic stream tests only. No network account or cloud SDK required."""
from hashlib import sha256
from io import BytesIO
from unittest import TestCase, mock
from storage_lab.object_readback import CHUNK, MAX_BYTES, Reference, verify_download


DATA = bytes(range(256)) * 4097


def reference(provider="s3", version="version-A", size=len(DATA)):
    return Reference(provider, "namespace/object", version, size, sha256(DATA).hexdigest())


class Readback(TestCase):
    def verify(self, stream, ref):
        return verify_download(stream, ref, provider=ref.provider, object_id=ref.object_id,
                               version=ref.version)

    def test_four_reference_types_and_short_reads(self):
        class Reader(BytesIO):
            def read(self, size):
                if not 0 < size <= CHUNK:
                    raise AssertionError("unbounded read")
                return super().read(min(1023, size))
        for provider, version in (("s3", "A"), ("gcs", "123456"),
                                  ("azure", "2026-10-10T10:10:10Z"), ("local", "v2")):
            with self.subTest(provider=provider):
                result = self.verify(Reader(DATA), reference(provider, version))
                self.assertEqual(result, dict(event="stream_verified", bytes=len(DATA), resource_grants=0))

    def test_wrong_reference_stops_before_read(self):
        for p, obj, v in (("azure", "namespace/object", "version-A"),
                          ("s3", "other/object", "version-A"), ("s3", "namespace/object", "older")):
            stream = mock.Mock()
            with self.assertRaisesRegex(ValueError, "object_mismatch"):
                verify_download(stream, reference(), provider=p, object_id=obj, version=v)
            stream.read.assert_not_called()

    def test_invalid_or_unpinned(self):
        for args in [("s3", "null"), ("azure", "latest"), ("gcs", "-1"),
                     ("s3", "x", True), ("local", "v", MAX_BYTES + 1)]:
            with self.assertRaises(ValueError):
                reference(*args)

    def test_truncation_corruption_and_overflow(self):
        for data in (DATA[:-1], DATA + b"x", b"x" + DATA[1:]):
            with self.assertRaises(ValueError):
                self.verify(BytesIO(data), reference())

    def test_transport_errors_never_succeed(self):
        for value in (None, "text", bytes(CHUNK + 1)):
            with self.assertRaises(ValueError):
                self.verify(mock.Mock(read=mock.Mock(return_value=value)), reference())
        with self.assertRaises(TimeoutError):
            self.verify(mock.Mock(read=mock.Mock(side_effect=TimeoutError)), reference())
