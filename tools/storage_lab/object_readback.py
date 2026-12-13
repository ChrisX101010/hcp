"""Local integrity boundary for already opened object downloads.

No provider SDK, URL handling, authorization, uploads, or credential access.
The caller must validate its trusted reference and pin the provider version
before opening a stream. This module never dispatches data to an agent.
"""
from dataclasses import dataclass
import hashlib
import hmac
import re


MAX_BYTES = 100_000_000_000
CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Reference:
    provider: str
    object_id: str
    version: str
    size: int
    sha256: str

    def __post_init__(self):
        if self.provider not in ("s3", "gcs", "azure", "local"):
            raise ValueError("unknown_provider")
        for field in (self.object_id, self.version):
            if (type(field) is not str or not 0 < len(field) <= 2048
                    or not field.isprintable() or field != field.strip()):
                raise ValueError("invalid_reference")
        if self.version.casefold() in ("null", "latest"):
            raise ValueError("unpinned_version")
        if self.provider == "gcs" and not re.fullmatch(r"[1-9][0-9]{0,19}", self.version):
            raise ValueError("invalid_generation")
        if type(self.size) is not int or not 0 <= self.size <= MAX_BYTES:
            raise ValueError("invalid_size")
        if type(self.sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise ValueError("invalid_digest")


def verify_download(stream, trusted, *, provider, object_id, version):
    """Read a synchronous bytes stream once. Leave closing it to its owner."""
    if type(trusted) is not Reference:
        raise ValueError("reference_required")
    if (provider, object_id, version) != (trusted.provider, trusted.object_id, trusted.version):
        raise ValueError("object_mismatch")
    total = 0
    digest = hashlib.sha256()
    while True:
        limit = min(CHUNK, trusted.size - total + 1)
        part = stream.read(limit)
        if type(part) is not bytes or len(part) > limit:
            raise ValueError("bad_stream")
        if not part:
            break
        total += len(part)
        if total > trusted.size:
            raise ValueError("extra_bytes")
        digest.update(part)
    if total != trusted.size or not hmac.compare_digest(digest.hexdigest(), trusted.sha256):
        raise ValueError("integrity_failure")
    return {"event": "stream_verified", "bytes": total, "resource_grants": 0}
