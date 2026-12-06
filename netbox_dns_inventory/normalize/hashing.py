"""RRset content hash. The TTL is never an input."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from .errors import NormalizationError

_PREFIX = b"netbox-dns-inventory:rrset-content:v1\x00"

EMPTY_RRSET_HASH: bytes = hashlib.sha256(_PREFIX).digest()
"""Hash of an RRset without members (the defined constant for empty input)."""


def rrset_content_hash(digests: Iterable[bytes]) -> bytes:
    """SHA-256 over the sorted, de-duplicated member digests, each length-prefixed (4 bytes, big endian).

    Order and duplicates of *digests* do not matter; any change of a member digest changes the result.
    """
    members = set()
    for digest in digests:
        if not isinstance(digest, bytes):
            raise NormalizationError("RRset member digests must be bytes")
        members.add(digest)
    hasher = hashlib.sha256(_PREFIX)
    for digest in sorted(members):
        hasher.update(len(digest).to_bytes(4, "big"))
        hasher.update(digest)
    return hasher.digest()
