"""PostgreSQL advisory locks: at most one run per source at any time, across all workers."""

from __future__ import annotations

import zlib
from collections.abc import Iterator
from contextlib import contextmanager

from django.db import connection

# First key of the two-key advisory lock form; a stable 31-bit value derived from the plugin name, so that the locks
# of this plugin do not collide with NetBox's own single-key advisory locks.
LOCK_NAMESPACE = zlib.crc32(b"netbox_dns_inventory.sync") & 0x7FFFFFFF


def try_lock(source_id: int) -> bool:
    """Take the session-level lock of a source without waiting. True when it was acquired."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s, %s)", [LOCK_NAMESPACE, int(source_id)])
        row = cursor.fetchone()
    return bool(row and row[0])


def unlock(source_id: int) -> None:
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_unlock(%s, %s)", [LOCK_NAMESPACE, int(source_id)])


@contextmanager
def source_lock(source_id: int) -> Iterator[bool]:
    """Context manager yielding whether the lock was acquired; it is released on exit when it was."""
    acquired = try_lock(source_id)
    try:
        yield acquired
    finally:
        if acquired:
            unlock(source_id)
