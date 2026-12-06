"""Core wrapper that enforces limits and the completeness contract. Providers are not trusted to do it.

Callers must treat any exception raised while consuming :func:`guarded_fetch` as "incomplete, do not reconcile".
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import dns.exception
import dns.name

from .base import BaseProvider, Limits, RawRecord, ViewRef, ZoneComplete, ZoneRef
from .errors import LimitExceeded, ZoneError

MAX_TTL = 2**31 - 1
"""Largest valid TTL. RFC 2181 section 8: a TTL with the most significant bit set is treated as zero."""


def owner_in_zone(owner: str, zone: str) -> bool:
    """True when *owner* (relative names are completed with the zone) is the zone apex or below it."""
    try:
        origin = dns.name.from_text(zone)
        return bool(dns.name.from_text(owner, origin=origin).is_subdomain(origin))
    except (dns.exception.DNSException, UnicodeError, ValueError):
        return False


def record_size(record: RawRecord) -> int:
    """Approximate size in bytes of a record (owner, type and rdata text)."""
    return (
        len(record.owner.encode("utf-8", "replace"))
        + len(record.rrtype)
        + len(record.rdata_text.encode("utf-8", "replace"))
    )


def guarded_fetch(  # noqa: PLR0912
    provider: BaseProvider,
    view: ViewRef,
    zone: ZoneRef,
    limits: Limits | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[RawRecord | ZoneComplete]:
    """Yield the provider stream after validating it.

    Guarantees: at most ``max_records_per_zone`` records, about ``max_bytes_per_zone`` bytes, at most
    ``max_seconds_per_zone`` of wall time between start and the last item, and exactly one trailing
    :class:`ZoneComplete` whose ``count`` equals the number of records yielded. Otherwise raises
    :class:`ZoneError` or :class:`LimitExceeded`. Every owner must be at or below the zone (else :class:`ZoneError`);
    a TTL above 2**31-1 is replaced by 0 (RFC 2181 section 8; the database column is a signed 32-bit integer).
    """
    limits = limits or provider.limits
    started = clock()
    count = 0
    total_bytes = 0
    complete: ZoneComplete | None = None
    stream = provider.fetch_zone(view, zone)
    try:
        for item in stream:
            if clock() - started > limits.max_seconds_per_zone:
                raise LimitExceeded("zone fetch exceeded the time limit")
            if complete is not None:
                raise ZoneError("provider yielded data after the completeness marker")
            if isinstance(item, ZoneComplete):
                if item.count != count:
                    raise ZoneError("completeness marker count does not match the records received")
                complete = item
                continue
            if not isinstance(item, RawRecord):
                raise ZoneError("provider yielded an unexpected item type")
            if not owner_in_zone(item.owner, zone.name):
                raise ZoneError("record owner is outside the zone")
            out = dataclasses.replace(item, ttl=0) if not 0 <= item.ttl <= MAX_TTL else item
            count += 1
            if count > limits.max_records_per_zone:
                raise LimitExceeded("zone exceeded the record limit")
            total_bytes += record_size(item)
            if total_bytes > limits.max_bytes_per_zone:
                raise LimitExceeded("zone exceeded the size limit")
            yield out
        if complete is None:
            raise ZoneError("stream ended without a completeness marker")
        if clock() - started > limits.max_seconds_per_zone:
            raise LimitExceeded("zone fetch exceeded the time limit")
        yield complete
    finally:
        close = getattr(stream, "close", None)
        if close is not None:
            close()


@dataclass(frozen=True)
class ZoneSnapshot:
    records: list[RawRecord]
    complete: ZoneComplete


def fetch_snapshot(provider: BaseProvider, view: ViewRef, zone: ZoneRef, limits: Limits | None = None) -> ZoneSnapshot:
    """Collect a validated zone into memory (tests and small zones). Raises on any incompleteness."""
    records: list[RawRecord] = []
    complete: ZoneComplete | None = None
    for item in guarded_fetch(provider, view, zone, limits):
        if isinstance(item, ZoneComplete):
            complete = item
        else:
            records.append(item)
    if complete is None:  # pragma: no cover - guarded_fetch guarantees a marker
        raise ZoneError("stream ended without a completeness marker")
    return ZoneSnapshot(records, complete)
