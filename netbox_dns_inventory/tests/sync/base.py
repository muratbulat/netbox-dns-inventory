"""Shared fixtures of the sync engine tests. Only documentation-reserved names and addresses are used."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any, ClassVar

from core.models import ObjectChange
from django.test import TestCase

from netbox_dns_inventory.models import DNSRecordChange, DNSSource, DNSView, DNSZone, ZoneGroup
from netbox_dns_inventory.providers import (
    BaseProvider,
    Capability,
    ConnectionResult,
    RawRecord,
    TransientError,
    ViewRef,
    ZoneComplete,
    ZoneError,
    ZoneRef,
)
from netbox_dns_inventory.sync.engine import SyncEngine
from netbox_dns_inventory.sync.settings import SyncSettings

T0 = datetime(2026, 3, 1, 8, 0, 0, tzinfo=UTC)
SOA = ("@", "SOA", 3600, "ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300")
_n = count(1)


class Clock:
    """Controllable time source."""

    def __init__(self, start: datetime = T0) -> None:
        self.value = start

    def __call__(self) -> datetime:
        return self.value

    def advance(self, **kwargs: float) -> None:
        self.value += timedelta(**kwargs)


class FakeProvider(BaseProvider):
    """Scripted provider: ``zones`` maps (view, zone, scope) to a list of record tuples.

    A record tuple is (owner, type, ttl, rdata) or (owner, type, ttl, rdata, server). ``failures`` maps a zone name
    to a list of exceptions raised by successive fetches (consumed in order); ``unreachable`` fails every call.
    """

    key: ClassVar[str] = "fake"
    capabilities: ClassVar[Capability] = (
        Capability.RECORD_ENUMERATION | Capability.FULL_SNAPSHOT | Capability.SERIAL | Capability.ZONE_SCOPES
    )

    def __init__(self) -> None:
        super().__init__({})
        self.zones: dict[tuple[str, str, str], list[tuple[Any, ...]]] = {}
        self.serials: dict[tuple[str, str, str], int] = {}
        self.failures: dict[str, list[Exception]] = {}
        self.unreachable = False
        self.fetches: list[tuple[str, str]] = []
        self.serial_queries = 0

    def set_zone(
        self, name: str, records: Sequence[tuple[Any, ...]], *, view: str = "default", scope: str = "", serial: int = 1
    ) -> None:
        self.zones[(view, name, scope)] = list(records)
        self.serials[(view, name, scope)] = serial

    def validate_config(self) -> list[str]:
        return []

    def test_connection(self) -> ConnectionResult:
        return ConnectionResult(not self.unreachable, "")

    def list_views(self) -> Sequence[ViewRef]:
        if self.unreachable:
            raise TransientError("connection refused")
        return [ViewRef(v) for v in dict.fromkeys(k[0] for k in self.zones)]

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        return [ZoneRef(name=z, scope=s or None) for v, z, s in self.zones if v == view.name]

    def zone_serial(self, view: ViewRef, zone: ZoneRef) -> int | None:
        self.serial_queries += 1
        return self.serials[(view.name, zone.name, zone.scope or "")]

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        self.fetches.append((zone.name, zone.scope or ""))
        pending = self.failures.get(zone.name)
        if pending:
            raise pending.pop(0)
        if self.unreachable:
            raise TransientError("timed out")
        key = (view.name, zone.name, zone.scope or "")
        if key not in self.zones:
            raise ZoneError("unknown zone")
        records = self.zones[key]
        for item in records:
            owner, rrtype, ttl, rdata = item[:4]
            server = item[4] if len(item) > 4 else None
            yield RawRecord(owner if owner.endswith(".") else _rel(owner, zone.name), rrtype, ttl, rdata, server=server)
        yield ZoneComplete(self.serials[key], len(records))


def _rel(owner: str, zone: str) -> str:
    return zone if owner == "@" else f"{owner}.{zone}"


def settings(**kwargs: Any) -> SyncSettings:
    values: dict[str, Any] = {"retry_backoff_seconds": 0.0, "max_events_per_run": 1000}
    values.update(kwargs)
    return SyncSettings(**values)


class SyncTestCase(TestCase):
    """Creates one view and a helper to build sources, zones, providers and engines."""

    view: DNSView

    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = DNSView.objects.create(name=f"internal-{next(_n)}.internal.example")

    def setUp(self) -> None:
        self.clock = Clock()
        self.sleeps: list[float] = []
        self.providers: dict[int, FakeProvider] = {}

    def make_source(self, name: str | None = None, **kwargs: Any) -> DNSSource:
        kwargs.setdefault("view", self.view)
        source = DNSSource.objects.create(name=name or f"src-{next(_n)}", provider="fake", **kwargs)
        self.providers[source.pk] = FakeProvider()
        return source

    def make_zone(self, name: str, *, view: DNSView | None = None, group: ZoneGroup | None = None) -> DNSZone:
        return DNSZone.objects.create(view=view or self.view, name=name, group=group)

    def provider(self, source: DNSSource) -> FakeProvider:
        return self.providers[source.pk]

    def engine(self, source: DNSSource, **kwargs: Any) -> SyncEngine:
        conf = kwargs.pop("conf", None) or settings()
        return SyncEngine(
            source,
            settings=conf,
            provider_factory=lambda src, _settings: self.providers[src.pk],
            now=self.clock,
            sleep=self.sleeps.append,
            jitter=lambda: 0.5,
            **kwargs,
        )

    def sync(self, source: DNSSource, **kwargs: Any) -> Any:
        dry_run = kwargs.pop("dry_run", False)
        mode = kwargs.pop("mode", "full")
        source.refresh_from_db()
        with self.captureOnCommitCallbacks(execute=True):
            return self.engine(source, **kwargs).run(dry_run=dry_run, mode=mode)

    def change_count(self) -> int:
        return DNSRecordChange.objects.count()

    def object_change_count(self) -> int:
        return ObjectChange.objects.count()


def a_records(prefix: str, n: int, *, ttl: int = 300) -> list[tuple[Any, ...]]:
    """``n`` A records host0..host{n-1} with addresses from the documentation ranges."""
    nets = ("192.0.2", "198.51.100", "203.0.113")
    return [(f"{prefix}{i}", "A", ttl, f"{nets[(i // 250) % 3]}.{i % 250 + 1}") for i in range(n)]
