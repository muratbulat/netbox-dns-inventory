"""In-memory provider for tests of the framework and of its consumers. Never registered as a real provider.

Config keys: ``zones`` (``{name: [[owner, type, ttl, rdata], ...]}``), ``serial`` (int) and ``mode``, which injects
faults: ``ok``, ``no_complete``, ``bad_count``, ``raise_midway``, ``double_complete``, ``data_after_complete``,
``leak_secret`` (an error message that contains the secret; it must be scrubbed).

This is a test helper. It ships inside the package on purpose, as a reusable contract for third-party providers
(see ``tests/unit/providers/contract.py``), but it is not a data source: it is never registered and must not be
configured as a source in production.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import ClassVar

from .base import BaseProvider, Capability, ConnectionResult, RawRecord, ViewRef, ZoneComplete, ZoneRef
from .errors import TransientError, ZoneError


class MockProvider(BaseProvider):
    key: ClassVar[str] = "mock"
    capabilities: ClassVar[Capability] = (
        Capability.ZONE_ENUMERATION | Capability.RECORD_ENUMERATION | Capability.FULL_SNAPSHOT | Capability.SERIAL
    )
    secret_fields: ClassVar[tuple[str, ...]] = ("token",)

    def validate_config(self) -> list[str]:
        zones = self.config.get("zones")
        return [] if isinstance(zones, dict) and zones else ["zones must be a non-empty mapping"]

    def test_connection(self) -> ConnectionResult:
        problems = self.validate_config()
        return ConnectionResult(not problems, "ok" if not problems else "invalid configuration")

    def list_zones(self, view: ViewRef) -> Sequence[ZoneRef]:
        serial = int(self.config.get("serial", 1))
        return [ZoneRef(name=name, serial=serial) for name in self.config.get("zones", {})]

    def zone_serial(self, view: ViewRef, zone: ZoneRef) -> int | None:
        if zone.name not in self.config.get("zones", {}):
            raise ZoneError("unknown zone")
        return int(self.config.get("serial", 1))

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        zones = self.config.get("zones", {})
        if zone.name not in zones:
            raise ZoneError("unknown zone")
        mode = self.config.get("mode", "ok")
        serial = int(self.config.get("serial", 1))
        records = [RawRecord(o, t, int(ttl), d) for o, t, ttl, d in zones[zone.name]]
        if mode == "leak_secret":
            raise self._error(TransientError, f"upstream rejected token {self._secret('token')}")
        for i, record in enumerate(records):
            if mode == "raise_midway" and i == len(records) // 2:
                raise TransientError("connection lost")
            yield record
        if mode == "no_complete":
            return
        count = len(records) + (1 if mode == "bad_count" else 0)
        yield ZoneComplete(serial, count)
        if mode == "double_complete":
            yield ZoneComplete(serial, count)
        if mode == "data_after_complete":
            yield RawRecord("late.example.test.", "A", 60, "192.0.2.250")
