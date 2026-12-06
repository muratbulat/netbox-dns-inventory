"""Reusable contract checks every provider must pass.

Subclass :class:`ProviderContract` and implement the ``case`` fixture. The class name does not start with
``Test`` so pytest does not collect it on its own.
"""

from __future__ import annotations

import inspect
import logging
import sys
from dataclasses import dataclass, field

import pytest

from netbox_dns_inventory.providers import (
    BaseProvider,
    Capability,
    ConnectionResult,
    RawRecord,
    ViewRef,
    ZoneComplete,
    ZoneRef,
    guarded_fetch,
)

FORBIDDEN_TOKENS = ("dns.update", "opcode.UPDATE", "opcode.NOTIFY", "dns.notify", "Opcode.UPDATE", "Opcode.NOTIFY")
WRITE_METHOD_HINTS = ("update", "notify", "delete", "create", "write", "push", "apply")


@dataclass
class Case:
    provider: BaseProvider
    view: ViewRef
    zone: ZoneRef
    expected_count: int | None = None
    secrets: list[str] = field(default_factory=list)
    broken: BaseProvider | None = None  # same provider with an invalid configuration, if applicable


class ProviderContract:
    @pytest.fixture
    def case(self) -> Case:  # pragma: no cover - overridden
        raise NotImplementedError

    def test_identity(self, case: Case) -> None:
        cls = type(case.provider)
        assert isinstance(cls.key, str)
        assert cls.key
        assert cls.api_version == 1
        assert isinstance(cls.capabilities, Capability)
        assert cls.capabilities != Capability(0)
        assert isinstance(cls.secret_fields, tuple)

    def test_capabilities_match_implementation(self, case: Case) -> None:
        provider, caps = case.provider, type(case.provider).capabilities
        serial = provider.zone_serial(case.view, case.zone)
        if Capability.SERIAL in caps:
            assert isinstance(serial, int)
        else:
            assert serial is None
        if Capability.INCREMENTAL in caps:
            assert callable(getattr(provider, "fetch_changes", None))
        else:
            assert not hasattr(provider, "fetch_changes")
        if Capability.POINT_QUERY in caps:
            assert callable(getattr(provider, "point_query", None))
        if Capability.RECORD_ENUMERATION in caps:
            assert any(isinstance(i, RawRecord) for i in provider.fetch_zone(case.view, case.zone))
        if Capability.ZONE_ENUMERATION in caps:
            assert case.zone.name in [z.name for z in provider.list_zones(case.view)]
        if Capability.VIEWS not in caps:
            assert len(provider.list_views()) == 1

    def test_listing(self, case: Case) -> None:
        views = case.provider.list_views()
        assert views
        assert all(isinstance(v, ViewRef) for v in views)
        zones = case.provider.list_zones(case.view)
        assert case.zone.name in [z.name for z in zones]

    def test_stream_ends_with_matching_marker(self, case: Case) -> None:
        items = list(guarded_fetch(case.provider, case.view, case.zone))
        marker = items[-1]
        assert isinstance(marker, ZoneComplete)
        records = items[:-1]
        assert all(isinstance(r, RawRecord) for r in records)
        assert marker.count == len(records) > 0
        if case.expected_count is not None:
            assert len(records) == case.expected_count
        for r in records:
            assert isinstance(r, RawRecord)
            assert r.owner
            assert r.rrtype
            assert r.rdata_text
            assert isinstance(r.ttl, int)
            assert r.ttl >= 0

    def test_validate_and_connection(self, case: Case) -> None:
        assert case.provider.validate_config() == []
        result = case.provider.test_connection()
        assert isinstance(result, ConnectionResult)
        assert result.ok
        if case.broken is not None:
            assert case.broken.validate_config()
            bad = case.broken.test_connection()
            assert isinstance(bad, ConnectionResult)
            assert not bad.ok

    def test_secrets_never_leak(self, case: Case, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG)
        provider = case.provider
        list(guarded_fetch(provider, case.view, case.zone))
        provider.test_connection()
        texts = [repr(provider), str(provider), caplog.text]
        if case.broken is not None:
            texts.extend([repr(case.broken), "; ".join(case.broken.validate_config())])
            caplog.clear()
            case.broken.test_connection()
            texts.append(caplog.text)
        try:
            list(provider.fetch_zone(case.view, ZoneRef(name="missing.example.invalid")))
        except Exception as exc:
            texts.append(str(exc))
        blob = "\n".join(texts)
        for secret in case.secrets:
            assert secret not in blob

    def test_read_only(self, case: Case) -> None:
        module = sys.modules[type(case.provider).__module__]
        source = inspect.getsource(module)
        for token in FORBIDDEN_TOKENS:
            assert token not in source
        public = {n for n in dir(case.provider) if not n.startswith("_")}
        assert not [n for n in public if any(h in n.lower() for h in WRITE_METHOD_HINTS)]
