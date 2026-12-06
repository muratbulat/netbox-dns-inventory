"""Factories for tests. Only documentation-reserved names and addresses are used."""

import hashlib
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any

from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    SourceZoneState,
    SyncRun,
    ZoneGroup,
)

NOW = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)
_counter = count(1)


def digest(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def make_view(name: str | None = None, **kwargs: Any) -> DNSView:
    return DNSView.objects.create(name=name or f"view-{next(_counter)}.internal.example", **kwargs)


def make_group(name: str | None = None) -> ZoneGroup:
    n = name or f"group-{next(_counter)}"
    return ZoneGroup.objects.create(name=n, slug=n)


def make_source(view: DNSView | None = None, name: str | None = None, **kwargs: Any) -> DNSSource:
    return DNSSource.objects.create(
        name=name or f"source-{next(_counter)}",
        provider=kwargs.pop("provider", "example"),
        view=view or make_view(),
        **kwargs,
    )


def make_zone(view: DNSView | None = None, name: str | None = None, **kwargs: Any) -> DNSZone:
    return DNSZone.objects.create(view=view or make_view(), name=name or f"zone{next(_counter)}.example.com.", **kwargs)


def make_run(source: DNSSource | None = None, **kwargs: Any) -> SyncRun:
    kwargs.setdefault("started", NOW)
    return SyncRun.objects.create(source=source or make_source(), **kwargs)


def make_rrset(zone: DNSZone | None = None, fqdn: str | None = None, rrtype: int = 1, **kwargs: Any) -> DNSRRset:
    fqdn = fqdn or f"host{next(_counter)}.example.com."
    labels = [label for label in fqdn.lower().rstrip(".").split(".") if label]
    return DNSRRset.objects.create(
        zone=zone or make_zone(),
        fqdn=fqdn,
        fqdn_ci=fqdn.lower(),
        fqdn_rev=".".join(reversed(labels)),
        rrtype=rrtype,
        content_hash=digest(fqdn),
        **kwargs,
    )


def make_record(rrset: DNSRRset | None = None, rdata: str | None = None, **kwargs: Any) -> DNSRecord:
    rdata = rdata or f"192.0.2.{next(_counter) % 250 + 1}"
    kwargs.setdefault("first_seen", NOW)
    kwargs.setdefault("last_seen", NOW)
    kwargs.setdefault("ttl", 3600)
    return DNSRecord.objects.create(rrset=rrset or make_rrset(), rdata_text=rdata, rdata_digest=digest(rdata), **kwargs)


def make_sighting(
    record: DNSRecord | None = None, source: DNSSource | None = None, run: SyncRun | None = None, **kwargs: Any
) -> DNSRecordSighting:
    source = source or make_source()
    kwargs.setdefault("first_seen", NOW)
    kwargs.setdefault("last_seen", NOW)
    kwargs.setdefault("server", "dns1.internal.example")
    return DNSRecordSighting.objects.create(
        record=record or make_record(), source=source, last_run=run or make_run(source), **kwargs
    )


def make_association(record: DNSRecord | None = None, **kwargs: Any) -> IPAssociation:
    kwargs.setdefault("address", "192.0.2.10")
    kwargs.setdefault("computed_at", NOW)
    return IPAssociation.objects.create(record=record or make_record(), **kwargs)


def make_change(rrset: DNSRRset | None = None, **kwargs: Any) -> DNSRecordChange:
    kwargs.setdefault("action", "added")
    kwargs.setdefault("at", NOW + timedelta(minutes=next(_counter)))
    return DNSRecordChange.objects.create(rrset=rrset or make_rrset(), **kwargs)


def make_state(source: DNSSource | None = None, zone: DNSZone | None = None, **kwargs: Any) -> SourceZoneState:
    return SourceZoneState.objects.create(source=source or make_source(), zone=zone or make_zone(), **kwargs)


def make_finding(**kwargs: Any) -> DNSFinding:
    n = next(_counter)
    kwargs.setdefault("kind", "stale_record")
    kwargs.setdefault("fingerprint", f"fp-{n:04d}")
    kwargs.setdefault("first_seen", NOW)
    kwargs.setdefault("last_seen", NOW)
    return DNSFinding.objects.create(**kwargs)


class LinkedViewPermissionsMixin:
    """
    Derived inventory rows are visible only together with the records they expose, so tests of the derived models
    also grant the view permission on the linked models (unconstrained, which hides nothing).
    """

    linked_view_models: tuple[str, ...] = ("dnsrecord", "dnsrrset")

    def setUp(self) -> None:
        super().setUp()  # type: ignore[misc]
        self.add_permissions(*(f"netbox_dns_inventory.view_{model}" for model in self.linked_view_models))
