"""Fixtures of the report tests. Only documentation-reserved names and addresses (and synthetic 10/8) are used."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from netbox_dns_inventory.models import DNSFinding, DNSRecord, DNSRRset, DNSSource, DNSView, DNSZone, SourceZoneState
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.run import run_zone_reports
from netbox_dns_inventory.reports.settings import ReportSettings
from netbox_dns_inventory.tests.correlation.base import CorrelationTestCase
from netbox_dns_inventory.tests.helpers import NOW, make_run


class ReportTestCase(CorrelationTestCase):
    """A view with a forward and a reverse zone, both synchronized by one source."""

    def setUp(self) -> None:
        super().setUp()
        self.dns_view = self.view()
        self.src = self.source(self.dns_view)
        self.fwd = self.zone(self.dns_view, "example.com.")
        self.rev = self.zone(self.dns_view, "2.0.192.in-addr.arpa.")
        for zone in (self.fwd, self.rev):
            self.complete(zone)

    def complete(self, zone: DNSZone, source: DNSSource | None = None) -> SourceZoneState:
        source = source or self.src
        runs = self.__dict__.setdefault("_runs", {})
        run = runs.get(source.pk) or make_run(source)
        runs[source.pk] = run
        return SourceZoneState.objects.create(
            source=source, zone=zone, last_complete_run=run, last_complete_at=NOW, record_count=1
        )

    def rec(self, zone: DNSZone, fqdn: str, rrtype: str, rdata: str, **kwargs: Any) -> DNSRecord:
        return self.record(zone, fqdn, rrtype, rdata, source=kwargs.pop("source", self.src))

    def evaluate(
        self, *zones: DNSZone, now: datetime = NOW, settings: ReportSettings | None = None, correlate: bool = True
    ) -> None:
        from netbox_dns_inventory.correlation.engine import correlate_zone  # noqa: PLC0415

        for zone in zones or (self.fwd, self.rev):
            if correlate:
                correlate_zone(zone.pk, now=now)
        for zone in zones or (self.fwd, self.rev):
            run_zone_reports(zone, now=now, settings=settings or ReportSettings())

    @staticmethod
    def finding(obj: DNSRecord | DNSRRset | DNSZone, kind: str = codes.KIND_UNUSED) -> DNSFinding | None:
        from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

        return DNSFinding.objects.filter(
            kind=kind, object_type=ContentType.objects.get_for_model(obj), object_id=obj.pk
        ).first()

    def reasons(self, obj: DNSRecord | DNSZone) -> set[str]:
        finding = self.finding(obj)
        if finding is None or finding.status == "resolved":
            return set()
        return set(finding.details.get("reasons", {}))

    def zone_view(self) -> DNSView:
        return self.dns_view
