"""Evaluate the report rules: ``manage.py dnsinv_report (unused | consistency | all) [--zone <name|id>]``."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db.models import Count

from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.models import DNSFinding, DNSZone
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.run import run_reports


def _zones(reference: str | None) -> Any:
    if reference is None:
        return None
    zones = DNSZone.objects.filter(name_ci=reference.lower().rstrip(".") + ".")
    if not zones.exists() and reference.isdigit():
        zones = DNSZone.objects.filter(pk=int(reference))
    if not zones.exists():
        raise CommandError(f"DNS zone {reference!r} does not exist")
    return zones


class Command(BaseCommand):
    help = (
        "Evaluate the unused-record rules, the consistency rules, or both, for every zone or for one zone "
        "(--zone takes a zone name, matching it in every view, or a zone ID). Runs in this process."
    )

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("report", choices=("unused", "consistency", "all"))
        parser.add_argument("--zone", help="Zone name or ID (default: every zone)")

    def handle(self, *args: Any, **options: Any) -> None:
        report = options["report"]
        result = run_reports(
            zones=_zones(options["zone"]),
            unused=report in ("unused", "all"),
            consistency=report in ("consistency", "all"),
        )
        self.stdout.write(
            f"evaluated {result.zones} zones: {result.counters.get('created', 0)} new, "
            f"{result.counters.get('refreshed', 0)} refreshed, {result.counters.get('resolved', 0)} resolved findings; "
            f"{result.reactivated} expired suppressions reopened"
        )
        if report in ("unused", "all"):
            open_like = (Status.STATUS_OPEN, Status.STATUS_ACKNOWLEDGED)
            rows = (
                DNSFinding.objects.filter(kind=codes.KIND_UNUSED, status__in=open_like)
                .values("reason_code")
                .annotate(count=Count("pk"))
                .order_by("reason_code")
            )
            for row in rows:
                self.stdout.write(f"  {row['reason_code']}: {row['count']}")
