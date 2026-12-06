"""Recompute IP associations: ``manage.py dnsinv_correlate (--all | --source <name|id>) [--inline] [--wait]``."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandParser

from netbox_dns_inventory.correlation.jobs import enqueue_correlation

from ._common import get_source, report


class Command(BaseCommand):
    help = (
        "Recompute the IP associations of all zones (--all, which also applies the load balancer mapping and "
        "refreshes the load balancer findings) or of the zones one source synchronizes (--source)."
    )

    def add_arguments(self, parser: CommandParser) -> None:
        target = parser.add_mutually_exclusive_group(required=True)
        target.add_argument("--all", action="store_true", help="Correlate every zone")
        target.add_argument("--source", help="Name or ID of a DNS source whose zones are correlated")
        parser.add_argument("--wait", action="store_true", help="Wait for the queued job to finish")
        parser.add_argument("--inline", action="store_true", help="Run in this process instead of a worker")
        parser.add_argument("--timeout", type=float, default=3600.0, help="Seconds to wait with --wait")

    def handle(self, *args: Any, **options: Any) -> None:
        source = get_source(options["source"]) if options["source"] else None
        job = enqueue_correlation(source, immediate=options["inline"])
        report(self, job, wait=options["wait"] and not options["inline"], timeout=options["timeout"])
        if isinstance(job.data, dict) and "zones" in job.data:
            data = job.data
            self.stdout.write(
                f"correlated {data['zones']} zones: {data['associations']} associations, "
                f"{data['written']} written, {data['deleted']} deleted"
            )
