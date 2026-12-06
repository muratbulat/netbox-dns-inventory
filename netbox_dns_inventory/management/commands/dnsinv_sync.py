"""Synchronize a DNS source: ``manage.py dnsinv_sync <source name|id> [--dry-run] [--wait] [--inline]``."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandParser

from netbox_dns_inventory.sync.jobs import enqueue_sync

from ._common import get_source, report


class Command(BaseCommand):
    help = "Queue (or run inline) a synchronization of one DNS source."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("source", help="Name or ID of the DNS source")
        parser.add_argument("--dry-run", action="store_true", help="Compute the changes, then roll them back")
        parser.add_argument("--wait", action="store_true", help="Wait for the queued job to finish")
        parser.add_argument("--inline", action="store_true", help="Run in this process instead of a worker")
        parser.add_argument("--timeout", type=float, default=3600.0, help="Seconds to wait with --wait")

    def handle(self, *args: Any, **options: Any) -> None:
        source = get_source(options["source"])
        job = enqueue_sync(source, dry_run=options["dry_run"], immediate=options["inline"])
        report(self, job, wait=options["wait"] and not options["inline"], timeout=options["timeout"])
