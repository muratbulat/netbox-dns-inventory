"""Apply the retention periods (ADR-0012): ``manage.py dnsinv_prune [--dry-run]``."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandParser

from netbox_dns_inventory.retention import prune


class Command(BaseCommand):
    help = (
        "Delete record changes, resolved findings, staging rows and sync runs older than their retention period "
        "(settings change_retention_days, finding_retention_days, syncrun_retention_days)."
    )

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--dry-run", action="store_true", help="Only count what would be deleted")

    def handle(self, *args: Any, **options: Any) -> None:
        result = prune(dry_run=options["dry_run"])
        verb = "would delete" if result.dry_run else "deleted"
        self.stdout.write(
            f"{verb}: {result.changes} record changes, {result.findings} findings, {result.staged} staged records, "
            f"{result.runs} sync runs"
        )
