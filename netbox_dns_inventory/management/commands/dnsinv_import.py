"""Import a file into a ``file_import`` source: ``manage.py dnsinv_import <source> <file> [--inline] [--dry-run]``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from netbox_dns_inventory.sync.jobs import enqueue_sync
from netbox_dns_inventory.sync.settings import get_settings

from ._common import get_source, report


class Command(BaseCommand):
    help = "Import a zone file, plugin JSON or CSV file through a DNS source that uses the file_import provider."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("source", help="Name or ID of the DNS source (provider file_import)")
        parser.add_argument("file", help="File to import")
        parser.add_argument("--dry-run", action="store_true", help="Compute the changes, then roll them back")
        parser.add_argument("--inline", action="store_true", help="Run in this process instead of a worker")
        parser.add_argument("--wait", action="store_true", help="Wait for the queued job to finish")
        parser.add_argument("--timeout", type=float, default=3600.0, help="Seconds to wait with --wait")

    def handle(self, *args: Any, **options: Any) -> None:
        source = get_source(options["source"])
        if source.provider != "file_import":
            raise CommandError("the source does not use the file_import provider")
        path = Path(options["file"])
        if not path.is_file():
            raise CommandError("the file does not exist or is not a regular file")
        limit = get_settings().max_import_bytes
        if not options["inline"] and path.stat().st_size > limit:
            raise CommandError(f"the file is larger than max_import_bytes ({limit}); use --inline")
        payload = path.read_bytes()
        job = enqueue_sync(source, dry_run=options["dry_run"], payload=payload, immediate=options["inline"])
        report(self, job, wait=options["wait"] and not options["inline"], timeout=options["timeout"])
