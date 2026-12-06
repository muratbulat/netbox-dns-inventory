"""End-to-end: AXFR from the BIND test container (tests/integration/dnsservers) into the inventory.

Skipped unless the env file of the running containers exists (``DNSINV_IT_ENV_FILE`` or the default path). The TSIG
secret is read from that file at run time and handed to the engine through an ``env:`` secret reference.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest import mock, skipUnless

from django.test import TestCase

from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.models import DNSRecordChange, DNSRRset, DNSSource, DNSView, DNSZone
from netbox_dns_inventory.sync.engine import SyncEngine
from netbox_dns_inventory.sync.settings import SyncSettings

_DEFAULT = Path(__file__).resolve().parents[3] / "tests" / "integration" / "dnsservers" / ".run" / "env"
ENV_FILE = Path(os.environ.get("DNSINV_IT_ENV_FILE", str(_DEFAULT)))


def _load() -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in ENV_FILE.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip("'\"")
    return values


@skipUnless(ENV_FILE.is_file(), "integration DNS servers are not running (no env file)")
class AxfrIntegrationTest(TestCase):
    def test_sync_from_bind_is_idempotent(self) -> None:
        env = _load()
        host, port = env["DNSINV_IT_BIND_HOST"], int(env["DNSINV_IT_BIND_PORT"])
        view = DNSView.objects.create(name="it-internal.internal.example")
        DNSZone.objects.create(view=view, name="example.test.")
        source = DNSSource.objects.create(
            name="bind-internal",
            provider="axfr",
            view=view,
            secret_ref="env:DNSINV_IT_BIND_INTERNAL_SECRET",  # noqa: S106  (a reference, not a secret)
            config={
                "servers": [{"host": host, "port": port}],
                "zones": ["example.test."],
                "tsig_key_name": env["DNSINV_IT_BIND_INTERNAL_KEY"],
                "tsig_algorithm": env["DNSINV_IT_ALGORITHM"],
            },
        )
        conf = SyncSettings(allowed_targets=(host,), allowed_ports=(port,), retry_attempts=0)
        with mock.patch.dict(os.environ, {"DNSINV_IT_BIND_INTERNAL_SECRET": env["DNSINV_IT_BIND_INTERNAL_SECRET"]}):
            with self.captureOnCommitCallbacks(execute=True):
                first = SyncEngine(source, settings=conf).run()
            self.assertEqual(first.status, RunStatus.STATUS_OK, first.counters)
            www = DNSRRset.objects.get(fqdn_ci="www.example.test.", rrtype=1)
            self.assertEqual(set(www.records.values_list("rdata_text", flat=True)), {"192.0.2.10", "192.0.2.11"})
            changes = DNSRecordChange.objects.count()
            self.assertGreater(changes, 10)
            with self.captureOnCommitCallbacks(execute=True):
                second = SyncEngine(source, settings=conf).run()
        self.assertEqual(second.status, RunStatus.STATUS_OK)
        self.assertEqual(DNSRecordChange.objects.count(), changes)
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        sighting_servers = set(www.records.first().sightings.values_list("server", flat=True))
        self.assertEqual(len(sighting_servers), 1)
