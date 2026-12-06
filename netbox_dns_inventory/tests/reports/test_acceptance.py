"""Acceptance criteria A11, A12 and A13 through the real pipeline: sync -> correlation -> reports -> events."""

from __future__ import annotations

import inspect
import json
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest import mock

from core.models import ObjectChange, ObjectType
from django.http import HttpResponse
from extras.models import EventRule, Webhook
from extras.webhooks import send_webhook
from requests import Session

from netbox_dns_inventory.choices import DNSRecordChangeActionChoices as Action
from netbox_dns_inventory.models import DNSFinding, DNSRecord, DNSRecordChange, DNSZone
from netbox_dns_inventory.providers import RawRecord, ViewRef, ZoneComplete, ZoneRef
from netbox_dns_inventory.reports import codes
from netbox_dns_inventory.reports.workflow import mark_keep
from netbox_dns_inventory.tests.sync.base import SOA, FakeProvider, SyncTestCase

FWD = "example.test."
REV = "2.0.192.in-addr.arpa."


class MetaProvider(FakeProvider):
    """Fake provider whose record tuples may carry provider metadata as a sixth element."""

    def fetch_zone(self, view: ViewRef, zone: ZoneRef) -> Iterator[RawRecord | ZoneComplete]:
        key = (view.name, zone.name, zone.scope or "")
        records = self.zones[key]
        for item in records:
            owner, rrtype, ttl, rdata = item[:4]
            meta = item[5] if len(item) > 5 else {}
            name = zone.name if owner == "@" else (owner if owner.endswith(".") else f"{owner}.{zone.name}")
            yield RawRecord(name, rrtype, ttl, rdata, meta=meta)
        yield ZoneComplete(self.serials[key], len(records))


class PipelineTestCase(SyncTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fwd = self.make_zone(FWD)
        self.rev = self.make_zone(REV)
        self.source = self.make_source()
        self.providers[self.source.pk] = MetaProvider()

    def finding_of(self, fqdn: str, rrtype: int) -> DNSFinding:
        record = DNSRecord.objects.get(rrset__fqdn_ci=fqdn, rrset__rrtype=rrtype)
        return DNSFinding.objects.get(kind=codes.KIND_UNUSED, object_id=record.pk)


class A11Test(PipelineTestCase):
    def test_a11_unused_no_ip_and_orphan_ptr_keep_survives_resync_until_expiry(self) -> None:
        provider = self.provider(self.source)
        provider.set_zone(FWD, [SOA, ("host1", "A", 300, "192.0.2.10")])
        provider.set_zone(REV, [SOA, ("20", "PTR", 300, "ghost.example.test.")])
        self.sync(self.source)

        a_finding = self.finding_of("host1.example.test.", 1)
        ptr_finding = self.finding_of("20.2.0.192.in-addr.arpa.", 12)
        self.assertIn(codes.NO_NETBOX_IP, a_finding.details["reasons"])
        self.assertIn(codes.ORPHAN_PTR, ptr_finding.details["reasons"])
        self.assertEqual(a_finding.status, "open")

        until = self.clock() + timedelta(days=30)
        for finding in (a_finding, ptr_finding):
            mark_keep(finding, comment="kept for the migration", until=until, now=self.clock())

        changes, object_changes = self.change_count(), self.object_change_count()
        for _ in range(3):
            self.clock.advance(hours=6)
            self.sync(self.source)
        self.assertEqual(self.change_count(), changes)
        self.assertEqual(self.object_change_count(), object_changes)
        for finding in (a_finding, ptr_finding):
            finding.refresh_from_db()
            self.assertEqual(finding.status, "suppressed")
            self.assertEqual(finding.disposition, "keep")
            self.assertEqual(finding.ack_comment, "kept for the migration")
            self.assertEqual(finding.suppressed_until, until)

        self.clock.advance(days=31)
        self.sync(self.source)
        for finding in (a_finding, ptr_finding):
            finding.refresh_from_db()
            self.assertEqual(finding.status, "open")
            self.assertEqual(finding.ack_comment, "kept for the migration")


class A12Test(PipelineTestCase):
    def test_a12_stale_dynamic(self) -> None:
        old = (self.clock() - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        fresh = (self.clock() - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
        self.provider(self.source).set_zone(
            FWD,
            [
                SOA,
                ("laptop1", "A", 1200, "192.0.2.21", None, {"timestamp": old}),
                ("laptop2", "A", 1200, "192.0.2.22", None, {"timestamp": fresh}),
                ("server", "A", 3600, "192.0.2.23", None, {}),
                ("broken", "A", 1200, "192.0.2.24", None, {"timestamp": "not a time"}),
            ],
        )
        self.provider(self.source).set_zone(REV, [SOA])
        self.sync(self.source)
        record = DNSRecord.objects.get(rrset__fqdn_ci="laptop1.example.test.")
        self.assertEqual(record.sightings.get().meta["timestamp"], old)

        stale = self.finding_of("laptop1.example.test.", 1)
        self.assertIn(codes.STALE_DYNAMIC, stale.details["reasons"])
        self.assertTrue(stale.details["reasons"][codes.STALE_DYNAMIC]["timestamp"].startswith(old[:19]))
        for name in ("laptop2", "server", "broken"):
            finding = self.finding_of(f"{name}.example.test.", 1)
            self.assertNotIn(codes.STALE_DYNAMIC, finding.details["reasons"])


class A13Test(PipelineTestCase):
    def test_a13_added_change_and_event(self) -> None:
        webhook = Webhook.objects.create(name="dns hook", payload_url="https://hooks.example.com/dns")
        rule = EventRule.objects.create(
            name="dns record added", event_types=["dns_record_added"], action_type="webhook", action_object=webhook
        )
        rule.object_types.add(ObjectType.objects.get_for_model(DNSZone))
        provider = self.provider(self.source)
        provider.set_zone(FWD, [SOA, ("www", "A", 300, "192.0.2.30")])
        provider.set_zone(REV, [SOA])
        self.sync(self.source)
        before = self.change_count()

        provider.set_zone(FWD, [SOA, ("www", "A", 300, "192.0.2.30"), ("new", "A", 300, "192.0.2.31")])
        queue = mock.MagicMock()
        self.clock.advance(hours=1)
        with mock.patch("extras.event_rules.get_queue", return_value=queue):
            self.sync(self.source)

        added = DNSRecordChange.objects.filter(pk__gt=0).order_by("-pk")[: self.change_count() - before]
        self.assertEqual([c.action for c in added], [Action.ACTION_ADDED])
        self.assertEqual(added[0].fqdn, "new.example.test.")
        calls = [c for c in queue.enqueue.call_args_list if c.args[0] == "extras.webhooks.send_webhook"]
        self.assertEqual(len(calls), 1)
        job_kwargs: dict[str, Any] = calls[0].kwargs
        self.assertEqual(job_kwargs["event_type"], "dns_record_added")

        sent: list[dict[str, Any]] = []

        def fake_send(_session: Session, request: Any, **_kwargs: Any) -> HttpResponse:
            sent.append({"url": request.url, "body": json.loads(request.body)})
            return HttpResponse()

        accepted = inspect.signature(send_webhook).parameters
        delivered = {key: value for key, value in job_kwargs.items() if key in accepted}  # drops RQ's "retry"
        with mock.patch.object(Session, "send", fake_send):
            send_webhook(**delivered)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["url"], "https://hooks.example.com/dns")
        body = sent[0]["body"]
        self.assertEqual(body["event"], "dns_record_added")
        self.assertEqual(body["object_type"], "netbox_dns_inventory.dnszone")
        self.assertEqual(body["data"]["fqdn"], "new.example.test.")
        self.assertEqual(body["data"]["action"], Action.ACTION_ADDED)
        self.assertEqual(body["data"]["change_id"], added[0].pk)
        self.assertFalse(ObjectChange.objects.filter(changed_object_type__app_label="netbox_dns_inventory").exists())
