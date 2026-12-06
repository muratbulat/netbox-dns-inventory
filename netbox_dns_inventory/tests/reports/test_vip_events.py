"""``dns_vip_record_changed``: changes of names that reach a VIP are flagged and announced (bounded by the run)."""

from __future__ import annotations

from typing import Any
from unittest import mock

from core.models import ObjectType
from extras.models import EventRule, Webhook
from ipam.models import IPAddress

from netbox_dns_inventory.models import DNSRecordChange, DNSZone, LoadBalancer, LoadBalancerVIP
from netbox_dns_inventory.tests.sync.base import SOA, a_records

from .test_acceptance import FWD, REV, PipelineTestCase

# Enough records that removing one name stays below the mass-deletion guard.
BASE = [SOA, ("plain", "A", 300, "192.0.2.41"), *a_records("fill", 20)]


class VipEventTest(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        lb = LoadBalancer.objects.create(name="haproxy-1", kind="haproxy")
        LoadBalancerVIP.objects.create(
            load_balancer=lb, ip_address=IPAddress.objects.create(address="192.0.2.40/24"), name="web"
        )
        webhook = Webhook.objects.create(name="vip hook", payload_url="https://hooks.example.com/vip")
        rule = EventRule.objects.create(
            name="vip changed", event_types=["dns_vip_record_changed"], action_type="webhook", action_object=webhook
        )
        rule.object_types.add(ObjectType.objects.get_for_model(DNSZone))
        provider = self.provider(self.source)
        provider.set_zone(FWD, BASE)
        provider.set_zone(REV, [SOA])
        self.sync(self.source)

    def _sync_events(self) -> list[dict[str, Any]]:
        queue = mock.MagicMock()
        self.clock.advance(hours=1)
        with mock.patch("extras.event_rules.get_queue", return_value=queue):
            self.sync(self.source)
        return [
            c.kwargs
            for c in queue.enqueue.call_args_list
            if c.args[0] == "extras.webhooks.send_webhook" and c.kwargs["event_type"] == "dns_vip_record_changed"
        ]

    def test_added_vip_name_is_flagged_and_announced(self) -> None:
        self.provider(self.source).set_zone(FWD, [*BASE, ("app", "A", 300, "192.0.2.40")])
        events = self._sync_events()
        change = DNSRecordChange.objects.get(fqdn="app.example.test.")
        self.assertTrue(change.is_vip)
        self.assertFalse(DNSRecordChange.objects.get(fqdn="plain.example.test.").is_vip)
        self.assertEqual(len(events), 1)
        data = events[0]["data"]
        self.assertEqual(data["fqdn"], "app.example.test.")
        self.assertEqual(data["vips"][0]["load_balancer"], "haproxy-1")
        self.assertEqual(data["source"]["id"], self.source.pk)

    def test_removed_vip_name_is_announced(self) -> None:
        self.provider(self.source).set_zone(FWD, [*BASE, ("app", "A", 300, "192.0.2.40")])
        self._sync_events()
        self.provider(self.source).set_zone(FWD, BASE)
        events = self._sync_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["data"]["action"], "removed")

    def test_unchanged_snapshot_emits_nothing(self) -> None:
        self.provider(self.source).set_zone(FWD, [*BASE, ("app", "A", 300, "192.0.2.40")])
        self._sync_events()
        changes, object_changes = self.change_count(), self.object_change_count()
        self.assertEqual(self._sync_events(), [])
        self.assertEqual(self.change_count(), changes)
        self.assertEqual(self.object_change_count(), object_changes)

    def test_non_vip_change_emits_no_vip_event(self) -> None:
        self.provider(self.source).set_zone(FWD, [*BASE, ("other", "A", 300, "192.0.2.42")])
        self.assertEqual(self._sync_events(), [])
