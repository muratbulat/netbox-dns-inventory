"""Small units of the sync package: guards, settings, events buffer, findings helpers."""

from __future__ import annotations

from unittest import mock

from django.test import SimpleTestCase, TestCase, override_settings

from netbox_dns_inventory.events import EventBuffer, register_event_types
from netbox_dns_inventory.models import DNSFinding, DNSSource, DNSView
from netbox_dns_inventory.sync import findings, guards
from netbox_dns_inventory.sync.settings import build_settings, get_settings

from .base import T0


class GuardTest(SimpleTestCase):
    def test_mass_deletion_guard(self) -> None:
        self.assertFalse(guards.mass_deletion_guard(None, 0, 0.3).held)
        self.assertFalse(guards.mass_deletion_guard(0, 0, 0.3).held)
        self.assertFalse(guards.mass_deletion_guard(10, 7, 0.3).held)  # exactly the threshold passes
        decision = guards.mass_deletion_guard(10, 6, 0.3)
        self.assertTrue(decision.held)
        self.assertEqual(decision.as_dict(), {"held": True, "previous": 10, "current": 6, "drop": 0.4})
        self.assertEqual(guards.mass_deletion_guard(10, 20, 0.3).drop, 0.0)
        self.assertTrue(guards.mass_deletion_guard(10, 0, 0.3).held)

    def test_validate_snapshot(self) -> None:
        guards.validate_snapshot(complete=True, has_soa=True, zone_kind="primary", require_soa=True)
        guards.validate_snapshot(complete=True, has_soa=False, zone_kind="stub", require_soa=True)
        guards.validate_snapshot(complete=True, has_soa=False, zone_kind="primary", require_soa=False)
        # A named Windows zone scope has no SOA of its own; only the default scope must carry one.
        guards.validate_snapshot(complete=True, has_soa=False, zone_kind="primary", require_soa=True, scope="branch-a")
        with self.assertRaises(guards.ValidationFailed) as ctx:
            guards.validate_snapshot(complete=False, has_soa=True, zone_kind="primary", require_soa=True)
        self.assertEqual(ctx.exception.code, "incomplete")
        with self.assertRaises(guards.ValidationFailed) as ctx:
            guards.validate_snapshot(complete=True, has_soa=False, zone_kind="secondary", require_soa=True)
        self.assertEqual(ctx.exception.code, "missing_soa")


class SettingsTest(SimpleTestCase):
    def test_defaults(self) -> None:
        conf = get_settings()
        self.assertEqual(conf.allowed_targets, ())
        self.assertEqual(conf.mass_delete_threshold, 0.30)
        self.assertEqual(conf.retry_attempts, 3)
        self.assertIsNone(conf.allowed_ports)
        self.assertEqual(conf.secret_env_prefix, "DNSINV_")

    def test_values_and_validation(self) -> None:
        conf = build_settings(
            {
                "allowed_targets": ["192.0.2.0/24"],
                "allowed_ports": [53, 15353],
                "dnssec_drop_types": ["RRSIG"],
                "forced_full_refresh_runs": 0,
                "unknown": 1,
            }
        )
        self.assertEqual(conf.allowed_targets, ("192.0.2.0/24",))
        self.assertEqual(conf.allowed_ports, (53, 15353))
        self.assertEqual(conf.dnssec_drop_types, ("RRSIG",))
        self.assertEqual(conf.forced_full_refresh_runs, 1)
        for bad in (
            {"allowed_targets": "192.0.2.1"},
            {"mass_delete_threshold": 1.5},
            {"retry_attempts": -1},
            {"retry_attempts": True},
        ):
            with self.assertRaises(ValueError):
                build_settings(bad)

    @override_settings(PLUGINS_CONFIG={"netbox_dns_inventory": {"mass_delete_threshold": 0.5}})
    def test_reads_plugin_config(self) -> None:
        self.assertEqual(get_settings().mass_delete_threshold, 0.5)


class EventBufferTest(SimpleTestCase):
    def test_registration_is_idempotent(self) -> None:
        register_event_types()
        register_event_types()

    def test_empty_flush_and_failures_are_contained(self) -> None:
        buffer = EventBuffer(limit=10)
        with mock.patch("netbox_dns_inventory.events._flush") as flush:
            buffer.flush(source=mock.Mock(), run_id=1)
        flush.assert_not_called()
        source = DNSSource(pk=1, name="s")
        buffer.add("dns_sync_failed", source, {"run": 1})
        with (
            mock.patch("netbox_dns_inventory.events._flush", side_effect=RuntimeError("down")),
            mock.patch("core.models.ObjectType.objects.get_for_model"),
        ):
            buffer.flush(source=source, run_id=1)
        self.assertEqual(buffer.counters(), {"emitted": 0, "summarized": False})


class FindingHelperTest(TestCase):
    def test_upsert_resolve_and_reopen(self) -> None:
        view = DNSView.objects.create(name="findings.internal.example")
        self.assertTrue(findings.upsert_finding(kind="k", fingerprint="f1", severity="low", now=T0, view_id=view.pk))
        self.assertFalse(findings.upsert_finding(kind="k", fingerprint="f1", severity="low", now=T0))
        self.assertEqual(findings.resolve_findings(kind="k", prefix="f"), 1)
        self.assertTrue(findings.upsert_finding(kind="k", fingerprint="f1", severity="low", now=T0))
        self.assertEqual(DNSFinding.objects.get().status, "open")
        self.assertEqual(len(findings.short_hash("scope")), 12)
