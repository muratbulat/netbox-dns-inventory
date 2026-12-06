"""Triggers of the sync engine: jobs, schedules, UI buttons, REST actions, management commands, event rules."""

from __future__ import annotations

import json
import tempfile
from io import StringIO
from pathlib import Path
from typing import Any
from unittest import mock

from core.choices import JobStatusChoices
from core.models import Job, ObjectType
from django.core.management import CommandError, call_command
from django.test import override_settings
from django.urls import reverse
from extras.models import EventRule, Webhook
from netbox.events import get_event_type
from rest_framework import status
from users.constants import TOKEN_PREFIX
from users.models import ObjectPermission, Token
from utilities.testing import TestCase

from netbox_dns_inventory.choices import SyncRunStatusChoices as RunStatus
from netbox_dns_inventory.events import EVENT_TYPES
from netbox_dns_inventory.models import DNSRecord, DNSSource, DNSView, DNSZone, SyncRun
from netbox_dns_inventory.providers import ConfigError
from netbox_dns_inventory.providers.testing import MockProvider
from netbox_dns_inventory.sync.engine import SyncEngine, build_provider
from netbox_dns_inventory.sync.jobs import SourceSyncJob, enqueue_approval, enqueue_sync, schedule_source
from netbox_dns_inventory.sync.settings import SyncSettings

APP = "netbox_dns_inventory"
ZONE = "example.test."
SOA = ["@", "SOA", 3600, "ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300"]
MOCK = "netbox_dns_inventory.sync.engine.get_provider"


def mock_config(*records: list[Any]) -> dict[str, Any]:
    return {"zones": {ZONE: [SOA, *records]}, "serial": 1}


class _Base(TestCase):
    @classmethod
    def setUpTestData(cls) -> None:
        cls.view = DNSView.objects.create(name="trigger.internal.example")
        DNSZone.objects.create(view=cls.view, name=ZONE)
        cls.source = DNSSource.objects.create(
            name="mock-source", provider="mock", view=cls.view, config=mock_config(["www", "A", 60, "192.0.2.10"])
        )

    def grant(self, model: type, actions: list[str]) -> None:
        perm = ObjectPermission.objects.create(name=f"p-{model.__name__}-{'-'.join(actions)}", actions=actions)
        perm.users.add(self.user)
        perm.object_types.add(ObjectType.objects.get_for_model(model))


class JobTest(_Base):
    def test_job_runs_the_engine_and_records_the_run(self) -> None:
        with mock.patch(MOCK, return_value=MockProvider), self.captureOnCommitCallbacks(execute=True):
            job = enqueue_sync(self.source, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, JobStatusChoices.STATUS_COMPLETED)
        run = SyncRun.objects.get(pk=job.data["sync_run"])
        self.assertEqual(run.status, RunStatus.STATUS_OK)
        self.assertEqual(run.job_id, job.pk)
        self.assertTrue(DNSRecord.objects.filter(rdata_text="192.0.2.10").exists())

    def test_failed_run_fails_the_job(self) -> None:
        DNSSource.objects.filter(pk=self.source.pk).update(config={"zones": {ZONE: [SOA]}, "mode": "no_complete"})
        self.source.refresh_from_db()
        with mock.patch(MOCK, return_value=MockProvider), self.captureOnCommitCallbacks(execute=True):
            job = enqueue_sync(self.source, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, JobStatusChoices.STATUS_FAILED)

    def test_approval_job_applies_a_held_run(self) -> None:
        many = [[f"h{i}", "A", 60, f"192.0.2.{i + 1}"] for i in range(10)]
        DNSSource.objects.filter(pk=self.source.pk).update(config=mock_config(*many))
        self.source.refresh_from_db()
        with mock.patch(MOCK, return_value=MockProvider), self.captureOnCommitCallbacks(execute=True):
            SyncEngine(self.source).run()
            DNSSource.objects.filter(pk=self.source.pk).update(config=mock_config(*many[:2]))
            self.source.refresh_from_db()
            held = SyncEngine(self.source).run()
            self.assertEqual(held.status, RunStatus.STATUS_HELD)
            job = enqueue_approval(held, immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, JobStatusChoices.STATUS_COMPLETED)
        held.refresh_from_db()
        self.assertEqual(held.status, RunStatus.STATUS_OK)

    def test_job_without_a_source_fails(self) -> None:
        job = SourceSyncJob.enqueue(immediate=True)
        job.refresh_from_db()
        self.assertEqual(job.status, JobStatusChoices.STATUS_FAILED)


class ScheduleTest(_Base):
    def _periodic(self) -> list[int]:
        return list(
            SourceSyncJob.get_jobs(self.source)
            .filter(interval__isnull=False, status=JobStatusChoices.STATUS_SCHEDULED)
            .values_list("interval", flat=True)
        )

    def test_interval_schedules_one_periodic_job(self) -> None:
        with mock.patch("core.models.jobs.django_rq"):
            self.source.sync_interval = 60
            self.source.save()
            self.source.save()
            self.assertEqual(self._periodic(), [60])
            self.source.sync_interval = 30
            self.source.save()
            self.assertEqual(self._periodic(), [30])
            self.source.enabled = False
            self.source.save()
            self.assertEqual(self._periodic(), [])
            schedule_source(DNSSource(name="unsaved"))


class ProviderBuildTest(_Base):
    def test_unknown_provider_is_a_config_error(self) -> None:
        source = DNSSource(name="x", provider="does-not-exist", view=self.view)
        with self.assertRaises(ConfigError):
            build_provider(source, SyncSettings())

    def test_invalid_config_is_a_config_error_and_fails_the_run(self) -> None:
        source = DNSSource.objects.create(name="axfr-bad", provider="axfr", view=self.view, config={})
        with self.assertRaises(ConfigError):
            build_provider(source, SyncSettings())
        with self.captureOnCommitCallbacks(execute=True):
            run = SyncEngine(source, settings=SyncSettings()).run()
        self.assertEqual(run.status, RunStatus.STATUS_FAILED)
        self.assertEqual(run.counters["error"]["code"], "ConfigError")

    def test_axfr_provider_gets_policy_and_secret(self) -> None:
        source = DNSSource(
            name="axfr",
            provider="axfr",
            view=self.view,
            secret_ref="env:DNSINV_TEST_TSIG",  # noqa: S106  (a reference, not a secret)
            config={"servers": [{"host": "192.0.2.53"}], "zones": [ZONE], "tsig_key_name": "k.example.test."},
        )
        conf = SyncSettings(allowed_targets=("192.0.2.0/24",))
        with mock.patch.dict("os.environ", {"DNSINV_TEST_TSIG": "c2VjcmV0c2VjcmV0"}):
            provider = build_provider(source, conf)
        self.assertEqual(provider.key, "axfr")
        self.assertEqual(provider._secret("tsig_secret"), "c2VjcmV0c2VjcmV0")

    def test_file_import_provider_gets_the_payload(self) -> None:
        source = DNSSource(
            name="imp", provider="file_import", view=self.view, config={"format": "zone", "origin": ZONE}
        )
        payload = "$TTL 60\n@ IN SOA ns1 hm 1 60 60 60 60\nwww IN A 192.0.2.7\n"
        provider = build_provider(source, SyncSettings(), payload)
        self.assertTrue(provider.test_connection().ok)


class ButtonAndViewTest(_Base):
    def test_sync_view_requires_run_sync(self) -> None:
        url = reverse(f"plugins:{APP}:dnssource_run_sync", kwargs={"pk": self.source.pk})
        self.assertEqual(self.client.post(url).status_code, 403)
        self.grant(DNSSource, ["view", "run_sync"])
        with mock.patch("core.models.jobs.django_rq"):
            response = self.client.post(url, {"dry_run": "true"})
        self.assertEqual(response.status_code, 302)
        job = Job.objects.get(object_id=self.source.pk)
        self.assertEqual(job.user, self.user)

    def test_detail_page_shows_buttons_only_with_permission(self) -> None:
        self.grant(DNSSource, ["view"])
        page = self.client.get(self.source.get_absolute_url())
        self.assertNotContains(page, "Sync now")
        self.grant(DNSSource, ["run_sync"])
        page = self.client.get(self.source.get_absolute_url())
        self.assertContains(page, "Sync now")

    def test_approve_view_requires_approve(self) -> None:
        run = SyncRun.objects.create(source=self.source, started="2026-03-01T08:00:00Z", status=RunStatus.STATUS_HELD)
        url = reverse(f"plugins:{APP}:syncrun_approve", kwargs={"pk": run.pk})
        self.assertEqual(self.client.post(url).status_code, 403)
        self.grant(SyncRun, ["view", "approve"])
        page = self.client.get(run.get_absolute_url())
        self.assertContains(page, "Approve and apply")
        with mock.patch("core.models.jobs.django_rq"):
            self.assertEqual(self.client.post(url).status_code, 302)
        self.assertEqual(Job.objects.count(), 1)
        SyncRun.objects.filter(pk=run.pk).update(status=RunStatus.STATUS_OK)
        self.assertEqual(self.client.post(url).status_code, 302)
        self.assertEqual(Job.objects.count(), 1)


class RestActionTest(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.token = Token.objects.create(user=self.user, write_enabled=True)
        self.header = {"HTTP_AUTHORIZATION": f"Bearer {TOKEN_PREFIX}{self.token.key}.{self.token.token}"}

    @override_settings(LOGIN_REQUIRED=True)
    def test_sync_action_requires_run_sync(self) -> None:
        url = reverse(f"plugins-api:{APP}-api:dnssource-sync", kwargs={"pk": self.source.pk})
        self.client.logout()
        self.assertEqual(self.client.post(url, **self.header).status_code, status.HTTP_403_FORBIDDEN)
        self.grant(DNSSource, ["view", "run_sync"])
        with mock.patch("core.models.jobs.django_rq"):
            response = self.client.post(
                url, data=json.dumps({"dry_run": True}), content_type="application/json", **self.header
            )
        self.assertEqual(response.status_code, status.HTTP_202_ACCEPTED, response.content)
        self.assertEqual(response.json()["job"], Job.objects.get().pk)

    @override_settings(LOGIN_REQUIRED=True)
    def test_approve_action_requires_approve(self) -> None:
        run = SyncRun.objects.create(source=self.source, started="2026-03-01T08:00:00Z", status=RunStatus.STATUS_HELD)
        url = reverse(f"plugins-api:{APP}-api:syncrun-approve", kwargs={"pk": run.pk})
        self.client.logout()
        self.assertEqual(self.client.post(url, **self.header).status_code, status.HTTP_403_FORBIDDEN)
        self.grant(SyncRun, ["view", "approve"])
        with mock.patch("core.models.jobs.django_rq"):
            self.assertEqual(self.client.post(url, **self.header).status_code, status.HTTP_202_ACCEPTED)
        SyncRun.objects.filter(pk=run.pk).update(status=RunStatus.STATUS_OK)
        self.assertEqual(self.client.post(url, **self.header).status_code, status.HTTP_409_CONFLICT)


class CommandTest(_Base):
    def test_dnsinv_sync_inline(self) -> None:
        out = StringIO()
        with mock.patch(MOCK, return_value=MockProvider), self.captureOnCommitCallbacks(execute=True):
            call_command("dnsinv_sync", "mock-source", "--inline", stdout=out)
        self.assertIn("sync run", out.getvalue())
        self.assertIn("added=1", out.getvalue())
        with mock.patch(MOCK, return_value=MockProvider), self.captureOnCommitCallbacks(execute=True):
            call_command("dnsinv_sync", str(self.source.pk), "--inline", "--dry-run", stdout=out)

    def test_dnsinv_sync_queues_by_default(self) -> None:
        out = StringIO()
        with mock.patch("core.models.jobs.django_rq"):
            call_command("dnsinv_sync", "mock-source", stdout=out)
        self.assertIn("pending", out.getvalue())

    def test_unknown_source(self) -> None:
        with self.assertRaises(CommandError):
            call_command("dnsinv_sync", "nope", stdout=StringIO())

    def test_failed_inline_run_raises(self) -> None:
        DNSSource.objects.filter(pk=self.source.pk).update(config={"zones": {ZONE: [SOA]}, "mode": "no_complete"})
        with mock.patch(MOCK, return_value=MockProvider), self.assertRaises(CommandError):
            call_command("dnsinv_sync", "mock-source", "--inline", stdout=StringIO())

    def test_dnsinv_import(self) -> None:
        source = DNSSource.objects.create(
            name="import", provider="file_import", view=self.view, config={"format": "zone", "origin": ZONE}
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.test.zone"
            path.write_text("$TTL 60\n@ IN SOA ns1 hm 1 60 60 60 60\nwww IN A 192.0.2.77\n")
            out = StringIO()
            with self.captureOnCommitCallbacks(execute=True):
                call_command("dnsinv_import", "import", str(path), "--inline", stdout=out)
            self.assertTrue(DNSRecord.objects.filter(rdata_text="192.0.2.77").exists())
            with mock.patch("core.models.jobs.django_rq"):
                call_command("dnsinv_import", "import", str(path), stdout=StringIO())
            with self.assertRaises(CommandError):
                call_command("dnsinv_import", "mock-source", str(path), stdout=StringIO())
            with self.assertRaises(CommandError):
                call_command("dnsinv_import", "import", str(Path(tmp) / "missing"), stdout=StringIO())
            with mock.patch("netbox_dns_inventory.management.commands.dnsinv_import.get_settings") as conf:
                conf.return_value = SyncSettings(max_import_bytes=1)
                with self.assertRaises(CommandError):
                    call_command("dnsinv_import", source.name, str(path), stdout=StringIO())


class EventRuleTest(_Base):
    def test_event_types_are_registered(self) -> None:
        for event_type in EVENT_TYPES:
            self.assertIs(get_event_type(event_type.name), event_type)

    def test_a13_added_record_reaches_a_webhook_event_rule(self) -> None:
        webhook = Webhook.objects.create(name="hook", payload_url="https://hooks.example.com/dns")
        rule = EventRule.objects.create(
            name="dns added", event_types=["dns_record_added"], action_type="webhook", action_object=webhook
        )
        rule.object_types.add(ObjectType.objects.get_for_model(DNSZone))
        queue = mock.MagicMock()
        with (
            mock.patch(MOCK, return_value=MockProvider),
            mock.patch("extras.event_rules.get_queue", return_value=queue),
            self.captureOnCommitCallbacks(execute=True),
        ):
            SyncEngine(self.source).run()
        calls = [c for c in queue.enqueue.call_args_list if c.args[0] == "extras.webhooks.send_webhook"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].kwargs["event_type"], "dns_record_added")
        self.assertEqual(calls[0].kwargs["data"]["fqdn"], "www.example.test.")
