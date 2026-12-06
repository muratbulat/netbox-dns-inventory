"""Daily digest: notifications for users subscribed to a DNS zone or source, counting only what they may view."""

from __future__ import annotations

from datetime import timedelta

from core.models import ObjectType
from django.test import TestCase
from extras.models import Notification, Subscription
from users.models import ObjectPermission, User

from netbox_dns_inventory.events import DNS_DAILY_DIGEST
from netbox_dns_inventory.reports.digest import send_digest
from netbox_dns_inventory.reports.jobs import DigestJob
from netbox_dns_inventory.tests.helpers import NOW, make_change, make_rrset, make_source, make_state, make_zone


def _subscribe(user: User, obj: object) -> Subscription:
    return Subscription.objects.create(user=user, object=obj)


class DigestTest(TestCase):
    def setUp(self) -> None:
        self.zone = make_zone(name="example.com.")
        self.other = make_zone(name="example.net.")
        self.source = make_source()
        make_state(self.source, self.zone)
        self.rrset = make_rrset(self.zone, "www.example.com.")
        make_change(self.rrset, at=NOW - timedelta(hours=2))
        make_change(make_rrset(self.other, "www.example.net."), at=NOW - timedelta(hours=2))
        make_change(self.rrset, at=NOW - timedelta(days=3))  # outside the period
        self.admin = User.objects.create_user(username="digest-admin", is_superuser=True)

    def test_zone_subscription_creates_one_notification(self) -> None:
        _subscribe(self.admin, self.zone)
        result = send_digest(now=NOW)
        self.assertEqual((result.subscriptions, result.notified), (1, 1))
        self.assertEqual(result.summary[0]["changes"], 1)
        notification = Notification.objects.get(user=self.admin)
        self.assertEqual(notification.object, self.zone)
        self.assertEqual(notification.event_type, DNS_DAILY_DIGEST)

        send_digest(now=NOW)  # an earlier digest of the same object is replaced
        self.assertEqual(Notification.objects.filter(user=self.admin).count(), 1)

    def test_source_subscription_covers_its_zones(self) -> None:
        _subscribe(self.admin, self.source)
        result = send_digest(now=NOW)
        self.assertEqual(result.notified, 1)
        self.assertEqual(result.summary[0]["object"], f"dnssource:{self.source.pk}")
        self.assertEqual(result.summary[0]["changes"], 1)

    def test_nothing_happened_no_notification(self) -> None:
        quiet = make_zone(name="quiet.example.org.")
        _subscribe(self.admin, quiet)
        self.assertEqual(send_digest(now=NOW).notified, 0)
        self.assertFalse(Notification.objects.exists())

    def test_permissions_are_respected(self) -> None:
        zone_only = User.objects.create_user(username="zone-only")
        permission = ObjectPermission.objects.create(name="zone-view", actions=["view"])
        permission.object_types.add(ObjectType.objects.get_for_model(type(self.zone)))
        permission.users.add(zone_only)
        _subscribe(zone_only, self.zone)
        nobody = User.objects.create_user(username="nobody")
        _subscribe(nobody, self.zone)
        inactive = User.objects.create_user(username="inactive", is_superuser=True, is_active=False)
        _subscribe(inactive, self.zone)

        result = send_digest(now=NOW)
        self.assertEqual(result.subscriptions, 2)  # the inactive user is ignored
        self.assertEqual(result.notified, 0)  # no permission on changes, or on the zone itself
        self.assertFalse(Notification.objects.exists())

    def test_digest_job(self) -> None:
        from core.models import Job  # noqa: PLC0415

        _subscribe(self.admin, self.zone)
        make_change(self.rrset)  # inside the period relative to the job's own clock is not required
        job = DigestJob.enqueue(immediate=True)
        job = Job.objects.get(pk=job.pk)
        self.assertIn("subscriptions", job.data)
        self.assertEqual(job.data["subscriptions"], 1)
