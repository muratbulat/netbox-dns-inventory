"""Daily digest: NetBox notifications for users subscribed to DNS zones or DNS sources (optional, ``digest_enabled``).

Users subscribe with NetBox's own subscription feature ("Subscribe" on a zone or source page; ``extras.Subscription``).
Once a day the digest counts, per subscription, the record changes and the newly opened findings of the last 24 hours
in the subscribed zone (or in the zones the subscribed source synchronizes), counting only what the user may view.
When something happened it creates one ``extras.Notification`` for the user and the subscribed object with the event
type ``dns_daily_digest``; NetBox shows it in the user's notification list and links to the object.

Plugins may create notifications for their own purposes (NetBox "Notifications" feature documentation). A
notification carries no message text, so the counts are kept in the job data and the log; the notification links to
the zone or source, whose change feed and findings show the details. As NetBox does for its own subscription
notifications, an earlier notification of the same user for the same object is replaced.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.utils import timezone
from extras.models import Notification, Subscription

from netbox_dns_inventory.events import DNS_DAILY_DIGEST
from netbox_dns_inventory.models import DNSFinding, DNSRecordChange, DNSSource, DNSZone, SourceZoneState

from .visibility import visible_findings

__all__ = ("DigestResult", "send_digest")

logger = logging.getLogger(__name__)
DIGEST_PERIOD = timedelta(days=1)


@dataclass
class DigestResult:
    subscriptions: int = 0
    notified: int = 0
    summary: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"subscriptions": self.subscriptions, "notified": self.notified, "summary": self.summary}


def _zone_ids(obj: Any) -> list[int]:
    if isinstance(obj, DNSZone):
        return [obj.pk]
    return list(SourceZoneState.objects.filter(source=obj).values_list("zone_id", flat=True).distinct())


def _counts(user: Any, zone_ids: list[int], since: datetime) -> tuple[int, int]:
    changes = DNSRecordChange.objects.restrict(user, "view").filter(rrset__zone_id__in=zone_ids, at__gte=since).count()
    findings = (
        visible_findings(DNSFinding.objects.restrict(user, "view"), user)
        .filter(first_seen__gte=since, details__zone_id__in=zone_ids)
        .count()
    )
    return changes, findings


def send_digest(*, now: datetime | None = None, log: logging.Logger | None = None) -> DigestResult:
    """Create the digest notifications of the last 24 hours. One notification per subscription with activity."""
    log = log or logger
    now = now or timezone.now()
    since = now - DIGEST_PERIOD
    result = DigestResult()
    types: dict[int, Any] = {
        ContentType.objects.get_for_model(DNSZone).pk: DNSZone,
        ContentType.objects.get_for_model(DNSSource).pk: DNSSource,
    }
    subscriptions = Subscription.objects.filter(object_type_id__in=list(types), user__is_active=True).select_related(
        "user"
    )
    for subscription in subscriptions.order_by("pk"):
        result.subscriptions += 1
        model = types[subscription.object_type_id]
        user = subscription.user
        obj = model.objects.restrict(user, "view").filter(pk=subscription.object_id).first()
        if obj is None:
            continue
        changes, findings = _counts(user, _zone_ids(obj), since)
        if not (changes or findings):
            continue
        with transaction.atomic():
            Notification.objects.filter(
                user=user, object_type_id=subscription.object_type_id, object_id=obj.pk
            ).delete()
            Notification.objects.create(user=user, object=obj, event_type=DNS_DAILY_DIGEST)
        result.notified += 1
        result.summary.append(
            {"user": user.pk, "object": f"{model._meta.model_name}:{obj.pk}", "changes": changes, "findings": findings}
        )
    log.info("digest: %d subscriptions, %d notifications", result.subscriptions, result.notified)
    return result
