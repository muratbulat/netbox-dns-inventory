"""Event types of the plugin and their emission to NetBox event rules.

Registration uses the documented ``netbox.events.EventType(...).register()`` API. NetBox 4.7 documents no API to
*emit* a custom event; the emitter therefore builds the same event context that NetBox builds for its own events
(``extras.events.EventContext``) and hands the batch to ``extras.events.flush_events``, which runs the configured
``EVENTS_PIPELINE`` (documented setting; ``extras.events.process_event_queue`` evaluates the event rules). Events are
only emitted after the database transaction of the change has committed.

Event rules can only target object types with the ``event_rules`` feature. Record events are therefore attached to
the ``DNSZone`` of the change; ``dns_sync_failed`` to the ``DNSSource``; ``dns_replica_divergence`` to the
``DNSZone``. The payload (``data``) always carries ``id`` and ``display`` of that object plus the details.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from django.db.models import Model
from django.utils.translation import gettext_lazy as _
from netbox.events import (
    EVENT_TYPE_KIND_DANGER,
    EVENT_TYPE_KIND_INFO,
    EVENT_TYPE_KIND_SUCCESS,
    EVENT_TYPE_KIND_WARNING,
    EventType,
    get_event_type,
)

logger = logging.getLogger(__name__)

DNS_RECORD_ADDED = "dns_record_added"
DNS_RECORD_REMOVED = "dns_record_removed"
DNS_RECORD_CHANGED = "dns_record_changed"
DNS_VIP_RECORD_CHANGED = "dns_vip_record_changed"
DNS_SYNC_FAILED = "dns_sync_failed"
DNS_REPLICA_DIVERGENCE = "dns_replica_divergence"
# Event type of the daily digest notifications (reports/digest.py); never emitted to event rules.
DNS_DAILY_DIGEST = "dns_daily_digest"

EVENT_TYPES = (
    EventType(DNS_RECORD_ADDED, _("DNS record added"), kind=EVENT_TYPE_KIND_SUCCESS),
    EventType(DNS_RECORD_REMOVED, _("DNS record removed"), kind=EVENT_TYPE_KIND_WARNING),
    EventType(DNS_RECORD_CHANGED, _("DNS record changed"), kind=EVENT_TYPE_KIND_INFO),
    EventType(DNS_VIP_RECORD_CHANGED, _("DNS record of a VIP changed"), kind=EVENT_TYPE_KIND_WARNING),
    EventType(DNS_SYNC_FAILED, _("DNS synchronization failed"), kind=EVENT_TYPE_KIND_DANGER),
    EventType(DNS_REPLICA_DIVERGENCE, _("DNS replica divergence"), kind=EVENT_TYPE_KIND_WARNING),
    EventType(DNS_DAILY_DIGEST, _("DNS daily digest"), kind=EVENT_TYPE_KIND_INFO),
)


def register_event_types() -> None:
    """Register the plugin's event types once (called from ``PluginConfig.ready()``)."""
    for event_type in EVENT_TYPES:
        if get_event_type(event_type.name) is None:
            event_type.register()


def _flush(events: list[Any]) -> None:
    from extras.events import flush_events  # noqa: PLC0415  (needs the app registry)

    flush_events(events)


def _context(event_type: str, obj: Model, data: dict[str, Any], user: Any, types: dict[type, Any]) -> Any:
    from core.models import ObjectType  # noqa: PLC0415
    from extras.events import EventContext  # noqa: PLC0415

    model = type(obj)
    if model not in types:
        types[model] = ObjectType.objects.get_for_model(obj)
    return EventContext(
        object_type=types[model],
        object_id=obj.pk,
        object=obj,
        event_type=event_type,
        data={"id": obj.pk, "display": str(obj), **data},
        snapshots=None,
        user=user,
    )


@dataclass
class EventBuffer:
    """Collects the events of one run and emits them in one batch, bounded by ``limit``.

    When a run produces more than ``limit`` events, one summary event per event type is emitted instead (attached
    to the source), so a large first import cannot flood webhooks.
    """

    limit: int
    pending: list[tuple[str, Model, dict[str, Any]]] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)
    emitted: int = 0
    summarized: bool = False

    def add(self, event_type: str, obj: Model, data: dict[str, Any]) -> None:
        self.counts[event_type] += 1
        if len(self.pending) <= self.limit:
            self.pending.append((event_type, obj, data))

    def extend(self, items: list[tuple[str, Model, dict[str, Any]]]) -> None:
        for item in items:
            self.add(*item)

    def flush(self, *, source: Model, run_id: int, user: Any = None) -> None:
        """Emit the collected events (or summaries) and clear the buffer. Never raises."""
        total = sum(self.counts.values())
        if not total:
            return
        types: dict[type, Any] = {}
        if total > self.limit:
            self.summarized = True
            contexts = [
                _context(
                    event_type,
                    source,
                    {"summary": True, "run": run_id, "count": count, "limit": self.limit},
                    user,
                    types,
                )
                for event_type, count in sorted(self.counts.items())
            ]
        else:
            contexts = [_context(event_type, obj, data, user, types) for event_type, obj, data in self.pending]
        self.pending.clear()
        self.counts.clear()
        try:
            _flush(contexts)
            self.emitted += len(contexts)
        except Exception:
            logger.exception("emitting %d DNS inventory events failed", len(contexts))

    def counters(self) -> dict[str, Any]:
        return {"emitted": self.emitted, "summarized": self.summarized}
