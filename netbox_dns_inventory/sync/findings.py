"""Findings raised by the sync engine.

Each finding has a stable fingerprint, so repeated detections update one row instead of creating duplicates, and a
finding that is no longer detected is resolved automatically. Writes use queryset ``update()`` and ``bulk_create()``:
they bypass model signals, so the sync engine never creates ``ObjectChange`` rows (ADR-0006).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models import Model, Q

from netbox_dns_inventory.choices import DNSFindingSeverityChoices as Severity
from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSZone,
    SourceZoneState,
)

KIND_REPLICA_DIVERGENCE = "replica_divergence"
KIND_MASS_DELETION = "mass_deletion_held"
KIND_SOURCE_UNREACHABLE = "source_unreachable"
KIND_UNMAPPED_VIEW = "unmapped_view"
KIND_UNMAPPED_ZONE = "unmapped_zone"

_OPEN_LIKE = (Status.STATUS_OPEN, Status.STATUS_ACKNOWLEDGED, Status.STATUS_SUPPRESSED)


def short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def mass_deletion_fingerprint(source_id: int, zone_id: int, scope: str) -> str:
    return f"md:{source_id}:{zone_id}:{short_hash(scope)}"


def unreachable_fingerprint(source_id: int) -> str:
    return f"su:{source_id}"


def divergence_prefix(zone_id: int, scope: str) -> str:
    return f"rd:{zone_id}:{short_hash(scope)}:"


def upsert_finding(
    *,
    kind: str,
    fingerprint: str,
    severity: str,
    now: datetime,
    obj: Model | None = None,
    view_id: int | None = None,
    details: dict[str, Any] | None = None,
    reason_code: str = "",
) -> bool:
    """Open (or refresh) one finding. Returns True when it is new or was reopened after being resolved."""
    existing = DNSFinding.objects.filter(kind=kind, fingerprint=fingerprint).first()
    if existing is None:
        DNSFinding.objects.bulk_create(
            [
                DNSFinding(
                    kind=kind,
                    fingerprint=fingerprint,
                    severity=severity,
                    reason_code=reason_code,
                    object_type=ContentType.objects.get_for_model(obj) if obj is not None else None,
                    object_id=obj.pk if obj is not None else None,
                    view_id=view_id,
                    details=details or {},
                    first_seen=now,
                    last_seen=now,
                )
            ]
        )
        return True
    reopened = bool(existing.status == Status.STATUS_RESOLVED)
    values: dict[str, Any] = {"last_seen": now, "details": details or {}}
    if reopened:
        values["status"] = Status.STATUS_OPEN
    DNSFinding.objects.filter(pk=existing.pk).update(**values)
    return reopened


def resolve_findings(*, kind: str, fingerprints: list[str] | None = None, prefix: str | None = None) -> int:
    """Resolve open findings of ``kind`` by exact fingerprints or by a fingerprint prefix."""
    query = DNSFinding.objects.filter(kind=kind, status__in=_OPEN_LIKE)
    if fingerprints is not None:
        query = query.filter(fingerprint__in=fingerprints)
    if prefix is not None:
        query = query.filter(fingerprint__startswith=prefix)
    return int(query.update(status=Status.STATUS_RESOLVED))


@dataclass(frozen=True)
class Divergence:
    record_id: int
    fingerprint: str
    details: dict[str, Any]


_SQL_DIVERGENCE = f"""
    WITH members AS (
        SELECT st.source_id, s.name
        FROM {SourceZoneState._meta.db_table} st
        JOIN {DNSSource._meta.db_table} s ON s.id = st.source_id
        WHERE st.zone_id = %(zone)s AND st.scope = %(scope)s AND st.last_complete_run_id IS NOT NULL
          AND (%(group)s::bigint IS NULL OR s.zone_group_id = %(group)s::bigint)
    ),
    seen AS (
        SELECT g.record_id, array_agg(DISTINCT m.name ORDER BY m.name) AS present_on
        FROM {DNSRecordSighting._meta.db_table} g
        JOIN members m ON m.source_id = g.source_id
        JOIN {DNSRecord._meta.db_table} d ON d.id = g.record_id
        JOIN {DNSRRset._meta.db_table} r ON r.id = d.rrset_id
        WHERE r.zone_id = %(zone)s AND g.scope = %(scope)s
        GROUP BY g.record_id
    )
    SELECT seen.record_id, r.fqdn, r.rrtype, d.rdata_text, seen.present_on,
           ARRAY(SELECT m.name FROM members m WHERE m.name <> ALL(seen.present_on) ORDER BY m.name) AS missing_on
    FROM seen
    JOIN {DNSRecord._meta.db_table} d ON d.id = seen.record_id
    JOIN {DNSRRset._meta.db_table} r ON r.id = d.rrset_id
    WHERE cardinality(seen.present_on) < (SELECT count(*) FROM members)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


def detect_divergence(*, zone: DNSZone, scope: str, group_id: int | None) -> list[Divergence]:
    """Records present in the complete snapshots of some members of a zone group and absent in others. One query."""
    prefix = divergence_prefix(zone.pk, scope)
    with connection.cursor() as cursor:
        cursor.execute(_SQL_DIVERGENCE, {"zone": zone.pk, "scope": scope, "group": group_id})
        rows = cursor.fetchall()
    return [
        Divergence(
            record_id=int(record_id),
            fingerprint=f"{prefix}{record_id}",
            details={
                "zone": zone.name,
                "zone_id": zone.pk,
                "scope": scope,
                "fqdn": fqdn,
                "rrtype": int(rrtype),
                "rdata": rdata,
                "present_on": list(present_on),
                "missing_on": list(missing_on),
            },
        )
        for record_id, fqdn, rrtype, rdata, present_on, missing_on in rows
    ]


def sync_divergence_findings(*, zone: DNSZone, scope: str, group_id: int | None, now: datetime) -> list[Divergence]:
    """Open, refresh and resolve the ``replica_divergence`` findings of one unit. Returns newly opened ones.

    A fixed number of statements: detect, read existing, insert new, refresh still-divergent, resolve the rest.
    """
    current = detect_divergence(zone=zone, scope=scope, group_id=group_id)
    prefix = divergence_prefix(zone.pk, scope)
    existing = dict(
        DNSFinding.objects.filter(kind=KIND_REPLICA_DIVERGENCE, fingerprint__startswith=prefix).values_list(
            "fingerprint", "status"
        )
    )
    record_type = ContentType.objects.get_for_model(DNSRecord)
    new = [d for d in current if d.fingerprint not in existing]
    reopened = [d for d in current if existing.get(d.fingerprint) == Status.STATUS_RESOLVED]
    DNSFinding.objects.bulk_create(
        [
            DNSFinding(
                kind=KIND_REPLICA_DIVERGENCE,
                fingerprint=d.fingerprint,
                severity=Severity.SEVERITY_MEDIUM,
                object_type=record_type,
                object_id=d.record_id,
                view_id=zone.view_id,
                details=d.details,
                first_seen=now,
                last_seen=now,
            )
            for d in new
        ]
    )
    still = [d.fingerprint for d in current if d.fingerprint in existing]
    DNSFinding.objects.filter(kind=KIND_REPLICA_DIVERGENCE, fingerprint__in=still).update(
        last_seen=now,
        status=_reopen_expression(),
    )
    DNSFinding.objects.filter(kind=KIND_REPLICA_DIVERGENCE, fingerprint__startswith=prefix).filter(
        ~Q(fingerprint__in=[d.fingerprint for d in current]), status__in=_OPEN_LIKE
    ).update(status=Status.STATUS_RESOLVED)
    return new + reopened


def _reopen_expression() -> Any:
    from django.db.models import Case, F, Value, When  # noqa: PLC0415

    return Case(When(status=Status.STATUS_RESOLVED, then=Value(Status.STATUS_OPEN)), default=F("status"))
