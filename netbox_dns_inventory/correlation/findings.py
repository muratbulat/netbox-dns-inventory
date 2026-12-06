"""Findings computed by the correlation engine.

Each finding has a stable fingerprint, is refreshed while it is detected and resolved automatically once it is not.
Writes use ``bulk_create()`` and queryset ``update()`` (no ``ObjectChange``, ADR-0006), and every function issues a
fixed number of statements.

Kinds:

``ambiguous_association`` (low)
    A record's address matches several IP addresses in its scope; nothing is linked. Per zone, fingerprint
    ``aa:<zone>:<record>``.
``vip_without_dns`` (info)
    A load balancer VIP that no A/AAAA record reaches (directly or through the NAT outside address). ``vnd:<vip>``.
``dns_to_vip_without_members`` (medium)
    A VIP that DNS names reach but that has no members. ``dvm:<vip>``.
``member_ip_not_in_netbox`` (medium)
    A member configured by address whose address is no IP address in NetBox, or an address the mapping adapter
    found by an address that is not in NetBox. ``mnn:<vip>:<address>``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models import Q
from ipam.models import IPAddress

from netbox_dns_inventory.choices import DNSFindingSeverityChoices as Severity
from netbox_dns_inventory.choices import DNSFindingStatusChoices as Status
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import (
    DNSFinding,
    DNSRecord,
    DNSRRset,
    IPAssociation,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
)
from netbox_dns_inventory.sync.findings import _OPEN_LIKE, _reopen_expression

__all__ = (
    "KIND_AMBIGUOUS_ASSOCIATION",
    "KIND_DNS_TO_VIP_WITHOUT_MEMBERS",
    "KIND_MEMBER_IP_NOT_IN_NETBOX",
    "KIND_VIP_WITHOUT_DNS",
    "Detected",
    "sync_ambiguous_findings",
    "sync_load_balancer_findings",
    "sync_prefixed_findings",
)

KIND_AMBIGUOUS_ASSOCIATION = "ambiguous_association"
KIND_VIP_WITHOUT_DNS = "vip_without_dns"
KIND_DNS_TO_VIP_WITHOUT_MEMBERS = "dns_to_vip_without_members"
KIND_MEMBER_IP_NOT_IN_NETBOX = "member_ip_not_in_netbox"

_LINKED = (AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED)


@dataclass(frozen=True)
class Detected:
    """One detection: the finding's fingerprint, target object and details."""

    fingerprint: str
    object_type_id: int | None
    object_id: int | None
    details: dict[str, Any]
    view_id: int | None = None


def sync_prefixed_findings(
    *, kind: str, prefix: str, detected: Iterable[Detected], severity: str, now: datetime
) -> list[Detected]:
    """Open, refresh and resolve the findings of ``kind`` whose fingerprint starts with ``prefix``.

    Four statements: read existing, insert new, refresh still detected (reopening resolved ones), resolve the rest.
    Returns the newly opened or reopened detections.
    """
    current = {d.fingerprint: d for d in detected}
    existing = dict(
        DNSFinding.objects.filter(kind=kind, fingerprint__startswith=prefix).values_list("fingerprint", "status")
    )
    new = [d for fp, d in current.items() if fp not in existing]
    reopened = [d for fp, d in current.items() if existing.get(fp) == Status.STATUS_RESOLVED]
    DNSFinding.objects.bulk_create(
        [
            DNSFinding(
                kind=kind,
                fingerprint=d.fingerprint,
                severity=severity,
                object_type_id=d.object_type_id,
                object_id=d.object_id,
                view_id=d.view_id,
                details=d.details,
                first_seen=now,
                last_seen=now,
            )
            for d in new
        ]
    )
    still = [fp for fp in current if fp in existing]
    if still:
        DNSFinding.objects.filter(kind=kind, fingerprint__in=still).update(last_seen=now, status=_reopen_expression())
    DNSFinding.objects.filter(kind=kind, fingerprint__startswith=prefix, status__in=_OPEN_LIKE).filter(
        ~Q(fingerprint__in=list(current))
    ).update(status=Status.STATUS_RESOLVED)
    return new + reopened


def ambiguous_prefix(zone_id: int) -> str:
    return f"aa:{zone_id}:"


def sync_ambiguous_findings(*, zone_id: int, view_id: int | None, now: datetime) -> list[Detected]:
    """``ambiguous_association`` findings of one zone. Five statements, whatever the zone size."""
    record_ct = ContentType.objects.get_for_model(DNSRecord).pk
    rows = (
        IPAssociation.objects.filter(state=AssocState.STATE_AMBIGUOUS, record__rrset__zone_id=zone_id)
        .values_list("record_id", "address", "candidates", "record__rrset__fqdn", "record__rrset__rrtype")
        .order_by("record_id")
    )
    prefix = ambiguous_prefix(zone_id)
    detected = [
        Detected(
            fingerprint=f"{prefix}{record_id}",
            object_type_id=record_ct,
            object_id=record_id,
            view_id=view_id,
            details={
                "zone_id": zone_id,
                "fqdn": fqdn,
                "rrtype": int(rrtype),
                "address": str(address),
                "candidates": int(candidates),
            },
        )
        for record_id, address, candidates, fqdn, rrtype in rows
    ]
    return sync_prefixed_findings(
        kind=KIND_AMBIGUOUS_ASSOCIATION, prefix=prefix, detected=detected, severity=Severity.SEVERITY_LOW, now=now
    )


_A = IPAssociation._meta.db_table
_D = DNSRecord._meta.db_table
_R = DNSRRset._meta.db_table
_V = LoadBalancerVIP._meta.db_table
_M = LoadBalancerMember._meta.db_table
_LB = LoadBalancer._meta.db_table
_IP = IPAddress._meta.db_table

# Per VIP: names that reach it (A/AAAA linked to the VIP address or to an outside NAT address of it) and members.
SQL_VIP_STATS = f"""
    SELECT v.id, v.name, lb.name, host(ip.address),
           (SELECT count(DISTINCT r.id)
              FROM {_A} a
              JOIN {_D} d ON d.id = a.record_id
              JOIN {_R} r ON r.id = d.rrset_id
             WHERE r.rrtype = ANY(%(forward)s) AND a.state = ANY(%(linked)s)
               AND (a.ip_address_id = v.ip_address_id
                    OR a.ip_address_id IN (SELECT o.id FROM {_IP} o WHERE o.nat_inside_id = v.ip_address_id))
           ) AS names,
           (SELECT count(*) FROM {_M} m WHERE m.vip_id = v.id) AS members
    FROM {_V} v
    JOIN {_LB} lb ON lb.id = v.load_balancer_id
    JOIN {_IP} ip ON ip.id = v.ip_address_id
    ORDER BY v.id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

# Members configured by address only whose address is no IP address in NetBox.
SQL_MEMBERS_NOT_IN_NETBOX = f"""
    SELECT m.vip_id, host(m.address), m.id, v.name, lb.name
    FROM {_M} m
    JOIN {_V} v ON v.id = m.vip_id
    JOIN {_LB} lb ON lb.id = v.load_balancer_id
    WHERE m.target_object_id IS NULL AND m.address IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM {_IP} ip WHERE CAST(HOST(ip.address) AS INET) = m.address)
    ORDER BY m.vip_id, m.address
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


def _fetch(sql: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return list(cursor.fetchall())


def sync_load_balancer_findings(*, now: datetime) -> dict[str, int]:
    """Load balancer findings over all VIPs. A fixed number of statements; returns the detections per kind.

    Members the mapping adapter found by an address that is no IP address in NetBox are stored as address-only
    members, so they are covered by ``member_ip_not_in_netbox`` like manually entered ones.
    """
    vip_ct = ContentType.objects.get_for_model(LoadBalancerVIP).pk
    member_ct = ContentType.objects.get_for_model(LoadBalancerMember).pk
    without_dns: list[Detected] = []
    without_members: list[Detected] = []
    for vip_id, name, lb_name, address, names, members in _fetch(
        SQL_VIP_STATS, {"forward": [1, 28], "linked": list(_LINKED)}
    ):
        details = {"vip": name or address, "load_balancer": lb_name, "address": address, "names": int(names)}
        if not names:
            without_dns.append(Detected(f"vnd:{vip_id}", vip_ct, vip_id, details))
        elif not members:
            without_members.append(Detected(f"dvm:{vip_id}", vip_ct, vip_id, details))
    missing: dict[str, Detected] = {}
    for vip_id, address, member_id, name, lb_name in _fetch(SQL_MEMBERS_NOT_IN_NETBOX, {}):
        fingerprint = f"mnn:{vip_id}:{address}"
        missing[fingerprint] = Detected(
            fingerprint, member_ct, member_id, {"vip": name, "load_balancer": lb_name, "address": address}
        )
    sync_prefixed_findings(
        kind=KIND_VIP_WITHOUT_DNS, prefix="vnd:", detected=without_dns, severity=Severity.SEVERITY_INFO, now=now
    )
    sync_prefixed_findings(
        kind=KIND_DNS_TO_VIP_WITHOUT_MEMBERS,
        prefix="dvm:",
        detected=without_members,
        severity=Severity.SEVERITY_MEDIUM,
        now=now,
    )
    sync_prefixed_findings(
        kind=KIND_MEMBER_IP_NOT_IN_NETBOX,
        prefix="mnn:",
        detected=missing.values(),
        severity=Severity.SEVERITY_MEDIUM,
        now=now,
    )
    return {
        KIND_VIP_WITHOUT_DNS: len(without_dns),
        KIND_DNS_TO_VIP_WITHOUT_MEMBERS: len(without_members),
        KIND_MEMBER_IP_NOT_IN_NETBOX: len(missing),
    }
