"""Consistency reports (prompt 5.5): forward/reverse, conflicts, TTL anomalies and the naming policy.

Each kind is one small rule with its own finding kind; all rules of one zone together issue at most four queries,
whatever the zone size:

``fwd_rev_mismatch`` (record, low)
    An A/AAAA record whose address has PTR records in the same view, none of which names this record.
``ip_multi_name`` (record, low)
    An A/AAAA record whose address also carries other names in the same view, and the address is no VIP (no load
    balancer VIP, no role ``vip``/``anycast``, no FHRP group address, not the NAT outside address of one).
``name_multi_env`` (record set, medium)
    The linked IP addresses of one A/AAAA record set lie in different environments. The environment of an address is
    an environment tag (one used by a DNS view or source) carried by the IP address itself, else by its most specific
    tagged prefix.
``ttl_low`` / ``ttl_high`` (record set, info)
    The smallest TTL of the set is below ``ttl_low``, or the largest above ``ttl_high``.
``ttl_inconsistent`` (record set, low)
    The TTLs of the set (across records and servers) differ.
``naming_policy`` (record set, info)
    The owner name relative to the zone does not match the zone's regular expression from ``naming_policies``
    (``"*"`` for every other zone). Disabled when no policy applies; the apex (``@``) is never checked.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from extras.models import Tag, TaggedItem
from ipam.choices import IPAddressRoleChoices
from ipam.models import FHRPGroup, IPAddress, Prefix

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    LoadBalancerVIP,
)

from . import codes
from .settings import ReportSettings
from .store import Detection, zone_prefix

__all__ = ("MAX_LISTED", "evaluate_consistency")

MAX_LISTED = 10
RRTYPE_A, RRTYPE_PTR, RRTYPE_AAAA = 1, 12, 28

D = DNSRecord._meta.db_table
R = DNSRRset._meta.db_table
Z = DNSZone._meta.db_table
A = IPAssociation._meta.db_table
IP = IPAddress._meta.db_table
PFX = Prefix._meta.db_table
TI = TaggedItem._meta.db_table
TAG = Tag._meta.db_table
LBV = LoadBalancerVIP._meta.db_table
VIEW = DNSView._meta.db_table
SRC = DNSSource._meta.db_table

_VIP_IP = f"""(COALESCE(vi.role, '') = ANY(%(vip_roles)s) OR vi.assigned_object_type_id = %(fhrp_ct)s
               OR EXISTS (SELECT 1 FROM {LBV} v WHERE v.ip_address_id = vi.id))"""  # noqa: S608  # nosec B608

# Record-level rules: forward/reverse mismatch and several names on one address.
SQL_RECORDS = f"""
WITH rec AS (
    SELECT d.id, d.address, r.fqdn, r.fqdn_ci, r.rrtype, d.rdata_text
    FROM {D} d JOIN {R} r ON r.id = d.rrset_id
    WHERE r.zone_id = %(zone)s AND r.rrtype = ANY(%(forward)s) AND d.address IS NOT NULL AND d.state <> %(absent)s
),
ptrs AS (
    SELECT rec.id, array_agg(DISTINCT p.target_ci ORDER BY p.target_ci) AS names
    FROM rec
    JOIN {D} p ON p.address = rec.address AND p.state <> %(absent)s AND p.target_ci IS NOT NULL
    JOIN {R} pr ON pr.id = p.rrset_id AND pr.rrtype = %(ptr)s
    JOIN {Z} pz ON pz.id = pr.zone_id AND pz.view_id = %(view)s
    GROUP BY rec.id
),
others AS (
    SELECT rec.id, array_agg(DISTINCT o.fqdn_ci ORDER BY o.fqdn_ci) AS names
    FROM rec
    JOIN {D} od ON od.address = rec.address AND od.state <> %(absent)s
    JOIN {R} o ON o.id = od.rrset_id AND o.rrtype = ANY(%(forward)s) AND o.fqdn_ci <> rec.fqdn_ci
    JOIN {Z} oz ON oz.id = o.zone_id AND oz.view_id = %(view)s
    GROUP BY rec.id
),
vip AS (
    SELECT DISTINCT a.record_id AS id
    FROM {A} a
    JOIN rec ON rec.id = a.record_id
    JOIN {IP} ip ON ip.id = a.ip_address_id
    JOIN {IP} vi ON vi.id = ip.id OR vi.id = ip.nat_inside_id
    WHERE a.state = ANY(%(linked)s) AND {_VIP_IP}
)
SELECT rec.id, rec.fqdn, rec.rrtype, rec.rdata_text, host(rec.address),
       CASE WHEN NOT (rec.fqdn_ci = ANY(ptrs.names)) THEN ptrs.names[1:%(max_listed)s] END,
       CASE WHEN vip.id IS NULL THEN others.names[1:%(max_listed)s] END,
       COALESCE(cardinality(others.names), 0)
FROM rec
LEFT JOIN ptrs ON ptrs.id = rec.id
LEFT JOIN others ON others.id = rec.id
LEFT JOIN vip ON vip.id = rec.id
WHERE (ptrs.id IS NOT NULL AND NOT (rec.fqdn_ci = ANY(ptrs.names))) OR (others.id IS NOT NULL AND vip.id IS NULL)
ORDER BY rec.id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

# Record sets whose linked addresses are in more than one environment.
SQL_ENVIRONMENTS = f"""
WITH env AS (
    SELECT environment_tag_id AS tag_id FROM {VIEW} WHERE environment_tag_id IS NOT NULL
    UNION
    SELECT environment_tag_id FROM {SRC} WHERE environment_tag_id IS NOT NULL
),
lnk AS (
    SELECT DISTINCT r.id AS rrset_id, ip.id AS ip_id, CAST(host(ip.address) AS inet) AS address, ip.vrf_id
    FROM {R} r
    JOIN {D} d ON d.rrset_id = r.id AND d.state <> %(absent)s
    JOIN {A} a ON a.record_id = d.id AND a.state = ANY(%(linked)s) AND a.ip_address_id IS NOT NULL
    JOIN {IP} ip ON ip.id = a.ip_address_id
    WHERE r.zone_id = %(zone)s AND r.rrtype = ANY(%(forward)s)
),
direct AS (
    SELECT l.rrset_id, l.ip_id, l.address, ti.tag_id
    FROM lnk l
    JOIN {TI} ti ON ti.content_type_id = %(ip_ct)s AND ti.object_id = l.ip_id
    JOIN env e ON e.tag_id = ti.tag_id
),
inherited AS (
    SELECT DISTINCT ON (l.rrset_id, l.ip_id) l.rrset_id, l.ip_id, l.address, tp.tag_id
    FROM lnk l
    JOIN {PFX} p ON p.prefix >>= l.address AND p.vrf_id IS NOT DISTINCT FROM l.vrf_id
    JOIN {TI} tp ON tp.content_type_id = %(pfx_ct)s AND tp.object_id = p.id
    JOIN env e ON e.tag_id = tp.tag_id
    WHERE NOT EXISTS (SELECT 1 FROM direct x WHERE x.rrset_id = l.rrset_id AND x.ip_id = l.ip_id)
    ORDER BY l.rrset_id, l.ip_id, masklen(p.prefix) DESC, tp.tag_id
),
tagged AS (SELECT * FROM direct UNION ALL SELECT * FROM inherited)
SELECT t.rrset_id, r.fqdn, r.rrtype,
       array_agg(DISTINCT tag.slug ORDER BY tag.slug),
       array_agg(DISTINCT host(t.address) ORDER BY host(t.address))
FROM tagged t
JOIN {TAG} tag ON tag.id = t.tag_id
JOIN {R} r ON r.id = t.rrset_id
GROUP BY t.rrset_id, r.fqdn, r.rrtype
HAVING count(DISTINCT t.tag_id) > 1 AND count(DISTINCT t.ip_id) > 1
ORDER BY t.rrset_id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_TTL = f"""
    SELECT r.id, r.fqdn, r.rrtype, r.ttl_min, r.ttl_max
    FROM {R} r
    WHERE r.zone_id = %(zone)s AND r.ttl_min IS NOT NULL
      AND (r.ttl_min < %(ttl_low)s OR r.ttl_max > %(ttl_high)s OR r.ttl_min <> r.ttl_max)
    ORDER BY r.id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_NAMES = f"""
    SELECT r.id, r.fqdn, r.fqdn_ci, r.rrtype FROM {R} r
    WHERE r.zone_id = %(zone)s AND EXISTS (SELECT 1 FROM {D} d WHERE d.rrset_id = r.id AND d.state <> %(absent)s)
    ORDER BY r.id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


def _fetch(sql: str, params: dict[str, Any]) -> list[tuple[Any, ...]]:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return list(cursor.fetchall())


def _relative(fqdn_ci: str, zone_ci: str) -> str:
    """Owner name relative to the zone (``@`` for the apex)."""
    if fqdn_ci == zone_ci:
        return "@"
    return fqdn_ci[: -len(zone_ci) - 1] if fqdn_ci.endswith("." + zone_ci) else fqdn_ci.rstrip(".")


class _Builder:
    def __init__(self, zone: DNSZone) -> None:
        get = ContentType.objects.get_for_model
        self.zone = zone
        self.prefix = zone_prefix(zone.pk)
        self.record_ct = get(DNSRecord).pk
        self.rrset_ct = get(DNSRRset).pk
        self.detections: list[Detection] = []

    def add(self, kind: str, obj: str, object_type_id: int, object_id: int, facts: dict[str, Any]) -> None:
        self.detections.append(
            Detection(
                kind=kind,
                fingerprint=f"{self.prefix}{obj}{object_id}",
                severity=codes.CONSISTENCY_SEVERITY[kind],
                object_type_id=object_type_id,
                object_id=int(object_id),
                view_id=self.zone.view_id,
                details={"zone": self.zone.name, "zone_id": self.zone.pk, **facts},
                reason_code=kind,
            )
        )

    def record(self, kind: str, record_id: int, facts: dict[str, Any]) -> None:
        self.add(kind, "r", self.record_ct, record_id, {**facts, "record_id": int(record_id)})

    def rrset(self, kind: str, rrset_id: int, facts: dict[str, Any]) -> None:
        self.add(kind, "s", self.rrset_ct, rrset_id, {**facts, "rrset_id": int(rrset_id)})


def _params(zone: DNSZone, settings: ReportSettings) -> dict[str, Any]:
    get = ContentType.objects.get_for_model
    return {
        "zone": zone.pk,
        "view": zone.view_id,
        "absent": RecordState.STATE_ABSENT,
        "linked": [AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED],
        "forward": [RRTYPE_A, RRTYPE_AAAA],
        "ptr": RRTYPE_PTR,
        "vip_roles": [IPAddressRoleChoices.ROLE_VIP, IPAddressRoleChoices.ROLE_ANYCAST],
        "fhrp_ct": get(FHRPGroup).pk,
        "ip_ct": get(IPAddress).pk,
        "pfx_ct": get(Prefix).pk,
        "max_listed": MAX_LISTED,
        "ttl_low": settings.ttl_low,
        "ttl_high": settings.ttl_high,
    }


def _records(out: _Builder, kinds: frozenset[str], params: dict[str, Any]) -> None:
    for record_id, fqdn, rrtype, rdata, address, ptr_names, other_names, others in _fetch(SQL_RECORDS, params):
        base = {"fqdn": fqdn, "rrtype": int(rrtype), "rdata": rdata, "address": address}
        if ptr_names and codes.KIND_FWD_REV_MISMATCH in kinds:
            out.record(codes.KIND_FWD_REV_MISMATCH, record_id, {**base, "ptr_names": list(ptr_names)})
        if other_names and codes.KIND_IP_MULTI_NAME in kinds:
            out.record(
                codes.KIND_IP_MULTI_NAME,
                record_id,
                {**base, "other_names": list(other_names), "other_count": int(others)},
            )


def _environments(out: _Builder, params: dict[str, Any]) -> None:
    for rrset_id, fqdn, rrtype, environments, addresses in _fetch(SQL_ENVIRONMENTS, params):
        out.rrset(
            codes.KIND_NAME_MULTI_ENV,
            rrset_id,
            {
                "fqdn": fqdn,
                "rrtype": int(rrtype),
                "environments": list(environments),
                "addresses": list(addresses)[:MAX_LISTED],
            },
        )


def _ttls(out: _Builder, kinds: frozenset[str], params: dict[str, Any], settings: ReportSettings) -> None:
    for rrset_id, fqdn, rrtype, ttl_min, ttl_max in _fetch(SQL_TTL, params):
        base = {"fqdn": fqdn, "rrtype": int(rrtype), "ttl_min": ttl_min, "ttl_max": ttl_max}
        if ttl_min < settings.ttl_low and codes.KIND_TTL_LOW in kinds:
            out.rrset(codes.KIND_TTL_LOW, rrset_id, {**base, "ttl": ttl_min, "threshold": settings.ttl_low})
        if ttl_max > settings.ttl_high and codes.KIND_TTL_HIGH in kinds:
            out.rrset(codes.KIND_TTL_HIGH, rrset_id, {**base, "ttl": ttl_max, "threshold": settings.ttl_high})
        if ttl_min != ttl_max and codes.KIND_TTL_INCONSISTENT in kinds:
            out.rrset(codes.KIND_TTL_INCONSISTENT, rrset_id, base)


def _names(out: _Builder, zone: DNSZone, policy: re.Pattern[str], params: dict[str, Any]) -> None:
    for rrset_id, fqdn, fqdn_ci, rrtype in _fetch(SQL_NAMES, params):
        name = _relative(fqdn_ci, zone.name_ci)
        if name != "@" and policy.fullmatch(name) is None:
            out.rrset(
                codes.KIND_NAMING_POLICY,
                rrset_id,
                {"fqdn": fqdn, "rrtype": int(rrtype), "name": name, "pattern": policy.pattern},
            )


def evaluate_consistency(zone: DNSZone, *, now: datetime, settings: ReportSettings) -> list[Detection]:
    """Consistency detections of one zone (enabled kinds only). At most four queries, whatever the zone size."""
    del now  # the consistency rules do not depend on time
    kinds = settings.consistency_kinds
    params = _params(zone, settings)
    out = _Builder(zone)
    if kinds & {codes.KIND_FWD_REV_MISMATCH, codes.KIND_IP_MULTI_NAME}:
        _records(out, kinds, params)
    if codes.KIND_NAME_MULTI_ENV in kinds:
        _environments(out, params)
    if kinds & {codes.KIND_TTL_LOW, codes.KIND_TTL_HIGH, codes.KIND_TTL_INCONSISTENT}:
        _ttls(out, kinds, params, settings)
    policy = settings.policy_for(zone.name_ci) if codes.KIND_NAMING_POLICY in kinds else None
    if policy is not None:
        _names(out, zone, policy, params)
    return out.detections
