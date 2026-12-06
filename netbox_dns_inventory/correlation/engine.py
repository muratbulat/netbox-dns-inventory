"""Set-based correlation of record addresses with NetBox IP addresses (ADR-0003, docs/correlation.md).

:func:`correlate_zone` recomputes the ``IPAssociation`` rows of every A, AAAA and PTR record of one zone with a single
SQL statement, whatever the zone size. Matching runs inside PostgreSQL: host match through the expression index
``ipam_ipaddress_host`` (``CAST(HOST(address) AS INET)``), prefix containment through the GiST index
``ipam_prefix_gist_idx`` (``>>=``). Unchanged associations are not written, pinned or rejected ones are never touched,
and nothing outside the plugin's own tables is written (``IPAddress.dns_name`` in particular stays untouched).

Scope of a record (never crossed):

1. the scope of the source that reports it (lowest ``priority``, then lowest ID) if that source declares a VRF or an
   environment tag, else the scope of the record's DNS view; otherwise the record is *unscoped*;
2. VRF scope: IP addresses in that VRF; tag scope: IP addresses that carry the tag themselves or lie inside a prefix
   carrying the tag in the same VRF (and in the scope VRF when both are set); unscoped: every IP address.

When a tag scope yields several candidates and some carry the tag themselves, only those remain (an explicit tag on
the IP object outranks the inherited prefix tag).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import connection
from extras.models import TaggedItem
from ipam.choices import IPAddressRoleChoices
from ipam.models import IPAddress, Prefix

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import IPAssociationPinChoices as Pin
from netbox_dns_inventory.choices import IPAssociationStateChoices as State
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
)

__all__ = (
    "CORRELATED_TYPES",
    "REASON_EXISTS_IN_OTHER_SCOPE",
    "REASON_MULTIPLE_MATCHES",
    "REASON_NOT_IN_NETBOX",
    "REASON_PREFIX_ONLY",
    "REASON_PTR_MISMATCH",
    "REASON_ROLE_PREFERENCE",
    "REASON_SINGLE_MATCH",
    "REASON_UNSCOPED_SINGLE_MATCH",
    "ZoneCorrelation",
    "correlate_zone",
)

RRTYPE_A, RRTYPE_PTR, RRTYPE_AAAA = 1, 12, 28
CORRELATED_TYPES = (RRTYPE_A, RRTYPE_PTR, RRTYPE_AAAA)

# Reason codes stored in IPAssociation.reason.
REASON_SINGLE_MATCH = "single_match"
REASON_UNSCOPED_SINGLE_MATCH = "unscoped_single_match"
REASON_PTR_MISMATCH = "ptr_mismatch"
REASON_ROLE_PREFERENCE = "role_preference"
REASON_MULTIPLE_MATCHES = "multiple_matches"
REASON_PREFIX_ONLY = "prefix_only"
REASON_EXISTS_IN_OTHER_SCOPE = "exists_in_other_scope"
REASON_NOT_IN_NETBOX = "not_in_netbox"

A = IPAssociation._meta.db_table
D = DNSRecord._meta.db_table
R = DNSRRset._meta.db_table
G = DNSRecordSighting._meta.db_table
SRC = DNSSource._meta.db_table
ZONE = DNSZone._meta.db_table
VIEW = DNSView._meta.db_table
IP = IPAddress._meta.db_table
PFX = Prefix._meta.db_table
TI = TaggedItem._meta.db_table
CONSTRAINT = "dnsinv_unique_ipassociation"

_HOST = "CAST(HOST(ip.address) AS INET)"
_IP_TAGGED = f"""EXISTS (SELECT 1 FROM {TI} ti
                         WHERE ti.content_type_id = %(ip_ct)s AND ti.object_id = ip.id AND ti.tag_id = s.tag_id)"""  # noqa: S608  # nosec B608
_PREFIX_TAGGED = f"""EXISTS (SELECT 1 FROM {TI} tp
                             WHERE tp.content_type_id = %(pfx_ct)s AND tp.object_id = p.id AND tp.tag_id = s.tag_id)"""  # noqa: S608  # nosec B608

SQL_CORRELATE_ZONE = f"""
WITH base AS (
    SELECT DISTINCT ON (d.id)
           d.id AS record_id, d.address, r.rrtype, r.fqdn_ci, z.view_id,
           CASE WHEN src.vrf_id IS NOT NULL OR src.environment_tag_id IS NOT NULL
                THEN src.vrf_id ELSE v.vrf_id END AS vrf_id,
           CASE WHEN src.vrf_id IS NOT NULL OR src.environment_tag_id IS NOT NULL
                THEN src.environment_tag_id ELSE v.environment_tag_id END AS tag_id
    FROM {D} d
    JOIN {R} r ON r.id = d.rrset_id
    JOIN {ZONE} z ON z.id = r.zone_id
    JOIN {VIEW} v ON v.id = z.view_id
    LEFT JOIN {G} g ON g.record_id = d.id
    LEFT JOIN {SRC} src ON src.id = g.source_id
    WHERE r.zone_id = %(zone)s AND d.address IS NOT NULL AND r.rrtype = ANY(%(types)s)
    ORDER BY d.id, src.priority NULLS LAST, src.id NULLS LAST
),
scoped AS (
    SELECT b.*, (b.vrf_id IS NOT NULL OR b.tag_id IS NOT NULL) AS explicit FROM base b
),
cand AS (
    SELECT s.record_id, ip.id AS ip_id, ip.role, {_IP_TAGGED} AS ip_tagged
    FROM scoped s
    JOIN {IP} ip ON {_HOST} = s.address
    WHERE (s.vrf_id IS NULL OR ip.vrf_id = s.vrf_id)
      AND (s.tag_id IS NULL
           OR {_IP_TAGGED}
           OR EXISTS (SELECT 1 FROM {PFX} p
                      WHERE p.prefix >>= ip.address AND p.vrf_id IS NOT DISTINCT FROM ip.vrf_id AND {_PREFIX_TAGGED}))
),
narrowed AS (
    SELECT c.* FROM cand c
    WHERE c.ip_tagged OR NOT EXISTS (SELECT 1 FROM cand c2 WHERE c2.record_id = c.record_id AND c2.ip_tagged)
),
agg AS (
    SELECT s.record_id, s.address, s.vrf_id, s.tag_id, s.explicit, s.rrtype, s.fqdn_ci, s.view_id,
           count(n.ip_id) AS n,
           min(n.ip_id) AS any_ip,
           count(n.ip_id) FILTER (WHERE n.role = ANY(%(vip_roles)s)) AS n_vip,
           min(n.ip_id) FILTER (WHERE n.role = ANY(%(vip_roles)s)) AS vip_ip
    FROM scoped s
    LEFT JOIN narrowed n ON n.record_id = s.record_id
    GROUP BY s.record_id, s.address, s.vrf_id, s.tag_id, s.explicit, s.rrtype, s.fqdn_ci, s.view_id
),
pfx AS (
    SELECT DISTINCT ON (s.record_id) s.record_id, p.id AS prefix_id
    FROM scoped s
    JOIN {PFX} p ON p.prefix >>= s.address
    WHERE (s.vrf_id IS NOT NULL AND p.vrf_id = s.vrf_id)
       OR (s.vrf_id IS NULL AND s.tag_id IS NOT NULL AND {_PREFIX_TAGGED})
       OR (NOT s.explicit AND p.vrf_id IS NULL)
    ORDER BY s.record_id, masklen(p.prefix) DESC, p.id
),
classified AS (
    SELECT a.record_id, a.address, a.vrf_id, pf.prefix_id, a.n,
           CASE
               WHEN a.n = 1 THEN a.any_ip
               WHEN a.n > 1 AND %(prefer_vip)s AND a.rrtype <> %(ptr)s AND a.n_vip = 1 THEN a.vip_ip
           END AS ip_id,
           CASE
               WHEN a.n = 1 AND a.explicit AND (NOT COALESCE(ptr.ptr_any, FALSE) OR COALESCE(ptr.ptr_match, FALSE))
                   THEN %(confirmed)s
               WHEN a.n = 1 THEN %(inferred)s
               WHEN a.n > 1 AND %(prefer_vip)s AND a.rrtype <> %(ptr)s AND a.n_vip = 1 THEN %(inferred)s
               WHEN a.n > 1 THEN %(ambiguous)s
               WHEN pf.prefix_id IS NOT NULL THEN %(inferred)s
               ELSE %(unresolved)s
           END AS state,
           CASE
               WHEN a.n = 1 AND a.explicit AND (NOT COALESCE(ptr.ptr_any, FALSE) OR COALESCE(ptr.ptr_match, FALSE))
                   THEN %(r_single)s
               WHEN a.n = 1 AND a.explicit THEN %(r_ptr)s
               WHEN a.n = 1 THEN %(r_unscoped)s
               WHEN a.n > 1 AND %(prefer_vip)s AND a.rrtype <> %(ptr)s AND a.n_vip = 1 THEN %(r_role)s
               WHEN a.n > 1 THEN %(r_multiple)s
               WHEN pf.prefix_id IS NOT NULL THEN %(r_prefix)s
               WHEN a.explicit AND EXISTS (SELECT 1 FROM {IP} ip WHERE {_HOST} = a.address) THEN %(r_elsewhere)s
               ELSE %(r_missing)s
           END AS reason
    FROM agg a
    LEFT JOIN pfx pf ON pf.record_id = a.record_id
    LEFT JOIN LATERAL (
        SELECT count(*) > 0 AS ptr_any, bool_or(p.target_ci = a.fqdn_ci) AS ptr_match
        FROM {D} p
        JOIN {R} pr ON pr.id = p.rrset_id
        JOIN {ZONE} pz ON pz.id = pr.zone_id
        WHERE a.rrtype <> %(ptr)s AND a.n = 1
          AND p.address = a.address AND pr.rrtype = %(ptr)s AND pz.view_id = a.view_id AND p.state <> %(absent)s
    ) ptr ON TRUE
),
final AS (
    SELECT c.* FROM classified c
    WHERE NOT EXISTS (SELECT 1 FROM {A} x WHERE x.record_id = c.record_id AND x.pinned <> %(pin_none)s)
),
ups AS (
    INSERT INTO {A} AS a (record_id, address, vrf_id, ip_address_id, prefix_id, state, candidates, reason, pinned,
                          computed_at)
    SELECT f.record_id, f.address, f.vrf_id, f.ip_id, f.prefix_id, f.state, f.n, f.reason, %(pin_none)s, %(now)s
    FROM final f
    ON CONFLICT ON CONSTRAINT {CONSTRAINT} DO UPDATE
        SET ip_address_id = EXCLUDED.ip_address_id, prefix_id = EXCLUDED.prefix_id, state = EXCLUDED.state,
            candidates = EXCLUDED.candidates, reason = EXCLUDED.reason, computed_at = EXCLUDED.computed_at
        WHERE a.pinned = %(pin_none)s
          AND (a.ip_address_id IS DISTINCT FROM EXCLUDED.ip_address_id
               OR a.prefix_id IS DISTINCT FROM EXCLUDED.prefix_id
               OR a.state <> EXCLUDED.state OR a.candidates <> EXCLUDED.candidates OR a.reason <> EXCLUDED.reason)
    RETURNING a.id
),
del AS (
    DELETE FROM {A} x USING {D} d, {R} r
    WHERE x.record_id = d.id AND d.rrset_id = r.id AND r.zone_id = %(zone)s AND x.pinned = %(pin_none)s
      AND NOT EXISTS (SELECT 1 FROM final f
                      WHERE f.record_id = x.record_id AND f.address = x.address
                        AND f.vrf_id IS NOT DISTINCT FROM x.vrf_id)
    RETURNING x.id
)
SELECT (SELECT count(*) FROM final), (SELECT count(*) FROM ups), (SELECT count(*) FROM del)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


@dataclass(frozen=True)
class ZoneCorrelation:
    """Counters of one correlated zone."""

    zone_id: int
    associations: int
    written: int
    deleted: int

    def as_dict(self) -> dict[str, int]:
        return {"associations": self.associations, "written": self.written, "deleted": self.deleted}


def _content_type_ids() -> tuple[int, int]:
    """IDs of the IPAddress and Prefix content types (cached by Django after the first lookup)."""
    return (
        ContentType.objects.get_for_model(IPAddress).pk,
        ContentType.objects.get_for_model(Prefix).pk,
    )


def correlate_zone(zone_id: int, *, now: datetime, prefer_vip_role: bool = True) -> ZoneCorrelation:
    """Recompute the IP associations of every A, AAAA and PTR record of one zone. One SQL statement.

    Idempotent: rows whose outcome did not change are not written (``written`` counts inserts and updates only).
    Associations with a manual decision (``pinned`` other than ``none``) are kept as they are, and no new row is
    computed for their record. Call inside a transaction (one per zone).
    """
    ip_ct, pfx_ct = _content_type_ids()
    params: dict[str, Any] = {
        "zone": zone_id,
        "now": now,
        "types": list(CORRELATED_TYPES),
        "ptr": RRTYPE_PTR,
        "absent": RecordState.STATE_ABSENT,
        "ip_ct": ip_ct,
        "pfx_ct": pfx_ct,
        "vip_roles": [IPAddressRoleChoices.ROLE_VIP, IPAddressRoleChoices.ROLE_ANYCAST],
        "prefer_vip": bool(prefer_vip_role),
        "pin_none": Pin.PIN_NONE,
        "confirmed": State.STATE_CONFIRMED,
        "inferred": State.STATE_INFERRED,
        "ambiguous": State.STATE_AMBIGUOUS,
        "unresolved": State.STATE_UNRESOLVED,
        "r_single": REASON_SINGLE_MATCH,
        "r_ptr": REASON_PTR_MISMATCH,
        "r_unscoped": REASON_UNSCOPED_SINGLE_MATCH,
        "r_role": REASON_ROLE_PREFERENCE,
        "r_multiple": REASON_MULTIPLE_MATCHES,
        "r_prefix": REASON_PREFIX_ONLY,
        "r_elsewhere": REASON_EXISTS_IN_OTHER_SCOPE,
        "r_missing": REASON_NOT_IN_NETBOX,
    }
    with connection.cursor() as cursor:
        cursor.execute(SQL_CORRELATE_ZONE, params)
        total, written, deleted = cursor.fetchone()
    return ZoneCorrelation(zone_id=zone_id, associations=int(total), written=int(written), deleted=int(deleted))
