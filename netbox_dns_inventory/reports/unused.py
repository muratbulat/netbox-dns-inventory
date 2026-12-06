"""Unused / "null" DNS record report (prompt 5.2, docs/reports.md).

All eleven rules of one zone are evaluated by two SQL statements (records, then the empty-zone check), whatever the
zone size; the evaluation reads correlation results (``IPAssociation``), NetBox IP addresses, interfaces, devices,
virtual machines, services, NAT and load balancer VIPs and members, and never writes anything but findings. Each
record with at least one enabled rule that fired becomes one ``unused_candidate`` finding:

* ``reason_code`` is the highest-scoring reason, ``details["reasons"]`` maps every reason that fired to its facts
  (the "why", rendered in the reader's language by :func:`netbox_dns_inventory.reports.codes.explain`);
* ``score`` is the sum of the scores of the fired reasons, capped at 100; the severity follows from the score.

Rule definitions (record state ``absent`` takes part in ``not_seen`` only):

``no_netbox_ip``
    A/AAAA/PTR whose address was correlated and matched no IP address in scope (``unresolved``, or ``inferred``
    with a prefix only). Ambiguous matches are not "missing".
``ip_deprecated``
    The linked IP address has status ``deprecated``/``reserved``, or the device or virtual machine it is assigned to
    has status ``offline``, ``decommissioning`` or ``planned``.
``ip_unassigned``
    The linked IP address has no assigned object, no NAT partner (inside or outside), no service, is no load
    balancer VIP or member and has no role ``vip``/``anycast``. VIP addresses are never ``ip_unassigned``.
``orphan_ptr``
    A PTR whose target name has no A/AAAA record with the PTR's address in the same view.
``orphan_forward``
    An A/AAAA record whose address has no PTR record in any inventoried zone (informational, low score).
``dangling_cname``
    A CNAME whose target lies inside an inventoried, synchronized authoritative zone of the same view, but no
    record of that name (or a wildcard directly above it) exists there. Targets outside the inventory are not judged.
``cname_loop``
    Following the CNAME chain inside the view (at most ``MAX_CNAME_DEPTH`` steps) returns to a name already visited.
``stale_dynamic``
    A dynamic record (a provider timestamp, Windows ``Timestamp`` other than 0) whose newest timestamp over all
    sightings is older than ``stale_dynamic_days``.
``not_seen``
    The record is stale or absent (no complete snapshot holds it, or its sources stopped confirming it) since more
    than ``not_seen_days``.
``name_mismatch``
    The linked IP address is assigned to a device or virtual machine whose name matches neither the first label nor
    the full name of the record (the PTR target for PTR records). VIP addresses are skipped.
``empty_zone``
    A synchronized zone whose records are only SOA and NS (finding on the zone).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from dcim.models import Device, Interface
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from ipam.choices import IPAddressRoleChoices
from ipam.models import IPAddress, Service
from virtualization.models import VirtualMachine, VMInterface

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import DNSZoneKindChoices
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import (
    DNSRecord,
    DNSRecordSighting,
    DNSRRset,
    DNSZone,
    IPAssociation,
    LoadBalancerMember,
    LoadBalancerVIP,
    SourceZoneState,
)

from . import codes
from .settings import MAX_SCORE, ReportSettings
from .store import Detection, zone_prefix

__all__ = ("MAX_CNAME_DEPTH", "evaluate_unused")

MAX_CNAME_DEPTH = 8
RRTYPE_A, RRTYPE_NS, RRTYPE_CNAME, RRTYPE_SOA, RRTYPE_PTR, RRTYPE_AAAA = 1, 2, 5, 6, 12, 28

D = DNSRecord._meta.db_table
R = DNSRRset._meta.db_table
Z = DNSZone._meta.db_table
G = DNSRecordSighting._meta.db_table
A = IPAssociation._meta.db_table
ZS = SourceZoneState._meta.db_table
IP = IPAddress._meta.db_table
IFACE = Interface._meta.db_table
DEV = Device._meta.db_table
VMI = VMInterface._meta.db_table
VM = VirtualMachine._meta.db_table
_SVC_THROUGH = Service._meta.get_field("ipaddresses").remote_field.through
SVC = _SVC_THROUGH._meta.db_table
SVC_IP = _SVC_THROUGH._meta.get_field("ipaddress").column
LBV = LoadBalancerVIP._meta.db_table
LBM = LoadBalancerMember._meta.db_table

_TIMESTAMP_RE = r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}(:?\d{2})?)?$"

SQL_UNUSED = f"""
WITH RECURSIVE rec AS (
    SELECT d.id, d.address, d.target_ci, d.state, d.stale_since, d.rdata_text, r.fqdn, r.fqdn_ci, r.rrtype
    FROM {D} d JOIN {R} r ON r.id = d.rrset_id
    WHERE r.zone_id = %(zone)s
),
assoc AS (
    SELECT a.record_id,
           bool_or(a.ip_address_id IS NOT NULL OR a.candidates > 0) AS matched,
           (array_agg(a.reason ORDER BY a.id))[1] AS reason,
           (array_agg(a.ip_address_id ORDER BY a.id) FILTER (
                WHERE a.ip_address_id IS NOT NULL AND a.state = ANY(%(linked)s)))[1] AS ip_id
    FROM {A} a JOIN rec ON rec.id = a.record_id
    GROUP BY a.record_id
),
ipinfo AS (
    SELECT s.record_id, ip.id AS ip_id, host(ip.address) AS ip_text, ip.status AS ip_status,
           COALESCE(ip.role, '') = ANY(%(vip_roles)s)
               OR EXISTS (SELECT 1 FROM {LBV} v WHERE v.ip_address_id = ip.id) AS is_vip,
           ip.assigned_object_id IS NULL
               AND ip.nat_inside_id IS NULL
               AND NOT EXISTS (SELECT 1 FROM {IP} o WHERE o.nat_inside_id = ip.id)
               AND NOT EXISTS (SELECT 1 FROM {SVC} sv WHERE sv.{SVC_IP} = ip.id)
               AND NOT EXISTS (SELECT 1 FROM {LBM} m
                               WHERE (m.target_object_type_id = %(ip_ct)s AND m.target_object_id = ip.id)
                                  OR (m.target_object_type_id IS NULL AND m.address = CAST(host(ip.address) AS inet)))
               AS unassigned,
           COALESCE(dev.name, vm.name) AS host_name,
           COALESCE(dev.status, vm.status) AS host_status,
           dev.id AS device_id, vm.id AS vm_id
    FROM assoc s
    JOIN {IP} ip ON ip.id = s.ip_id
    LEFT JOIN {IFACE} i ON ip.assigned_object_type_id = %(iface_ct)s AND i.id = ip.assigned_object_id
    LEFT JOIN {DEV} dev ON dev.id = i.device_id
    LEFT JOIN {VMI} vi ON ip.assigned_object_type_id = %(vmiface_ct)s AND vi.id = ip.assigned_object_id
    LEFT JOIN {VM} vm ON vm.id = vi.virtual_machine_id
),
dyn AS (
    SELECT g.record_id,
           max(CASE WHEN g.meta ->> 'timestamp' ~ %(ts_re)s THEN CAST(g.meta ->> 'timestamp' AS timestamptz) END)
               AS ts
    FROM {G} g JOIN rec ON rec.id = g.record_id
    WHERE g.meta ->> 'timestamp' IS NOT NULL
    GROUP BY g.record_id
),
walk AS (
    SELECT rec.id AS start_id, rec.target_ci AS name, ARRAY[rec.fqdn_ci]::varchar[] AS path, 1 AS depth
    FROM rec
    WHERE rec.rrtype = %(cname)s AND rec.target_ci IS NOT NULL AND rec.state <> %(absent)s
    UNION ALL
    SELECT w.start_id, d2.target_ci, w.path || w.name, w.depth + 1
    FROM walk w
    JOIN {R} r2 ON r2.fqdn_ci = w.name AND r2.rrtype = %(cname)s
    JOIN {Z} z2 ON z2.id = r2.zone_id AND z2.view_id = %(view)s
    JOIN {D} d2 ON d2.rrset_id = r2.id AND d2.state <> %(absent)s AND d2.target_ci IS NOT NULL
    WHERE w.name <> ALL(w.path) AND w.depth < %(max_depth)s
),
loops AS (
    SELECT start_id, (array_agg(array_to_string(path || name, ' -> ') ORDER BY depth))[1] AS chain
    FROM walk WHERE name = ANY(path) GROUP BY start_id
),
facts AS (
    SELECT rec.*,
           s.matched, s.reason AS assoc_reason, s.record_id IS NOT NULL AS correlated,
           ii.ip_id, ii.ip_text, ii.ip_status, ii.is_vip, ii.unassigned, ii.host_name, ii.host_status, ii.device_id, ii.vm_id,
           dyn.ts AS dyn_ts, loops.chain,
           CASE WHEN rec.rrtype = %(ptr)s AND rec.target_ci IS NOT NULL AND rec.address IS NOT NULL THEN NOT EXISTS (
               SELECT 1 FROM {D} f JOIN {R} fr ON fr.id = f.rrset_id JOIN {Z} fz ON fz.id = fr.zone_id
               WHERE fr.fqdn_ci = rec.target_ci AND fr.rrtype = ANY(%(forward)s) AND fz.view_id = %(view)s
                 AND f.address = rec.address AND f.state <> %(absent)s) END AS orphan_ptr,
           CASE WHEN rec.rrtype = ANY(%(forward)s) AND rec.address IS NOT NULL THEN NOT EXISTS (
               SELECT 1 FROM {D} p JOIN {R} pr ON pr.id = p.rrset_id
               WHERE p.address = rec.address AND pr.rrtype = %(ptr)s AND p.state <> %(absent)s) END
               AS orphan_forward,
           CASE WHEN rec.rrtype = %(cname)s AND rec.target_ci IS NOT NULL THEN (
               SELECT tz.name FROM {Z} tz
               WHERE tz.view_id = %(view)s AND tz.kind = ANY(%(authoritative)s)
                 AND (rec.target_ci = tz.name_ci OR right(rec.target_ci, length(tz.name_ci) + 1) = '.' || tz.name_ci)
                 AND EXISTS (SELECT 1 FROM {ZS} st WHERE st.zone_id = tz.id AND st.last_complete_run_id IS NOT NULL)
               ORDER BY length(tz.name_ci) DESC LIMIT 1) END AS target_zone,
           CASE WHEN rec.rrtype = %(cname)s AND rec.target_ci IS NOT NULL THEN EXISTS (
               SELECT 1 FROM {R} tr JOIN {Z} tz ON tz.id = tr.zone_id JOIN {D} td ON td.rrset_id = tr.id
               WHERE tz.view_id = %(view)s AND td.state <> %(absent)s
                 AND (tr.fqdn_ci = rec.target_ci
                      OR tr.fqdn_ci = '*.' || substring(rec.target_ci FROM position('.' IN rec.target_ci) + 1)))
               END AS target_exists
    FROM rec
    LEFT JOIN assoc s ON s.record_id = rec.id
    LEFT JOIN ipinfo ii ON ii.record_id = rec.id
    LEFT JOIN dyn ON dyn.record_id = rec.id
    LEFT JOIN loops ON loops.start_id = rec.id
)
SELECT id, fqdn, rrtype, rdata_text, state, stale_since, host(address), target_ci,
       -- no_netbox_ip
       (state <> %(absent)s AND rrtype = ANY(%(correlated_types)s) AND address IS NOT NULL AND correlated
        AND NOT matched),
       assoc_reason,
       -- ip_deprecated, ip_unassigned, name_mismatch (linked IP)
       (state <> %(absent)s AND ip_id IS NOT NULL
        AND (ip_status = ANY(%(ip_retired)s) OR COALESCE(host_status, '') = ANY(%(host_retired)s))),
       (state <> %(absent)s AND ip_id IS NOT NULL AND unassigned AND NOT is_vip),
       (state <> %(absent)s AND ip_id IS NOT NULL AND host_name IS NOT NULL AND NOT is_vip
        AND NOT (
            split_part(CASE WHEN rrtype = %(ptr)s THEN target_ci ELSE fqdn_ci END, '.', 1) = lower(host_name)
            OR rtrim(CASE WHEN rrtype = %(ptr)s THEN target_ci ELSE fqdn_ci END, '.') = lower(host_name)
            OR left(CASE WHEN rrtype = %(ptr)s THEN target_ci ELSE fqdn_ci END, length(host_name) + 1)
               = lower(host_name) || '.'
        )),
       ip_text, ip_status, host_name, host_status, ip_id, device_id, vm_id,
       -- orphan_ptr, orphan_forward
       (state <> %(absent)s AND COALESCE(orphan_ptr, FALSE)),
       (state <> %(absent)s AND COALESCE(orphan_forward, FALSE)),
       -- dangling_cname, cname_loop
       (state <> %(absent)s AND target_zone IS NOT NULL AND NOT COALESCE(target_exists, TRUE)),
       target_zone,
       chain,
       -- stale_dynamic, not_seen
       (state <> %(absent)s AND dyn_ts IS NOT NULL AND dyn_ts < %(dynamic_before)s),
       dyn_ts,
       (state <> %(present)s AND stale_since IS NOT NULL AND stale_since <= %(seen_before)s)
FROM facts
ORDER BY id
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters

SQL_EMPTY_ZONE = f"""
    SELECT EXISTS (SELECT 1 FROM {ZS} st WHERE st.zone_id = %(zone)s AND st.last_complete_run_id IS NOT NULL)
       AND NOT EXISTS (SELECT 1 FROM {D} d JOIN {R} r ON r.id = d.rrset_id
                       WHERE r.zone_id = %(zone)s AND r.rrtype <> ALL(%(apex_types)s) AND d.state <> %(absent)s)
"""  # noqa: S608  # nosec B608 - identifiers from model _meta, values are bound parameters


@dataclass(frozen=True)
class _ContentTypes:
    record: int
    zone: int
    ip: int
    interface: int
    vminterface: int


def _content_types() -> _ContentTypes:
    get = ContentType.objects.get_for_model
    return _ContentTypes(
        record=get(DNSRecord).pk,
        zone=get(DNSZone).pk,
        ip=get(IPAddress).pk,
        interface=get(Interface).pk,
        vminterface=get(VMInterface).pk,
    )


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _reasons_of(row: tuple[Any, ...], settings: ReportSettings) -> dict[str, dict[str, Any]]:
    """The fired reasons of one result row with their facts (only enabled reasons)."""
    (
        _pk,
        fqdn,
        rrtype,
        _rdata,
        state,
        stale_since,
        address,
        target,
        no_ip,
        assoc_reason,
        deprecated,
        unassigned,
        mismatch,
        ip_text,
        ip_status,
        host_name,
        host_status,
        ip_id,
        device_id,
        vm_id,
        orphan_ptr,
        orphan_forward,
        dangling,
        target_zone,
        chain,
        stale_dynamic,
        dyn_ts,
        not_seen,
    ) = row
    # Primary keys of the NetBox objects behind ``ip_status``, ``host`` and ``host_status``: the per-user redaction
    # (reports/visibility.py) checks those objects by key. Rows written before these keys existed are checked by name.
    _ids = {"ip_id": ip_id, "host_id": device_id if device_id is not None else vm_id}
    if device_id is not None:
        _ids["host_model"] = "device"
    elif vm_id is not None:
        _ids["host_model"] = "virtualmachine"
    fired: dict[str, dict[str, Any]] = {}
    if no_ip:
        fired[codes.NO_NETBOX_IP] = {"address": address, "reason": assoc_reason}
    if deprecated:
        fired[codes.IP_DEPRECATED] = {
            "ip": ip_text,
            "ip_status": ip_status,
            "host": host_name,
            "host_status": host_status,
            **_ids,
        }
    if unassigned:
        fired[codes.IP_UNASSIGNED] = {"ip": ip_text}
    if orphan_ptr:
        fired[codes.ORPHAN_PTR] = {"target": target, "address": address}
    if orphan_forward:
        fired[codes.ORPHAN_FORWARD] = {"address": address}
    if dangling:
        fired[codes.DANGLING_CNAME] = {"target": target, "target_zone": target_zone}
    if chain:
        fired[codes.CNAME_LOOP] = {"chain": chain}
    if stale_dynamic:
        fired[codes.STALE_DYNAMIC] = {"timestamp": _iso(dyn_ts), "days": settings.stale_dynamic_days}
    if not_seen:
        fired[codes.NOT_SEEN] = {"since": _iso(stale_since), "state": state, "days": settings.not_seen_days}
    if mismatch:
        name = target if rrtype == RRTYPE_PTR else fqdn
        fired[codes.NAME_MISMATCH] = {"ip": ip_text, "host": host_name, "name": name, **_ids}
    return {code: facts for code, facts in fired.items() if code in settings.enabled_reasons}


def _finding(
    *,
    fingerprint: str,
    object_type_id: int,
    object_id: int,
    view_id: int,
    reasons: dict[str, dict[str, Any]],
    details: dict[str, Any],
    settings: ReportSettings,
) -> Detection:
    scores = {code: settings.score(code) for code in reasons}
    primary = max(sorted(reasons), key=lambda code: scores[code])
    score = min(MAX_SCORE, sum(scores.values()))
    details = {**details, "reasons": {code: {**facts, "score": scores[code]} for code, facts in reasons.items()}}
    return Detection(
        kind=codes.KIND_UNUSED,
        fingerprint=fingerprint,
        severity=codes.severity_for_score(score),
        object_type_id=object_type_id,
        object_id=object_id,
        view_id=view_id,
        details=details,
        reason_code=primary,
        score=score,
    )


def _params(zone: DNSZone, now: datetime, settings: ReportSettings, ct: _ContentTypes) -> dict[str, Any]:
    return {
        "zone": zone.pk,
        "view": zone.view_id,
        "absent": RecordState.STATE_ABSENT,
        "present": RecordState.STATE_PRESENT,
        "linked": [AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED],
        "vip_roles": [IPAddressRoleChoices.ROLE_VIP, IPAddressRoleChoices.ROLE_ANYCAST],
        "ip_ct": ct.ip,
        "iface_ct": ct.interface,
        "vmiface_ct": ct.vminterface,
        "ts_re": _TIMESTAMP_RE,
        "cname": RRTYPE_CNAME,
        "ptr": RRTYPE_PTR,
        "forward": [RRTYPE_A, RRTYPE_AAAA],
        "correlated_types": [RRTYPE_A, RRTYPE_AAAA, RRTYPE_PTR],
        "max_depth": MAX_CNAME_DEPTH,
        "authoritative": [DNSZoneKindChoices.KIND_PRIMARY, DNSZoneKindChoices.KIND_SECONDARY],
        "ip_retired": ["deprecated", "reserved"],
        "host_retired": ["offline", "decommissioning", "planned"],
        "dynamic_before": now - timedelta(days=settings.stale_dynamic_days),
        "seen_before": now - timedelta(days=settings.not_seen_days),
        "apex_types": [RRTYPE_NS, RRTYPE_SOA],
    }


def evaluate_unused(zone: DNSZone, *, now: datetime, settings: ReportSettings) -> list[Detection]:
    """``unused_candidate`` detections of one zone. Two queries, whatever the zone size."""
    ct = _content_types()
    params = _params(zone, now, settings, ct)
    with connection.cursor() as cursor:
        cursor.execute(SQL_UNUSED, params)
        rows: Iterable[tuple[Any, ...]] = cursor.fetchall()
        cursor.execute(SQL_EMPTY_ZONE, params)
        (empty,) = cursor.fetchone()
    prefix = zone_prefix(zone.pk)
    detections: list[Detection] = []
    for row in rows:
        reasons = _reasons_of(row, settings)
        if not reasons:
            continue
        record_id, fqdn, rrtype, rdata = row[0], row[1], int(row[2]), row[3]
        detections.append(
            _finding(
                fingerprint=f"{prefix}r{record_id}",
                object_type_id=ct.record,
                object_id=int(record_id),
                view_id=zone.view_id,
                reasons=reasons,
                details={
                    "zone": zone.name,
                    "zone_id": zone.pk,
                    "fqdn": fqdn,
                    "rrtype": rrtype,
                    "rdata": rdata,
                    "record_id": int(record_id),
                },
                settings=settings,
            )
        )
    if empty and codes.EMPTY_ZONE in settings.enabled_reasons:
        detections.append(
            _finding(
                fingerprint=f"{prefix}zone",
                object_type_id=ct.zone,
                object_id=zone.pk,
                view_id=zone.view_id,
                reasons={codes.EMPTY_ZONE: {}},
                details={"zone": zone.name, "zone_id": zone.pk, "fqdn": zone.name, "rrtype": None, "rdata": ""},
                settings=settings,
            )
        )
    return detections
