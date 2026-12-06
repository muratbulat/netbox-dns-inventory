"""Bulk VIP badges for record sets and records in lists (prompt 5.3: "VIP badge with LB name and type").

A record set is marked when its addresses, directly or through a CNAME chain in the same view, are linked to an IP
address that is a VIP (see :mod:`.vips`), including the NAT outside address of a VIP. Use these functions once per
page: the number of queries does not depend on the page size (it grows only with the CNAME depth present).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import DNSRecord, IPAssociation

from .refs import restricted
from .resolve import MAX_CNAME_DEPTH, RRTYPE_A, RRTYPE_AAAA, RRTYPE_CNAME, RRTYPE_PTR
from .vips import VipMark, vip_marks_for_ips

__all__ = ("vip_marks_for_records", "vip_marks_for_rrsets")

_FOLLOWED = (RRTYPE_A, RRTYPE_AAAA, RRTYPE_CNAME, RRTYPE_PTR)
_LINKED = (AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED)


def _records(user: Any, types: tuple[int, ...], **filters: Any) -> list[tuple[Any, ...]]:
    return list(
        restricted(DNSRecord, user)
        .filter(rrset__rrtype__in=types, **filters)
        .exclude(state=RecordState.STATE_ABSENT)
        .values_list("pk", "rrset_id", "rrset__rrtype", "rrset__fqdn_ci", "rrset__zone__view_id", "target_ci")
    )


def _follow(
    pending: dict[tuple[int, str], set[int]],
    address_records: dict[int, set[tuple[int, bool]]],
    user: Any,
    max_depth: int,
) -> None:
    """Follow CNAME targets ``{(view, name): origin rrsets}`` and add the address records they reach. One query per
    level of CNAMEs actually present (at most ``max_depth``)."""
    seen = set(pending)
    for _depth in range(max_depth):
        if not pending:
            break
        rows = _records(
            user,
            (RRTYPE_A, RRTYPE_AAAA, RRTYPE_CNAME),
            rrset__fqdn_ci__in={name for _view, name in pending},
            rrset__zone__view_id__in={view for view, _name in pending},
        )
        following: dict[tuple[int, str], set[int]] = {}
        for record_id, _rrset_id, rrtype, fqdn, view_id, target in rows:
            origins = pending.get((view_id, fqdn))
            if not origins:
                continue
            if rrtype == RRTYPE_CNAME and target:
                key = (view_id, target)
                if key not in seen:
                    seen.add(key)
                    following.setdefault(key, set()).update(origins)
            elif rrtype != RRTYPE_CNAME:
                address_records.setdefault(record_id, set()).update((origin, True) for origin in origins)
        pending = following


def vip_marks_for_rrsets(
    rrset_ids: Iterable[int], user: Any, *, max_depth: int = MAX_CNAME_DEPTH
) -> dict[int, list[tuple[VipMark, bool]]]:
    """VIP badges per record set: ``{rrset_id: [(VipMark, through_cname), ...]}``; unmarked sets are absent.

    ``through_cname`` is True when the VIP is reached through at least one CNAME. Only records, associations, IP
    addresses, VIPs and load balancers the user may view are considered (A15).
    """
    start = {int(pk) for pk in rrset_ids if pk is not None}
    if not start:
        return {}
    address_records: dict[int, set[tuple[int, bool]]] = {}  # record id -> {(origin rrset, through cname)}
    pending: dict[tuple[int, str], set[int]] = {}  # (view, target) -> origin rrsets
    for record_id, rrset_id, rrtype, _fqdn, view_id, target in _records(user, _FOLLOWED, rrset_id__in=start):
        if rrtype == RRTYPE_CNAME and target:
            pending.setdefault((view_id, target), set()).add(rrset_id)
        elif rrtype != RRTYPE_CNAME:
            address_records.setdefault(record_id, set()).add((rrset_id, False))
    _follow(pending, address_records, user, max_depth)
    if not address_records:
        return {}
    links = (
        restricted(IPAssociation, user)
        .filter(record_id__in=list(address_records), state__in=_LINKED, ip_address__isnull=False)
        .values_list("record_id", "ip_address_id")
    )
    by_ip: dict[int, set[tuple[int, bool]]] = {}
    for record_id, ip_id in links:
        by_ip.setdefault(ip_id, set()).update(address_records[record_id])
    marks = vip_marks_for_ips(by_ip, user)
    result: dict[int, list[tuple[VipMark, bool]]] = {}
    for ip_id, ip_marks in marks.items():
        for origin, through_cname in sorted(by_ip.get(ip_id, ())):
            entries = result.setdefault(origin, [])
            for mark in ip_marks:
                entry = (mark, through_cname)
                if entry not in entries:
                    entries.append(entry)
    return result


def vip_marks_for_records(record_ids: Iterable[int], user: Any) -> dict[int, list[tuple[VipMark, bool]]]:
    """VIP badges per record (the badge of the record's record set). One extra query over the record set variant."""
    pairs = list(
        restricted(DNSRecord, user)
        .filter(pk__in={int(pk) for pk in record_ids if pk is not None})
        .values_list("pk", "rrset_id")
    )
    by_rrset = vip_marks_for_rrsets({rrset_id for _pk, rrset_id in pairs}, user)
    return {pk: list(by_rrset[rrset_id]) for pk, rrset_id in pairs if rrset_id in by_rrset}
