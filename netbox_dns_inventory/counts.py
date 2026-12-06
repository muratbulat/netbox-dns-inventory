"""Name counts for lists: how many DNS names point at an IP address (one query, restricted to what the user may view)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.db.models import Q
from ipam.models import IPAddress

from netbox_dns_inventory.choices import IPAssociationStateChoices as AssocState
from netbox_dns_inventory.models import IPAssociation

__all__ = ("name_counts_for_ips",)

_LINKED = (AssocState.STATE_CONFIRMED, AssocState.STATE_INFERRED)
_ADDRESS_TYPES = (1, 28)  # A, AAAA


def name_counts_for_ips(ip_ids: Iterable[int], user: Any) -> dict[int, int]:
    """
    Number of distinct A/AAAA record sets linked (confirmed or inferred) to each IP address or to an IP address that
    NATs to it (NAT outside address). Only associations, records and IP addresses the user may view are counted.

    ``{ip_id: count}``; addresses without names are absent. One query whatever the number of addresses.
    """
    wanted = {int(pk) for pk in ip_ids if pk is not None}
    if not wanted:
        return {}
    rows = (
        IPAssociation.objects.restrict(user, "view")
        .filter(
            Q(ip_address_id__in=wanted) | Q(ip_address__nat_inside_id__in=wanted),
            state__in=_LINKED,
            record__rrset__rrtype__in=_ADDRESS_TYPES,
            ip_address__in=IPAddress.objects.restrict(user, "view"),
        )
        .values_list("ip_address_id", "ip_address__nat_inside_id", "record__rrset_id")
    )
    names: dict[int, set[int]] = {}
    for ip_id, inside_id, rrset_id in rows:
        for target in (ip_id, inside_id):
            if target in wanted:
                names.setdefault(target, set()).add(rrset_id)
    return {ip_id: len(rrsets) for ip_id, rrsets in names.items()}
