"""Split-horizon comparison: the answers for one name in every DNS view (A5).

Different answers in an internal and an external view are expected (split horizon) and are reported side by side;
they are not an error and raise no finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from netbox_dns_inventory import normalize
from netbox_dns_inventory.choices import DNSRecordStateChoices as RecordState
from netbox_dns_inventory.models import DNSRecord, DNSRRset, DNSView

from .refs import ObjectRef, restricted

__all__ = ("ViewAnswer", "compare_views", "views_differ")


@dataclass
class ViewAnswer:
    """The record sets of one name in one view: ``answers`` maps a type mnemonic to the sorted record data."""

    view: ObjectRef
    view_kind: str
    rrsets: list[ObjectRef] = field(default_factory=list)
    answers: dict[str, list[str]] = field(default_factory=dict)


def compare_views(fqdn: str, user: Any) -> list[ViewAnswer]:
    """Answers for ``fqdn`` per view, sorted by view name; only views, record sets and records ``user`` may view.

    Three queries. An invalid name returns an empty list.
    """
    try:
        name = normalize.fqdn_ci(fqdn)
    except normalize.NormalizationError:
        return []
    views = {v.pk: v for v in restricted(DNSView, user)}
    rrsets = list(
        restricted(DNSRRset, user)
        .filter(fqdn_ci=name, zone__view_id__in=list(views))
        .select_related("zone")
        .order_by("rrtype", "pk")
    )
    records = (
        restricted(DNSRecord, user)
        .filter(rrset__in=rrsets)
        .exclude(state=RecordState.STATE_ABSENT)
        .values_list("rrset_id", "rdata_text")
        .order_by("rdata_text")
    )
    data: dict[int, list[str]] = {}
    for rrset_id, rdata in records:
        data.setdefault(rrset_id, []).append(rdata)
    result: dict[int, ViewAnswer] = {}
    for rrset in rrsets:
        view = views[rrset.zone.view_id]
        answer = result.setdefault(view.pk, ViewAnswer(view=ObjectRef.of(view), view_kind=str(view.kind)))
        answer.rrsets.append(ObjectRef.of(rrset))
        answer.answers.setdefault(rrset.rrtype_name, []).extend(data.get(rrset.pk, []))
    for answer in result.values():
        answer.answers = {key: sorted(values) for key, values in sorted(answer.answers.items())}
    return sorted(result.values(), key=lambda a: a.view.display)


def views_differ(answers: list[ViewAnswer]) -> bool:
    """True when at least two views give different answers for the name."""
    return len({tuple((k, tuple(v)) for k, v in a.answers.items()) for a in answers}) > 1
