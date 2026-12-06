"""Template tags of the DNS Inventory UI: badges that look the same on every page."""

from typing import Any

from django import template
from django.utils.safestring import SafeString

from netbox_dns_inventory import normalize, ui
from netbox_dns_inventory.correlation import VipMark

register = template.Library()


@register.simple_tag
def dnsinv_vip_badge(mark: Any, through_cname: bool = False) -> SafeString:
    """``{% dnsinv_vip_badge mark %}``: the VIP badge of a ``VipMark``."""
    return ui.vip_badge(mark, through_cname)


@register.simple_tag
def dnsinv_vip_badges(marks: Any) -> SafeString:
    """``{% dnsinv_vip_badges marks %}``: all badges of a list of marks."""
    return ui.vip_badges(marks or ())


@register.simple_tag
def dnsinv_association_badge(state: str | None) -> SafeString:
    """``{% dnsinv_association_badge state %}``: association state as text and colour."""
    return ui.association_badge(state)


@register.filter
def dnsinv_rrtype(code: int) -> str:
    """Mnemonic of a numeric record type (1 -> A)."""
    return str(normalize.rrtype_to_text(int(code)))


@register.simple_tag
def dnsinv_hop_badge(hop: Any, via_nat: bool = False) -> SafeString:
    """``{% dnsinv_hop_badge hop %}``: the VIP badge of a ``VipHop`` (a plugin VIP links to its page)."""
    lb = hop.load_balancer
    vip = hop.vip
    mark = VipMark(
        ip_id=hop.ip_id,
        vip_ip_id=hop.ip_id,
        kind=hop.kind,
        origin=hop.origin,
        load_balancer=lb.display if lb else None,
        load_balancer_id=lb.pk if lb else None,
        vip_id=vip.pk if vip and vip.model == "netbox_dns_inventory.loadbalancervip" else None,
        via_nat=bool(via_nat),
    )
    return ui.vip_badge(mark)


@register.simple_tag
def dnsinv_via_vip_badge(group: Any) -> SafeString:
    """``{% dnsinv_via_vip_badge group %}``: "via VIP <load balancer> (<kind>)" for a ``VipGroup`` or ``VipHop``."""
    lb = getattr(group, "load_balancer", None)
    mark = VipMark(
        ip_id=0,
        vip_ip_id=0,
        kind=group.kind,
        origin=group.origin,
        load_balancer=lb.display if lb else None,
        load_balancer_id=lb.pk if lb else None,
    )
    return ui.vip_badge(mark, via_member=True, url=lb.url if lb else None)


@register.simple_tag
def dnsinv_status_badge(label: Any, tone: str, status: str) -> SafeString:
    """``{% dnsinv_status_badge label tone status %}``: a status as text with a coloured border."""
    return ui.outline_badge(label, tone, status=status)


@register.simple_tag
def dnsinv_vip_node_badge(vip: Any) -> SafeString:
    """``{% dnsinv_vip_node_badge node.vip %}``: the VIP badge of a topology node (label, title and link as dict)."""
    return ui.vip_badge_html(vip["label"], vip["title"], vip.get("url"))
