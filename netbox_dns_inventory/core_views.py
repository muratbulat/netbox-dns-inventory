"""DNS tabs on core NetBox objects: IP address, virtual machine, device (documented ``register_model_view`` + ``ViewTab``).

The tab lists the DNS names that reach the object: direct names, PTR records, names through NAT, and names through a
VIP the object is a member of ("via VIP", grouped by load balancer). The tab is hidden, and the page refuses access,
for users without the ``view_dnsrecord`` permission (A15); everything shown is restricted to what the user may view.
"""

from __future__ import annotations

from typing import Any

from dcim.models import Device
from django.http import HttpRequest
from django.utils.translation import gettext_lazy as _
from ipam.models import IPAddress
from netbox.views import generic
from utilities.views import ViewTab, register_model_view
from virtualization.models import VirtualMachine

from . import ui
from .correlation import ReverseResult, names_for_object

__all__ = ("DeviceDNSView", "IPAddressDNSView", "VirtualMachineDNSView", "cached_names", "count_names")

DNS_TAB_TEMPLATE = "netbox_dns_inventory/object_dns.html"
TAB_WEIGHT = 2300


def count_names(result: ReverseResult) -> int:
    """Number of names in all buckets of a reverse result (the tab badge)."""
    return len(result.direct) + len(result.ptr) + len(result.via_nat) + sum(len(g.names) for g in result.via_vip)


def cached_names(obj: Any, user: Any) -> ReverseResult:
    """:func:`names_for_object`, computed once per request (the tab badge and the tab page share the result)."""
    cache = ui.request_cache()
    key = ("names", obj._meta.label_lower, obj.pk, getattr(user, "pk", None))
    if cache is not None and key in cache:
        return cache[key]  # type: ignore[no-any-return]
    result = names_for_object(obj, user)
    if cache is not None:
        cache[key] = result
    return result


def dns_badge(obj: Any) -> int | None:
    """Badge of the DNS tab: the number of names, ``None`` when the user may not see DNS data (no count leaks)."""
    user = ui.current_user()
    if not ui.can_view_dns(user):
        return None
    return count_names(cached_names(obj, user)) or None


def _tab() -> ViewTab:
    return ViewTab(label=_("DNS"), badge=dns_badge, permission=ui.VIEW_PERMISSION, weight=TAB_WEIGHT)


class DNSObjectView(generic.ObjectView):
    """Base of the three tabs: the core object's view permission and ``view_dnsrecord`` are both required."""

    template_name = DNS_TAB_TEMPLATE
    additional_permissions = [ui.VIEW_PERMISSION]

    def get_extra_context(self, request: HttpRequest, instance: Any) -> dict[str, Any]:
        result = cached_names(instance, request.user)
        return {"result": result, "name_count": count_names(result)}


@register_model_view(IPAddress, name="dns", path="dns")
class IPAddressDNSView(DNSObjectView):
    queryset = IPAddress.objects.all()
    tab = _tab()


@register_model_view(VirtualMachine, name="dns", path="dns")
class VirtualMachineDNSView(DNSObjectView):
    queryset = VirtualMachine.objects.all()
    tab = _tab()


@register_model_view(Device, name="dns", path="dns")
class DeviceDNSView(DNSObjectView):
    queryset = Device.objects.all()
    tab = _tab()
