"""Shared UI building blocks: VIP and association badges, per-request user, name counts (docs/ui.md).

Every VIP badge in the plugin (lists, detail pages, tabs, panels) is produced by :func:`vip_badge`, so that it looks
the same everywhere. The badge always carries text (never colour alone), a ``title`` that explains it, and uses
NetBox's Bootstrap/Tabler badge classes, which follow the light and dark colour mode.
"""

from __future__ import annotations

import contextvars
from collections.abc import Callable, Iterable
from typing import Any

from django.http import HttpRequest, HttpResponse
from django.urls import reverse
from django.utils.html import format_html, format_html_join
from django.utils.safestring import SafeString
from django.utils.translation import gettext
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.choices import IPAssociationStateChoices, LoadBalancerKindChoices

__all__ = (
    "VIEW_PERMISSION",
    "UserCacheMiddleware",
    "association_badge",
    "can_view_dns",
    "current_user",
    "outline_badge",
    "request_cache",
    "vip_badge",
    "vip_badge_html",
    "vip_badges",
    "vip_label",
    "vip_url",
)

APP = "netbox_dns_inventory"
VIEW_PERMISSION = f"{APP}.view_dnsrecord"

# One Bootstrap/Tabler contextual colour for every VIP badge: "text-bg-*" picks a readable text colour, and
# Tabler adapts the palette in dark mode. Contrast is verified by the browser tests (tests/ui).
VIP_BADGE_CLASS = "badge text-bg-purple"

_KIND_LABELS: dict[str, Any] = {value: label for value, label, *_rest in LoadBalancerKindChoices.CHOICES}
_KIND_LABELS.update({"vip": _("vip"), "anycast": _("anycast"), "fhrp": _("FHRP")})
_STATE_LABELS: dict[str, Any] = {value: label for value, label, *_rest in IPAssociationStateChoices.CHOICES}
_STATE_COLORS: dict[str, str] = {value: color for value, _label, color in IPAssociationStateChoices.CHOICES}

_current: contextvars.ContextVar[tuple[Any, dict[Any, Any]] | None] = contextvars.ContextVar(
    "dnsinv_request", default=None
)


class UserCacheMiddleware:
    """
    Remember the requesting user and a per-request cache while the response is built.

    NetBox calls a tab's ``badge`` callable with the object only; the badge count of the DNS tab must respect the
    user's permissions (A15), so it needs the user. Plugin middleware is a documented ``PluginConfig`` attribute.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        token = _current.set((getattr(request, "user", None), {}))
        try:
            return self.get_response(request)
        finally:
            _current.reset(token)


def current_user() -> Any:
    """The user of the request being handled, or ``None`` outside a request."""
    state = _current.get()
    return state[0] if state else None


def request_cache() -> dict[Any, Any] | None:
    """A dict that lives as long as the request being handled (``None`` outside a request)."""
    state = _current.get()
    return state[1] if state else None


def can_view_dns(user: Any) -> bool:
    """True when ``user`` may see DNS data: the plugin's ``view_dnsrecord`` permission (model-level or constrained)."""
    return bool(user is not None and getattr(user, "is_authenticated", False) and user.has_perm(VIEW_PERMISSION))


#
# Badges
#


def kind_label(kind: str) -> str:
    """Translated label of a load balancer kind or native VIP signal."""
    label = _KIND_LABELS.get(kind)
    return str(label) if label is not None else str(kind)


def vip_label(mark: Any, through_cname: bool = False, *, via_member: bool = False) -> str:
    """Plain text of a VIP badge, for example ``VIP haproxy-1 (HAProxy) · via CNAME`` (also used in exports)."""
    kind = kind_label(mark.kind)
    if mark.load_balancer:
        template = gettext("via VIP %(lb)s (%(kind)s)") if via_member else gettext("VIP %(lb)s (%(kind)s)")
        text = template % {"lb": mark.load_balancer, "kind": kind}
    else:
        template = gettext("via VIP (%(kind)s)") if via_member else gettext("VIP (%(kind)s)")
        text = template % {"kind": kind}
    suffixes = []
    if through_cname:
        suffixes.append(gettext("via CNAME"))
    if getattr(mark, "via_nat", False):
        suffixes.append(gettext("via NAT"))
    return " \u00b7 ".join([text, *suffixes])


def vip_url(mark: Any) -> str | None:
    """The page a VIP badge links to (the VIP, when it is a plugin object)."""
    if mark.vip_id:
        return str(reverse(f"plugins:{APP}:loadbalancervip", kwargs={"pk": mark.vip_id}))
    return None


def vip_badge(
    mark: Any, through_cname: bool = False, *, via_member: bool = False, url: str | None = None
) -> SafeString:
    """
    The VIP badge of a :class:`~netbox_dns_inventory.correlation.VipMark`: "VIP <load balancer> (<kind>)".

    Variants: ``through_cname`` adds "via CNAME", a mark that reaches the VIP through NAT adds "via NAT". The badge
    links to the VIP page when the VIP is a plugin object. All values are escaped.

    ``via_member`` is the variant for a backend (VM, device or member address) that is reached through the VIP: the
    text starts with "via VIP" instead of "VIP". ``url`` overrides the link target (for example the load balancer).
    """
    label = vip_label(mark, through_cname, via_member=via_member)
    title = gettext("Reaches a virtual IP address: %(label)s") % {"label": label}
    return vip_badge_html(label, title, url if url is not None else vip_url(mark))


def vip_badge_html(label: str, title: str, url: str | None = None) -> SafeString:
    """The markup of a VIP badge. ``static/netbox_dns_inventory/topology.js`` builds the same markup in the browser."""
    if url:
        return format_html(
            '<a class="{} text-decoration-none" href="{}" title="{}" data-dnsinv-vip="1">'
            '<i class="mdi mdi-lan-connect" aria-hidden="true"></i> {}</a>',
            VIP_BADGE_CLASS,
            url,
            title,
            label,
        )
    return format_html(
        '<span class="{}" title="{}" data-dnsinv-vip="1"><i class="mdi mdi-lan-connect" aria-hidden="true"></i> {}</span>',
        VIP_BADGE_CLASS,
        title,
        label,
    )


def vip_badges(marks: Iterable[Any]) -> SafeString:
    """Badges of ``[(VipMark, through_cname), ...]`` or ``[VipMark, ...]``, each once, in a wrapping inline list."""
    parts = []
    seen: set[Any] = set()
    for item in marks:
        mark, through = item if isinstance(item, tuple) else (item, False)
        key = (mark.vip_id, mark.load_balancer, mark.kind, mark.vip_ip_id, through, getattr(mark, "via_nat", False))
        if key in seen:
            continue
        seen.add(key)
        parts.append((vip_badge(mark, through),))
    return format_html_join(" ", "{}", parts)


# State and status badges: text in the theme's body colour on a transparent background with a coloured border.
# The "text-bg-*" colours of Tabler (green, cyan, orange) have a contrast ratio below 4.5:1 with their text, so they
# are not used for text that carries meaning; the border colour is only a hint, the state is always written out.
_TONE_BORDERS = {
    "green": "border-success",
    "cyan": "border-info",
    "blue": "border-primary",
    "orange": "border-warning",
    "red": "border-danger",
    "secondary": "border-secondary",
}


def outline_badge(label: Any, tone: str, **data: str) -> SafeString:
    """A badge with the label in body text colour (readable in light and dark mode) and a coloured border."""
    border = _TONE_BORDERS.get(tone, "border-secondary")
    attrs = format_html_join("", ' data-dnsinv-{}="{}"', sorted(data.items()))
    return format_html(
        '<span class="badge bg-transparent text-body border border-2 {}"{}>{}</span>', border, attrs, label
    )


def association_badge(state: str | None) -> SafeString:
    """Association state as text plus a border colour (confirmed, inferred, ambiguous, unresolved)."""
    if not state:
        return format_html('<span class="text-muted">{}</span>', "\u2014")
    label = str(_STATE_LABELS.get(state, state))
    return outline_badge(label, _STATE_COLORS.get(state, "secondary"), state=state)
