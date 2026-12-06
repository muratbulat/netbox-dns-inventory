"""Attribute panels for the object detail pages (NetBox 4.7 declarative UI)."""

from typing import Any

from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from netbox.ui import attrs, panels

from . import ui
from .correlation import (
    compare_views,
    names_for_object,
    resolve_rrset,
    views_differ,
    vip_marks_for_records,
    vip_marks_for_rrsets,
)
from .visibility import can_view_object


class TagsPanel(panels.ObjectPanel):
    """Tags of the object (own template: the NetBox core panel of the same name is not part of the plugin API)."""

    template_name = "netbox_dns_inventory/panels/tags.html"
    title = _("Tags")


class CustomFieldsPanel(panels.ObjectPanel):
    """Custom fields of the object, shown only when the object has any."""

    template_name = "netbox_dns_inventory/panels/custom_fields.html"
    title = _("Custom fields")

    def get_context(self, context: Any) -> dict[str, Any]:
        obj = context[self.accessor]
        return {**super().get_context(context), "custom_fields": obj.get_custom_fields_by_group()}

    def should_render(self, context: Any) -> bool:
        return bool(context["object"].get_custom_fields_by_group())


class DNSViewPanel(panels.ObjectAttributesPanel):
    title = _("DNS view")
    name = attrs.TextAttr("name", label=_("Name"))
    kind = attrs.ChoiceAttr("kind", label=_("Kind"))
    vrf = attrs.RelatedObjectAttr("vrf", label=_("VRF"), linkify=True)
    environment_tag = attrs.RelatedObjectAttr("environment_tag", label=_("Environment tag"), linkify=True)
    tenant = attrs.RelatedObjectAttr("tenant", label=_("Tenant"), linkify=True)
    description = attrs.TextAttr("description", label=_("Description"))


class DNSSourcePanel(panels.ObjectAttributesPanel):
    title = _("DNS source")
    name = attrs.TextAttr("name", label=_("Name"))
    provider = attrs.TextAttr("provider", label=_("Provider"))
    view = attrs.RelatedObjectAttr("view", label=_("View"), linkify=True)
    zone_group = attrs.RelatedObjectAttr("zone_group", label=_("Zone group"), linkify=True)
    vrf = attrs.RelatedObjectAttr("vrf", label=_("VRF"), linkify=True)
    environment_tag = attrs.RelatedObjectAttr("environment_tag", label=_("Environment tag"), linkify=True)
    tenant = attrs.RelatedObjectAttr("tenant", label=_("Tenant"), linkify=True)
    description = attrs.TextAttr("description", label=_("Description"))


class DNSSourceSyncPanel(panels.ObjectAttributesPanel):
    title = _("Synchronization")
    enabled = attrs.BooleanAttr("enabled", label=_("Enabled"))
    status = attrs.ChoiceAttr("status", label=_("Status"))
    last_success = attrs.DateTimeAttr("last_success", label=_("Last success"))
    sync_interval = attrs.NumericAttr("sync_interval", label=_("Sync interval (minutes)"))
    priority = attrs.NumericAttr("priority", label=_("Priority"))
    stale_after = attrs.NumericAttr("stale_after", label=_("Stale after (hours)"))
    secret_ref = attrs.TextAttr("secret_ref", label=_("Secret reference"), style="font-monospace")


class ZoneGroupPanel(panels.OrganizationalObjectPanel):
    title = _("Zone group")
    slug = attrs.TextAttr("slug", label=_("Slug"))


class DNSZonePanel(panels.ObjectAttributesPanel):
    title = _("DNS zone")
    name = attrs.TextAttr("name", label=_("Name"), style="font-monospace")
    view = attrs.RelatedObjectAttr("view", label=_("View"), linkify=True)
    kind = attrs.ChoiceAttr("kind", label=_("Kind"))
    group = attrs.RelatedObjectAttr("group", label=_("Zone group"), linkify=True)
    is_reverse = attrs.BooleanAttr("is_reverse", label=_("Reverse zone"))
    dnssec_signed = attrs.BooleanAttr("dnssec_signed", label=_("DNSSEC signed"))


class ViewableObjectAttr(attrs.GenericForeignKeyAttr):
    """A generic-relation target that renders only when the viewing user may view it; otherwise "hidden"."""

    def render(self, obj: Any, context: Any) -> Any:
        target = self.get_value(obj)
        # An attribute is rendered with the panel's permission wrapper only; it knows the requesting user.
        user = getattr(context.get("perms"), "user", None)
        if target is not None and not can_view_object(user, target):
            return format_html('<span class="text-muted">{}</span>', _("hidden"))
        return super().render(obj, context)


class DNSFindingPanel(panels.ObjectAttributesPanel):
    title = _("Finding")
    kind = attrs.TextAttr("kind", label=_("Kind"))
    reason_code = attrs.TextAttr("reason_code", label=_("Reason code"))
    severity = attrs.ChoiceAttr("severity", label=_("Severity"))
    score = attrs.NumericAttr("score", label=_("Score"))
    object = ViewableObjectAttr("object", label=_("Object"), linkify=True)
    view = attrs.RelatedObjectAttr("view", label=_("View"), linkify=True)
    fingerprint = attrs.TextAttr("fingerprint", label=_("Fingerprint"), style="font-monospace", copy_button=True)
    first_seen = attrs.DateTimeAttr("first_seen", label=_("First seen"))
    last_seen = attrs.DateTimeAttr("last_seen", label=_("Last seen"))


class DNSFindingWorkflowPanel(panels.ObjectAttributesPanel):
    title = _("Workflow")
    status = attrs.ChoiceAttr("status", label=_("Status"))
    assigned_to = attrs.TextAttr("assigned_to", label=_("Assigned to"))
    suppressed_until = attrs.DateTimeAttr("suppressed_until", label=_("Suppressed until"))
    ack_comment = attrs.TextAttr("ack_comment", label=_("Acknowledgement comment"))


class SyncRunPanel(panels.ObjectAttributesPanel):
    title = _("Sync run")
    source = attrs.RelatedObjectAttr("source", label=_("Source"), linkify=True)
    job = attrs.RelatedObjectAttr("job", label=_("Job"), linkify=True)
    mode = attrs.ChoiceAttr("mode", label=_("Mode"))
    status = attrs.ChoiceAttr("status", label=_("Status"))
    started = attrs.DateTimeAttr("started", label=_("Started"))
    finished = attrs.DateTimeAttr("finished", label=_("Finished"))
    snapshot_digest = attrs.TextAttr("snapshot_digest", label=_("Snapshot digest"), style="font-monospace")
    approved_by = attrs.RelatedObjectAttr("approved_by", label=_("Approved by"))
    approved_at = attrs.DateTimeAttr("approved_at", label=_("Approved at"))


class SourceZoneStatePanel(panels.ObjectAttributesPanel):
    title = _("Source zone state")
    source = attrs.RelatedObjectAttr("source", label=_("Source"), linkify=True)
    zone = attrs.RelatedObjectAttr("zone", label=_("Zone"), linkify=True)
    last_serial = attrs.NumericAttr("last_serial", label=_("Last serial"))
    last_complete_run = attrs.RelatedObjectAttr("last_complete_run", label=_("Last complete run"), linkify=True)
    last_attempt_status = attrs.ChoiceAttr("last_attempt_status", label=_("Last attempt status"))
    scope = attrs.TextAttr("scope", label=_("Scope"))
    last_complete_at = attrs.DateTimeAttr("last_complete_at", label=_("Last complete at"))
    record_count = attrs.NumericAttr("record_count", label=_("Record count"))
    skipped_runs = attrs.NumericAttr("skipped_runs", label=_("Skipped runs"))


class DNSRRsetPanel(panels.ObjectAttributesPanel):
    title = _("Record set")
    fqdn = attrs.TextAttr("fqdn", label=_("FQDN"), style="font-monospace")
    zone = attrs.RelatedObjectAttr("zone", label=_("Zone"), linkify=True)
    rrtype_name = attrs.TextAttr("rrtype_name", label=_("Type"))
    rrtype = attrs.NumericAttr("rrtype", label=_("Type code"))
    ttl_min = attrs.NumericAttr("ttl_min", label=_("Minimum TTL"))
    ttl_max = attrs.NumericAttr("ttl_max", label=_("Maximum TTL"))
    is_wildcard = attrs.BooleanAttr("is_wildcard", label=_("Wildcard"))
    content_hash_hex = attrs.TextAttr(
        "content_hash_hex", label=_("Content hash"), style="font-monospace", copy_button=True
    )


class DNSRecordPanel(panels.ObjectAttributesPanel):
    title = _("Record")
    rrset = attrs.RelatedObjectAttr("rrset", label=_("Record set"), linkify=True)
    rdata_text = attrs.TextAttr("rdata_text", label=_("Data"), style="font-monospace", copy_button=True)
    ttl = attrs.NumericAttr("ttl", label=_("TTL"))
    address = attrs.TextAttr("address", label=_("Address"), style="font-monospace")
    target_ci = attrs.TextAttr("target_ci", label=_("Target (case-folded)"), style="font-monospace")
    port = attrs.NumericAttr("port", label=_("Port"))
    priority = attrs.NumericAttr("priority", label=_("Priority"))
    state = attrs.ChoiceAttr("state", label=_("State"))
    standard = attrs.BooleanAttr("standard", label=_("Standard"))
    first_seen = attrs.DateTimeAttr("first_seen", label=_("First seen"))
    last_seen = attrs.DateTimeAttr("last_seen", label=_("Last seen"))
    rdata_digest_hex = attrs.TextAttr(
        "rdata_digest_hex", label=_("Data digest"), style="font-monospace", copy_button=True
    )


class DNSRecordSightingPanel(panels.ObjectAttributesPanel):
    title = _("Sighting")
    record = attrs.RelatedObjectAttr("record", label=_("Record"), linkify=True)
    source = attrs.RelatedObjectAttr("source", label=_("Source"), linkify=True)
    server = attrs.TextAttr("server", label=_("Server"))
    scope = attrs.TextAttr("scope", label=_("Scope"))
    first_seen = attrs.DateTimeAttr("first_seen", label=_("First seen"))
    ttl = attrs.NumericAttr("ttl", label=_("TTL"))
    last_seen = attrs.DateTimeAttr("last_seen", label=_("Last changed"))
    last_confirmed = attrs.DateTimeAttr("last_confirmed", label=_("Last confirmed"))
    last_run = attrs.RelatedObjectAttr("last_run", label=_("Last run"), linkify=True)


class IPAssociationPanel(panels.ObjectAttributesPanel):
    title = _("IP association")
    record = attrs.RelatedObjectAttr("record", label=_("Record"), linkify=True)
    address = attrs.TextAttr("address", label=_("Address"), style="font-monospace")
    vrf = attrs.RelatedObjectAttr("vrf", label=_("VRF"), linkify=True)
    ip_address = attrs.RelatedObjectAttr("ip_address", label=_("IP address"), linkify=True)
    prefix = attrs.RelatedObjectAttr("prefix", label=_("Prefix"), linkify=True)
    state = attrs.ChoiceAttr("state", label=_("State"))
    candidates = attrs.NumericAttr("candidates", label=_("Candidates"))
    reason = attrs.TextAttr("reason", label=_("Reason"))
    pinned = attrs.ChoiceAttr("pinned", label=_("Pinned"))
    computed_at = attrs.DateTimeAttr("computed_at", label=_("Computed at"))


class DNSRecordChangePanel(panels.ObjectAttributesPanel):
    title = _("Record change")
    at = attrs.DateTimeAttr("at", label=_("At"))
    action = attrs.ChoiceAttr("action", label=_("Action"))
    rrset = attrs.RelatedObjectAttr("rrset", label=_("Record set"), linkify=True)
    fqdn = attrs.TextAttr("fqdn", label=_("FQDN"), style="font-monospace")
    zone_name = attrs.TextAttr("zone_name", label=_("Zone name"))
    view_name = attrs.TextAttr("view_name", label=_("View name"))
    record = attrs.RelatedObjectAttr("record", label=_("Record"), linkify=True)
    run = attrs.RelatedObjectAttr("run", label=_("Sync run"), linkify=True)
    source = attrs.RelatedObjectAttr("source", label=_("Source"), linkify=True)
    server = attrs.TextAttr("server", label=_("Server"))


class LoadBalancerPanel(panels.ObjectAttributesPanel):
    title = _("Load balancer")
    name = attrs.TextAttr("name", label=_("Name"))
    kind = attrs.ChoiceAttr("kind", label=_("Kind"))
    host = ViewableObjectAttr("host", label=_("Host"), linkify=True)
    tenant = attrs.RelatedObjectAttr("tenant", label=_("Tenant"), linkify=True)
    environment_tag = attrs.RelatedObjectAttr("environment_tag", label=_("Environment tag"), linkify=True)
    origin = attrs.ChoiceAttr("origin", label=_("Origin"))
    description = attrs.TextAttr("description", label=_("Description"))


class LoadBalancerVIPPanel(panels.ObjectAttributesPanel):
    title = _("VIP")
    name = attrs.TextAttr("name", label=_("Name"))
    load_balancer = attrs.RelatedObjectAttr("load_balancer", label=_("Load balancer"), linkify=True)
    ip_address = attrs.RelatedObjectAttr("ip_address", label=_("IP address"), linkify=True)
    protocol = attrs.ChoiceAttr("protocol", label=_("Protocol"))
    port = attrs.NumericAttr("port", label=_("Port"))
    hostnames = attrs.ArrayAttr("hostnames", label=_("Host names"))
    origin = attrs.ChoiceAttr("origin", label=_("Origin"))
    description = attrs.TextAttr("description", label=_("Description"))


class LoadBalancerMemberPanel(panels.ObjectAttributesPanel):
    title = _("Member")
    vip = attrs.RelatedObjectAttr("vip", label=_("VIP"), linkify=True)
    load_balancer = attrs.RelatedObjectAttr("vip.load_balancer", label=_("Load balancer"), linkify=True)
    target = ViewableObjectAttr("target", label=_("Target"), linkify=True)
    address = attrs.TextAttr("address", label=_("Address"), style="font-monospace")
    port = attrs.NumericAttr("port", label=_("Port"))
    weight = attrs.NumericAttr("weight", label=_("Weight"))
    state = attrs.ChoiceAttr("state", label=_("State"))
    match = attrs.TextAttr("match", label=_("Match"), style="font-monospace")
    origin = attrs.ChoiceAttr("origin", label=_("Origin"))
    description = attrs.TextAttr("description", label=_("Description"))


#
# Correlation panels (Phase 5): resolution chain, split-horizon comparison, VIP marks, names pointing at a VIP
#

_CHAIN_STATUS_LABELS = {
    "resolved": _("Resolved"),
    "no_address": _("No address"),
    "dangling": _("Dangling CNAME target"),
    "external": _("Target outside the inventoried zones"),
    "loop": _("CNAME loop"),
    "depth_exceeded": _("CNAME chain too long"),
    "not_address_type": _("Not an address record set"),
}
_CHAIN_STATUS_COLORS = {
    "resolved": "green",
    "no_address": "orange",
    "dangling": "red",
    "external": "blue",
    "loop": "red",
    "depth_exceeded": "red",
}


class _CorrelationPanel(panels.Panel):
    """Panel that needs DNS visibility: it renders nothing for users without ``view_dnsrecord`` (A15)."""

    def get_context(self, context: Any) -> dict[str, Any]:
        ctx = super().get_context(context)
        request = context.get("request")
        user = getattr(request, "user", None)
        ctx["dns_visible"] = ui.can_view_dns(user)
        ctx["user"] = user
        return dict(ctx)

    def should_render(self, context: Any) -> bool:
        return bool(context.get("dns_visible"))


class ResolutionChainPanel(_CorrelationPanel):
    """Forward resolution of a record set: CNAME chain, addresses, NetBox IP and host, NAT hop, VIP hop and members."""

    template_name = "netbox_dns_inventory/panels/resolution.html"
    title = _("Resolution chain")

    def get_context(self, context: Any) -> dict[str, Any]:
        ctx = super().get_context(context)
        chain = resolve_rrset(context["object"], ctx["user"]) if ctx["dns_visible"] else None
        ctx["chain"] = chain
        if chain is not None:
            ctx["status_label"] = _CHAIN_STATUS_LABELS.get(chain.status, chain.status)
            ctx["status_color"] = _CHAIN_STATUS_COLORS.get(chain.status, "secondary")
        return ctx

    def should_render(self, context: Any) -> bool:
        chain = context.get("chain")
        return super().should_render(context) and chain is not None and chain.status != "not_address_type"


class SplitHorizonPanel(_CorrelationPanel):
    """The same name in the other DNS views (split horizon): answers side by side. Shown only when another view has it."""

    template_name = "netbox_dns_inventory/panels/split_horizon.html"
    title = _("Split-horizon comparison")

    def get_context(self, context: Any) -> dict[str, Any]:
        ctx = super().get_context(context)
        answers = compare_views(context["object"].fqdn, ctx["user"]) if ctx["dns_visible"] else []
        ctx["answers"] = answers
        ctx["differ"] = views_differ(answers)
        ctx["current_view_id"] = context["object"].zone.view_id
        return ctx

    def should_render(self, context: Any) -> bool:
        return super().should_render(context) and len(context.get("answers") or ()) > 1


class VipMarksPanel(_CorrelationPanel):
    """VIP badges of a record set or record (detail pages); renders nothing when there is no VIP."""

    template_name = "netbox_dns_inventory/panels/vip_marks.html"
    title = _("VIP")

    def __init__(self, subject: str = "rrset", attr: str = "pk", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.subject = subject
        self.attr = attr

    def get_context(self, context: Any) -> dict[str, Any]:
        ctx = super().get_context(context)
        marks: list[Any] = []
        if ctx["dns_visible"]:
            key = getattr(context["object"], self.attr, None)
            lookup = vip_marks_for_rrsets if self.subject == "rrset" else vip_marks_for_records
            marks = lookup([key], ctx["user"]).get(key, []) if key is not None else []
        ctx["marks"] = marks
        return ctx

    def should_render(self, context: Any) -> bool:
        return super().should_render(context) and bool(context.get("marks"))


class VipNamesPanel(_CorrelationPanel):
    """Names that point at a load balancer VIP (directly or through NAT, with their aliases), grouped by kind."""

    template_name = "netbox_dns_inventory/panels/vip_names.html"
    title = _("DNS names pointing at this VIP")

    def get_context(self, context: Any) -> dict[str, Any]:
        ctx = super().get_context(context)
        result = None
        if ctx["dns_visible"] and context["object"].ip_address_id:
            ip = context["object"].ip_address
            result = names_for_object(ip, ctx["user"])
        ctx["result"] = result
        return ctx

    def should_render(self, context: Any) -> bool:
        return super().should_render(context) and context.get("result") is not None
