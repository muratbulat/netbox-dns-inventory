"""Attribute panels for the object detail pages (NetBox 4.7 declarative UI)."""

from typing import Any

from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from netbox.ui import attrs, panels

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
