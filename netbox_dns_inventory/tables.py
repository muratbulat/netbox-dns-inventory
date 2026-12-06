"""Tables for the list views (django-tables2 via NetBox's NetBoxTable)."""

from typing import Any

import django_tables2 as tables
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _
from netbox.tables import (
    NetBoxTable,
    OrganizationalModelTable,
    PrimaryModelTable,
    columns,
)

from . import ui
from .correlation import vip_marks_for_records, vip_marks_for_rrsets
from .counts import name_counts_for_ips
from .exports import SafeExportTableMixin
from .models import (
    DNSFinding,
    DNSRecord,
    DNSRecordChange,
    DNSRecordSighting,
    DNSRRset,
    DNSSource,
    DNSView,
    DNSZone,
    IPAssociation,
    LoadBalancer,
    LoadBalancerMember,
    LoadBalancerVIP,
    SourceZoneState,
    SyncRun,
    ZoneGroup,
)
from .visibility import can_view_object

__all__ = (
    "DNSFindingTable",
    "DNSRRsetTable",
    "DNSRecordChangeTable",
    "DNSRecordSightingTable",
    "DNSRecordTable",
    "DNSSourceTable",
    "DNSViewTable",
    "DNSZoneTable",
    "IPAssociationTable",
    "LoadBalancerMemberTable",
    "LoadBalancerTable",
    "LoadBalancerVIPTable",
    "SourceZoneStateTable",
    "SyncRunTable",
    "ZoneGroupTable",
)


class ViewableObjectColumn(tables.Column):
    """
    A generic-relation target, shown only when the viewing user may view it (``restrict(user, 'view')``).

    Anything else renders as "hidden", so a finding cannot be used to read the name of an object behind a permission.
    The user is the one the table was configured for; a table that was never configured shows nothing.
    """

    def __init__(self, *args: Any, attribute: str = "object", **kwargs: Any) -> None:
        kwargs.setdefault("orderable", False)
        kwargs.setdefault("empty_values", ())
        super().__init__(*args, **kwargs)
        self.attribute = attribute

    def _visible(self, record: Any, table: Any) -> Any:
        obj = getattr(record, self.attribute)
        if obj is None:
            return None
        return obj if can_view_object(getattr(table, "viewing_user", None), obj) else False

    def render(self, record: Any, table: Any) -> Any:
        obj = self._visible(record, table)
        if obj is None:
            return "\u2014"
        if obj is False:
            return _("hidden")
        url = obj.get_absolute_url() if hasattr(obj, "get_absolute_url") else None
        return format_html('<a href="{}">{}</a>', url, obj) if url else str(obj)

    def value(self, record: Any, table: Any) -> str:
        obj = self._visible(record, table)
        if obj is None:
            return ""
        return str(_("hidden")) if obj is False else str(obj)


class ViewingUserMixin:
    """Remember the user a table is configured for, so that cells can check the user's permissions."""

    viewing_user: Any = None

    def configure(self, request: Any) -> None:
        self.viewing_user = request.user
        super().configure(request)  # type: ignore[misc]


class VipColumn(tables.Column):
    """
    VIP badges of a row: "VIP <load balancer> (<kind>)", with "via CNAME" when the VIP is reached through an alias.

    The marks of the whole page are looked up once (see :class:`VipMarksMixin`); the column is hidden for users
    without the ``view_dnsrecord`` permission.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("verbose_name", _("VIP"))
        kwargs.setdefault("orderable", False)
        kwargs.setdefault("empty_values", ())
        kwargs.setdefault("accessor", "pk")
        super().__init__(*args, **kwargs)

    def render(self, record: Any, table: Any) -> Any:
        marks = table.vip_marks_for(record)
        return ui.vip_badges(marks) if marks else "\u2014"

    def value(self, record: Any, table: Any) -> str:
        return "; ".join(dict.fromkeys(ui.vip_label(mark, through) for mark, through in table.vip_marks_for(record)))


class VipMarksMixin(ViewingUserMixin):
    """
    Table mixin for tables of record sets or records: looks up the VIP marks of the visible page in bulk.

    ``vip_subject`` says what the row identifies: ``"rrset"`` (``vip_attr`` is the record set ID) or ``"record"``
    (``vip_attr`` is the record ID). The marks are computed when the first VIP cell is rendered, for the rows of the
    current page only, so the number of queries does not depend on the page size.
    """

    vip_subject = "rrset"
    vip_attr = "pk"
    _vip_marks: dict[int, list[tuple[Any, bool]]] | None = None

    def configure(self, request: Any) -> None:
        if not ui.can_view_dns(request.user):
            self.exclude = (*self.exclude, "vip")  # type: ignore[has-type]  # NetBox uses the same for custom link columns
        super().configure(request)

    def vip_marks_for(self, record: Any) -> list[tuple[Any, bool]]:
        if self._vip_marks is None:
            self._vip_marks = self._load_vip_marks()
        key = getattr(record, self.vip_attr, None)
        return self._vip_marks.get(key, []) if key is not None else []

    def _load_vip_marks(self) -> dict[int, list[tuple[Any, bool]]]:
        user = self.viewing_user
        if not ui.can_view_dns(user):
            return {}
        rows: Any = self.paginated_rows  # type: ignore[attr-defined]
        ids: set[int] = {pk for pk in (getattr(r.record, self.vip_attr, None) for r in rows) if pk is not None}
        lookup = vip_marks_for_rrsets if self.vip_subject == "rrset" else vip_marks_for_records
        return lookup(ids, user)


class NameCountColumn(tables.Column):
    """Number of DNS names that point at the VIP address (bulk lookup, hidden without ``view_dnsrecord``)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("verbose_name", _("DNS names"))
        kwargs.setdefault("orderable", False)
        kwargs.setdefault("empty_values", ())
        kwargs.setdefault("accessor", "pk")
        super().__init__(*args, **kwargs)

    def render(self, record: Any, table: Any) -> Any:
        count = table.name_count_for(record)
        return count if count else "\u2014"

    def value(self, record: Any, table: Any) -> int:
        return int(table.name_count_for(record))


class NameCountsMixin(ViewingUserMixin):
    """Table mixin for VIP tables: name counts of the visible page, looked up once."""

    _name_counts: dict[int, int] | None = None

    def configure(self, request: Any) -> None:
        if not ui.can_view_dns(request.user):
            self.exclude = (*self.exclude, "name_count")  # type: ignore[has-type]
        super().configure(request)

    def name_count_for(self, record: Any) -> int:
        if self._name_counts is None:
            user = self.viewing_user
            rows: Any = self.paginated_rows  # type: ignore[attr-defined]
            ids = {row.record.ip_address_id for row in rows}
            self._name_counts = name_counts_for_ips(ids, user) if ui.can_view_dns(user) else {}
        return self._name_counts.get(record.ip_address_id, 0)


class InventoryTable(SafeExportTableMixin, NetBoxTable):
    """Base for read-only inventory tables: no row actions and no selection checkboxes."""

    actions = columns.ActionsColumn(actions=())
    exempt_columns = ("pk",)


#
# Configuration models
#


class DNSViewTable(SafeExportTableMixin, PrimaryModelTable):
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    kind = columns.ChoiceFieldColumn(verbose_name=_("Kind"))
    vrf = tables.Column(verbose_name=_("VRF"), linkify=True)
    environment_tag = tables.Column(verbose_name=_("Environment tag"), linkify=True)
    tenant = tables.Column(verbose_name=_("Tenant"), linkify=True)
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:dnsview_list")

    class Meta(NetBoxTable.Meta):
        model = DNSView
        fields = (
            "pk",
            "id",
            "name",
            "kind",
            "vrf",
            "environment_tag",
            "tenant",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "name", "kind", "vrf", "environment_tag", "tenant", "description")


class DNSSourceTable(SafeExportTableMixin, PrimaryModelTable):
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    view = tables.Column(verbose_name=_("View"), linkify=True)
    zone_group = tables.Column(verbose_name=_("Zone group"), linkify=True)
    status = columns.ChoiceFieldColumn(verbose_name=_("Status"))
    enabled = columns.BooleanColumn(verbose_name=_("Enabled"))
    vrf = tables.Column(verbose_name=_("VRF"), linkify=True)
    environment_tag = tables.Column(verbose_name=_("Environment tag"), linkify=True)
    tenant = tables.Column(verbose_name=_("Tenant"), linkify=True)
    last_success = columns.DateTimeColumn(verbose_name=_("Last success"))
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:dnssource_list")

    class Meta(NetBoxTable.Meta):
        model = DNSSource
        fields = (
            "pk",
            "id",
            "name",
            "provider",
            "view",
            "zone_group",
            "status",
            "enabled",
            "sync_interval",
            "priority",
            "stale_after",
            "last_success",
            "vrf",
            "environment_tag",
            "tenant",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "name", "provider", "view", "status", "enabled", "last_success")


class ZoneGroupTable(SafeExportTableMixin, OrganizationalModelTable):
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:zonegroup_list")

    class Meta(NetBoxTable.Meta):
        model = ZoneGroup
        fields = (
            "pk",
            "id",
            "name",
            "slug",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "name", "slug", "description")


class DNSZoneTable(SafeExportTableMixin, NetBoxTable):
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    view = tables.Column(verbose_name=_("View"), linkify=True)
    kind = columns.ChoiceFieldColumn(verbose_name=_("Kind"))
    group = tables.Column(verbose_name=_("Zone group"), linkify=True)
    is_reverse = columns.BooleanColumn(verbose_name=_("Reverse"))
    dnssec_signed = columns.BooleanColumn(verbose_name=_("DNSSEC"))
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:dnszone_list")

    class Meta(NetBoxTable.Meta):
        model = DNSZone
        fields = (
            "pk",
            "id",
            "name",
            "view",
            "kind",
            "group",
            "is_reverse",
            "dnssec_signed",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "name", "view", "kind", "group", "is_reverse", "dnssec_signed")


class DNSFindingTable(ViewingUserMixin, SafeExportTableMixin, NetBoxTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    kind = tables.Column(verbose_name=_("Kind"), linkify=True)
    severity = columns.ChoiceFieldColumn(verbose_name=_("Severity"))
    status = columns.ChoiceFieldColumn(verbose_name=_("Status"))
    view = tables.Column(verbose_name=_("View"), linkify=True)
    object = ViewableObjectColumn(verbose_name=_("Object"))
    assigned_to = tables.Column(verbose_name=_("Assigned to"))
    first_seen = columns.DateTimeColumn(verbose_name=_("First seen"))
    last_seen = columns.DateTimeColumn(verbose_name=_("Last seen"))
    suppressed_until = columns.DateTimeColumn(verbose_name=_("Suppressed until"))
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:dnsfinding_list")

    class Meta(NetBoxTable.Meta):
        model = DNSFinding
        fields = (
            "pk",
            "id",
            "kind",
            "reason_code",
            "severity",
            "score",
            "status",
            "view",
            "object",
            "fingerprint",
            "assigned_to",
            "first_seen",
            "last_seen",
            "suppressed_until",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "id", "kind", "severity", "status", "view", "object", "last_seen")


#
# Load balancing
#


class LoadBalancerTable(ViewingUserMixin, SafeExportTableMixin, PrimaryModelTable):
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    kind = columns.ChoiceFieldColumn(verbose_name=_("Kind"))
    host = ViewableObjectColumn(verbose_name=_("Host"), attribute="host")
    tenant = tables.Column(verbose_name=_("Tenant"), linkify=True)
    environment_tag = tables.Column(verbose_name=_("Environment tag"), linkify=True)
    origin = columns.ChoiceFieldColumn(verbose_name=_("Origin"))
    vip_count = columns.LinkedCountColumn(
        viewname="plugins:netbox_dns_inventory:loadbalancervip_list",
        url_params={"load_balancer_id": "pk"},
        verbose_name=_("VIPs"),
    )
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:loadbalancer_list")

    class Meta(NetBoxTable.Meta):
        model = LoadBalancer
        fields = (
            "pk",
            "id",
            "name",
            "kind",
            "host",
            "tenant",
            "environment_tag",
            "origin",
            "vip_count",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "name", "kind", "host", "environment_tag", "origin", "vip_count")


class LoadBalancerVIPTable(NameCountsMixin, SafeExportTableMixin, PrimaryModelTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    name = tables.Column(verbose_name=_("Name"), linkify=True)
    load_balancer = tables.Column(verbose_name=_("Load balancer"), linkify=True)
    kind = columns.ChoiceFieldColumn(
        verbose_name=_("Kind"),
        accessor="load_balancer__get_kind_display",
        color=lambda record: record.load_balancer.get_kind_color(),
        orderable=False,
    )
    ip_address = tables.Column(verbose_name=_("IP address"), linkify=True)
    protocol = columns.ChoiceFieldColumn(verbose_name=_("Protocol"))
    hostnames = columns.ArrayColumn(verbose_name=_("Host names"), orderable=False)
    origin = columns.ChoiceFieldColumn(verbose_name=_("Origin"))
    member_count = columns.LinkedCountColumn(
        viewname="plugins:netbox_dns_inventory:loadbalancermember_list",
        url_params={"vip_id": "pk"},
        verbose_name=_("Members"),
    )
    name_count = NameCountColumn()
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:loadbalancervip_list")

    class Meta(NetBoxTable.Meta):
        model = LoadBalancerVIP
        fields = (
            "pk",
            "id",
            "name",
            "load_balancer",
            "kind",
            "ip_address",
            "protocol",
            "port",
            "hostnames",
            "origin",
            "member_count",
            "name_count",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = (
            "pk",
            "id",
            "name",
            "load_balancer",
            "ip_address",
            "protocol",
            "port",
            "member_count",
            "name_count",
        )


class LoadBalancerMemberTable(ViewingUserMixin, SafeExportTableMixin, PrimaryModelTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    vip = tables.Column(verbose_name=_("VIP"), linkify=True)
    load_balancer = tables.Column(
        verbose_name=_("Load balancer"), accessor="vip__load_balancer", linkify=True, orderable=False
    )
    target = ViewableObjectColumn(verbose_name=_("Target"), attribute="target")
    state = columns.ChoiceFieldColumn(verbose_name=_("State"))
    origin = columns.ChoiceFieldColumn(verbose_name=_("Origin"))
    tags = columns.TagColumn(url_name="plugins:netbox_dns_inventory:loadbalancermember_list")

    class Meta(NetBoxTable.Meta):
        model = LoadBalancerMember
        fields = (
            "pk",
            "id",
            "vip",
            "load_balancer",
            "target",
            "address",
            "port",
            "weight",
            "state",
            "match",
            "origin",
            "description",
            "owner",
            "comments",
            "tags",
            "created",
            "last_updated",
            "actions",
        )
        default_columns = ("pk", "id", "vip", "target", "address", "port", "weight", "state", "match")


#
# Inventory models
#


class SyncRunTable(InventoryTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    source = tables.Column(verbose_name=_("Source"), linkify=True)
    job = tables.Column(verbose_name=_("Job"), linkify=True)
    mode = columns.ChoiceFieldColumn(verbose_name=_("Mode"))
    status = columns.ChoiceFieldColumn(verbose_name=_("Status"))
    started = columns.DateTimeColumn(verbose_name=_("Started"), linkify=True)
    finished = columns.DateTimeColumn(verbose_name=_("Finished"))

    class Meta(NetBoxTable.Meta):
        model = SyncRun
        fields = ("pk", "id", "source", "job", "mode", "status", "started", "finished", "snapshot_digest")
        default_columns = ("started", "source", "mode", "status", "finished")


class SourceZoneStateTable(InventoryTable):
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    source = tables.Column(verbose_name=_("Source"), linkify=True)
    zone = tables.Column(verbose_name=_("Zone"), linkify=True)
    last_complete_run = tables.Column(verbose_name=_("Last complete run"), linkify=True)
    last_attempt_status = columns.ChoiceFieldColumn(verbose_name=_("Last attempt status"))

    class Meta(NetBoxTable.Meta):
        model = SourceZoneState
        fields = (
            "pk",
            "id",
            "source",
            "zone",
            "last_serial",
            "last_complete_run",
            "last_attempt_status",
            "record_count",
        )
        default_columns = ("id", "source", "zone", "last_serial", "last_attempt_status", "record_count")


class DNSRRsetTable(VipMarksMixin, InventoryTable):
    fqdn = tables.Column(verbose_name=_("FQDN"), linkify=True)
    vip = VipColumn()
    zone = tables.Column(verbose_name=_("Zone"), linkify=True)
    rrtype_name = tables.Column(verbose_name=_("Type"), order_by=("rrtype",))
    is_wildcard = columns.BooleanColumn(verbose_name=_("Wildcard"))
    content_hash_hex = tables.Column(verbose_name=_("Content hash"), orderable=False)

    class Meta(NetBoxTable.Meta):
        model = DNSRRset
        fields = (
            "pk",
            "id",
            "fqdn",
            "zone",
            "rrtype",
            "rrtype_name",
            "ttl_min",
            "ttl_max",
            "is_wildcard",
            "content_hash_hex",
            "vip",
        )
        default_columns = ("fqdn", "rrtype_name", "zone", "ttl_min", "ttl_max", "is_wildcard", "vip")


class DNSRecordTable(VipMarksMixin, InventoryTable):
    vip_subject = "record"
    rdata_text = tables.Column(verbose_name=_("Data"), linkify=True)
    vip = VipColumn()
    rrset = tables.Column(verbose_name=_("Record set"), linkify=True)
    state = columns.ChoiceFieldColumn(verbose_name=_("State"))
    standard = columns.BooleanColumn(verbose_name=_("Standard"))
    first_seen = columns.DateTimeColumn(verbose_name=_("First seen"))
    last_seen = columns.DateTimeColumn(verbose_name=_("Last seen"))
    rdata_digest_hex = tables.Column(verbose_name=_("Data digest"), orderable=False)

    class Meta(NetBoxTable.Meta):
        model = DNSRecord
        fields = (
            "pk",
            "id",
            "rrset",
            "rdata_text",
            "ttl",
            "address",
            "target_ci",
            "port",
            "priority",
            "state",
            "standard",
            "first_seen",
            "last_seen",
            "rdata_digest_hex",
            "vip",
        )
        default_columns = ("rrset", "rdata_text", "ttl", "address", "state", "vip", "last_seen")


class DNSRecordSightingTable(VipMarksMixin, InventoryTable):
    vip_subject = "record"
    vip_attr = "record_id"
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    vip = VipColumn()
    record = tables.Column(verbose_name=_("Record"), linkify=True)
    source = tables.Column(verbose_name=_("Source"), linkify=True)
    last_run = tables.Column(verbose_name=_("Last run"), linkify=True)
    first_seen = columns.DateTimeColumn(verbose_name=_("First seen"))
    last_seen = columns.DateTimeColumn(verbose_name=_("Last seen"))

    class Meta(NetBoxTable.Meta):
        model = DNSRecordSighting
        fields = ("pk", "id", "record", "source", "server", "scope", "first_seen", "last_seen", "last_run", "vip")
        default_columns = ("id", "record", "vip", "source", "server", "scope", "last_seen")


class IPAssociationTable(VipMarksMixin, InventoryTable):
    vip_subject = "record"
    vip_attr = "record_id"
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    vip = VipColumn()
    address = tables.Column(verbose_name=_("Address"), linkify=True)
    record = tables.Column(verbose_name=_("Record"), linkify=True)
    vrf = tables.Column(verbose_name=_("VRF"), linkify=True)
    ip_address = tables.Column(verbose_name=_("IP address"), linkify=True)
    prefix = tables.Column(verbose_name=_("Prefix"), linkify=True)
    state = columns.ChoiceFieldColumn(verbose_name=_("State"))
    pinned = columns.ChoiceFieldColumn(verbose_name=_("Pinned"))
    computed_at = columns.DateTimeColumn(verbose_name=_("Computed at"))

    class Meta(NetBoxTable.Meta):
        model = IPAssociation
        fields = (
            "pk",
            "id",
            "address",
            "record",
            "vrf",
            "ip_address",
            "prefix",
            "state",
            "candidates",
            "reason",
            "pinned",
            "computed_at",
            "vip",
        )
        default_columns = ("address", "record", "vrf", "ip_address", "state", "vip", "reason", "computed_at")


class DNSRecordChangeTable(VipMarksMixin, InventoryTable):
    vip_attr = "rrset_id"
    id = tables.Column(verbose_name=_("ID"), linkify=True)
    vip = VipColumn()
    at = columns.DateTimeColumn(verbose_name=_("At"), linkify=True)
    rrset = tables.Column(verbose_name=_("Record set"), linkify=True)
    fqdn = tables.Column(verbose_name=_("FQDN"))
    zone_name = tables.Column(verbose_name=_("Zone name"))
    view_name = tables.Column(verbose_name=_("View name"))
    record = tables.Column(verbose_name=_("Record"), linkify=True)
    run = tables.Column(verbose_name=_("Sync run"), linkify=True)
    source = tables.Column(verbose_name=_("Source"), linkify=True)
    action = columns.ChoiceFieldColumn(verbose_name=_("Action"))

    class Meta(NetBoxTable.Meta):
        model = DNSRecordChange
        fields = (
            "pk",
            "id",
            "at",
            "rrset",
            "fqdn",
            "zone_name",
            "view_name",
            "record",
            "run",
            "source",
            "server",
            "action",
            "vip",
        )
        default_columns = ("at", "fqdn", "action", "vip", "zone_name", "source", "server")
