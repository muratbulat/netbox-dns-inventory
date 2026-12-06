"""REST API serializers.

Configuration models are writable. Inventory models are written by the sync engine only (ADR-0006); their
serializers mark every field read-only and their viewsets expose no write methods.

``DNSSource.secret_ref`` is a reference (``env:NAME`` or ``file:/path``), never a secret, so it is readable.
Binary digests are exposed as lower-case hexadecimal strings.
"""

from typing import Any

from core.api.serializers import JobSerializer
from django.contrib.contenttypes.models import ContentType
from extras.api.serializers import TagSerializer
from ipam.api.serializers import IPAddressSerializer, PrefixSerializer, VRFSerializer
from netbox.api.fields import ChoiceField, ContentTypeField
from netbox.api.gfk_fields import GFKSerializerField
from netbox.api.serializers import (
    BaseModelSerializer,
    NetBoxModelSerializer,
    OrganizationalModelSerializer,
    PrimaryModelSerializer,
)
from rest_framework import serializers
from tenancy.api.serializers import TenantSerializer
from users.api.serializers import UserSerializer
from users.models import User

from netbox_dns_inventory.choices import (
    DNSFindingDispositionChoices,
    DNSFindingSeverityChoices,
    DNSFindingStatusChoices,
    DNSRecordChangeActionChoices,
    DNSRecordStateChoices,
    DNSSourceStatusChoices,
    DNSViewKindChoices,
    DNSZoneKindChoices,
    IPAssociationPinChoices,
    IPAssociationStateChoices,
    LoadBalancerKindChoices,
    LoadBalancerMemberStateChoices,
    LoadBalancerOriginChoices,
    LoadBalancerProtocolChoices,
    SyncRunModeChoices,
    SyncRunStatusChoices,
)
from netbox_dns_inventory.models import (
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
from netbox_dns_inventory.models.loadbalancing import LB_HOST_MODELS, LB_MEMBER_TARGET_MODELS
from netbox_dns_inventory.reports.visibility import details_for_user
from netbox_dns_inventory.visibility import can_view_object

__all__ = (
    "DNSFindingSerializer",
    "DNSRRsetSerializer",
    "DNSRecordChangeSerializer",
    "DNSRecordSerializer",
    "DNSRecordSightingSerializer",
    "DNSSourceSerializer",
    "DNSViewSerializer",
    "DNSZoneSerializer",
    "IPAssociationSerializer",
    "LoadBalancerMemberSerializer",
    "LoadBalancerSerializer",
    "LoadBalancerVIPSerializer",
    "SourceZoneStateSerializer",
    "SyncRunSerializer",
    "ZoneGroupSerializer",
)


class ReadOnlyFieldsMixin:
    """Mark every field read-only; used for sync-owned inventory data."""

    def get_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = super().get_fields()  # type: ignore[misc]
        for field in fields.values():
            field.read_only = True
            field.required = False
        return fields


#
# Configuration models
#


class DNSViewSerializer(PrimaryModelSerializer):
    kind = ChoiceField(choices=DNSViewKindChoices, required=False)
    vrf = VRFSerializer(nested=True, required=False, allow_null=True)
    tenant = TenantSerializer(nested=True, required=False, allow_null=True)
    environment_tag = TagSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = DNSView
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "name",
            "kind",
            "vrf",
            "environment_tag",
            "tenant",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "kind", "description")


class ZoneGroupSerializer(OrganizationalModelSerializer):
    class Meta:
        model = ZoneGroup
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "name",
            "slug",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "slug", "description")


class DNSSourceSerializer(PrimaryModelSerializer):
    view = DNSViewSerializer(nested=True)
    zone_group = ZoneGroupSerializer(nested=True, required=False, allow_null=True)
    vrf = VRFSerializer(nested=True, required=False, allow_null=True)
    tenant = TenantSerializer(nested=True, required=False, allow_null=True)
    environment_tag = TagSerializer(nested=True, required=False, allow_null=True)
    status = ChoiceField(choices=DNSSourceStatusChoices, read_only=True)

    class Meta:
        model = DNSSource
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "name",
            "provider",
            "config",
            "secret_ref",
            "view",
            "zone_group",
            "vrf",
            "environment_tag",
            "tenant",
            "enabled",
            "sync_interval",
            "priority",
            "stale_after",
            "status",
            "last_success",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "provider", "enabled", "description")
        read_only_fields = ("status", "last_success")


class DNSZoneSerializer(NetBoxModelSerializer):
    view = DNSViewSerializer(nested=True)
    kind = ChoiceField(choices=DNSZoneKindChoices, required=False)
    group = ZoneGroupSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = DNSZone
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "view",
            "name",
            "name_ci",
            "kind",
            "is_reverse",
            "dnssec_signed",
            "group",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "view", "kind")
        read_only_fields = ("name_ci", "is_reverse")


class ViewableGFKSerializerField(GFKSerializerField):
    """
    Nested representation of a generic relation, or ``None`` when the user may not view the target (F5).

    Without a request (event rules, webhooks) the target is omitted; its type and ID stay in the payload.
    """

    def to_representation(self, instance: Any, **kwargs: Any) -> Any:
        request = self.context.get("request")
        user = getattr(request, "user", None)
        if instance is None or user is None or not can_view_object(user, instance):
            return None
        return super().to_representation(instance, **kwargs)


class DNSFindingSerializer(NetBoxModelSerializer):
    """
    Findings are created by the sync engine. Only the workflow fields (status, assignee, suppression, acknowledgement
    comment, tags, custom fields) can be written; everything that was detected is read-only.
    """

    severity = ChoiceField(choices=DNSFindingSeverityChoices, read_only=True)
    status = ChoiceField(choices=DNSFindingStatusChoices, required=False)
    disposition = ChoiceField(choices=DNSFindingDispositionChoices, required=False, allow_blank=True)
    object_type = ContentTypeField(read_only=True)
    object = ViewableGFKSerializerField(read_only=True, allow_missing_serializer=True)
    view = DNSViewSerializer(nested=True, read_only=True)
    assigned_to = UserSerializer(nested=True, required=False, allow_null=True)

    def to_representation(self, instance: Any, **kwargs: Any) -> Any:
        data = super().to_representation(instance, **kwargs)
        if isinstance(data, dict) and "details" in data:
            # Redaction of ``details`` per user (single source of truth: reports.visibility). Findings loaded through
            # ``restrict()`` are redacted already; without a request (event rule payloads) only target data is kept.
            user = getattr(self.context.get("request"), "user", None)
            data["details"] = details_for_user(instance, user)
        return data

    class Meta:
        model = DNSFinding
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "kind",
            "reason_code",
            "severity",
            "score",
            "object_type",
            "object_id",
            "object",
            "view",
            "fingerprint",
            "details",
            "status",
            "disposition",
            "first_seen",
            "last_seen",
            "assigned_to",
            "suppressed_until",
            "ack_comment",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "kind", "severity", "status")
        read_only_fields = (
            "kind",
            "reason_code",
            "severity",
            "score",
            "object_type",
            "object_id",
            "view",
            "fingerprint",
            "details",
            "first_seen",
            "last_seen",
        )


class KeepRequestSerializer(serializers.Serializer[Any]):
    comment = serializers.CharField(max_length=2000)
    suppressed_until = serializers.DateTimeField()


class CommentRequestSerializer(serializers.Serializer[Any]):
    comment = serializers.CharField(max_length=2000, required=False, allow_blank=True, default="")


class AssignRequestSerializer(serializers.Serializer[Any]):
    assigned_to = serializers.PrimaryKeyRelatedField(queryset=User.objects.filter(is_active=True), allow_null=True)


class UnusedReportSerializer(DNSFindingSerializer):
    """An unused-record candidate with the explanation of every reason, in the requested language."""

    why = serializers.SerializerMethodField()

    class Meta(DNSFindingSerializer.Meta):
        fields = (*DNSFindingSerializer.Meta.fields, "why")  # type: ignore[assignment]  # one more field

    def get_why(self, obj: DNSFinding) -> list[str]:
        from netbox_dns_inventory.reports.export import why_lines  # noqa: PLC0415

        return why_lines(obj)


#
# Load balancing
#


class LoadBalancerSerializer(PrimaryModelSerializer):
    kind = ChoiceField(choices=LoadBalancerKindChoices, required=False)
    origin = ChoiceField(choices=LoadBalancerOriginChoices, required=False)
    host_object_type = ContentTypeField(
        queryset=ContentType.objects.filter(LB_HOST_MODELS), required=False, allow_null=True
    )
    host = ViewableGFKSerializerField(read_only=True)
    tenant = TenantSerializer(nested=True, required=False, allow_null=True)
    environment_tag = TagSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = LoadBalancer
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "name",
            "kind",
            "host_object_type",
            "host_object_id",
            "host",
            "tenant",
            "environment_tag",
            "origin",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "kind", "description")


class LoadBalancerVIPSerializer(PrimaryModelSerializer):
    load_balancer = LoadBalancerSerializer(nested=True)
    ip_address = IPAddressSerializer(nested=True)
    protocol = ChoiceField(choices=LoadBalancerProtocolChoices, required=False)
    origin = ChoiceField(choices=LoadBalancerOriginChoices, required=False)
    hostnames = serializers.ListField(child=serializers.CharField(max_length=255), required=False)

    class Meta:
        model = LoadBalancerVIP
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "load_balancer",
            "name",
            "ip_address",
            "protocol",
            "port",
            "hostnames",
            "origin",
            "description",
            "owner",
            "comments",
            "tags",
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "name", "load_balancer", "ip_address", "port", "description")


class LoadBalancerMemberSerializer(PrimaryModelSerializer):
    vip = LoadBalancerVIPSerializer(nested=True)
    target_object_type = ContentTypeField(
        queryset=ContentType.objects.filter(LB_MEMBER_TARGET_MODELS), required=False, allow_null=True
    )
    target = ViewableGFKSerializerField(read_only=True)
    state = ChoiceField(choices=LoadBalancerMemberStateChoices, required=False)
    origin = ChoiceField(choices=LoadBalancerOriginChoices, required=False)

    class Meta:
        model = LoadBalancerMember
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "vip",
            "target_object_type",
            "target_object_id",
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
            "custom_fields",
            "created",
            "last_updated",
        )
        brief_fields = ("id", "url", "display", "vip", "address", "port", "state", "description")


#
# Inventory models (read-only)
#


class SyncRunSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    source = DNSSourceSerializer(nested=True)
    job = JobSerializer(nested=True, allow_null=True)
    mode = ChoiceField(choices=SyncRunModeChoices)
    status = ChoiceField(choices=SyncRunStatusChoices)
    approved_by = UserSerializer(nested=True, allow_null=True, read_only=True)

    class Meta:
        model = SyncRun
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "source",
            "job",
            "mode",
            "started",
            "finished",
            "status",
            "counters",
            "snapshot_digest",
            "approved_by",
            "approved_at",
        )
        brief_fields = ("id", "url", "display", "source", "status", "started")


class SourceZoneStateSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    source = DNSSourceSerializer(nested=True)
    zone = DNSZoneSerializer(nested=True)
    last_complete_run = SyncRunSerializer(nested=True, allow_null=True)
    last_attempt_status = ChoiceField(choices=SyncRunStatusChoices)

    class Meta:
        model = SourceZoneState
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "source",
            "zone",
            "scope",
            "last_serial",
            "last_complete_run",
            "last_complete_at",
            "last_attempt_status",
            "record_count",
            "skipped_runs",
        )
        brief_fields = ("id", "url", "display", "source", "zone")


class DNSRRsetSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    zone = DNSZoneSerializer(nested=True)
    rrtype_name = serializers.CharField()
    content_hash = serializers.CharField(source="content_hash_hex")

    class Meta:
        model = DNSRRset
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "zone",
            "fqdn",
            "fqdn_ci",
            "fqdn_rev",
            "rrtype",
            "rrtype_name",
            "content_hash",
            "ttl_min",
            "ttl_max",
            "is_wildcard",
        )
        brief_fields = ("id", "url", "display", "fqdn", "rrtype", "rrtype_name")


class DNSRecordSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    rrset = DNSRRsetSerializer(nested=True)
    rdata_digest = serializers.CharField(source="rdata_digest_hex")
    state = ChoiceField(choices=DNSRecordStateChoices)

    class Meta:
        model = DNSRecord
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "rrset",
            "rdata_text",
            "rdata_digest",
            "ttl",
            "address",
            "target_ci",
            "port",
            "priority",
            "state",
            "standard",
            "first_seen",
            "last_seen",
            "stale_since",
            "provider_meta",
        )
        brief_fields = ("id", "url", "display", "rrset", "rdata_text", "state")


class DNSRecordSightingSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    record = DNSRecordSerializer(nested=True)
    source = DNSSourceSerializer(nested=True)
    last_run = SyncRunSerializer(nested=True)

    class Meta:
        model = DNSRecordSighting
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "record",
            "source",
            "server",
            "scope",
            "ttl",
            "first_seen",
            "last_seen",
            "last_run",
            "meta",
        )
        brief_fields = ("id", "url", "display", "record", "source", "server", "scope")


class IPAssociationSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    record = DNSRecordSerializer(nested=True)
    vrf = VRFSerializer(nested=True, allow_null=True)
    ip_address = IPAddressSerializer(nested=True, allow_null=True)
    prefix = PrefixSerializer(nested=True, allow_null=True)
    state = ChoiceField(choices=IPAssociationStateChoices)
    pinned = ChoiceField(choices=IPAssociationPinChoices)

    class Meta:
        model = IPAssociation
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "record",
            "address",
            "vrf",
            "ip_address",
            "prefix",
            "state",
            "candidates",
            "reason",
            "pinned",
            "computed_at",
        )
        brief_fields = ("id", "url", "display", "address", "state")


class DNSRecordChangeSerializer(ReadOnlyFieldsMixin, BaseModelSerializer):
    rrset = DNSRRsetSerializer(nested=True, allow_null=True)
    record = DNSRecordSerializer(nested=True, allow_null=True)
    run = SyncRunSerializer(nested=True, allow_null=True)
    source = DNSSourceSerializer(nested=True, allow_null=True)
    action = ChoiceField(choices=DNSRecordChangeActionChoices)

    class Meta:
        model = DNSRecordChange
        fields = (
            "id",
            "url",
            "display_url",
            "display",
            "rrset",
            "fqdn",
            "rrtype",
            "zone_name",
            "view_name",
            "record",
            "run",
            "source",
            "server",
            "action",
            "before",
            "after",
            "at",
            "is_vip",
        )
        brief_fields = ("id", "url", "display", "rrset", "fqdn", "action", "at")
