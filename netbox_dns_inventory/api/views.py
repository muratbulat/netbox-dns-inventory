"""REST API viewsets. Inventory viewsets are read-only; there is no write path for sync-owned data."""

from netbox.api.viewsets import NetBoxModelViewSet, NetBoxReadOnlyModelViewSet

from netbox_dns_inventory import filtersets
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
    SourceZoneState,
    SyncRun,
    ZoneGroup,
)

from . import serializers


class DNSViewViewSet(NetBoxModelViewSet):
    queryset = DNSView.objects.all()
    serializer_class = serializers.DNSViewSerializer
    filterset_class = filtersets.DNSViewFilterSet


class DNSSourceViewSet(NetBoxModelViewSet):
    queryset = DNSSource.objects.all()
    serializer_class = serializers.DNSSourceSerializer
    filterset_class = filtersets.DNSSourceFilterSet


class ZoneGroupViewSet(NetBoxModelViewSet):
    queryset = ZoneGroup.objects.all()
    serializer_class = serializers.ZoneGroupSerializer
    filterset_class = filtersets.ZoneGroupFilterSet


class DNSZoneViewSet(NetBoxModelViewSet):
    queryset = DNSZone.objects.all()
    serializer_class = serializers.DNSZoneSerializer
    filterset_class = filtersets.DNSZoneFilterSet


class DNSFindingViewSet(NetBoxModelViewSet):
    queryset = DNSFinding.objects.all()
    serializer_class = serializers.DNSFindingSerializer
    filterset_class = filtersets.DNSFindingFilterSet


class SyncRunViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SyncRun.objects.all()
    serializer_class = serializers.SyncRunSerializer
    filterset_class = filtersets.SyncRunFilterSet


class SourceZoneStateViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SourceZoneState.objects.all()
    serializer_class = serializers.SourceZoneStateSerializer
    filterset_class = filtersets.SourceZoneStateFilterSet


class DNSRRsetViewSet(NetBoxReadOnlyModelViewSet):
    queryset = DNSRRset.objects.all()
    serializer_class = serializers.DNSRRsetSerializer
    filterset_class = filtersets.DNSRRsetFilterSet


class DNSRecordViewSet(NetBoxReadOnlyModelViewSet):
    queryset = DNSRecord.objects.all()
    serializer_class = serializers.DNSRecordSerializer
    filterset_class = filtersets.DNSRecordFilterSet


class DNSRecordSightingViewSet(NetBoxReadOnlyModelViewSet):
    queryset = DNSRecordSighting.objects.all()
    serializer_class = serializers.DNSRecordSightingSerializer
    filterset_class = filtersets.DNSRecordSightingFilterSet


class IPAssociationViewSet(NetBoxReadOnlyModelViewSet):
    queryset = IPAssociation.objects.all()
    serializer_class = serializers.IPAssociationSerializer
    filterset_class = filtersets.IPAssociationFilterSet


class DNSRecordChangeViewSet(NetBoxReadOnlyModelViewSet):
    queryset = DNSRecordChange.objects.all()
    serializer_class = serializers.DNSRecordChangeSerializer
    filterset_class = filtersets.DNSRecordChangeFilterSet
