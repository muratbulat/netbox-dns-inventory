"""REST API viewsets. Inventory viewsets are read-only; there is no write path for sync-owned data."""

from typing import Any

from django.shortcuts import get_object_or_404
from django.utils.translation import gettext as _
from drf_spectacular.utils import extend_schema
from netbox.api.authentication import TokenPermissions
from netbox.api.viewsets import NetBoxModelViewSet, NetBoxReadOnlyModelViewSet
from rest_framework import serializers as drf_serializers
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.request import Request
from rest_framework.response import Response

from netbox_dns_inventory import filtersets
from netbox_dns_inventory.choices import SyncRunStatusChoices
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

from . import serializers


class DNSViewViewSet(NetBoxModelViewSet):
    queryset = DNSView.objects.all()
    serializer_class = serializers.DNSViewSerializer
    filterset_class = filtersets.DNSViewFilterSet


class RunSyncPermission(TokenPermissions):
    """POST to the sync action needs the source's ``run_sync`` action instead of ``add``."""

    perms_map = {**TokenPermissions.perms_map, "POST": ["%(app_label)s.run_sync_%(model_name)s"]}


class ApproveRunPermission(TokenPermissions):
    """POST to the approve action needs the ``approve`` action on sync runs instead of ``add``."""

    perms_map = {**TokenPermissions.perms_map, "POST": ["%(app_label)s.approve_%(model_name)s"]}


class SyncRequestSerializer(drf_serializers.Serializer[Any]):
    dry_run = drf_serializers.BooleanField(required=False, default=False)


class JobQueuedSerializer(drf_serializers.Serializer[Any]):
    job = drf_serializers.IntegerField()
    job_id = drf_serializers.UUIDField()
    status = drf_serializers.CharField()


def _queued(job: Any) -> Response:
    data = {"job": job.pk, "job_id": str(job.job_id), "status": str(job.status)}
    return Response(data, status=status.HTTP_202_ACCEPTED)


class DNSSourceViewSet(NetBoxModelViewSet):
    queryset = DNSSource.objects.all()
    serializer_class = serializers.DNSSourceSerializer
    filterset_class = filtersets.DNSSourceFilterSet

    def get_permissions(self) -> Any:
        if self.action == "sync":
            return [RunSyncPermission()]
        return super().get_permissions()

    @extend_schema(request=SyncRequestSerializer, responses={202: JobQueuedSerializer})
    @action(detail=True, methods=["post"])
    def sync(self, request: Request, pk: int) -> Response:
        """Queue a synchronization (``dry_run`` optional) of the source. Needs the ``run_sync`` action."""
        from netbox_dns_inventory.sync.jobs import enqueue_sync  # noqa: PLC0415

        source = get_object_or_404(DNSSource.objects.restrict(request.user, "run_sync"), pk=pk)
        if not request.user.has_perm("netbox_dns_inventory.run_sync_dnssource", obj=source):
            raise PermissionDenied(_("This user does not have permission to synchronize this DNS source."))
        params = SyncRequestSerializer(data=request.data)
        params.is_valid(raise_exception=True)
        return _queued(enqueue_sync(source, user=request.user, dry_run=params.validated_data["dry_run"]))


class ZoneGroupViewSet(NetBoxModelViewSet):
    queryset = ZoneGroup.objects.all()
    serializer_class = serializers.ZoneGroupSerializer
    filterset_class = filtersets.ZoneGroupFilterSet


class DNSZoneViewSet(NetBoxModelViewSet):
    queryset = DNSZone.objects.all()
    serializer_class = serializers.DNSZoneSerializer
    filterset_class = filtersets.DNSZoneFilterSet


class DNSFindingViewSet(NetBoxModelViewSet):
    """Findings are created by the sync engine: no POST. PATCH/PUT change the workflow fields only."""

    http_method_names = ["get", "put", "patch", "delete", "head", "options"]
    queryset = DNSFinding.objects.all()
    serializer_class = serializers.DNSFindingSerializer
    filterset_class = filtersets.DNSFindingFilterSet


class LoadBalancerViewSet(NetBoxModelViewSet):
    queryset = LoadBalancer.objects.prefetch_related("host")
    serializer_class = serializers.LoadBalancerSerializer
    filterset_class = filtersets.LoadBalancerFilterSet


class LoadBalancerVIPViewSet(NetBoxModelViewSet):
    queryset = LoadBalancerVIP.objects.all()
    serializer_class = serializers.LoadBalancerVIPSerializer
    filterset_class = filtersets.LoadBalancerVIPFilterSet


class LoadBalancerMemberViewSet(NetBoxModelViewSet):
    queryset = LoadBalancerMember.objects.prefetch_related("target")
    serializer_class = serializers.LoadBalancerMemberSerializer
    filterset_class = filtersets.LoadBalancerMemberFilterSet


class SyncRunViewSet(NetBoxReadOnlyModelViewSet):
    queryset = SyncRun.objects.all()
    serializer_class = serializers.SyncRunSerializer
    filterset_class = filtersets.SyncRunFilterSet

    def get_permissions(self) -> Any:
        if self.action == "approve":
            return [ApproveRunPermission()]
        return super().get_permissions()

    @extend_schema(request=None, responses={202: JobQueuedSerializer})
    @action(detail=True, methods=["post"])
    def approve(self, request: Request, pk: int) -> Response:
        """Queue the application of a held run's staged snapshot. Needs the ``approve`` action on sync runs."""
        from netbox_dns_inventory.sync.jobs import enqueue_approval  # noqa: PLC0415

        run = get_object_or_404(SyncRun.objects.restrict(request.user, "approve"), pk=pk)
        if run.status != SyncRunStatusChoices.STATUS_HELD:
            return Response({"detail": _("Only held sync runs can be approved.")}, status=status.HTTP_409_CONFLICT)
        return _queued(enqueue_approval(run, user=request.user))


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
