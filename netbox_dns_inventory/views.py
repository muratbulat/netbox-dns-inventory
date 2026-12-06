"""Views for NetBox DNS Inventory.

Configuration models (sources, views, zone groups, zones, findings) have the full set of views. Inventory models
(written by the sync engine, ADR-0006) have list and detail views only; all querysets are restricted by the
requesting user's object permissions inside NetBox's generic views.
"""

from typing import Any

from django.contrib import messages
from django.db.models import Count
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext_lazy as _
from django.views.generic import View
from netbox.object_actions import BulkDelete, BulkEdit, BulkExport, BulkImport
from netbox.ui import layout
from netbox.ui.panels import CommentsPanel, JSONPanel, ObjectsTablePanel
from netbox.views import generic
from utilities.views import ConditionalLoginRequiredMixin, ObjectPermissionRequiredMixin, register_model_view

from . import __version__, filtersets, forms, panels, tables
from .choices import SyncRunStatusChoices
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

INVENTORY_DETAIL_TEMPLATE = "netbox_dns_inventory/inventory_object.html"


def _pk(ctx: Any) -> Any:
    return ctx["object"].pk


class HomeView(ConditionalLoginRequiredMixin, View):
    """Plugin landing page."""

    def get(self, request: HttpRequest) -> HttpResponse:
        return render(request, "netbox_dns_inventory/home.html", {"version": __version__})


#
# DNS views
#


@register_model_view(DNSView, "list", path="", detail=False)
class DNSViewListView(generic.ObjectListView):
    queryset = DNSView.objects.all()
    filterset = filtersets.DNSViewFilterSet
    filterset_form = forms.DNSViewFilterForm
    table = tables.DNSViewTable


@register_model_view(DNSView)
class DNSViewView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = DNSView.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSViewPanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSSource",
                filters={"view_id": _pk},
                exclude_columns=["view"],
            ),
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSZone",
                filters={"view_id": _pk},
                exclude_columns=["view"],
            ),
        ],
    )


@register_model_view(DNSView, "add", detail=False)
@register_model_view(DNSView, "edit")
class DNSViewEditView(generic.ObjectEditView):
    queryset = DNSView.objects.all()
    form = forms.DNSViewForm


@register_model_view(DNSView, "delete")
class DNSViewDeleteView(generic.ObjectDeleteView):
    queryset = DNSView.objects.all()


@register_model_view(DNSView, "bulk_import", path="import", detail=False)
class DNSViewBulkImportView(generic.BulkImportView):
    queryset = DNSView.objects.all()
    model_form = forms.DNSViewImportForm


@register_model_view(DNSView, "bulk_edit", path="edit", detail=False)
class DNSViewBulkEditView(generic.BulkEditView):
    queryset = DNSView.objects.all()
    filterset = filtersets.DNSViewFilterSet
    table = tables.DNSViewTable
    form = forms.DNSViewBulkEditForm


@register_model_view(DNSView, "bulk_delete", path="delete", detail=False)
class DNSViewBulkDeleteView(generic.BulkDeleteView):
    queryset = DNSView.objects.all()
    filterset = filtersets.DNSViewFilterSet
    table = tables.DNSViewTable


#
# DNS sources
#


@register_model_view(DNSSource, "list", path="", detail=False)
class DNSSourceListView(generic.ObjectListView):
    queryset = DNSSource.objects.all()
    filterset = filtersets.DNSSourceFilterSet
    filterset_form = forms.DNSSourceFilterForm
    table = tables.DNSSourceTable


@register_model_view(DNSSource)
class DNSSourceView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = DNSSource.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSSourcePanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[
            panels.DNSSourceSyncPanel(),
            JSONPanel("config", title=_("Configuration")),
            panels.CustomFieldsPanel(),
        ],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.SyncRun",
                filters={"source_id": _pk},
                exclude_columns=["source"],
            ),
        ],
    )


@register_model_view(DNSSource, "run_sync", path="sync")
class DNSSourceRunSyncView(ObjectPermissionRequiredMixin, View):
    """Queue a synchronization (or dry run) of one source. Requires the ``run_sync`` action on the source."""

    queryset = DNSSource.objects.all()

    def get_required_permission(self) -> str:
        return "netbox_dns_inventory.run_sync_dnssource"

    def post(self, request: HttpRequest, pk: int) -> HttpResponse:
        from .sync.jobs import enqueue_sync  # noqa: PLC0415

        source = get_object_or_404(self.queryset, pk=pk)
        dry_run = request.POST.get("dry_run") in ("1", "true", "on")
        job = enqueue_sync(source, user=request.user, dry_run=dry_run)
        if dry_run:
            messages.success(request, _("Dry run of {source} queued as job {job}.").format(source=source, job=job.pk))
        else:
            messages.success(
                request, _("Synchronization of {source} queued as job {job}.").format(source=source, job=job.pk)
            )
        return redirect(source.get_absolute_url())


@register_model_view(DNSSource, "add", detail=False)
@register_model_view(DNSSource, "edit")
class DNSSourceEditView(generic.ObjectEditView):
    queryset = DNSSource.objects.all()
    form = forms.DNSSourceForm


@register_model_view(DNSSource, "delete")
class DNSSourceDeleteView(generic.ObjectDeleteView):
    queryset = DNSSource.objects.all()


@register_model_view(DNSSource, "bulk_import", path="import", detail=False)
class DNSSourceBulkImportView(generic.BulkImportView):
    queryset = DNSSource.objects.all()
    model_form = forms.DNSSourceImportForm


@register_model_view(DNSSource, "bulk_edit", path="edit", detail=False)
class DNSSourceBulkEditView(generic.BulkEditView):
    queryset = DNSSource.objects.all()
    filterset = filtersets.DNSSourceFilterSet
    table = tables.DNSSourceTable
    form = forms.DNSSourceBulkEditForm


@register_model_view(DNSSource, "bulk_delete", path="delete", detail=False)
class DNSSourceBulkDeleteView(generic.BulkDeleteView):
    queryset = DNSSource.objects.all()
    filterset = filtersets.DNSSourceFilterSet
    table = tables.DNSSourceTable


#
# Zone groups
#


@register_model_view(ZoneGroup, "list", path="", detail=False)
class ZoneGroupListView(generic.ObjectListView):
    queryset = ZoneGroup.objects.all()
    filterset = filtersets.ZoneGroupFilterSet
    filterset_form = forms.ZoneGroupFilterForm
    table = tables.ZoneGroupTable


@register_model_view(ZoneGroup)
class ZoneGroupView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = ZoneGroup.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.ZoneGroupPanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSZone",
                filters={"group_id": _pk},
                exclude_columns=["group"],
            ),
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSSource",
                filters={"zone_group_id": _pk},
                exclude_columns=["zone_group"],
            ),
        ],
    )


@register_model_view(ZoneGroup, "add", detail=False)
@register_model_view(ZoneGroup, "edit")
class ZoneGroupEditView(generic.ObjectEditView):
    queryset = ZoneGroup.objects.all()
    form = forms.ZoneGroupForm


@register_model_view(ZoneGroup, "delete")
class ZoneGroupDeleteView(generic.ObjectDeleteView):
    queryset = ZoneGroup.objects.all()


@register_model_view(ZoneGroup, "bulk_import", path="import", detail=False)
class ZoneGroupBulkImportView(generic.BulkImportView):
    queryset = ZoneGroup.objects.all()
    model_form = forms.ZoneGroupImportForm


@register_model_view(ZoneGroup, "bulk_edit", path="edit", detail=False)
class ZoneGroupBulkEditView(generic.BulkEditView):
    queryset = ZoneGroup.objects.all()
    filterset = filtersets.ZoneGroupFilterSet
    table = tables.ZoneGroupTable
    form = forms.ZoneGroupBulkEditForm


@register_model_view(ZoneGroup, "bulk_delete", path="delete", detail=False)
class ZoneGroupBulkDeleteView(generic.BulkDeleteView):
    queryset = ZoneGroup.objects.all()
    filterset = filtersets.ZoneGroupFilterSet
    table = tables.ZoneGroupTable


#
# Zones
#


@register_model_view(DNSZone, "list", path="", detail=False)
class DNSZoneListView(generic.ObjectListView):
    queryset = DNSZone.objects.all()
    filterset = filtersets.DNSZoneFilterSet
    filterset_form = forms.DNSZoneFilterForm
    table = tables.DNSZoneTable


@register_model_view(DNSZone)
class DNSZoneView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = DNSZone.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSZonePanel(), panels.TagsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRRset",
                filters={"zone_id": _pk},
                exclude_columns=["zone"],
            ),
        ],
    )


@register_model_view(DNSZone, "add", detail=False)
@register_model_view(DNSZone, "edit")
class DNSZoneEditView(generic.ObjectEditView):
    queryset = DNSZone.objects.all()
    form = forms.DNSZoneForm


@register_model_view(DNSZone, "delete")
class DNSZoneDeleteView(generic.ObjectDeleteView):
    queryset = DNSZone.objects.all()


@register_model_view(DNSZone, "bulk_import", path="import", detail=False)
class DNSZoneBulkImportView(generic.BulkImportView):
    queryset = DNSZone.objects.all()
    model_form = forms.DNSZoneImportForm


@register_model_view(DNSZone, "bulk_edit", path="edit", detail=False)
class DNSZoneBulkEditView(generic.BulkEditView):
    queryset = DNSZone.objects.all()
    filterset = filtersets.DNSZoneFilterSet
    table = tables.DNSZoneTable
    form = forms.DNSZoneBulkEditForm


@register_model_view(DNSZone, "bulk_delete", path="delete", detail=False)
class DNSZoneBulkDeleteView(generic.BulkDeleteView):
    queryset = DNSZone.objects.all()
    filterset = filtersets.DNSZoneFilterSet
    table = tables.DNSZoneTable


#
# Findings
#


@register_model_view(DNSFinding, "list", path="", detail=False)
class DNSFindingListView(generic.ObjectListView):
    actions = (BulkImport, BulkExport, BulkEdit, BulkDelete)  # no "add": the sync engine creates findings
    queryset = DNSFinding.objects.all()
    filterset = filtersets.DNSFindingFilterSet
    filterset_form = forms.DNSFindingFilterForm
    table = tables.DNSFindingTable


@register_model_view(DNSFinding)
class DNSFindingView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = DNSFinding.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSFindingPanel(), panels.TagsPanel()],
        right_panels=[
            panels.DNSFindingWorkflowPanel(),
            JSONPanel("details", title=_("Details")),
            panels.CustomFieldsPanel(),
        ],
    )


@register_model_view(DNSFinding, "edit")
class DNSFindingEditView(generic.ObjectEditView):
    queryset = DNSFinding.objects.all()
    form = forms.DNSFindingForm


@register_model_view(DNSFinding, "delete")
class DNSFindingDeleteView(generic.ObjectDeleteView):
    queryset = DNSFinding.objects.all()


@register_model_view(DNSFinding, "bulk_import", path="import", detail=False)
class DNSFindingBulkImportView(generic.BulkImportView):
    queryset = DNSFinding.objects.all()
    model_form = forms.DNSFindingImportForm


@register_model_view(DNSFinding, "bulk_edit", path="edit", detail=False)
class DNSFindingBulkEditView(generic.BulkEditView):
    queryset = DNSFinding.objects.all()
    filterset = filtersets.DNSFindingFilterSet
    table = tables.DNSFindingTable
    form = forms.DNSFindingBulkEditForm


@register_model_view(DNSFinding, "bulk_delete", path="delete", detail=False)
class DNSFindingBulkDeleteView(generic.BulkDeleteView):
    queryset = DNSFinding.objects.all()
    filterset = filtersets.DNSFindingFilterSet
    table = tables.DNSFindingTable


#
# Load balancing
#


@register_model_view(LoadBalancer, "list", path="", detail=False)
class LoadBalancerListView(generic.ObjectListView):
    queryset = LoadBalancer.objects.prefetch_related("host").annotate(vip_count=Count("vips"))
    filterset = filtersets.LoadBalancerFilterSet
    filterset_form = forms.LoadBalancerFilterForm
    table = tables.LoadBalancerTable


@register_model_view(LoadBalancer)
class LoadBalancerView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = LoadBalancer.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.LoadBalancerPanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.LoadBalancerVIP",
                filters={"load_balancer_id": _pk},
                exclude_columns=["load_balancer", "kind"],
            ),
        ],
    )


@register_model_view(LoadBalancer, "add", detail=False)
@register_model_view(LoadBalancer, "edit")
class LoadBalancerEditView(generic.ObjectEditView):
    queryset = LoadBalancer.objects.all()
    form = forms.LoadBalancerForm


@register_model_view(LoadBalancer, "delete")
class LoadBalancerDeleteView(generic.ObjectDeleteView):
    queryset = LoadBalancer.objects.all()


@register_model_view(LoadBalancer, "bulk_import", path="import", detail=False)
class LoadBalancerBulkImportView(generic.BulkImportView):
    queryset = LoadBalancer.objects.all()
    model_form = forms.LoadBalancerImportForm


@register_model_view(LoadBalancer, "bulk_edit", path="edit", detail=False)
class LoadBalancerBulkEditView(generic.BulkEditView):
    queryset = LoadBalancer.objects.prefetch_related("host").annotate(vip_count=Count("vips"))
    filterset = filtersets.LoadBalancerFilterSet
    table = tables.LoadBalancerTable
    form = forms.LoadBalancerBulkEditForm


@register_model_view(LoadBalancer, "bulk_delete", path="delete", detail=False)
class LoadBalancerBulkDeleteView(generic.BulkDeleteView):
    queryset = LoadBalancer.objects.prefetch_related("host").annotate(vip_count=Count("vips"))
    filterset = filtersets.LoadBalancerFilterSet
    table = tables.LoadBalancerTable


@register_model_view(LoadBalancerVIP, "list", path="", detail=False)
class LoadBalancerVIPListView(generic.ObjectListView):
    queryset = LoadBalancerVIP.objects.select_related("load_balancer", "ip_address").annotate(
        member_count=Count("members")
    )
    filterset = filtersets.LoadBalancerVIPFilterSet
    filterset_form = forms.LoadBalancerVIPFilterForm
    table = tables.LoadBalancerVIPTable


@register_model_view(LoadBalancerVIP)
class LoadBalancerVIPView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = LoadBalancerVIP.objects.select_related("load_balancer", "ip_address")
    layout = layout.SimpleLayout(
        left_panels=[panels.LoadBalancerVIPPanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
        bottom_panels=[
            panels.VipNamesPanel(),
            ObjectsTablePanel(
                model="netbox_dns_inventory.LoadBalancerMember",
                filters={"vip_id": _pk},
                exclude_columns=["vip", "load_balancer"],
            ),
        ],
    )


@register_model_view(LoadBalancerVIP, "add", detail=False)
@register_model_view(LoadBalancerVIP, "edit")
class LoadBalancerVIPEditView(generic.ObjectEditView):
    queryset = LoadBalancerVIP.objects.all()
    form = forms.LoadBalancerVIPForm


@register_model_view(LoadBalancerVIP, "delete")
class LoadBalancerVIPDeleteView(generic.ObjectDeleteView):
    queryset = LoadBalancerVIP.objects.all()


@register_model_view(LoadBalancerVIP, "bulk_import", path="import", detail=False)
class LoadBalancerVIPBulkImportView(generic.BulkImportView):
    queryset = LoadBalancerVIP.objects.all()
    model_form = forms.LoadBalancerVIPImportForm


@register_model_view(LoadBalancerVIP, "bulk_edit", path="edit", detail=False)
class LoadBalancerVIPBulkEditView(generic.BulkEditView):
    queryset = LoadBalancerVIP.objects.annotate(member_count=Count("members"))
    filterset = filtersets.LoadBalancerVIPFilterSet
    table = tables.LoadBalancerVIPTable
    form = forms.LoadBalancerVIPBulkEditForm


@register_model_view(LoadBalancerVIP, "bulk_delete", path="delete", detail=False)
class LoadBalancerVIPBulkDeleteView(generic.BulkDeleteView):
    queryset = LoadBalancerVIP.objects.annotate(member_count=Count("members"))
    filterset = filtersets.LoadBalancerVIPFilterSet
    table = tables.LoadBalancerVIPTable


@register_model_view(LoadBalancerMember, "list", path="", detail=False)
class LoadBalancerMemberListView(generic.ObjectListView):
    queryset = LoadBalancerMember.objects.select_related("vip__load_balancer").prefetch_related("target")
    filterset = filtersets.LoadBalancerMemberFilterSet
    filterset_form = forms.LoadBalancerMemberFilterForm
    table = tables.LoadBalancerMemberTable


@register_model_view(LoadBalancerMember)
class LoadBalancerMemberView(generic.ObjectView):
    template_name = "generic/object.html"
    queryset = LoadBalancerMember.objects.select_related("vip__load_balancer")
    layout = layout.SimpleLayout(
        left_panels=[panels.LoadBalancerMemberPanel(), panels.TagsPanel(), CommentsPanel()],
        right_panels=[panels.CustomFieldsPanel()],
    )


@register_model_view(LoadBalancerMember, "add", detail=False)
@register_model_view(LoadBalancerMember, "edit")
class LoadBalancerMemberEditView(generic.ObjectEditView):
    queryset = LoadBalancerMember.objects.all()
    form = forms.LoadBalancerMemberForm


@register_model_view(LoadBalancerMember, "delete")
class LoadBalancerMemberDeleteView(generic.ObjectDeleteView):
    queryset = LoadBalancerMember.objects.all()


@register_model_view(LoadBalancerMember, "bulk_import", path="import", detail=False)
class LoadBalancerMemberBulkImportView(generic.BulkImportView):
    queryset = LoadBalancerMember.objects.all()
    model_form = forms.LoadBalancerMemberImportForm


@register_model_view(LoadBalancerMember, "bulk_edit", path="edit", detail=False)
class LoadBalancerMemberBulkEditView(generic.BulkEditView):
    queryset = LoadBalancerMember.objects.select_related("vip__load_balancer")
    filterset = filtersets.LoadBalancerMemberFilterSet
    table = tables.LoadBalancerMemberTable
    form = forms.LoadBalancerMemberBulkEditForm


@register_model_view(LoadBalancerMember, "bulk_delete", path="delete", detail=False)
class LoadBalancerMemberBulkDeleteView(generic.BulkDeleteView):
    queryset = LoadBalancerMember.objects.select_related("vip__load_balancer")
    filterset = filtersets.LoadBalancerMemberFilterSet
    table = tables.LoadBalancerMemberTable


#
# Inventory models: list and detail only
#


class InventoryListView(generic.ObjectListView):
    """List view without add, import, export, edit or delete actions."""

    actions = ()


class InventoryObjectView(generic.ObjectView):
    """Detail view without clone, edit or delete actions."""

    actions = ()
    template_name = INVENTORY_DETAIL_TEMPLATE


@register_model_view(SyncRun, "list", path="", detail=False)
class SyncRunListView(InventoryListView):
    queryset = SyncRun.objects.all()
    filterset = filtersets.SyncRunFilterSet
    filterset_form = forms.SyncRunFilterForm
    table = tables.SyncRunTable


@register_model_view(SyncRun)
class SyncRunView(InventoryObjectView):
    queryset = SyncRun.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.SyncRunPanel()],
        right_panels=[JSONPanel("counters", title=_("Counters"))],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRecordChange",
                filters={"run_id": _pk},
                exclude_columns=["run"],
            ),
        ],
    )


@register_model_view(SyncRun, "approve", path="approve")
class SyncRunApproveView(ObjectPermissionRequiredMixin, View):
    """Queue the application of a held run's staged snapshot. Requires the ``approve`` action on sync runs."""

    queryset = SyncRun.objects.all()

    def get_required_permission(self) -> str:
        return "netbox_dns_inventory.approve_syncrun"

    def post(self, request: HttpRequest, pk: int) -> HttpResponse:
        from .sync.jobs import enqueue_approval  # noqa: PLC0415

        run = get_object_or_404(self.queryset, pk=pk)
        if run.status != SyncRunStatusChoices.STATUS_HELD:
            messages.error(request, _("Only held sync runs can be approved."))
        else:
            job = enqueue_approval(run, user=request.user)
            messages.success(
                request, _("Approval of sync run {run} queued as job {job}.").format(run=run.pk, job=job.pk)
            )
        return redirect(run.get_absolute_url())


@register_model_view(SourceZoneState, "list", path="", detail=False)
class SourceZoneStateListView(InventoryListView):
    queryset = SourceZoneState.objects.all()
    filterset = filtersets.SourceZoneStateFilterSet
    filterset_form = forms.SourceZoneStateFilterForm
    table = tables.SourceZoneStateTable


@register_model_view(SourceZoneState)
class SourceZoneStateView(InventoryObjectView):
    queryset = SourceZoneState.objects.all()
    layout = layout.SimpleLayout(left_panels=[panels.SourceZoneStatePanel()])


@register_model_view(DNSRRset, "list", path="", detail=False)
class DNSRRsetListView(InventoryListView):
    queryset = DNSRRset.objects.all()
    filterset = filtersets.DNSRRsetFilterSet
    filterset_form = forms.DNSRRsetFilterForm
    table = tables.DNSRRsetTable


@register_model_view(DNSRRset)
class DNSRRsetView(InventoryObjectView):
    queryset = DNSRRset.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSRRsetPanel(), panels.VipMarksPanel("rrset")],
        right_panels=[panels.SplitHorizonPanel()],
        bottom_panels=[
            panels.ResolutionChainPanel(),
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRecord",
                filters={"rrset_id": _pk},
                exclude_columns=["rrset"],
            ),
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRecordChange",
                filters={"rrset_id": _pk},
                exclude_columns=["rrset"],
            ),
        ],
    )


@register_model_view(DNSRecord, "list", path="", detail=False)
class DNSRecordListView(InventoryListView):
    queryset = DNSRecord.objects.all()
    filterset = filtersets.DNSRecordFilterSet
    filterset_form = forms.DNSRecordFilterForm
    table = tables.DNSRecordTable


@register_model_view(DNSRecord)
class DNSRecordView(InventoryObjectView):
    queryset = DNSRecord.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSRecordPanel(), panels.VipMarksPanel("record")],
        right_panels=[JSONPanel("provider_meta", title=_("Provider metadata"))],
        bottom_panels=[
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRecordSighting",
                filters={"record_id": _pk},
                exclude_columns=["record"],
            ),
            ObjectsTablePanel(
                model="netbox_dns_inventory.IPAssociation",
                filters={"record_id": _pk},
                exclude_columns=["record"],
            ),
            ObjectsTablePanel(
                model="netbox_dns_inventory.DNSRecordChange",
                filters={"record_id": _pk},
                exclude_columns=["record"],
            ),
        ],
    )


@register_model_view(DNSRecordSighting, "list", path="", detail=False)
class DNSRecordSightingListView(InventoryListView):
    queryset = DNSRecordSighting.objects.all()
    filterset = filtersets.DNSRecordSightingFilterSet
    filterset_form = forms.DNSRecordSightingFilterForm
    table = tables.DNSRecordSightingTable


@register_model_view(DNSRecordSighting)
class DNSRecordSightingView(InventoryObjectView):
    queryset = DNSRecordSighting.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSRecordSightingPanel(), panels.VipMarksPanel("record", "record_id")],
        right_panels=[JSONPanel("meta", title=_("Metadata"))],
    )


@register_model_view(IPAssociation, "list", path="", detail=False)
class IPAssociationListView(InventoryListView):
    queryset = IPAssociation.objects.all()
    filterset = filtersets.IPAssociationFilterSet
    filterset_form = forms.IPAssociationFilterForm
    table = tables.IPAssociationTable


@register_model_view(IPAssociation)
class IPAssociationView(InventoryObjectView):
    queryset = IPAssociation.objects.all()
    layout = layout.SimpleLayout(left_panels=[panels.IPAssociationPanel(), panels.VipMarksPanel("record", "record_id")])


@register_model_view(DNSRecordChange, "list", path="", detail=False)
class DNSRecordChangeListView(InventoryListView):
    queryset = DNSRecordChange.objects.all()
    filterset = filtersets.DNSRecordChangeFilterSet
    filterset_form = forms.DNSRecordChangeFilterForm
    table = tables.DNSRecordChangeTable


@register_model_view(DNSRecordChange)
class DNSRecordChangeView(InventoryObjectView):
    queryset = DNSRecordChange.objects.all()
    layout = layout.SimpleLayout(
        left_panels=[panels.DNSRecordChangePanel(), panels.VipMarksPanel("rrset", "rrset_id")],
        right_panels=[JSONPanel("before", title=_("Before")), JSONPanel("after", title=_("After"))],
    )
