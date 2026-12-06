"""Report pages, the change feed, bulk workflow actions and per-object change history (docs/reports.md).

Every page restricts its queryset to the requesting user (``restrict(user, ...)`` inside NetBox's generic views) and
lists a finding only together with a target the user may view (:func:`~netbox_dns_inventory.reports.visibility.
visible_findings`, A15). The change-history tabs need ``view`` on record changes and on records.
"""

from __future__ import annotations

from typing import Any

from dcim.models import Device
from django.contrib import messages
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.http import content_disposition_header, url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _
from django.views.generic import View
from ipam.models import IPAddress
from netbox.object_actions import BulkExport, ObjectAction
from netbox.views import generic
from utilities.views import ConditionalLoginRequiredMixin, ObjectPermissionRequiredMixin, ViewTab, register_model_view
from virtualization.models import VirtualMachine

from . import ui
from .choices import DNSFindingStatusChoices as Status
from .models import DNSFinding, DNSRecordChange, DNSRRset
from .reports import codes, workflow
from .reports.export import UNUSED_COLUMNS, finding_rows, to_csv, to_xlsx
from .reports.filtersets import ChangeFeedFilterSet, ReportFilterSet
from .reports.forms import AssignForm, ChangeFeedFilterForm, KeepForm, RemovalForm, ReportFilterForm
from .reports.visibility import visible_findings
from .tables_reports import ChangeFeedTable, ReportFindingTable, UnusedCandidateTable

__all__ = (
    "ChangeFeedView",
    "FindingAssignView",
    "FindingKeepView",
    "FindingRemovalView",
    "ReportKindView",
    "ReportsIndexView",
    "UnusedReportView",
)

APP = "netbox_dns_inventory"
CHANGE_PERMISSION = f"{APP}.view_dnsrecordchange"
OPEN_LIKE = (Status.STATUS_OPEN, Status.STATUS_ACKNOWLEDGED)
EXPORT_LIMIT = 100_000


#
# Bulk actions (buttons below the report tables)
#


class _BulkFindingAction(ObjectAction):
    multi = True
    permissions_required = {"change"}
    template_name = "netbox_dns_inventory/reports/buttons/bulk_action.html"
    icon = "mdi-check"
    color = "btn-primary"

    @classmethod
    def get_context(cls, context: Any, model: Any) -> dict[str, Any]:
        return {"icon": cls.icon, "color": cls.color, "url_params": cls.get_url_params(context)}


class KeepAction(_BulkFindingAction):
    name = "bulk_keep"
    label = _("Mark as keep")
    icon = "mdi-shield-check-outline"


class RemovalAction(_BulkFindingAction):
    name = "bulk_removal"
    label = _("Mark as removal candidate")
    icon = "mdi-delete-clock-outline"
    color = "btn-outline-danger"


class AssignAction(_BulkFindingAction):
    name = "bulk_assign"
    label = _("Assign to user")
    icon = "mdi-account-arrow-right-outline"
    color = "btn-outline-primary"


REPORT_ACTIONS = (KeepAction, RemovalAction, AssignAction)


#
# Report pages
#


class _ReportListView(generic.ObjectListView):
    filterset = ReportFilterSet
    filterset_form = ReportFilterForm
    actions = REPORT_ACTIONS
    template_name = "netbox_dns_inventory/reports/report_list.html"
    report_kinds: tuple[str, ...] = ()

    def kinds(self) -> tuple[str, ...]:
        return self.report_kinds

    def get_queryset(self, request: HttpRequest) -> Any:
        # ``self.queryset`` is the class queryset restricted by ``ObjectPermissionRequiredMixin`` (object permissions of
        # the findings, target gate and per-user redaction of ``details`` via ``DNSFindingQuerySet.restrict``).
        queryset = self.queryset.filter(kind__in=self.kinds()).select_related("view", "assigned_to")
        if "status" not in request.GET:
            queryset = queryset.filter(status__in=OPEN_LIKE)
        return visible_findings(queryset, request.user).order_by("-score", "-last_seen", "-id")

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        download = request.GET.get("download")
        if download in ("csv", "xlsx"):
            return self.download(request, download)
        return super().get(request)

    def download(self, request: HttpRequest, fmt: str) -> HttpResponse:
        queryset = self.filterset(request.GET, self.queryset, request=request).qs[:EXPORT_LIMIT]
        rows = finding_rows(queryset)
        stamp = timezone.now().strftime("%Y%m%d-%H%M")
        name = f"dns-{self.slug()}-{stamp}.{fmt}"
        if fmt == "csv":
            response = HttpResponse(to_csv(rows, UNUSED_COLUMNS), content_type="text/csv; charset=utf-8")
        else:
            response = HttpResponse(
                to_xlsx(rows, UNUSED_COLUMNS, sheet=self.slug()),
                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        response["Content-Disposition"] = content_disposition_header(as_attachment=True, filename=name)
        return response

    def slug(self) -> str:
        return "report"

    def get_extra_context(self, request: HttpRequest) -> dict[str, Any]:
        return {
            "report_title": self.title(),
            "report_help": self.help_text(),
            "download_params": request.GET.urlencode(),
        }

    def title(self) -> str:
        return ""

    def help_text(self) -> str:
        return ""


class UnusedReportView(_ReportListView):
    """Unused DNS records: candidates for clean-up, with reasons, scores and the workflow."""

    queryset = DNSFinding.objects.filter(kind=codes.KIND_UNUSED)
    table = UnusedCandidateTable
    report_kinds = (codes.KIND_UNUSED,)

    def slug(self) -> str:
        return "unused"

    def title(self) -> str:
        return codes.kind_label(codes.KIND_UNUSED)

    def help_text(self) -> str:
        return str(
            _(
                "Records that are probably no longer needed. The plugin never deletes anything in DNS: review the "
                "candidates, mark the ones to keep, and export the removal candidates for a change request."
            )
        )


class ReportKindView(_ReportListView):
    """Findings of one consistency report (or replica divergence)."""

    queryset = DNSFinding.objects.all()
    table = ReportFindingTable

    def kinds(self) -> tuple[str, ...]:
        kind = self.kwargs.get("kind", "")
        if kind not in codes.REPORT_KINDS or kind == codes.KIND_UNUSED:
            raise Http404
        return (kind,)

    def slug(self) -> str:
        return str(self.kwargs.get("kind", "report"))

    def title(self) -> str:
        return codes.kind_label(self.slug())


class ReportsIndexView(ConditionalLoginRequiredMixin, View):
    """Overview: open findings per report kind (and per reason for unused records), visible to the user."""

    def get(self, request: HttpRequest) -> HttpResponse:
        counts: dict[str, int] = {}
        reasons: dict[str, int] = {}
        allowed = request.user.has_perm(f"{APP}.view_dnsfinding")
        if allowed:
            visible = visible_findings(
                DNSFinding.objects.restrict(request.user, "view").filter(
                    kind__in=codes.REPORT_KINDS, status__in=OPEN_LIKE
                ),
                request.user,
            )
            counts = dict(visible.values_list("kind").annotate(n=Count("pk")).order_by())
            reasons = dict(
                visible.filter(kind=codes.KIND_UNUSED).values_list("reason_code").annotate(n=Count("pk")).order_by()
            )
        reports = [
            {"kind": kind, "label": codes.kind_label(kind), "count": counts.get(kind, 0)} for kind in codes.REPORT_KINDS
        ]
        reason_rows = [
            {"code": code, "label": codes.reason_label(code), "count": reasons.get(code, 0)}
            for code in codes.UNUSED_REASONS
        ]
        return render(
            request,
            "netbox_dns_inventory/reports/index.html",
            {"reports": reports, "reasons": reason_rows, "allowed": allowed},
        )


#
# Bulk workflow actions
#


class _FindingBulkView(ObjectPermissionRequiredMixin, View):
    """Confirm and apply a workflow action to the selected findings (each save is change-logged)."""

    queryset = DNSFinding.objects.all()
    form_class: Any = None
    title: Any = ""

    def get_required_permission(self) -> str:
        return f"{APP}.change_dnsfinding"

    def _return_url(self, request: HttpRequest) -> str:
        url = request.POST.get("return_url") or request.GET.get("return_url") or ""
        if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}):
            return url
        from django.urls import reverse  # noqa: PLC0415

        return str(reverse(f"plugins:{APP}:report_unused"))

    def _selected(self, request: HttpRequest) -> Any:
        allowed = visible_findings(self.queryset, request.user)
        if request.POST.get("_all"):
            base = allowed.filter(kind__in=codes.REPORT_KINDS)
            return ReportFilterSet(request.GET, base, request=request).qs
        return allowed.filter(pk__in=request.POST.getlist("pk"))

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        selected = self._selected(request)
        return_url = self._return_url(request)
        if "_apply" not in request.POST:
            form = self.form_class(initial={"pk": list(selected.values_list("pk", flat=True))})
            form.fields["pk"].queryset = selected
        else:
            form = self.form_class(request.POST)
            form.fields["pk"].queryset = selected
            if form.is_valid():
                try:
                    with transaction.atomic():
                        count = 0
                        for finding in form.cleaned_data["pk"]:
                            self.apply(finding, form.cleaned_data)
                            count += 1
                except workflow.WorkflowError as exc:
                    messages.error(request, str(exc))
                else:
                    messages.success(request, _("Updated {count} findings.").format(count=count))
                    return redirect(return_url)
        findings = list(selected.order_by("-score", "pk")[:1000])
        if not findings:
            messages.warning(request, _("No findings were selected."))
            return redirect(return_url)
        return render(
            request,
            "netbox_dns_inventory/reports/bulk_action.html",
            {"form": form, "findings": findings, "title": self.title, "return_url": return_url},
        )

    def apply(self, finding: DNSFinding, data: dict[str, Any]) -> None:
        raise NotImplementedError


@register_model_view(DNSFinding, "bulk_keep", path="keep", detail=False)
class FindingKeepView(_FindingBulkView):
    form_class = KeepForm
    title = _("Mark as keep")

    def apply(self, finding: DNSFinding, data: dict[str, Any]) -> None:
        workflow.mark_keep(finding, comment=data["comment"], until=data["suppressed_until"])


@register_model_view(DNSFinding, "bulk_removal", path="removal", detail=False)
class FindingRemovalView(_FindingBulkView):
    form_class = RemovalForm
    title = _("Mark as removal candidate")

    def apply(self, finding: DNSFinding, data: dict[str, Any]) -> None:
        workflow.mark_removal(finding, comment=data.get("comment", ""))


@register_model_view(DNSFinding, "bulk_assign", path="assign", detail=False)
class FindingAssignView(_FindingBulkView):
    form_class = AssignForm
    title = _("Assign to user")

    def apply(self, finding: DNSFinding, data: dict[str, Any]) -> None:
        workflow.assign(finding, user=data.get("assigned_to"))


#
# Change feed and history tabs
#


class ChangeFeedView(generic.ObjectListView):
    """Every detected record change, newest first, with zone, view, source, action, VIP and time filters."""

    queryset = DNSRecordChange.objects.select_related("rrset", "record", "run", "source")
    filterset = ChangeFeedFilterSet
    filterset_form = ChangeFeedFilterForm
    table = ChangeFeedTable
    actions = (BulkExport,)
    template_name = "netbox_dns_inventory/reports/change_feed.html"


def _change_tab() -> ViewTab:
    return ViewTab(label=_("DNS changes"), permission=CHANGE_PERMISSION, weight=2310)


class _ChangesTab(generic.ObjectChildrenView):
    child_model = DNSRecordChange
    table = ChangeFeedTable
    filterset = ChangeFeedFilterSet
    filterset_form = ChangeFeedFilterForm
    actions = ()
    additional_permissions = [CHANGE_PERMISSION, ui.VIEW_PERMISSION]
    tab = _change_tab()

    def rrset_ids(self, request: HttpRequest, parent: Any) -> list[int]:
        raise NotImplementedError

    def get_children(self, request: HttpRequest, parent: Any) -> Any:
        return (
            DNSRecordChange.objects.restrict(request.user, "view")
            .filter(rrset_id__in=self.rrset_ids(request, parent))
            .select_related("rrset", "record", "run", "source")
        )


@register_model_view(DNSRRset, name="dns_changes", path="dns-changes")
class RRsetChangesView(_ChangesTab):
    queryset = DNSRRset.objects.all()

    def rrset_ids(self, request: HttpRequest, parent: Any) -> list[int]:
        return [parent.pk]


class _CoreChangesTab(_ChangesTab):
    """Changes of the DNS names that reach a core object (direct, PTR, via NAT, via VIP, and their aliases)."""

    def rrset_ids(self, request: HttpRequest, parent: Any) -> list[int]:
        from .core_views import cached_names  # noqa: PLC0415

        result = cached_names(parent, request.user)
        names = [*result.direct, *result.ptr, *result.via_nat, *(n for g in result.via_vip for n in g.names)]
        return sorted({name.rrset.pk for name in names})


@register_model_view(IPAddress, name="dns_changes", path="dns-changes")
class IPAddressChangesView(_CoreChangesTab):
    queryset = IPAddress.objects.all()


@register_model_view(VirtualMachine, name="dns_changes", path="dns-changes")
class VirtualMachineChangesView(_CoreChangesTab):
    queryset = VirtualMachine.objects.all()


@register_model_view(Device, name="dns_changes", path="dns-changes")
class DeviceChangesView(_CoreChangesTab):
    queryset = Device.objects.all()


def findings_for_record(record_ids: list[int], rrset_ids: list[int], user: Any) -> Any:
    """Open report findings of records and record sets, visible to ``user`` (for the "why" panel)."""
    from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

    from .models import DNSRecord  # noqa: PLC0415

    record_ct = ContentType.objects.get_for_model(DNSRecord)
    rrset_ct = ContentType.objects.get_for_model(DNSRRset)
    queryset = DNSFinding.objects.restrict(user, "view").filter(
        Q(object_type=record_ct, object_id__in=record_ids) | Q(object_type=rrset_ct, object_id__in=rrset_ids),
        kind__in=codes.REPORT_KINDS,
    )
    return visible_findings(queryset.exclude(status=Status.STATUS_RESOLVED), user).order_by("-score", "kind", "pk")
