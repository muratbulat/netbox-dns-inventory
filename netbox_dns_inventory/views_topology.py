"""Topology tabs and the source health page (docs/topology.md, docs/dashboards.md).

The Topology tab exists on record sets, IP addresses, virtual machines, devices and load balancer VIPs. It is hidden,
and the page refuses access, for users without ``view_dnsrecord``. The first graph is built on the server from the
same service as the REST endpoint; the page always carries a table of the same nodes and relationships, which is the
accessible equivalent of the canvas. Expanding a node in the browser fetches the next hop from the REST endpoint.
"""

from __future__ import annotations

from typing import Any

from dcim.models import Device
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.http import content_disposition_header
from django.utils.translation import gettext
from django.utils.translation import gettext_lazy as _
from django.views.generic import View
from ipam.models import IPAddress
from netbox.views import generic
from utilities.views import ConditionalLoginRequiredMixin, ViewTab, register_model_view
from virtualization.models import VirtualMachine

from . import health, topology, ui
from .api.topology_views import topology_payload
from .choices import DNSSourceStatusChoices
from .models import DNSRRset, LoadBalancerVIP
from .reports.export import to_csv

__all__ = ("HealthView", "TopologyTabView")

TEMPLATE = "netbox_dns_inventory/topology.html"
TAB_WEIGHT = 2310
DEFAULT_DEPTH = 2
VIEW_SOURCES = "netbox_dns_inventory.view_dnssource"


def _tab() -> ViewTab:
    return ViewTab(label=_("Topology"), permission=ui.VIEW_PERMISSION, weight=TAB_WEIGHT)


def _depth(request: HttpRequest) -> int:
    try:
        return max(1, min(int(request.GET.get("depth", DEFAULT_DEPTH)), topology.MAX_DEPTH))
    except ValueError:
        return DEFAULT_DEPTH


def script_strings() -> dict[str, str]:
    """Texts the browser script needs (translated on the server; the script contains no language of its own)."""
    return {
        "expand": gettext("Expand %(name)s"),
        "expand_button": gettext("Expand"),
        "expanded": gettext("%(added)s nodes and %(edges)s relationships added."),
        "nothing_new": gettext("No further nodes were found."),
        "truncated": gettext("The graph is truncated: it reached the node limit."),
        "failed": gettext("The next hop could not be loaded."),
        "no_script": gettext("The diagram could not be drawn. The tables below contain the same information."),
        "vip_class": ui.VIP_BADGE_CLASS,
    }


class TopologyTabView(generic.ObjectView):
    """Base of the Topology tabs: the object's view permission and ``view_dnsrecord`` are both required."""

    template_name = TEMPLATE
    additional_permissions = [ui.VIEW_PERMISSION]
    anchor_type = ""
    tab = _tab()

    def get_extra_context(self, request: HttpRequest, instance: Any) -> dict[str, Any]:
        depth = _depth(request)
        graph = topology.build_topology(self.anchor_type, instance.pk, depth, request.user)
        payload = topology_payload(graph) if graph else None
        labels = {n["id"]: n for n in payload["nodes"]} if payload else {}
        edge_rows = [
            {"source": labels[e["source"]], "label": e["label"], "target": labels[e["target"]]}
            for e in (payload["edges"] if payload else ())
        ]
        return {
            "payload": payload,
            "node_rows": payload["nodes"] if payload else [],
            "edge_rows": edge_rows,
            "depth": depth,
            "depths": range(1, topology.MAX_DEPTH + 1),
            "api_url": reverse("plugins-api:netbox_dns_inventory-api:topology"),
            "script_config": {
                "payload": payload,
                "api_url": reverse("plugins-api:netbox_dns_inventory-api:topology"),
                "strings": script_strings(),
                "type_labels": {t: topology.type_label(t) for t in (*topology.ANCHOR_TYPES, "address", "name")},
            },
            "vip_badge_class": ui.VIP_BADGE_CLASS,
            "legend": [(t, topology.type_label(t)) for t in (*topology.ANCHOR_TYPES, "address", "name")],
        }


@register_model_view(DNSRRset, name="topology", path="topology")
class DNSRRsetTopologyView(TopologyTabView):
    queryset = DNSRRset.objects.all()
    anchor_type = topology.T_RRSET


@register_model_view(LoadBalancerVIP, name="topology", path="topology")
class LoadBalancerVIPTopologyView(TopologyTabView):
    queryset = LoadBalancerVIP.objects.all()
    anchor_type = topology.T_VIP


@register_model_view(IPAddress, name="topology", path="topology")
class IPAddressTopologyView(TopologyTabView):
    queryset = IPAddress.objects.all()
    anchor_type = topology.T_IP


@register_model_view(VirtualMachine, name="topology", path="topology")
class VirtualMachineTopologyView(TopologyTabView):
    queryset = VirtualMachine.objects.all()
    anchor_type = topology.T_VM


@register_model_view(Device, name="topology", path="topology")
class DeviceTopologyView(TopologyTabView):
    queryset = Device.objects.all()
    anchor_type = topology.T_DEVICE


#
# Source health
#

SOURCE_COLUMNS = (
    ("source", _("Source")),
    ("provider", _("Provider")),
    ("status", _("Status")),
    ("enabled", _("Enabled")),
    ("last_success", _("Last success")),
    ("last_run_status", _("Last run")),
    ("last_run_at", _("Last run started")),
    ("last_duration", _("Last duration (s)")),
    ("records", _("Records")),
    ("zones", _("Zones")),
    ("zones_failing", _("Zones failing")),
    ("runs_failed", _("Failed runs in window")),
    ("runs_considered", _("Runs in window")),
)
SERVER_COLUMNS = (
    ("source", _("Source")),
    ("server", _("Server")),
    ("records", _("Sightings")),
    ("last_seen", _("Last changed")),
    ("divergences", _("Open replica divergences")),
)


def source_rows(data: health.Health) -> list[dict[str, Any]]:
    labels = {value: label for value, label, *_rest in DNSSourceStatusChoices.CHOICES}
    colors = {value: color for value, _label, color in DNSSourceStatusChoices.CHOICES}
    rows = []
    for r in data.sources:
        rows.append(
            {
                "source": r.source.name,
                "source_obj": r.source,
                "provider": r.source.provider,
                "status": str(labels.get(r.source.status, r.source.status)),
                "status_value": r.source.status,
                "status_color": colors.get(r.source.status, "gray"),
                "enabled": gettext("Yes") if r.source.enabled else gettext("No"),
                "last_success": r.source.last_success,
                "last_run_status": r.last_run_status,
                "last_run_at": r.last_run_at,
                "last_duration": round(r.last_duration, 1) if r.last_duration is not None else None,
                "records": r.records,
                "zones": r.zones,
                "zones_failing": r.zones_failing,
                "runs_failed": r.runs_failed,
                "runs_considered": r.runs_considered,
            }
        )
    return rows


def server_rows(data: health.Health) -> list[dict[str, Any]]:
    return [
        {
            "source": s.source,
            "source_id": s.source_id,
            "server": s.server,
            "records": s.records,
            "last_seen": s.last_seen,
            "divergences": s.divergences,
        }
        for s in data.servers
    ]


class HealthView(ConditionalLoginRequiredMixin, View):
    """Per source and per server: last success, duration, record counts, failures, replica divergence."""

    def get(self, request: HttpRequest) -> HttpResponse:
        if not request.user.has_perm(VIEW_SOURCES):
            raise PermissionDenied
        data = health.source_health(request.user)
        sources, servers = source_rows(data), server_rows(data)
        export = request.GET.get("export")
        if export in ("sources", "servers"):
            columns = SOURCE_COLUMNS if export == "sources" else SERVER_COLUMNS
            rows = sources if export == "sources" else servers
            text = to_csv(
                ({k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()} for row in rows),
                columns,
            )
            response = HttpResponse(text, content_type="text/csv; charset=utf-8")
            response["Content-Disposition"] = content_disposition_header(
                as_attachment=True, filename=f"dns-source-health-{export}.csv"
            )
            return response
        return render(
            request,
            "netbox_dns_inventory/health.html",
            {
                "sources": sources,
                "servers": servers,
                "window": data.window,
                "divergence_truncated": data.divergence_truncated,
                "source_columns": SOURCE_COLUMNS,
                "server_columns": SERVER_COLUMNS,
                "sources_url": reverse("plugins:netbox_dns_inventory:dnssource_list"),
                "sync_runs_url": reverse("plugins:netbox_dns_inventory:syncrun_list"),
            },
        )
