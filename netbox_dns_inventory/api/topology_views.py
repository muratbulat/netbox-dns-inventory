"""Topology and metrics endpoints (docs/topology.md, docs/dashboards.md).

* ``GET topology/?object_type=&object_id=&depth=``: bounded sub-graph around one object. Needs ``view_dnsrecord`` and
  ``view`` on the anchor object; everything in the graph is restricted to the requesting user (A15).
* ``GET metrics/``: Prometheus text. 404 unless ``metrics_enabled``; needs ``view_dnssource``.
"""

from __future__ import annotations

from typing import Any

from django.http import Http404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from netbox.api.authentication import TokenPermissions
from rest_framework.exceptions import ValidationError
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from netbox_dns_inventory import metrics as metrics_module
from netbox_dns_inventory import topology
from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.models import DNSRecord, DNSSource

__all__ = ("MetricsView", "TopologyView", "topology_payload")


def topology_payload(graph: topology.Topology) -> dict[str, Any]:
    """The JSON document of a graph (also embedded in the topology tab)."""
    return {
        "anchor": graph.anchor,
        "depth": graph.depth,
        "truncated": graph.truncated,
        "max_nodes": graph.limit,
        "nodes": [
            {
                "id": n.id,
                "type": n.type,
                "type_label": topology.type_label(n.type),
                "pk": n.pk,
                "label": n.label,
                "detail": n.detail,
                "url": n.url,
                "distance": n.distance,
                "expandable": n.expandable,
                "vip": n.vip,
            }
            for n in graph.nodes
        ],
        "edges": [
            {"id": e.id, "source": e.source, "target": e.target, "kind": e.kind, "label": topology.edge_label(e.kind)}
            for e in graph.edges
        ],
    }


class TopologyView(APIView):
    """Sub-graph around one object: record set, IP address, virtual machine, device or load balancer VIP."""

    queryset = DNSRecord.objects.all()  # TokenPermissions: GET needs view_dnsrecord
    permission_classes = [TokenPermissions]
    renderer_classes = [JSONRenderer]

    @extend_schema(
        parameters=[
            OpenApiParameter("object_type", OpenApiTypes.STR, enum=list(topology.ANCHOR_TYPES), required=True),
            OpenApiParameter("object_id", OpenApiTypes.INT, required=True),
            OpenApiParameter("depth", OpenApiTypes.INT, description="1 to 3 hops (default 1)."),
        ],
        responses={200: OpenApiTypes.OBJECT},
    )
    def get(self, request: Request) -> Response:
        object_type = request.query_params.get("object_type", "")
        if object_type not in topology.ANCHOR_TYPES:
            raise ValidationError({"object_type": f"Must be one of: {', '.join(topology.ANCHOR_TYPES)}."})
        try:
            object_id = int(request.query_params.get("object_id", ""))
            depth = int(request.query_params.get("depth", "1"))
        except ValueError:
            raise ValidationError({"detail": "object_id and depth must be integers."}) from None
        if object_id < 1:
            raise ValidationError({"object_id": "Must be a positive integer."})
        if not 1 <= depth <= topology.MAX_DEPTH:
            raise ValidationError({"depth": f"Must be between 1 and {topology.MAX_DEPTH}."})
        graph = topology.build_topology(object_type, object_id, depth, request.user)
        if graph is None:
            raise Http404
        return Response(topology_payload(graph))


class PrometheusRenderer(BaseRenderer):
    media_type = "text/plain"
    format = "txt"
    charset = "utf-8"

    def render(self, data: Any, accepted_media_type: str | None = None, renderer_context: Any = None) -> bytes:
        return data.encode() if isinstance(data, str) else b""


class MetricsView(APIView):
    """Prometheus exposition text of aggregate numbers (``metrics_enabled`` must be on)."""

    queryset = DNSSource.objects.all()  # TokenPermissions: GET needs view_dnssource
    permission_classes = [TokenPermissions]
    renderer_classes = [PrometheusRenderer]

    def initial(self, request: Request, *args: Any, **kwargs: Any) -> None:
        if not plugin_setting("metrics_enabled"):
            raise Http404
        super().initial(request, *args, **kwargs)

    @extend_schema(responses={(200, "text/plain"): OpenApiTypes.STR})
    def get(self, request: Request) -> Response:
        return Response(metrics_module.render_metrics_cached(request.user), content_type=metrics_module.CONTENT_TYPE)
