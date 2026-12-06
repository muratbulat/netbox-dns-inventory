"""REST API URL patterns for NetBox DNS Inventory."""

from django.urls import path
from netbox.api.routers import NetBoxRouter

from . import topology_views, views

app_name = "netbox_dns_inventory"

router = NetBoxRouter()
router.register("sources", views.DNSSourceViewSet)
router.register("sync-runs", views.SyncRunViewSet)
router.register("zone-states", views.SourceZoneStateViewSet)
router.register("views", views.DNSViewViewSet)
router.register("zone-groups", views.ZoneGroupViewSet)
router.register("zones", views.DNSZoneViewSet)
router.register("rrsets", views.DNSRRsetViewSet)
router.register("records", views.DNSRecordViewSet)
router.register("sightings", views.DNSRecordSightingViewSet)
router.register("ip-associations", views.IPAssociationViewSet)
router.register("record-changes", views.DNSRecordChangeViewSet)
router.register("findings", views.DNSFindingViewSet)
router.register("reports/unused", views.UnusedReportViewSet, basename="report-unused")
router.register("load-balancers", views.LoadBalancerViewSet)
router.register("lb-vips", views.LoadBalancerVIPViewSet)
router.register("lb-members", views.LoadBalancerMemberViewSet)

urlpatterns = [
    path("topology/", topology_views.TopologyView.as_view(), name="topology"),
    path("metrics/", topology_views.MetricsView.as_view(), name="metrics"),
    *router.urls,
]
