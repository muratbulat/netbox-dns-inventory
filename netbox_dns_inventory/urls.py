"""URL patterns for NetBox DNS Inventory."""

from django.urls import include, path
from utilities.urls import get_model_urls

from . import (  # noqa: F401  (core_views, views_reports and views_topology register tabs on core pages)
    core_views,
    views,
    views_reports,
    views_topology,
)

# (URL prefix, model name). The views register themselves with @register_model_view in views.py.
MODEL_ROUTES = (
    ("sources", "dnssource"),
    ("sync-runs", "syncrun"),
    ("zone-states", "sourcezonestate"),
    ("views", "dnsview"),
    ("zone-groups", "zonegroup"),
    ("zones", "dnszone"),
    ("rrsets", "dnsrrset"),
    ("records", "dnsrecord"),
    ("sightings", "dnsrecordsighting"),
    ("ip-associations", "ipassociation"),
    ("record-changes", "dnsrecordchange"),
    ("findings", "dnsfinding"),
    ("load-balancers", "loadbalancer"),
    ("lb-vips", "loadbalancervip"),
    ("lb-members", "loadbalancermember"),
)

urlpatterns = [
    path("", views.HomeView.as_view(), name="home"),
    path("health/", views_topology.HealthView.as_view(), name="health"),
    path("reports/", views_reports.ReportsIndexView.as_view(), name="reports"),
    path("reports/unused/", views_reports.UnusedReportView.as_view(), name="report_unused"),
    path("reports/kind/<slug:kind>/", views_reports.ReportKindView.as_view(), name="report_kind"),
    path("changes/", views_reports.ChangeFeedView.as_view(), name="change_feed"),
]

for prefix, model_name in MODEL_ROUTES:
    urlpatterns += [
        path(f"{prefix}/", include(get_model_urls("netbox_dns_inventory", model_name, detail=False))),
        path(f"{prefix}/<int:pk>/", include(get_model_urls("netbox_dns_inventory", model_name))),
    ]
