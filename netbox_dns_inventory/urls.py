"""URL patterns for NetBox DNS Inventory."""

from django.urls import include, path
from utilities.urls import get_model_urls

from . import core_views, views  # noqa: F401  (core_views registers the DNS tabs on IP, VM and device pages)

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
]

for prefix, model_name in MODEL_ROUTES:
    urlpatterns += [
        path(f"{prefix}/", include(get_model_urls("netbox_dns_inventory", model_name, detail=False))),
        path(f"{prefix}/<int:pk>/", include(get_model_urls("netbox_dns_inventory", model_name))),
    ]
