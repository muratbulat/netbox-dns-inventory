"""REST API URL patterns for NetBox DNS Inventory."""

from netbox.api.routers import NetBoxRouter

app_name = "netbox_dns_inventory"

router = NetBoxRouter()

urlpatterns = router.urls
