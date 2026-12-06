"""Views for NetBox DNS Inventory."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.views.generic import View
from utilities.views import ConditionalLoginRequiredMixin

from . import __version__


class HomeView(ConditionalLoginRequiredMixin, View):
    """Plugin landing page (placeholder until the inventory models exist)."""

    def get(self, request: HttpRequest) -> HttpResponse:
        return render(request, "netbox_dns_inventory/home.html", {"version": __version__})
