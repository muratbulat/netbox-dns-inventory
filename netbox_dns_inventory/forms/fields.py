"""Form fields shared by the load balancing forms."""

from typing import Any

from django import forms
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.models.loadbalancing import normalize_hostnames

__all__ = ("HostnamesField",)


class HostnamesField(forms.CharField):
    """A list of DNS names entered one per line (or separated by commas or spaces); cleaned to normalized names."""

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("required", False)
        kwargs.setdefault("label", _("Host names"))
        kwargs.setdefault(
            "help_text",
            _("Host names routed by this VIP (host header or SNI), one per line, for example app.example.com"),
        )
        kwargs.setdefault("widget", forms.Textarea(attrs={"rows": 3}))
        super().__init__(**kwargs)

    def prepare_value(self, value: Any) -> Any:
        if isinstance(value, list | tuple):
            return "\n".join(str(item) for item in value)
        return value

    def to_python(self, value: Any) -> list[str]:
        if isinstance(value, list | tuple):
            return normalize_hostnames(value)
        return normalize_hostnames(super().to_python(value))
