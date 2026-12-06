"""Read plugin settings with in-code defaults.

Settings come from ``PLUGINS_CONFIG["netbox_dns_inventory"]`` through NetBox's documented
``netbox.plugins.get_plugin_config``. Defaults live here so that a missing key is always the safe (deny) value.
"""

from __future__ import annotations

from typing import Any

PLUGIN_NAME = "netbox_dns_inventory"

DEFAULTS: dict[str, Any] = {
    # Environment variables a ``secret_ref`` of the form ``env:NAME`` may read must start with this prefix.
    "secret_env_prefix": "DNSINV_",  # nosec B105 - a name prefix, not a secret
    # Directories a ``file:/path`` secret reference may point into. Empty: file references are denied.
    "secret_dirs": [],
    # Destination ports allowed for provider targets. ``None``: each provider's DEFAULT_PORTS (AXFR: 53).
    "allowed_ports": None,
    # Domain suffixes whose host names may be resolved and matched against CIDR entries of the target allow-list.
    "allowed_target_suffixes": [],
}


def plugin_setting(key: str, default: Any = None) -> Any:
    """Return the plugin setting *key*; falls back to the in-code default, then to *default*."""
    from netbox.plugins import get_plugin_config  # noqa: PLC0415 - keeps the module importable without NetBox

    return get_plugin_config(PLUGIN_NAME, key, DEFAULTS.get(key, default))
