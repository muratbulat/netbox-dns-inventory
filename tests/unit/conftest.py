"""Unit tests run without NetBox. Stub the one NetBox import made by the package's __init__."""

import sys
import types

try:
    import netbox.plugins  # noqa: F401
except ImportError:
    netbox_stub = types.ModuleType("netbox")
    plugins_stub = types.ModuleType("netbox.plugins")

    class PluginConfig:  # minimal stand-in for netbox.plugins.PluginConfig
        pass

    plugins_stub.PluginConfig = PluginConfig  # type: ignore[attr-defined]
    netbox_stub.plugins = plugins_stub  # type: ignore[attr-defined]
    sys.modules.setdefault("netbox", netbox_stub)
    sys.modules.setdefault("netbox.plugins", plugins_stub)
