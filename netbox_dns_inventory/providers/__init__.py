"""Provider framework: read-only sources of DNS data. Pure Python, no Django or NetBox imports."""

from .axfr import AxfrProvider
from .base import (
    BaseProvider,
    Capability,
    ConnectionResult,
    Limits,
    RawRecord,
    ViewRef,
    ZoneComplete,
    ZoneRef,
)
from .errors import (
    AuthError,
    ConfigError,
    LimitExceeded,
    ProviderError,
    ProviderPermissionError,
    TargetNotAllowed,
    TransientError,
    ZoneError,
    scrub,
)
from .file_import import FileImportProvider
from .guard import ZoneSnapshot, fetch_snapshot, guarded_fetch
from .plugin_json import SCHEMA_ID, validate_plugin_json
from .registry import available_providers, get_provider
from .secrets import Secret, reference_permitted, resolve_secret_fields, resolve_secret_ref
from .targets import TargetPolicy
from .windows_dns import WindowsDnsProvider

__all__ = [
    "SCHEMA_ID",
    "AuthError",
    "AxfrProvider",
    "BaseProvider",
    "Capability",
    "ConfigError",
    "ConnectionResult",
    "FileImportProvider",
    "LimitExceeded",
    "Limits",
    "ProviderError",
    "ProviderPermissionError",
    "RawRecord",
    "Secret",
    "TargetNotAllowed",
    "TargetPolicy",
    "TransientError",
    "ViewRef",
    "WindowsDnsProvider",
    "ZoneComplete",
    "ZoneError",
    "ZoneRef",
    "ZoneSnapshot",
    "available_providers",
    "fetch_snapshot",
    "get_provider",
    "guarded_fetch",
    "reference_permitted",
    "resolve_secret_fields",
    "resolve_secret_ref",
    "scrub",
    "validate_plugin_json",
]
