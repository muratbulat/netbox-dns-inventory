"""Provider discovery: built-ins plus the ``netbox_dns_inventory.providers`` entry-point group."""

from __future__ import annotations

import importlib
import logging
from importlib.metadata import entry_points

from .base import BaseProvider

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "netbox_dns_inventory.providers"
SUPPORTED_API_MAJOR = 1

_BUILTIN = {
    "axfr": "netbox_dns_inventory.providers.axfr:AxfrProvider",
    "file_import": "netbox_dns_inventory.providers.file_import:FileImportProvider",
    "windows_dns": "netbox_dns_inventory.providers.windows_dns:WindowsDnsProvider",
}

_cache: dict[str, type[BaseProvider]] | None = None


def _load(target: str) -> object:
    module_name, _, attr = target.partition(":")
    return getattr(importlib.import_module(module_name), attr)


def _accept(source: str, obj: object, found: dict[str, type[BaseProvider]]) -> None:
    if not (isinstance(obj, type) and issubclass(obj, BaseProvider)):
        logger.warning("provider %s ignored: not a BaseProvider subclass", source)
        return
    key = getattr(obj, "key", None)
    if not isinstance(key, str) or not key:
        logger.warning("provider %s ignored: it declares no key", source)
        return
    version = getattr(obj, "api_version", None)
    if not isinstance(version, int) or isinstance(version, bool) or version != SUPPORTED_API_MAJOR:
        logger.warning(
            "provider %s (%s) ignored: api_version %r is not supported (need major %d)",
            source,
            key,
            version,
            SUPPORTED_API_MAJOR,
        )
        return
    existing = found.get(key)
    if existing is not None and existing is not obj:
        logger.warning("provider %s ignored: key %r is already provided by %s", source, key, existing.__module__)
        return
    found[key] = obj


def _discover() -> dict[str, type[BaseProvider]]:
    found: dict[str, type[BaseProvider]] = {}
    for name, target in _BUILTIN.items():
        try:
            _accept(f"built-in {name}", _load(target), found)
        except Exception:
            logger.exception("built-in provider %s failed to load", name)
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            _accept(f"entry point {ep.name}", ep.load(), found)
        except Exception:
            logger.warning("entry point %s failed to load", ep.name, exc_info=True)
    return found


def available_providers(*, refresh: bool = False) -> dict[str, type[BaseProvider]]:
    """Return ``{key: provider class}``. The result is cached; ``refresh=True`` rescans."""
    global _cache  # noqa: PLW0603
    if _cache is None or refresh:
        _cache = _discover()
    return dict(_cache)


def get_provider(key: str) -> type[BaseProvider]:
    providers = available_providers()
    try:
        return providers[key]
    except KeyError:
        raise KeyError(f"unknown provider {key!r}") from None
