"""Object-level visibility helpers for objects reached through generic relations."""

from typing import Any


def can_view_object(user: Any, obj: Any) -> bool:
    """True when *user* may view *obj*: the model's view permission and its constraints apply (``restrict()``)."""
    if obj is None or user is None:
        return False
    manager = type(obj)._default_manager
    restrict = getattr(manager.all(), "restrict", None)
    if restrict is None:  # not a NetBox model; never expose it
        return False
    return bool(restrict(user, "view").filter(pk=obj.pk).exists())
