"""Field validators for NetBox DNS Inventory."""

import re
from typing import Any

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.utils.translation import gettext_lazy as _

# A secret reference is a pointer to a secret, never the secret itself: ``env:NAME`` (environment variable of the
# NetBox process) or ``file:/absolute/path`` (file readable by the NetBox process).
SECRET_REF_PATTERN = r"^(env:[A-Z_][A-Z0-9_]*|file:/.+)$"  # noqa: S105  (a pattern, not a secret)

validate_secret_ref = RegexValidator(
    regex=SECRET_REF_PATTERN,
    message=_("Enter a reference of the form env:NAME or file:/absolute/path. Never enter the secret itself."),
    code="invalid_secret_ref",
)

# Key names that must not appear in the non-secret ``config`` of a source.
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_\-.])(?:pass|passwd|password|secret|token|credential|credentials)(?:$|[_\-.])"
    r"|api[_\-]?key|private[_\-]?key|(?:token|secret|password)$",
    re.IGNORECASE,
)


def _find_secret_like_keys(value: Any, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_path = f"{path}.{key}" if path else str(key)
            if _SECRET_KEY_RE.search(str(key)):
                found.append(key_path)
            found.extend(_find_secret_like_keys(item, key_path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_find_secret_like_keys(item, f"{path}[{index}]"))
    return found


def validate_non_secret_config(value: Any) -> None:
    """Require a JSON object without keys that look like they hold credentials."""
    if not isinstance(value, dict):
        raise ValidationError(_("Configuration must be a JSON object."), code="invalid_config")
    found = _find_secret_like_keys(value)
    if found:
        raise ValidationError(
            _("Configuration must not hold secrets. Move these keys to a secret reference: %(keys)s"),
            code="secret_in_config",
            params={"keys": ", ".join(found)},
        )
