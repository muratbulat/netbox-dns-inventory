"""Field validators for NetBox DNS Inventory."""

import base64
import binascii
import re
from typing import Any

from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.utils.deconstruct import deconstructible
from django.utils.translation import gettext_lazy as _

from netbox_dns_inventory.conf import plugin_setting
from netbox_dns_inventory.providers.secrets import reference_permitted

# A secret reference is a pointer to a secret, never the secret itself: ``env:NAME`` (environment variable of the
# NetBox process) or ``file:/absolute/path`` (file readable by the NetBox process). The syntax is checked by the
# regular expression; the policy (``secret_env_prefix``, ``secret_dirs``) is checked in ``SecretRefValidator``.
SECRET_REF_PATTERN = r"^(env:[A-Z_][A-Z0-9_]*|file:/.+)$"  # noqa: S105  # nosec B105 - a regex, not a secret


# ``path`` keeps the serialized form identical to a plain RegexValidator, so adding the policy check needs no migration.
@deconstructible(path="django.core.validators.RegexValidator")
class SecretRefValidator(RegexValidator):
    """Syntax check plus the deny-by-default reference policy (ADR-0008)."""

    def __call__(self, value: Any) -> None:
        super().__call__(value)
        allowed = reference_permitted(
            str(value),
            env_prefix=str(plugin_setting("secret_env_prefix") or ""),
            secret_dirs=list(plugin_setting("secret_dirs") or []),
        )
        if not allowed:
            raise ValidationError(
                _("This reference is not permitted by the secret reference policy of this installation."),
                code="secret_ref_not_permitted",
            )


validate_secret_ref = SecretRefValidator(
    regex=SECRET_REF_PATTERN,
    message=_("Enter a reference of the form env:NAME or file:/absolute/path. Never enter the secret itself."),
    code="invalid_secret_ref",
)

# Key names that must not appear in the non-secret ``config`` of a source.
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_\-.])(?:pass|passwd|password|pwd|passphrase|secret|token|credential|credentials|psk|bearer|keytab|auth"
    r"|authorization)(?:$|[_\-.])"
    r"|api[_\-]?key|private[_\-]?key|tsig[_\-]?key$|(?:^|[_\-.])key$"
    r"|(?:token|secret|password|passphrase|keytab)$",
    re.IGNORECASE,
)
# Keys whose string values are additionally checked for base64 key material (a TSIG key pasted into the config).
_KEYISH_KEY_RE = re.compile(r"key|sig|hmac|mac|cred|auth|token|secret|pass|seed|salt|psk", re.IGNORECASE)
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/_-]{22,}={0,2}$")
_MIN_KEY_BYTES = 16
MAX_CONFIG_DEPTH = 8


def _looks_like_base64_key(text: str) -> bool:
    if not _BASE64_RE.match(text):
        return False
    padded = text.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        return len(base64.b64decode(padded, validate=True)) >= _MIN_KEY_BYTES
    except (binascii.Error, ValueError):
        return False


def _find_secret_like_keys(value: Any, path: str = "", depth: int = 0) -> list[str]:
    if depth > MAX_CONFIG_DEPTH:
        raise ValidationError(
            _("Configuration is nested more than %(depth)s levels deep."),
            code="config_too_deep",
            params={"depth": MAX_CONFIG_DEPTH},
        )
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_path = f"{path}.{key}" if path else str(key)
            if _SECRET_KEY_RE.search(str(key)) or (
                isinstance(item, str) and _KEYISH_KEY_RE.search(str(key)) and _looks_like_base64_key(item)
            ):
                found.append(key_path)
            found.extend(_find_secret_like_keys(item, key_path, depth + 1))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_find_secret_like_keys(item, f"{path}[{index}]", depth + 1))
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
