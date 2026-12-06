"""Typed provider errors. Messages are scrubbed of secret values before they are stored."""

from __future__ import annotations

from collections.abc import Iterable

REDACTED = "***"
MIN_SECRET_LEN = 4


def scrub(text: str, secrets: Iterable[str] = ()) -> str:
    """Remove every known secret value from ``text``.

    Empty and very short values (fewer than 4 characters) are ignored so that scrubbing cannot mangle ordinary text.
    Longer values are replaced first so that a secret that contains another one is removed completely.
    """
    values = sorted({s for s in secrets if isinstance(s, str) and len(s) >= MIN_SECRET_LEN}, key=len, reverse=True)
    for value in values:
        text = text.replace(value, REDACTED)
    return text


class ProviderError(Exception):
    """Base class of every error raised by providers. Any of them means: the data is incomplete, do not reconcile."""

    def __init__(self, message: str = "", *, secrets: Iterable[str] = ()) -> None:
        super().__init__(scrub(message, secrets))


class ConfigError(ProviderError):
    """The provider configuration is invalid."""


class AuthError(ProviderError):
    """Authentication failed (for example a bad TSIG key or signature)."""


class ProviderPermissionError(ProviderError):
    """The server refused the request (REFUSED, NOTAUTH, access denied)."""


class TransientError(ProviderError):
    """A temporary failure (timeout, connection error). The caller may retry."""


class ZoneError(ProviderError):
    """One zone failed (malformed data, incomplete stream). Other zones can continue."""


class LimitExceeded(ProviderError):
    """A configured limit (records, bytes, time) was exceeded."""


class TargetNotAllowed(ProviderError):
    """The target is not permitted by ALLOWED_TARGETS. The message is deliberately generic."""
