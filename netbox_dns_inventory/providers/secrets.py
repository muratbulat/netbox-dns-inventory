"""Secret references (``env:NAME`` / ``file:/abs/path``) and a wrapper that never reveals its value.

References are restricted, deny by default (ADR-0008): an ``env:`` reference must name a variable that starts with
the configured prefix (default ``DNSINV_``), and a ``file:`` reference must point inside a configured secret
directory (default: none, so files are denied). Resolution failures raise one generic error; the reason is logged at
debug level on the server and never includes the value.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from collections.abc import Iterable, Mapping, Sequence

from .errors import ConfigError

logger = logging.getLogger(__name__)

MAX_SECRET_FILE_BYTES = 64 * 1024
DEFAULT_ENV_PREFIX = "DNSINV_"
GENERIC_ERROR = "the secret reference could not be resolved"
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")


class Secret:
    """Holds a secret value. ``repr`` and ``str`` are always ``***``; call :meth:`reveal` at the point of use."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "***"

    def __str__(self) -> str:
        return "***"

    def __bool__(self) -> bool:
        return bool(self._value)

    def __reduce__(self) -> tuple[type[Secret], tuple[str]]:
        raise TypeError("Secret objects cannot be pickled")


def _fail(reason: str) -> ConfigError:
    """Log the reason server-side (debug, never the value) and return the one generic error."""
    logger.debug("secret reference rejected: %s", reason)
    return ConfigError(GENERIC_ERROR)


def _real_dirs(secret_dirs: Iterable[str]) -> list[str]:
    dirs: list[str] = []
    for entry in secret_dirs:
        if isinstance(entry, str) and os.path.isabs(entry):
            dirs.append(os.path.realpath(entry))
    return dirs


def _inside(real: str, base: str) -> bool:
    try:
        return os.path.commonpath([real, base]) == base and real != base
    except ValueError:  # pragma: no cover - mixed absolute/relative cannot happen here
        return False


def path_inside_dirs(path: str, dirs: Iterable[str]) -> bool:
    """True when the absolute ``path`` (resolved with ``realpath``) lies strictly inside one of ``dirs`` (resolved too).

    Shared containment check for ``file:`` secrets and CA bundles; an empty directory list denies.
    """
    if not isinstance(path, str) or "\x00" in path or not os.path.isabs(path):
        return False
    real = os.path.realpath(path)
    return any(_inside(real, base) for base in _real_dirs(dirs))


def reference_permitted(ref: str, *, env_prefix: str = DEFAULT_ENV_PREFIX, secret_dirs: Iterable[str] = ()) -> bool:
    """Policy check without touching the secret: syntax, ``env_prefix`` for env refs, ``secret_dirs`` for files.

    The path of a ``file:`` reference is resolved with ``realpath`` (every symlink in the path is followed) and must
    lie strictly inside one of the (also resolved) directories. A missing prefix or an empty directory list denies.
    """
    if not isinstance(ref, str) or "\x00" in ref or "\n" in ref or "\r" in ref:
        return False
    scheme, _, target = ref.partition(":")
    if scheme == "env":
        return bool(env_prefix) and bool(_ENV_NAME.match(target)) and target.startswith(env_prefix)
    if scheme == "file":
        if not os.path.isabs(target):
            return False
        real = os.path.realpath(target)
        return any(_inside(real, base) for base in _real_dirs(secret_dirs))
    return False


def _read_file(path: str) -> str:
    # O_NOFOLLOW only refuses a symbolic link as the final component; the directory check in ``reference_permitted``
    # (realpath inside a secret directory) covers the rest of the path. O_NONBLOCK keeps a FIFO from blocking the
    # worker; the regular-file check then refuses it.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _fail(f"file cannot be opened ({type(exc).__name__})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _fail("not a regular file")
        if info.st_size > MAX_SECRET_FILE_BYTES:
            raise _fail("file is larger than the limit")
        if info.st_mode & stat.S_IROTH:
            logger.warning("a secret file is world-readable; restrict its permissions")
        data = os.read(fd, MAX_SECRET_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_SECRET_FILE_BYTES:
        raise _fail("file is larger than the limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _fail("file is not valid UTF-8") from None
    return text.rstrip("\r\n") if text.endswith(("\n", "\r")) else text


def _resolve_text(ref: object, env: Mapping[str, str] | None, env_prefix: str, secret_dirs: Iterable[str]) -> str:
    if not isinstance(ref, str) or ":" not in ref:
        raise _fail("malformed reference")
    if not reference_permitted(ref, env_prefix=env_prefix, secret_dirs=secret_dirs):
        raise _fail("reference not permitted by the secret policy")
    scheme, _, target = ref.partition(":")
    if scheme == "env":
        source = os.environ if env is None else env
        if target not in source:
            raise _fail("environment variable is not set")
        value = source[target]
    else:
        value = _read_file(target)
    if not value:
        raise _fail("empty value")
    return value


def resolve_secret_ref(
    ref: str,
    env: Mapping[str, str] | None = None,
    *,
    env_prefix: str = DEFAULT_ENV_PREFIX,
    secret_dirs: Iterable[str] = (),
) -> Secret:
    """Resolve ``env:NAME`` or ``file:/abs/path`` into a :class:`Secret`. The value is never logged.

    Deny by default: environment variables must start with ``env_prefix``; ``file:`` needs ``secret_dirs``.
    Every failure raises :class:`ConfigError` with the same generic message.
    """
    return Secret(_resolve_text(ref, env, env_prefix, secret_dirs))


def resolve_secret_fields(
    ref: str,
    fields: Sequence[str],
    env: Mapping[str, str] | None = None,
    *,
    env_prefix: str = DEFAULT_ENV_PREFIX,
    secret_dirs: Iterable[str] = (),
) -> dict[str, Secret]:
    """Resolve a source's single ``secret_ref`` into the secret fields its provider declares.

    * No declared field: ``{}`` (the reference is still checked, but nothing is read).
    * One declared field: the raw value is that field's secret.
    * Several declared fields: the value must be a JSON object mapping field name to string value, for example
      ``{"tsig_secret": "...", "api_token": "..."}``. Unknown fields, non-string values and invalid JSON are refused
      with the generic error; fields that are absent stay unset (the provider's ``validate_config`` decides).
    """
    if not fields:
        return {}
    text = _resolve_text(ref, env, env_prefix, secret_dirs)
    if len(fields) == 1:
        return {fields[0]: Secret(text)}
    try:
        data = json.loads(text)
    except ValueError:
        raise _fail("structured secret is not valid JSON") from None
    if not isinstance(data, dict):
        raise _fail("structured secret is not a JSON object")
    result: dict[str, Secret] = {}
    for key, value in data.items():
        if key not in fields or not isinstance(value, str) or not value:
            raise _fail("structured secret has an unknown field or a non-text value")
        result[key] = Secret(value)
    return result
