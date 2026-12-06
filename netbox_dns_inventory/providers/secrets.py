"""Secret references (``env:NAME`` / ``file:/abs/path``) and a wrapper that never reveals its value."""

from __future__ import annotations

import logging
import os
import stat
from collections.abc import Mapping

from .errors import ConfigError

logger = logging.getLogger(__name__)

MAX_SECRET_FILE_BYTES = 64 * 1024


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


def _read_file(path: str) -> str:
    if not os.path.isabs(path):
        raise ConfigError("secret file reference must be an absolute path")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise ConfigError(f"secret file cannot be opened ({type(exc).__name__})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError("secret file is not a regular file")
        if info.st_size > MAX_SECRET_FILE_BYTES:
            raise ConfigError("secret file is larger than the 64 KiB limit")
        if info.st_mode & stat.S_IROTH:
            logger.warning("secret file %s is world-readable; restrict its permissions", path)
        data = os.read(fd, MAX_SECRET_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_SECRET_FILE_BYTES:
        raise ConfigError("secret file is larger than the 64 KiB limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("secret file is not valid UTF-8") from None
    return text.rstrip("\r\n") if text.endswith(("\n", "\r")) else text


def resolve_secret_ref(ref: str, env: Mapping[str, str] | None = None) -> Secret:
    """Resolve ``env:NAME`` or ``file:/abs/path`` into a :class:`Secret`. The value is never logged."""
    if not isinstance(ref, str) or ":" not in ref:
        raise ConfigError("secret reference must look like env:NAME or file:/absolute/path")
    scheme, _, target = ref.partition(":")
    if scheme == "env":
        source = os.environ if env is None else env
        if not target or target not in source:
            raise ConfigError(f"environment variable {target!r} is not set")
        value = source[target]
    elif scheme == "file":
        value = _read_file(target)
    else:
        raise ConfigError("secret reference scheme must be env or file")
    if not value:
        raise ConfigError("secret reference resolved to an empty value")
    return Secret(value)
