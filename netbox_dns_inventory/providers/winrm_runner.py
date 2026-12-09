"""WinRM transport for the Windows DNS provider: a PSRP session on a JEA endpoint, built on ``pypsrp``.

``pypsrp`` is a regular dependency of the package. It is imported lazily, only when a Windows DNS source runs, so
NetBox does not load it at start-up; in a broken installation without it, such a source reports a clear
:class:`ConfigError` instead of failing at import time.

The runner executes exactly one cmdlet with named string parameters per call and yields the deserialized output
objects while they arrive, so the caller can stop early (record, byte and time limits) and the remote pipeline is
stopped with it. It never builds script text, so nothing a remote name contains can become code.

Address pinning: the session connects to the address that the target allow-list returned. The host name is kept for
the TLS server name (SNI) and the certificate host name check (urllib3 ``server_hostname`` and ``assert_hostname``)
and for the Kerberos or NTLM service name (``negotiate_hostname_override``). If the adapter cannot be configured, the
runner refuses to connect (fail closed).
"""

from __future__ import annotations

import importlib
import logging
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Protocol

from .errors import (
    AuthError,
    ConfigError,
    LimitExceeded,
    ProviderError,
    ProviderPermissionError,
    TransientError,
    ZoneError,
)
from .secrets import Secret

logger = logging.getLogger(__name__)

MISSING_HINT = (
    "the 'pypsrp' package is missing although netbox-dns-inventory depends on it; "
    "repair the installation with: pip install --force-reinstall netbox-dns-inventory"
)
HTTP_UNAUTHORIZED = (401, 403)
HTTP_TRANSIENT = (408, 425, 429)
HTTP_SERVER_ERROR = 500
WSMAN_ACCESS_DENIED = (5, 2147942405)
WSMAN_OPERATION_TIMEOUT = 2150858793
ROLE_HINT = (
    "a cmdlet or parameter is not available in the JEA endpoint; update the role capability "
    "(exporters/windows/DnsInventoryReader.psrc) and re-run Install-DnsInventoryJea.ps1"
)
SUPPORTED_AUTH = ("negotiate", "ntlm", "kerberos")
_MAX_FQ_ERROR = 80


class WinRMRunner(Protocol):
    """Runs one read-only cmdlet on the remote endpoint. Replaceable in tests."""

    def invoke(
        self, cmdlet: str, parameters: Mapping[str, str], *, max_items: int, max_seconds: float
    ) -> Iterator[Any]:
        """Yield the output objects of ``cmdlet``. Raises a :class:`ProviderError` subclass on any failure.

        Must stop (raise :class:`LimitExceeded`) once more than ``max_items`` objects arrived or ``max_seconds`` passed,
        and must not leave the remote pipeline running.
        """
        ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class WinRMConnection:
    """Everything needed to open one session. ``address`` is the pinned IP; ``host`` is the name to verify."""

    host: str
    address: str
    port: int
    ssl: bool
    auth: str
    configuration_name: str
    verify: bool | str  # True, False (explicit opt-out) or the path of a CA bundle
    username: str | None
    password: Secret | None
    service: str = "WSMAN"
    timeout: float = 10.0


def load_pypsrp() -> SimpleNamespace:
    """Import ``pypsrp`` lazily. Raises :class:`ConfigError` with a repair hint when it is missing."""
    try:
        wsman = importlib.import_module("pypsrp.wsman")
        powershell = importlib.import_module("pypsrp.powershell")
        exceptions = importlib.import_module("pypsrp.exceptions")
        complex_objects = importlib.import_module("pypsrp.complex_objects")
        requests = importlib.import_module("requests")
    except ImportError:
        raise ConfigError(MISSING_HINT) from None
    try:
        spnego_exceptions: Any = importlib.import_module("spnego.exceptions")
    except ImportError:  # pragma: no cover - pyspnego is a hard dependency of pypsrp
        spnego_exceptions = None
    return SimpleNamespace(
        WSMan=wsman.WSMan,
        RunspacePool=powershell.RunspacePool,
        PowerShell=powershell.PowerShell,
        PSInvocationState=complex_objects.PSInvocationState,
        GenericComplexObject=complex_objects.GenericComplexObject,
        ObjectMeta=importlib.import_module("pypsrp.serializer").ObjectMeta,
        Serializer=importlib.import_module("pypsrp.serializer").Serializer,
        exceptions=exceptions,
        requests_exceptions=requests.exceptions,
        spnego_exceptions=spnego_exceptions,
    )


def _isinstance(exc: BaseException, owner: Any, *names: str) -> bool:
    classes = tuple(c for c in (getattr(owner, n, None) for n in names) if isinstance(c, type))
    return bool(classes) and isinstance(exc, classes)


def map_winrm_exception(exc: BaseException, lib: SimpleNamespace) -> ProviderError:  # noqa: PLR0911, PLR0912
    """Translate pypsrp, requests, spnego and socket errors into typed provider errors with generic messages."""
    if isinstance(exc, ProviderError):
        return exc
    ex, rq, sp = lib.exceptions, lib.requests_exceptions, lib.spnego_exceptions
    if _isinstance(exc, ex, "AuthenticationError"):
        return AuthError("WinRM authentication failed")
    if _isinstance(exc, ex, "WinRMTransportError"):
        code = getattr(exc, "code", None)
        if code in HTTP_UNAUTHORIZED:
            return AuthError("WinRM authentication failed")
        if isinstance(code, int) and (code >= HTTP_SERVER_ERROR or code in HTTP_TRANSIENT):
            return TransientError(f"the WinRM service answered with HTTP {code}")
        return ConfigError(f"the WinRM endpoint rejected the request (HTTP {code if isinstance(code, int) else '?'})")
    if _isinstance(exc, ex, "WSManFaultError"):
        code = getattr(exc, "code", None)
        if code in WSMAN_ACCESS_DENIED:
            return AuthError("WinRM access was denied")
        if code == WSMAN_OPERATION_TIMEOUT:
            return TransientError("the WinRM operation timed out")
        reason = str(getattr(exc, "reason", "") or "").lower()
        if "session configuration" in reason or "cannot find" in reason:
            return ConfigError("the JEA endpoint (configuration name) was not found on the server")
        return ZoneError("the WinRM service reported a fault")
    if sp is not None and _isinstance(exc, sp, "SpnegoError"):
        return AuthError("Kerberos or NTLM authentication failed (check the ticket, the SPN and the gssapi library)")
    if _isinstance(exc, rq, "SSLError"):
        return ConfigError("TLS certificate verification failed (check ca_bundle and the server certificate name)")
    if _isinstance(exc, rq, "ConnectTimeout", "ReadTimeout", "Timeout") or isinstance(exc, TimeoutError):
        return TransientError("the WinRM service did not answer in time")
    if _isinstance(exc, rq, "ConnectionError", "RequestException") or isinstance(exc, OSError | EOFError):
        return TransientError(f"connection failed ({type(exc).__name__})")
    if _isinstance(exc, ex, "WinRMError"):
        return ZoneError(f"the WinRM session failed ({type(exc).__name__})")
    if isinstance(exc, ValueError):
        return ConfigError("the WinRM connection settings were refused")
    return ZoneError(f"unexpected failure ({type(exc).__name__})")


def _sanitize(text: str, limit: int = _MAX_FQ_ERROR) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:limit]


def _error_blob(error: Any) -> str:
    parts = []
    for attr in ("fq_error", "reason", "message", "details_message", "exception"):
        value = getattr(error, attr, None)
        if value is not None:
            parts.append(str(value))
    return " ".join(parts).lower()


def map_pipeline_errors(errors: list[Any]) -> ProviderError:
    """Map the error stream of a pipeline. Server text is matched, never copied into a message (except an id)."""
    blob = " ".join(_error_blob(e) for e in errors)
    if "commandnotfound" in blob or "is not recognized" in blob or "parameterbinding" in blob:
        return ConfigError(ROLE_HINT)
    if "a parameter cannot be found" in blob or "cannot validate argument" in blob or "does not match the" in blob:
        return ConfigError(ROLE_HINT)
    if "access is denied" in blob or "accessdenied" in blob or "unauthorized" in blob or "permissiondenied" in blob:
        return ProviderPermissionError("the DNS server denied the read (check the read access of the service account)")
    if "9601" in blob or "zonenotfound" in blob or "does not exist" in blob or "not found" in blob:
        return ZoneError("the zone, scope or record set was not found on the server")
    first = _sanitize(str(getattr(errors[0], "fq_error", "") or "")) if errors else ""
    return ZoneError(f"the DNS server reported an error ({first or 'no details'})")


class PypsrpRunner:
    """:class:`WinRMRunner` on pypsrp. Opens the session in the constructor and closes it in :meth:`close`."""

    def __init__(self, conn: WinRMConnection, *, lib: SimpleNamespace | None = None) -> None:
        self._lib = lib if lib is not None else load_pypsrp()
        self._conn = conn
        self._wsman: Any = None
        self._pool: Any = None
        try:
            self._open()
        except Exception as exc:
            self.close()
            raise map_winrm_exception(exc, self._lib) from None

    def _open(self) -> None:
        conn, lib = self._conn, self._lib
        if conn.auth not in SUPPORTED_AUTH:
            raise ConfigError("unsupported WinRM authentication method")
        timeout = max(1, int(conn.timeout))
        kwargs: dict[str, Any] = {
            "server": conn.address,
            "port": conn.port,
            "ssl": conn.ssl,
            "auth": conn.auth,
            "cert_validation": conn.verify,
            "username": conn.username,
            "password": conn.password.reveal() if conn.password is not None else None,
            # Message encryption is required without TLS; with TLS pypsrp keeps it off because TLS protects the data.
            "encryption": "auto" if conn.ssl else "always",
            "no_proxy": True,  # never send WinRM through an environment proxy
            "connection_timeout": timeout,
            "operation_timeout": timeout,
            "read_timeout": timeout + 10,
            "reconnection_retries": 0,
            "negotiate_hostname_override": conn.host,
            "negotiate_service": conn.service,
        }
        self._wsman = lib.WSMan(**kwargs)
        if conn.ssl:
            self._pin_tls(self._wsman)
        self._pool = lib.RunspacePool(self._wsman, configuration_name=conn.configuration_name)
        self._pool.open()

    def _pin_tls(self, wsman: Any) -> None:
        """Verify the certificate and send SNI for the host name while the socket goes to the pinned address."""
        transport = wsman.transport
        session = transport._build_session()
        adapter = session.get_adapter(transport.endpoint)
        pool_kw = getattr(getattr(adapter, "poolmanager", None), "connection_pool_kw", None)
        if not isinstance(pool_kw, dict):
            raise ConfigError("the TLS server name could not be pinned; refusing to connect")
        pool_kw["server_hostname"] = self._conn.host
        pool_kw["assert_hostname"] = self._conn.host
        transport.session = session

    def invoke(
        self, cmdlet: str, parameters: Mapping[str, str], *, max_items: int, max_seconds: float
    ) -> Iterator[Any]:
        lib = self._lib
        deadline = time.monotonic() + max_seconds
        shell = lib.PowerShell(self._pool)
        shell.add_cmdlet(cmdlet)
        for name, value in parameters.items():
            shell.add_parameter(name, value)
        seen = 0
        try:
            shell.begin_invoke()
            while True:
                running = shell.state == lib.PSInvocationState.RUNNING
                if running:
                    shell.poll_invoke()
                batch, shell.output = shell.output, []
                for item in batch:
                    seen += 1
                    if seen > max_items:
                        raise LimitExceeded("the server returned more objects than the record limit allows")
                    yield self._rehydrate(item)
                if time.monotonic() > deadline:
                    raise LimitExceeded("zone fetch exceeded the time limit")
                if not running:
                    break
            if shell.had_errors or shell.streams.error:
                raise map_pipeline_errors(list(shell.streams.error))
        except ProviderError:
            raise
        except Exception as exc:
            raise map_winrm_exception(exc, lib) from None
        finally:
            self._finish(shell)

    def _rehydrate(self, item: Any) -> Any:
        """pypsrp returns the raw XML text for object types it does not know; read those as dynamic objects."""
        lib = self._lib
        if not (isinstance(item, str) and item.lstrip().startswith("<Obj")) or not hasattr(lib, "Serializer"):
            return item
        try:
            meta = lib.ObjectMeta("ObjDynamic", object=lib.GenericComplexObject)
            return lib.Serializer().deserialize(item, meta)
        except Exception as exc:
            logger.debug("an output object could not be read (%s)", type(exc).__name__)
            return item

    def _finish(self, shell: Any) -> None:
        lib = self._lib
        try:
            if shell.state == lib.PSInvocationState.RUNNING:
                shell.stop()
            shell.close()
        except Exception as exc:
            logger.debug("closing the remote pipeline failed (%s)", type(exc).__name__)

    def close(self) -> None:
        for name in ("_pool", "_wsman"):
            obj = getattr(self, name, None)
            if obj is not None:
                try:
                    obj.close()
                except Exception as exc:
                    logger.debug("closing the WinRM session failed (%s)", type(exc).__name__)
                setattr(self, name, None)
