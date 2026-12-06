"""WinRM runner: error mapping, session settings and streaming, with a fake pypsrp and (when installed) the real one."""

from __future__ import annotations

import datetime
import http.server
import importlib
import importlib.util
import logging
import os
import ssl
import threading
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from netbox_dns_inventory.providers import (
    AuthError,
    ConfigError,
    LimitExceeded,
    ProviderPermissionError,
    Secret,
    TransientError,
    ZoneError,
)
from netbox_dns_inventory.providers import winrm_runner as wr

HAS_PYPSRP = importlib.util.find_spec("pypsrp") is not None
needs_pypsrp = pytest.mark.skipif(not HAS_PYPSRP, reason="pypsrp not installed")
HOST = "win-dns.example.test"


# -- a fake pypsrp ------------------------------------------------------------------------------------------
class WinRMError(Exception):
    pass


class AuthenticationError(WinRMError):
    pass


class WinRMTransportError(WinRMError):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


class WSManFaultError(WinRMError):
    def __init__(self, code: int, reason: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.reason = reason


class SpnegoError(Exception):
    pass


class RequestException(Exception):
    pass


class ConnectionError_(RequestException):
    pass


class SSLError(ConnectionError_):
    pass


class Timeout(RequestException):
    pass


class ConnectTimeout(Timeout):
    pass


class ReadTimeout(Timeout):
    pass


RUNNING, COMPLETED = 4, 5


class FakeWSMan:
    instances: list[FakeWSMan] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.closed = False
        self.adapter = SimpleNamespace(poolmanager=SimpleNamespace(connection_pool_kw={}))
        self.session = SimpleNamespace(get_adapter=lambda url: self.adapter)
        self.transport = SimpleNamespace(
            endpoint="https://192.0.2.53:5986/wsman", _build_session=lambda: self.session, session=None
        )
        FakeWSMan.instances.append(self)

    def close(self) -> None:
        self.closed = True


class FakePool:
    instances: list[FakePool] = []
    open_error: BaseException | None = None

    def __init__(self, connection: Any, configuration_name: str) -> None:
        self.connection = connection
        self.configuration_name = configuration_name
        self.closed = False
        FakePool.instances.append(self)

    def open(self) -> None:
        if FakePool.open_error is not None:
            raise FakePool.open_error

    def close(self) -> None:
        self.closed = True


class FakeShell:
    script: list[list[Any]] = []
    errors: list[Any] = []
    poll_error: BaseException | None = None
    created: list[FakeShell] = []
    stop_error: BaseException | None = None

    def __init__(self, pool: Any) -> None:
        self.pool = pool
        self.cmdlet = ""
        self.params: dict[str, Any] = {}
        self.state = 0
        self.output: list[Any] = []
        self.had_errors = False
        self.streams = SimpleNamespace(error=[])
        self.polls = 0
        self.stopped = False
        self.closed = False
        FakeShell.created.append(self)

    def add_cmdlet(self, name: str) -> FakeShell:
        self.cmdlet = name
        return self

    def add_parameter(self, name: str, value: Any = None) -> FakeShell:
        self.params[name] = value
        return self

    def begin_invoke(self) -> None:
        self.state = RUNNING

    def poll_invoke(self) -> None:
        if FakeShell.poll_error is not None:
            raise FakeShell.poll_error
        batch = FakeShell.script[self.polls] if self.polls < len(FakeShell.script) else []
        self.polls += 1
        self.output.extend(batch)
        if self.polls >= len(FakeShell.script):
            self.state = COMPLETED
            self.streams.error = list(FakeShell.errors)
            self.had_errors = bool(FakeShell.errors)

    def stop(self) -> None:
        if FakeShell.stop_error is not None:
            raise FakeShell.stop_error
        self.stopped = True
        self.state = 6

    def close(self) -> None:
        self.closed = True


def fake_lib(**overrides: Any) -> SimpleNamespace:
    lib = SimpleNamespace(
        WSMan=FakeWSMan,
        RunspacePool=FakePool,
        PowerShell=FakeShell,
        PSInvocationState=SimpleNamespace(RUNNING=RUNNING, COMPLETED=COMPLETED),
        exceptions=SimpleNamespace(
            AuthenticationError=AuthenticationError,
            WinRMTransportError=WinRMTransportError,
            WSManFaultError=WSManFaultError,
            WinRMError=WinRMError,
        ),
        requests_exceptions=SimpleNamespace(
            SSLError=SSLError,
            ConnectTimeout=ConnectTimeout,
            ReadTimeout=ReadTimeout,
            Timeout=Timeout,
            ConnectionError=ConnectionError_,
            RequestException=RequestException,
        ),
        spnego_exceptions=SimpleNamespace(SpnegoError=SpnegoError),
    )
    for key, value in overrides.items():
        setattr(lib, key, value)
    return lib


@pytest.fixture(autouse=True)
def reset_fakes() -> None:
    FakeWSMan.instances.clear()
    FakePool.instances.clear()
    FakePool.open_error = None
    FakeShell.created.clear()
    FakeShell.script = [[]]
    FakeShell.errors = []
    FakeShell.poll_error = None
    FakeShell.stop_error = None


def connection(**changes: Any) -> wr.WinRMConnection:
    values: dict[str, Any] = {
        "host": HOST,
        "address": "192.0.2.53",
        "port": 5986,
        "ssl": True,
        "auth": "negotiate",
        "configuration_name": "DnsInventory",
        "verify": True,
        "username": None,
        "password": None,
    }
    values.update(changes)
    return wr.WinRMConnection(**values)


# -- session settings ----------------------------------------------------------------------------------------
def test_session_is_pinned_and_verified() -> None:
    runner = wr.PypsrpRunner(
        connection(auth="ntlm", username="svc-reader", password=Secret("Pa55-example"), verify="/etc/ssl/ca.pem"),
        lib=fake_lib(),
    )
    wsman = FakeWSMan.instances[0]
    kw = wsman.kwargs
    assert kw["server"] == "192.0.2.53"  # the checked, pinned address
    assert kw["negotiate_hostname_override"] == HOST  # Kerberos or NTLM service name from the host name
    assert kw["negotiate_service"] == "WSMAN"
    assert kw["cert_validation"] == "/etc/ssl/ca.pem"
    assert kw["no_proxy"] is True
    assert (kw["ssl"], kw["port"], kw["auth"], kw["encryption"]) == (True, 5986, "ntlm", "auto")
    assert (kw["username"], kw["password"]) == ("svc-reader", "Pa55-example")
    assert kw["reconnection_retries"] == 0
    assert wsman.adapter.poolmanager.connection_pool_kw == {"server_hostname": HOST, "assert_hostname": HOST}
    assert wsman.transport.session is wsman.session
    assert FakePool.instances[0].configuration_name == "DnsInventory"
    assert "Pa55-example" not in repr(connection(password=Secret("Pa55-example")))
    runner.close()
    runner.close()  # idempotent
    assert FakePool.instances[0].closed
    assert wsman.closed


def test_http_session_requires_message_encryption() -> None:
    wr.PypsrpRunner(connection(ssl=False, port=5985, auth="kerberos"), lib=fake_lib())
    wsman = FakeWSMan.instances[0]
    assert wsman.kwargs["encryption"] == "always"
    assert wsman.adapter.poolmanager.connection_pool_kw == {}  # no TLS, nothing to pin
    assert wsman.kwargs["username"] is None  # Kerberos from the host's ticket cache or keytab


def test_pinning_fails_closed() -> None:
    lib = fake_lib()
    original = FakeWSMan.__init__

    def init(self: FakeWSMan, **kwargs: Any) -> None:
        original(self, **kwargs)
        self.adapter = SimpleNamespace(poolmanager=None)

    FakeWSMan.__init__ = init  # type: ignore[method-assign]
    try:
        with pytest.raises(ConfigError, match="pinned"):
            wr.PypsrpRunner(connection(), lib=lib)
    finally:
        FakeWSMan.__init__ = original  # type: ignore[method-assign]
    assert FakePool.instances == []  # nothing was opened
    assert FakeWSMan.instances[0].closed


def test_unsupported_auth_is_refused() -> None:
    with pytest.raises(ConfigError, match="unsupported"):
        wr.PypsrpRunner(connection(auth="basic"), lib=fake_lib())


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (AuthenticationError("bad"), AuthError),
        (WinRMTransportError(401), AuthError),
        (WinRMTransportError(403), AuthError),
        (WinRMTransportError(500), TransientError),
        (WinRMTransportError(503), TransientError),
        (WinRMTransportError(429), TransientError),
        (WinRMTransportError(404), ConfigError),
        (WSManFaultError(5), AuthError),
        (WSManFaultError(2147942405), AuthError),
        (WSManFaultError(2150858793), TransientError),
        (WSManFaultError(1, "Cannot find the DnsInventory session configuration"), ConfigError),
        (WSManFaultError(1, "something else"), ZoneError),
        (SpnegoError("no ticket"), AuthError),
        (SSLError("certificate verify failed"), ConfigError),
        (ConnectTimeout("t"), TransientError),
        (ReadTimeout("t"), TransientError),
        (ConnectionError_("refused"), TransientError),
        (TimeoutError(), TransientError),
        (ConnectionRefusedError(), TransientError),
        (EOFError(), TransientError),
        (WinRMError("other"), ZoneError),
        (ValueError("bad settings"), ConfigError),
        (RuntimeError("boom"), ZoneError),
        (ZoneError("already typed"), ZoneError),
    ],
)
def test_open_errors_map_to_typed_errors(error: BaseException, expected: type[Exception]) -> None:
    FakePool.open_error = error
    with pytest.raises(expected) as info:
        wr.PypsrpRunner(connection(auth="ntlm", username="svc", password=Secret("Pa55-example")), lib=fake_lib())
    assert "Pa55-example" not in str(info.value)
    assert FakePool.instances[0].closed  # the half-open session is closed


def test_mapping_without_spnego_and_unknown_classes() -> None:
    lib = fake_lib(spnego_exceptions=None)
    assert isinstance(wr.map_winrm_exception(SpnegoError(), lib), ZoneError)
    assert wr._isinstance(ValueError(), SimpleNamespace(), "Missing") is False


# -- pipeline errors -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("fq_error", "reason", "expected"),
    [
        ("CommandNotFoundException", "", ConfigError),
        ("", "The term 'Get-DnsServerThing' is not recognized as the name of a cmdlet", ConfigError),
        ("ParameterBindingException,Get-DnsServerZone", "", ConfigError),
        ("", "A parameter cannot be found that matches parameter name 'ComputerName'", ConfigError),
        ("", "Cannot validate argument on parameter 'ZoneName'", ConfigError),
        ("", "Access is denied", ProviderPermissionError),
        ("UnauthorizedAccessException", "", ProviderPermissionError),
        ("WIN32 9601,Get-DnsServerResourceRecord", "", ZoneError),
        ("", "The zone does not exist", ZoneError),
        ("SomethingElse", "", ZoneError),
    ],
)
def test_pipeline_errors_map(fq_error: str, reason: str, expected: type[Exception]) -> None:
    error = SimpleNamespace(fq_error=fq_error, reason=reason, message=None, details_message=None, exception=None)
    mapped = wr.map_pipeline_errors([error])
    assert isinstance(mapped, expected)


def test_pipeline_error_text_is_sanitized_and_bounded() -> None:
    error = SimpleNamespace(fq_error="Evil\x1b[31m" + "x" * 500, reason="", message=None)
    text = str(wr.map_pipeline_errors([error]))
    assert "\x1b" not in text
    assert len(text) < 200
    assert "no details" in str(wr.map_pipeline_errors([]))


def test_roles_hint_names_the_role_file() -> None:
    assert "DnsInventoryReader.psrc" in str(
        wr.map_pipeline_errors([SimpleNamespace(fq_error="CommandNotFoundException")])
    )


# -- running cmdlets -----------------------------------------------------------------------------------------
def runner() -> wr.PypsrpRunner:
    return wr.PypsrpRunner(connection(), lib=fake_lib())


def test_invoke_streams_objects_and_builds_a_cmdlet_call() -> None:
    FakeShell.script = [["a", "b"], [], ["c"]]
    items = list(runner().invoke("Get-DnsServerZone", {"Name": "example.test"}, max_items=10, max_seconds=30))
    assert items == ["a", "b", "c"]
    shell = FakeShell.created[0]
    assert (shell.cmdlet, shell.params) == ("Get-DnsServerZone", {"Name": "example.test"})
    assert shell.closed
    assert not shell.stopped


def test_invoke_stops_the_remote_pipeline_at_the_item_limit() -> None:
    FakeShell.script = [["a"] * 5, ["b"] * 5, ["c"] * 5]
    stream = runner().invoke("Get-DnsServerResourceRecord", {}, max_items=7, max_seconds=30)
    seen = []
    with pytest.raises(LimitExceeded):
        for item in stream:
            seen.append(item)
    assert len(seen) == 7
    shell = FakeShell.created[0]
    assert shell.stopped
    assert shell.closed


def test_invoke_stops_at_the_time_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([0.0, 1.0, 2.0, 100.0, 200.0, 300.0])
    monkeypatch.setattr(wr, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    FakeShell.script = [["a"], ["b"], ["c"], ["d"]]
    with pytest.raises(LimitExceeded, match="time limit"):
        list(runner().invoke("Get-DnsServerZone", {}, max_items=100, max_seconds=10))
    assert FakeShell.created[0].stopped


def test_early_close_stops_the_pipeline() -> None:
    FakeShell.script = [["a"], ["b"], ["c"]]
    stream = runner().invoke("Get-DnsServerZone", {}, max_items=100, max_seconds=30)
    assert next(stream) == "a"
    stream.close()
    assert FakeShell.created[0].stopped
    assert FakeShell.created[0].closed


def test_invoke_maps_pipeline_errors_and_transport_errors() -> None:
    FakeShell.script = [["a"]]
    FakeShell.errors = [SimpleNamespace(fq_error="WIN32 9601", reason="")]
    with pytest.raises(ZoneError, match="not found"):
        list(runner().invoke("Get-DnsServerZone", {}, max_items=10, max_seconds=30))
    FakeShell.errors = []
    FakeShell.poll_error = ReadTimeout("slow")
    with pytest.raises(TransientError):
        list(runner().invoke("Get-DnsServerZone", {}, max_items=10, max_seconds=30))


def test_failure_while_closing_the_pipeline_is_ignored(caplog: pytest.LogCaptureFixture) -> None:
    FakeShell.script = [["a"], ["b"]]
    FakeShell.stop_error = RuntimeError("cannot stop")
    stream = runner().invoke("Get-DnsServerZone", {}, max_items=100, max_seconds=30)
    next(stream)
    with caplog.at_level(logging.DEBUG, logger=wr.logger.name):
        stream.close()
    assert "closing the remote pipeline failed" in caplog.text


def test_close_ignores_errors(caplog: pytest.LogCaptureFixture) -> None:
    instance = runner()

    def boom() -> None:
        raise RuntimeError("x")

    FakePool.instances[-1].close = boom  # type: ignore[method-assign]
    with caplog.at_level(logging.DEBUG, logger=wr.logger.name):
        instance.close()
    assert "closing the WinRM session failed" in caplog.text


def test_unknown_object_text_is_rehydrated_when_possible() -> None:
    instance = runner()
    assert instance._rehydrate("plain text") == "plain text"  # not an object
    assert instance._rehydrate(5) == 5
    assert instance._rehydrate("<Obj RefId='0'/>") == "<Obj RefId='0'/>"  # the fake lib cannot read objects

    class Serializer:
        def deserialize(self, text: str, meta: Any) -> Any:
            return ("parsed", text, meta)

    lib = fake_lib(
        Serializer=Serializer,
        ObjectMeta=lambda tag, object: (tag, object),
        GenericComplexObject="Generic",
    )
    full = wr.PypsrpRunner(connection(), lib=lib)
    assert full._rehydrate("<Obj/>") == ("parsed", "<Obj/>", ("ObjDynamic", "Generic"))

    class Broken:
        def deserialize(self, text: str, meta: Any) -> Any:
            raise ValueError("x")

    lib.Serializer = Broken
    assert wr.PypsrpRunner(connection(), lib=lib)._rehydrate("<Obj/>") == "<Obj/>"


def test_missing_pypsrp_is_a_clear_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    real = importlib.import_module

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("pypsrp"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(wr.importlib, "import_module", fake_import)
    with pytest.raises(ConfigError, match=r"netbox-dns-inventory\[windows\]"):
        wr.load_pypsrp()
    with pytest.raises(ConfigError, match="pypsrp"):
        wr.PypsrpRunner(connection())


# -- the real pypsrp -----------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def tls_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SimpleNamespace]:
    pytest.importorskip("cryptography")
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    os.chmod(key_path, 0o600)

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _answer

        def log_message(self, *args: Any) -> None:
            return None

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(port=server.server_address[1], ca=str(cert_path))
    server.shutdown()
    server.server_close()


@needs_pypsrp
def test_real_library_loads() -> None:
    lib = wr.load_pypsrp()
    assert lib.WSMan.__name__ == "WSMan"
    assert lib.PSInvocationState.RUNNING
    assert issubclass(lib.exceptions.AuthenticationError, lib.exceptions.WinRMError)
    assert lib.spnego_exceptions is not None


@needs_pypsrp
def test_real_tls_pinning_verifies_the_host_name_on_a_pinned_address(tls_server: SimpleNamespace) -> None:
    creds = {"auth": "ntlm", "username": "svc-reader", "password": Secret("Pa55-example")}
    conn = connection(address="127.0.0.1", port=tls_server.port, verify=tls_server.ca, timeout=5, **creds)
    # the certificate matches the host name, so TLS succeeds on the pinned address and the server's 401 is reported
    with pytest.raises(AuthError):
        wr.PypsrpRunner(conn)
    # a certificate for another name is refused even though the socket goes to the same address
    wrong = connection(
        host="other.example.test", address="127.0.0.1", port=tls_server.port, verify=tls_server.ca, timeout=5, **creds
    )
    with pytest.raises(ConfigError, match="certificate"):
        wr.PypsrpRunner(wrong)
    # without the CA the default trust store refuses the self-signed certificate
    untrusted = connection(address="127.0.0.1", port=tls_server.port, verify=True, timeout=5, **creds)
    with pytest.raises(ConfigError, match="certificate"):
        wr.PypsrpRunner(untrusted)


@needs_pypsrp
def test_real_connection_refused_is_transient() -> None:
    conn = connection(
        address="127.0.0.1", port=9, ssl=False, auth="ntlm", username="svc", password=Secret("Pa55-example"), timeout=2
    )
    with pytest.raises(TransientError):
        wr.PypsrpRunner(conn)


@needs_pypsrp
def test_real_settings_errors_are_config_errors() -> None:
    lib = wr.load_pypsrp()
    with pytest.raises(ValueError, match="encryption") as info:
        lib.WSMan(server="127.0.0.1", ssl=False, auth="basic", username="u", password="p")  # noqa: S106
    assert isinstance(wr.map_winrm_exception(info.value, lib), ConfigError)


@needs_pypsrp
def test_real_unknown_object_types_are_read_as_dynamic_objects() -> None:
    lib = wr.load_pypsrp()
    runner = wr.PypsrpRunner.__new__(wr.PypsrpRunner)
    runner._lib = lib
    xml = (
        '<Obj RefId="0"><TN RefId="0"><T>Vendor.Unknown</T></TN>'
        '<Props><S N="HostName">www</S><S N="RecordType">A</S></Props></Obj>'
    )
    obj = runner._rehydrate(xml)
    assert obj.adapted_properties == {"HostName": "www", "RecordType": "A"}
