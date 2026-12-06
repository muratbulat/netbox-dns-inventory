"""Bounded zone transfers (per-message limits against a hostile in-process server) and stable server identity."""

from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import dns.flags
import dns.message
import dns.rcode
import dns.rdata
import dns.rrset
import pytest

from netbox_dns_inventory.providers import (
    AxfrProvider,
    LimitExceeded,
    Limits,
    TargetPolicy,
    ViewRef,
    ZoneRef,
    fetch_snapshot,
)
from netbox_dns_inventory.providers.axfr import BoundedZone, DnspythonTransport

from .test_axfr import POLICY, FakeTransport, make

SOA = "ns1.example.test. hostmaster.example.test. 1 3600 900 604800 300"
VIEW = ViewRef("default")
ZONE = ZoneRef("example.test.")


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError
        data += chunk
    return data


def _serve(listener: socket.socket, messages: int, per_message: int, stop: threading.Event) -> None:
    conn, _ = listener.accept()
    with conn:
        (length,) = struct.unpack("!H", _recv_exact(conn, 2))
        query = dns.message.from_wire(_recv_exact(conn, length))
        counter = 0
        for index in range(messages):
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            if index == 0:
                response.answer.append(dns.rrset.from_text("example.test.", 300, "IN", "SOA", SOA))
            for _ in range(per_message):
                counter += 1
                response.answer.append(dns.rrset.from_text(f"h{counter}.example.test.", 300, "IN", "A", "192.0.2.7"))
            if index == messages - 1:
                response.answer.append(dns.rrset.from_text("example.test.", 300, "IN", "SOA", SOA))
            wire = response.to_wire()
            try:
                conn.sendall(struct.pack("!H", len(wire)) + wire)
            except OSError:
                break
            if stop.is_set():
                break


@contextmanager
def hostile_server(messages: int, per_message: int) -> Iterator[int]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    stop = threading.Event()
    thread = threading.Thread(target=_serve, args=(listener, messages, per_message, stop), daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1])
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=5)


def _transfer(port: int, **limits: int) -> object:
    query = dns.message.make_query("example.test.", "AXFR")
    return DnspythonTransport().transfer("127.0.0.1", port, "example.test.", query, 5.0, 10.0, **limits)  # type: ignore[arg-type]


class TestBoundedTransfer:
    def test_within_limits(self) -> None:
        with hostile_server(messages=3, per_message=10) as port:
            zone = _transfer(port, max_records=1000, max_bytes=10_000_000)
        assert zone.get_rdataset("h1.example.test.", "A") is not None  # type: ignore[attr-defined]

    def test_record_limit_aborts_the_transfer(self) -> None:
        with hostile_server(messages=500, per_message=50) as port, pytest.raises(LimitExceeded, match="record limit"):
            _transfer(port, max_records=100, max_bytes=10_000_000)

    def test_byte_limit_aborts_the_transfer(self) -> None:
        with hostile_server(messages=500, per_message=50) as port, pytest.raises(LimitExceeded, match="size limit"):
            _transfer(port, max_records=10_000_000, max_bytes=2000)

    def test_exactly_at_the_limit_is_accepted(self) -> None:
        # 1 SOA + 20 A records in one message, SOA counted once
        with hostile_server(messages=1, per_message=20) as port:
            _transfer(port, max_records=21, max_bytes=10_000_000)

    def test_provider_surfaces_limit_exceeded_through_failover(self) -> None:
        with hostile_server(messages=500, per_message=50) as port:
            provider = AxfrProvider(
                {"servers": [{"host": "127.0.0.1", "port": port}], "zones": ["example.test."]},
                target_policy=TargetPolicy(["127.0.0.1"], allowed_ports=[port]),
                limits=Limits(max_records_per_zone=100, timeout=5, max_seconds_per_zone=10),
            )
            with pytest.raises(LimitExceeded):
                list(provider.fetch_zone(VIEW, ZONE))

    def test_bounded_zone_counts_only_new_records(self) -> None:
        zone = BoundedZone("example.test.", max_records=2, max_bytes=10_000)
        with zone.writer() as txn:
            txn.add("a.example.test.", 60, dns.rdata.from_text("IN", "A", "192.0.2.1"))
            txn.add("a.example.test.", 60, dns.rdata.from_text("IN", "A", "192.0.2.1"))  # duplicate: not counted
            txn.add("a.example.test.", 60, dns.rdata.from_text("IN", "A", "192.0.2.2"))
            with pytest.raises(LimitExceeded):
                txn.add("b.example.test.", 60, dns.rdata.from_text("IN", "A", "192.0.2.3"))


class TestStableServerIdentity:
    def test_failover_keeps_the_sighting_identity(self) -> None:
        class FirstDown(FakeTransport):
            def transfer(  # type: ignore[no-untyped-def]  # noqa: PLR0917
                self, address, port, zone, query, timeout, lifetime, **limits
            ):
                if address == "192.0.2.1":
                    raise TimeoutError
                return super().transfer(address, port, zone, query, timeout, lifetime, **limits)

        provider = make(FirstDown(), servers=[{"host": "192.0.2.1"}, {"host": "192.0.2.2", "port": 5353}])
        snap = fetch_snapshot(provider, VIEW, ZONE)
        assert {r.server for r in snap.records} == {"192.0.2.1:53"}
        assert snap.complete.meta["answered_by"] == "192.0.2.2:5353"

    def test_identity_is_the_configured_entry_not_the_resolved_address(self) -> None:
        provider = AxfrProvider(
            {"servers": [{"host": "ns1.example.test", "port": 53}], "zones": ["example.test."]},
            target_policy=TargetPolicy(["ns1.example.test", "192.0.2.0/24"], resolver=lambda h, p: ["192.0.2.53"]),
            transport=FakeTransport(),
        )
        snap = fetch_snapshot(provider, VIEW, ZONE)
        assert {r.server for r in snap.records} == {"ns1.example.test:53"}
        assert POLICY is not None
