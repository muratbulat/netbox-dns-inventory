"""Fixed digest vectors: a dnspython upgrade that changes canonical wire forms must fail here, not silently re-hash
every stored record. The hex values were produced once and are checked in; they are never recomputed in the test."""

from __future__ import annotations

import hashlib

import pytest

from netbox_dns_inventory.normalize import normalize_rdata

VECTORS = [
    ("a.example.test.", "A", "192.0.2.1", "4b8feb9364512928546debfc76c9ecc0f96e4cf545b30ab5cbde831712702b9e"),
    ("a.example.test.", "AAAA", "2001:db8::1", "1e03d7e1ca9db5080365cbde610828b6273acb1324137a7f921d9139ca13f8f3"),
    (
        "example.test.",
        "MX",
        "10 Mail.Example.Test.",
        "c0d66fb0cc6e811c0b911c29a9fbc9ca74fb2ec7319e0b555d46d97bb13d0d72",
    ),
    (
        "_sip._tcp.example.test.",
        "SRV",
        "10 60 5060 SIP.example.test.",
        "04beaa558be2fe5c7de2fffd3b25a2d63ebb0639fe9d3e80bae73e46ec0b0256",
    ),
    (
        "example.test.",
        "SVCB",
        "1 Svc.Example.Test. alpn=h2 ipv4hint=192.0.2.1,192.0.2.2",
        "ec856341fc9c0dffcd8a5cb4f156435e63d28869e18c9ceee72202f3d7edaa8f",
    ),
    (
        "example.test.",
        "HTTPS",
        "1 . alpn=h2,h3 ipv6hint=2001:db8::1",
        "662a896b085b00abd502ae9a3965d2d72972dcd993507a109af60babea633a0d",
    ),
    (
        "t.example.test.",
        "TXT",
        '"v=spf1 -all" "second"',
        "58e42dc235a2725d1eace3730e9454b242200bfc2f4ebac9593862dd0b51ba0b",
    ),
    (
        "example.test.",
        "CAA",
        '0 Issue "ca.example.net"',
        "724eb3ac02a02ac7c45230f6d36fab38e758d1a06bc89fbd0ec59d5ccb3fdcfc",
    ),
    (
        "x.example.test.",
        "TYPE65280",
        "\\# 4 c0000201",
        "4b8feb9364512928546debfc76c9ecc0f96e4cf545b30ab5cbde831712702b9e",
    ),
    ("example.test.", "WINS", "L1 C1 192.0.2.5", "45dba38475b7817065aa5bee503947ffa0e850d3fa7abf84184b9943f731a56e"),
    (
        "example.test.",
        "NAPTR",
        '100 10 "s" "SIP+D2U" "" _sip._udp.example.test.',
        "0a9afa7750f43023f3b323cdc52f9f2ef454a9e7f0e6555b24ba697c103174fd",
    ),
]


@pytest.mark.parametrize(("owner", "rrtype", "data", "digest"), VECTORS)
def test_digest_is_stable(owner: str, rrtype: str, data: str, digest: str) -> None:
    assert normalize_rdata(owner, rrtype, data).rdata_digest.hex() == digest


def test_vectors_that_follow_directly_from_the_wire_format() -> None:
    # Independent of dnspython: the digest of A/TXT/MX is SHA-256 over the RFC 1035 wire form (canonical names).
    assert hashlib.sha256(bytes([192, 0, 2, 1])).hexdigest() == VECTORS[0][3]
    txt = b"\x0bv=spf1 -all\x06second"
    assert hashlib.sha256(txt).hexdigest() == VECTORS[6][3]
    mx = b"\x00\x0a\x04mail\x07example\x04test\x00"
    assert hashlib.sha256(mx).hexdigest() == VECTORS[2][3]
    assert normalize_rdata("x.example.test.", "A", "192.0.2.1").rdata_digest.hex() == VECTORS[8][3]


def test_caa_tag_is_case_insensitive() -> None:
    a = normalize_rdata("example.test.", "CAA", '0 ISSUE "ca.example.net"')
    b = normalize_rdata("example.test.", "CAA", '0 issue "ca.example.net"')
    assert a.rdata_digest == b.rdata_digest
    assert a.rdata_text == b.rdata_text == '0 issue "ca.example.net"'
    # the value is case sensitive
    c = normalize_rdata("example.test.", "CAA", '0 issue "CA.example.net"')
    assert c.rdata_digest != b.rdata_digest


def test_naptr_flags_are_case_insensitive() -> None:
    lower = normalize_rdata("example.test.", "NAPTR", '100 10 "s" "SIP+D2U" "" _sip._udp.example.test.')
    upper = normalize_rdata("example.test.", "NAPTR", '100 10 "S" "SIP+D2U" "" _sip._udp.example.test.')
    assert lower.rdata_digest == upper.rdata_digest
    assert '"S"' in lower.rdata_text


def test_svcb_hint_order_is_kept() -> None:
    # The order of ipv4hint/ipv6hint addresses is part of the RDATA and is not declared insignificant: a reorder is a
    # change (documented in docs/normalization.md).
    one = normalize_rdata("example.test.", "SVCB", "1 s.example.test. ipv4hint=192.0.2.1,192.0.2.2")
    two = normalize_rdata("example.test.", "SVCB", "1 s.example.test. ipv4hint=192.0.2.2,192.0.2.1")
    assert one.rdata_digest != two.rdata_digest


def test_unquoted_txt_is_split_at_whitespace() -> None:
    split = normalize_rdata("t.example.test.", "TXT", "v=spf1 -all")
    quoted = normalize_rdata("t.example.test.", "TXT", '"v=spf1 -all"')
    assert split.rdata_text == '"v=spf1" "-all"'
    assert split.rdata_digest != quoted.rdata_digest
