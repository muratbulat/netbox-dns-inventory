import hashlib
import inspect

import dns.name
import pytest
from hypothesis import given
from hypothesis import strategies as st

from netbox_dns_inventory.normalize import (
    DEFAULT_DNSSEC_DROP,
    InvalidNameError,
    NormalizedRdata,
    RdataError,
    address_to_ptr_name,
    is_rrtype_kept,
    normalize_rdata,
    parse_rrtype,
    rrset_content_hash,
    rrtype_to_text,
)

OWNER = "www.example.com."


def norm(rrtype, text, owner=OWNER, origin=None):
    return normalize_rdata(owner, rrtype, text, origin)


def test_a_and_aaaa():
    a = norm("A", "192.0.2.1")
    assert (a.rrtype, a.rdata_text, a.address, a.standard) == (1, "192.0.2.1", "192.0.2.1", True)
    assert len(a.rdata_digest) == 32
    assert a.rrtype_text == "A"
    aaaa = norm("AAAA", "2001:0DB8:0:0:0:0:0:1")
    assert (aaaa.rrtype, aaaa.rdata_text, aaaa.address) == (28, "2001:db8::1", "2001:db8::1")
    assert norm(1, "192.0.2.1") == a
    assert norm("a", "192.0.2.1") == a


def test_digest_is_sha256_of_digestable():
    n = norm("MX", "10 Mail.Example.com.")
    wire = b"\x00\x0a\x04mail\x07example\x03com\x00"
    assert n.rdata_digest == hashlib.sha256(wire).digest()


def test_ptr_address_from_owner():
    n = norm("PTR", "Host.Example.COM.", owner="1.2.0.192.in-addr.arpa.")
    assert n.address == "192.0.2.1"
    assert n.target_ci == "host.example.com."
    assert n.rdata_text == "host.example.com."


def test_ptr_without_derivable_address():
    n = norm("PTR", "host.example.com.", owner="1.0-25.2.0.192.in-addr.arpa.")
    assert n.address is None
    assert norm("PTR", "host.example.com.", owner="www.example.com.").address is None


def test_ptr_ipv6():
    owner = address_to_ptr_name("2001:db8::1")
    assert norm("PTR", "host.example.net.", owner=owner).address == "2001:db8::1"


def test_cname_dname_ns():
    cname = norm("CNAME", "Target.Example.NET.")
    assert cname.target_ci == "target.example.net."
    assert cname.rdata_text == "target.example.net."
    assert norm("DNAME", "other.example.org.").target_ci == "other.example.org."
    assert norm("NS", "NS1.example.com").target_ci == "ns1.example.com."


def test_relative_names_use_origin():
    n = norm("CNAME", "target", owner="www", origin="example.com.")
    assert n.target_ci == "target.example.com."
    assert n.rdata_text == "target.example.com."
    assert norm("CNAME", "target", owner="www", origin=dns.name.from_text("example.com.")) == n
    assert norm("CNAME", "target.", owner="www", origin="example.com.").target_ci == "target."


def test_mx_and_null_mx():
    mx = norm("MX", "10 Mail.example.com.")
    assert (mx.priority, mx.target_ci, mx.rdata_text) == (10, "mail.example.com.", "10 mail.example.com.")
    null = norm("MX", "0 .")
    assert (null.priority, null.target_ci, null.rdata_text) == (0, None, "0 .")


def test_srv():
    n = norm("SRV", "10 60 5060 SIP.example.com.", owner="_sip._tcp.example.com.")
    assert (n.priority, n.port, n.target_ci) == (10, 5060, "sip.example.com.")
    assert n.rdata_text == "10 60 5060 sip.example.com."
    unavailable = norm("SRV", "0 0 0 .", owner="_sip._tcp.example.com.")
    assert unavailable.target_ci is None
    assert unavailable.port == 0


def test_svcb_and_https():
    service = norm("HTTPS", "1 Web.Example.com. alpn=h2 ipv4hint=192.0.2.1")
    assert (service.priority, service.target_ci) == (1, "web.example.com.")
    assert service.rdata_text.startswith("1 web.example.com.")
    alias = norm("HTTPS", "0 Pool.Example.net.")
    assert (alias.priority, alias.target_ci) == (0, "pool.example.net.")
    assert alias.rdata_digest == norm("HTTPS", "0 pool.example.NET").rdata_digest
    svcb = norm("SVCB", "1 .", owner="_8443._foo.example.com.")
    assert (svcb.priority, svcb.target_ci) == (1, None)


def test_soa():
    n = norm("SOA", "NS1.example.com. Hostmaster.example.com. 2026120601 7200 900 1209600 300", owner="example.com.")
    assert n.rdata_text == "ns1.example.com. hostmaster.example.com. 2026120601 7200 900 1209600 300"
    assert n.target_ci is None
    assert n.priority is None


def test_txt_multiple_strings_and_quotes():
    n = norm("TXT", '"v=spf1 include:example.net" "-all" part3 "say \\"hi\\""')
    assert n.rdata_text == '"v=spf1 include:example.net" "-all" "part3" "say \\"hi\\""'
    split = norm("TXT", '"ab" "cd"')
    joined = norm("TXT", '"abcd"')
    assert split.rdata_digest != joined.rdata_digest  # character-string boundaries are preserved
    assert norm("TXT", "Mixed Case").rdata_text == '"Mixed" "Case"'
    assert norm("TXT", '"CaSe"').rdata_text == '"CaSe"'


def test_caa():
    n = norm("CAA", '0 issue "ca.example.net"', owner="example.com.")
    assert n.rdata_text == '0 issue "ca.example.net"'
    assert n.standard


def test_dnssec_keep_and_drop():
    assert is_rrtype_kept("DNSKEY")
    assert is_rrtype_kept("DS")
    assert is_rrtype_kept(43)
    for dropped in ("RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", 46):
        assert not is_rrtype_kept(dropped)
    assert {46, 47, 50, 51} == DEFAULT_DNSSEC_DROP
    assert is_rrtype_kept("RRSIG", drop_types=[])
    assert not is_rrtype_kept("DNSKEY", drop_types=["dnskey", 99])
    assert is_rrtype_kept("NSEC", drop_types=["TYPE99"])


def test_dnssec_records_still_normalize():
    ds = norm("DS", "12345 13 2 " + "AB" * 32, owner="example.com.")
    assert ds.standard
    assert ds.rdata_text == "12345 13 2 " + "ab" * 32
    key = norm(
        "DNSKEY",
        "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
        owner="example.com.",
    )
    assert key.rrtype == 48


def test_unknown_type_generic_form():
    n = norm("TYPE65280", "\\# 3 ABCDEF")
    assert n.rrtype == 65280
    assert n.rdata_text == "\\# 3 abcdef"
    assert n.standard
    assert n.rrtype_text == "TYPE65280"
    assert norm(65280, "\\# 3 abcdef") == n
    assert norm("TYPE1", "\\# 4 c0000201").rdata_text == "192.0.2.1"
    assert norm("TYPE65280", "\\# 0").rdata_text == "\\# 0"


def test_unknown_type_requires_generic_form():
    with pytest.raises(RdataError):
        norm("TYPE65280", "not generic")


@pytest.mark.parametrize(
    ("rrtype", "text"),
    [
        ("WINS", "L2R 900 60 3600 192.0.2.10   192.0.2.11"),
        ("WINS-R", "L2R 900  60  Example.COM."),
        ("wins-r", "L2R 900 60 Example.COM."),
        ("WINSR", "L2R 900 60 Example.COM."),
        (65281, "x"),
    ],
)
def test_wins_is_nonstandard(rrtype, text):
    n = norm(rrtype, text)
    assert not n.standard
    assert n.target_ci is None
    assert "  " not in n.rdata_text
    assert len(n.rdata_digest) == 32
    assert n.rrtype in (65281, 65282)


def test_wins_text_keeps_case_and_collapses_whitespace():
    n = norm("WINS", "L2R   900\t60 3600  Host.Example.COM.")
    assert n.rdata_text == "L2R 900 60 3600 Host.Example.COM."
    assert n.rrtype_text == "WINS"


@pytest.mark.parametrize("kind", ["ALIAS", "ANAME"])
def test_alias_aname(kind):
    n = norm(kind, "  Lb.Example.NET  ")
    assert not n.standard
    assert n.target_ci == "lb.example.net."
    assert n.rdata_text == "lb.example.net."
    assert n.rrtype_text == kind
    assert n.rdata_digest == norm(kind, "lb.example.net.").rdata_digest
    assert norm(kind, "lb", origin="example.net.").target_ci == "lb.example.net."


def test_nonstandard_digests_are_namespaced():
    alias = norm("ALIAS", "lb.example.net.")
    aname = norm("ANAME", "lb.example.net.")
    cname = norm("CNAME", "lb.example.net.")
    assert len({alias.rdata_digest, aname.rdata_digest, cname.rdata_digest}) == 3
    plain = hashlib.sha256(b"lb.example.net.").digest()
    assert alias.rdata_digest != plain


def test_alias_errors():
    with pytest.raises(RdataError):
        norm("ALIAS", "two names")
    with pytest.raises(RdataError):
        norm("ALIAS", "bad..name")
    with pytest.raises(RdataError):
        norm("WINS", "   ")


@pytest.mark.parametrize(
    ("rrtype", "text"),
    [
        ("A", "192.0.2.256"),
        ("A", "example.com"),
        ("AAAA", "192.0.2.1"),
        ("MX", "10"),
        ("MX", "high mail.example.com."),
        ("MX", "70000 mail.example.com."),
        ("SRV", "1 2 99999 host.example.com."),
        ("CNAME", ""),
        ("CNAME", "a..b."),
        ("SOA", "ns.example.com."),
        ("TXT", '"unterminated'),
        ("HTTPS", "0"),
    ],
)
def test_malformed_standard_rdata(rrtype, text):
    with pytest.raises(RdataError):
        norm(rrtype, text)


def test_errors_do_not_leak_input():
    with pytest.raises(RdataError) as info:
        norm("TXT", '"hunter2-secret')
    assert "hunter2" not in str(info.value)
    assert info.value.__cause__ is None
    with pytest.raises(RdataError) as info:
        norm("A", "hunter2-secret")
    assert "hunter2" not in str(info.value)


def test_bad_types_and_inputs():
    for bad in ("NOSUCHTYPE", "", 0, 65536, -1, True, None, 3.5):
        with pytest.raises(RdataError):
            parse_rrtype(bad)  # type: ignore[arg-type]
    with pytest.raises(RdataError):
        norm("ANY", "")
    with pytest.raises(RdataError):
        norm("AXFR", "")
    with pytest.raises(RdataError):
        normalize_rdata(OWNER, "A", None)  # type: ignore[arg-type]
    with pytest.raises(InvalidNameError):
        norm("A", "192.0.2.1", owner="")
    with pytest.raises(RdataError):
        rrtype_to_text(70000)


def test_parse_rrtype_and_text():
    assert parse_rrtype("mx") == 15
    assert parse_rrtype("TYPE65280") == 65280
    assert parse_rrtype(" ALIAS ") == 65400
    assert rrtype_to_text(15) == "MX"
    assert rrtype_to_text(65280) == "TYPE65280"
    assert rrtype_to_text(65401) == "ANAME"


def test_result_is_frozen():
    n = norm("A", "192.0.2.1")
    assert isinstance(n, NormalizedRdata)
    with pytest.raises(AttributeError):
        n.address = "x"  # type: ignore[misc]


_LABEL = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=10)
_HOST = st.lists(_LABEL, min_size=2, max_size=4).map(".".join)
_NAME_RRTYPES = ["CNAME", "DNAME", "NS", "PTR"]


def _vary(text, upper, dot):
    return (text.upper() if upper else text) + ("." if dot else "")


@given(_HOST, st.sampled_from(_NAME_RRTYPES), st.booleans(), st.booleans())
def test_case_and_dot_equivalence_simple_targets(host, rrtype, upper, dot):
    base = norm(rrtype, host + ".")
    variant = norm(rrtype, _vary(host, upper, dot))
    assert variant == base
    assert variant.target_ci == host + "."


@given(_HOST, st.integers(0, 65535), st.booleans(), st.booleans())
def test_case_and_dot_equivalence_mx(host, preference, upper, dot):
    base = norm("MX", f"{preference} {host}.")
    assert norm("MX", f"{preference} {_vary(host, upper, dot)}") == base


@given(_HOST, st.tuples(*[st.integers(0, 65535)] * 3), st.booleans(), st.booleans())
def test_case_and_dot_equivalence_srv(host, numbers, upper, dot):
    prio, weight, port = numbers
    base = norm("SRV", f"{prio} {weight} {port} {host}.")
    assert norm("SRV", f"{prio} {weight} {port} {_vary(host, upper, dot)}") == base
    assert (base.priority, base.port) == (prio, port)


@given(_HOST, st.integers(0, 65535), st.booleans(), st.booleans())
def test_case_and_dot_equivalence_https(host, prio, upper, dot):
    base = norm("HTTPS", f"{prio} {host}.")
    assert norm("HTTPS", f"{prio} {_vary(host, upper, dot)}") == base


@given(_HOST, st.sampled_from(["ALIAS", "ANAME"]), st.booleans(), st.booleans())
def test_case_and_dot_equivalence_pseudo(host, kind, upper, dot):
    assert norm(kind, _vary(host, upper, dot)) == norm(kind, host + ".")


_RDATA_SAMPLES = st.one_of(
    st.tuples(st.just("A"), st.ip_addresses(v=4).map(str)),
    st.tuples(st.just("AAAA"), st.ip_addresses(v=6).map(str)),
    st.tuples(st.sampled_from(_NAME_RRTYPES), _HOST),
    st.tuples(st.just("MX"), _HOST.map(lambda h: f"10 {h}")),
    st.tuples(st.just("TXT"), _LABEL.map(lambda s: f'"{s}" "x y"')),
    st.tuples(st.just("TYPE65280"), st.binary(max_size=8).map(lambda b: f"\\# {len(b)} {b.hex()}".strip())),
    st.tuples(st.sampled_from(["WINS", "ALIAS"]), _HOST),
)


@given(_RDATA_SAMPLES)
def test_normalization_is_idempotent(sample):
    rrtype, text = sample
    first = norm(rrtype, text)
    second = norm(first.rrtype, first.rdata_text)
    assert second.rdata_text == first.rdata_text
    assert second.rdata_digest == first.rdata_digest
    assert second == first


@given(_RDATA_SAMPLES, st.integers(0, 2**31 - 1))
def test_ttl_is_never_an_input(sample, ttl):
    # Neither function takes a TTL, and a TTL smuggled into the text is rejected instead of changing a digest.
    assert "ttl" not in inspect.signature(normalize_rdata).parameters
    assert "ttl" not in inspect.signature(rrset_content_hash).parameters
    rrtype, text = sample
    first = norm(rrtype, text)
    if first.standard and first.rrtype in (1, 28):
        with pytest.raises(RdataError):
            norm(rrtype, f"{ttl} {text}")
    assert rrset_content_hash([first.rdata_digest]) == rrset_content_hash([norm(rrtype, text).rdata_digest])
