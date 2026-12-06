import ipaddress

import dns.name
import pytest
from hypothesis import given
from hypothesis import strategies as st

from netbox_dns_inventory.normalize import (
    InvalidAddressError,
    InvalidNameError,
    NameLengthError,
    NormalizationError,
    absolute_name,
    address_to_ptr_name,
    canonical_ip,
    fqdn_ci,
    fqdn_rev,
    is_wildcard,
    ptr_owner_to_address,
    to_name,
    to_unicode,
)


def test_error_hierarchy():
    assert issubclass(NameLengthError, InvalidNameError)
    assert issubclass(InvalidNameError, NormalizationError)
    assert issubclass(InvalidAddressError, NormalizationError)


def test_absolute_and_case():
    assert absolute_name("WWW.Example.COM") == "WWW.Example.COM."
    assert fqdn_ci("WWW.Example.COM") == "www.example.com."
    assert fqdn_ci("www.example.com.") == fqdn_ci("WWW.EXAMPLE.COM")


def test_origin_completes_relative_names():
    assert fqdn_ci("www", "Example.COM.") == "www.example.com."
    assert fqdn_ci("www", dns.name.from_text("example.net.")) == "www.example.net."
    assert fqdn_ci("www.example.com.", "example.net.") == "www.example.com."
    assert fqdn_ci("@", "example.org.") == "example.org."


def test_idn_round_trip():
    assert fqdn_ci("bücher.example") == "xn--bcher-kva.example."
    assert fqdn_ci("BÜCHER.example") == "xn--bcher-kva.example."
    assert fqdn_ci("xn--bcher-kva.example") == "xn--bcher-kva.example."
    assert to_unicode("xn--bcher-kva.example") == "bücher.example."
    assert to_unicode("bücher.example.") == "bücher.example."


@pytest.mark.parametrize("label", ["xn--99999999999", "xn---", "xn--zz-", "xn--ab-"])
def test_to_unicode_never_raises_on_bad_punycode(label):
    result = to_unicode(f"{label}.example.test.")
    assert result == f"{label}.example.test."  # no U-label form: the A-label is returned unchanged


def test_fqdn_rev():
    assert fqdn_rev("www.example.com.") == "com.example.www"
    assert fqdn_rev("WWW.Example.com") == "com.example.www"
    assert fqdn_rev("*.example.com") == "com.example.*"
    assert fqdn_rev(".") == ""


def test_wildcard():
    assert is_wildcard("*.example.com")
    assert is_wildcard("*.EXAMPLE.com.")
    assert not is_wildcard("a*.example.com")
    assert not is_wildcard("www.*.example.com")
    assert not is_wildcard(".")


def test_root_and_empty():
    assert fqdn_ci(".") == "."
    assert absolute_name("@", ".") == "."
    with pytest.raises(InvalidNameError):
        fqdn_ci("")
    assert fqdn_ci("a b.example") == "a\\032b.example."
    with pytest.raises(InvalidNameError):
        to_name(None)  # type: ignore[arg-type]


def test_invalid_names():
    with pytest.raises(InvalidNameError):
        fqdn_ci("a..example.com")
    with pytest.raises(InvalidNameError):
        fqdn_ci("trailing\\")


def test_length_limits():
    with pytest.raises(NameLengthError):
        fqdn_ci("a" * 64 + ".example.com")
    assert fqdn_ci("a" * 63 + ".example.com").startswith("a" * 63)
    long_name = ".".join(["a" * 61] * 4)  # 247 characters
    assert len(long_name) == 247
    fqdn_ci(long_name)
    with pytest.raises(NameLengthError):
        fqdn_ci(".".join(["a" * 63] * 4))  # 255 characters
    with pytest.raises(NameLengthError):
        fqdn_ci(".".join(["a" * 62] * 4) + ".bb")  # 254 characters
    boundary = ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 61])
    assert len(boundary) == 253
    assert fqdn_ci(boundary) == boundary + "."


def test_error_messages_do_not_echo_input():
    with pytest.raises(InvalidNameError) as info:
        fqdn_ci("secret-token..example.com")
    assert "secret" not in str(info.value)


def test_ptr_ipv4():
    assert ptr_owner_to_address("1.2.0.192.in-addr.arpa.") == "192.0.2.1"
    assert ptr_owner_to_address("1.2.0.192.IN-ADDR.ARPA") == "192.0.2.1"
    assert ptr_owner_to_address("1", "2.0.192.in-addr.arpa.") == "192.0.2.1"


@pytest.mark.parametrize(
    "owner",
    [
        "1.0-25.2.0.192.in-addr.arpa.",  # RFC 2317 classless
        "1/25.2.0.192.in-addr.arpa.",
        "2.0.192.in-addr.arpa.",  # fewer than 4 octets
        "0.192.in-addr.arpa.",
        "in-addr.arpa.",
        "5.1.2.0.192.in-addr.arpa.",  # too many labels
        "256.2.0.192.in-addr.arpa.",
        "01.2.0.192.in-addr.arpa.",  # leading zero is ambiguous
        "x.2.0.192.in-addr.arpa.",
        "1.2.0.192.example.com.",
        "www.example.com.",
        ".",
    ],
)
def test_ptr_owner_partial_or_foreign_returns_none(owner):
    assert ptr_owner_to_address(owner) is None


def test_ptr_ipv6():
    owner = address_to_ptr_name("2001:db8::1")
    assert ptr_owner_to_address(owner) == "2001:db8::1"
    assert ptr_owner_to_address(owner.upper()) == "2001:db8::1"


def test_ptr_ipv6_partial_returns_none():
    assert ptr_owner_to_address("8.b.d.0.1.0.0.2.ip6.arpa.") is None  # zone, not a host
    full = address_to_ptr_name("2001:db8::1")
    assert ptr_owner_to_address("0." + full) is None  # 33 nibbles
    assert ptr_owner_to_address("g." + full.split(".", 1)[1]) is None  # not hex
    assert ptr_owner_to_address("10." + full.split(".", 1)[1]) is None  # two-character label


def test_address_to_ptr_name():
    assert address_to_ptr_name("192.0.2.1") == "1.2.0.192.in-addr.arpa."
    assert address_to_ptr_name("2001:DB8::1").endswith("8.b.d.0.1.0.0.2.ip6.arpa.")
    with pytest.raises(InvalidAddressError):
        address_to_ptr_name("not-an-address")


def test_canonical_ip():
    assert canonical_ip("2001:0DB8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert canonical_ip(" 192.0.2.1 ") == "192.0.2.1"
    for bad in ["192.0.2.256", "fe80::1%eth0", "", "example.com"]:
        with pytest.raises(InvalidAddressError):
            canonical_ip(bad)
    with pytest.raises(InvalidAddressError):
        canonical_ip(None)  # type: ignore[arg-type]


@given(st.ip_addresses(v=4) | st.ip_addresses(v=6))
def test_address_ptr_round_trip(address):
    owner = address_to_ptr_name(str(address))
    assert ptr_owner_to_address(owner) == str(ipaddress.ip_address(str(address)))


_LABEL = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12)
_NAMES = st.lists(_LABEL, min_size=1, max_size=5).map(".".join)


@given(_NAMES, st.booleans(), st.booleans())
def test_case_and_trailing_dot_do_not_change_fqdn_ci(name, upper, dot):
    variant = (name.upper() if upper else name) + ("." if dot else "")
    assert fqdn_ci(variant) == name + "."
    assert fqdn_ci(fqdn_ci(variant)) == fqdn_ci(variant)
    assert fqdn_rev(variant) == ".".join(reversed(name.split(".")))
