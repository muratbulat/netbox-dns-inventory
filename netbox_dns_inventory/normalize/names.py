"""DNS name helpers: IDNA 2008 A-labels, case-insensitive keys, reverse-zone parsing.

Pure Python on dnspython; no Django imports.
"""

from __future__ import annotations

import ipaddress

import dns.exception
import dns.name

from .errors import InvalidAddressError, InvalidNameError, NameLengthError

# Limits (253 characters without escapes = 255 wire octets, 63 octets per label) are enforced by dnspython.
MAX_NAME_TEXT_LENGTH = 253
MAX_LABEL_LENGTH = 63

_IDNA = dns.name.IDNA_2008
_IN_ADDR_SUFFIX = (b"in-addr", b"arpa")
_IP6_SUFFIX = (b"ip6", b"arpa")
_IPV4_REVERSE_LABELS = 6  # 4 octets + in-addr + arpa
_IPV6_REVERSE_LABELS = 34  # 32 nibbles + ip6 + arpa
_MAX_OCTET = 255
_HEX_DIGITS = frozenset(b"0123456789abcdef")


def to_name(text: str, origin: str | dns.name.Name | None = None) -> dns.name.Name:
    """Parse *text* (U-labels or A-labels) into an absolute dnspython name.

    A relative *text* is completed with *origin*; without an origin it is taken relative to the root, so the result is
    always absolute. Raises ``InvalidNameError`` (``NameLengthError`` for length violations).
    """
    if not isinstance(text, str) or text == "":
        raise InvalidNameError("empty or non-text DNS name")
    origin_name = dns.name.root
    if origin is not None:
        origin_name = origin if isinstance(origin, dns.name.Name) else to_name(origin)
    try:
        name = dns.name.from_text(text, origin=origin_name, idna_codec=_IDNA)
    except (dns.name.LabelTooLong, dns.name.NameTooLong):
        raise NameLengthError("DNS name or label too long") from None
    except (dns.exception.DNSException, UnicodeError, ValueError):
        raise InvalidNameError("invalid DNS name") from None
    return name


def absolute_name(text: str, origin: str | dns.name.Name | None = None) -> str:
    """Absolute A-label form with trailing dot; letter case is preserved."""
    return str(to_name(text, origin).to_text())


def fqdn_ci(text: str, origin: str | dns.name.Name | None = None) -> str:
    """Case-insensitive comparison key: lower case, A-labels, absolute (trailing dot)."""
    return str(to_name(text, origin).canonicalize().to_text())


def to_unicode(text: str, origin: str | dns.name.Name | None = None) -> str:
    """U-label form for display (absolute, trailing dot).

    A name that is valid in DNS but whose ``xn--`` label is not valid punycode has no U-label form; such a name is
    returned in its A-label form unchanged instead of raising (display must not fail on stored data).
    """
    name = to_name(text, origin)
    try:
        return str(name.to_unicode())
    except (dns.exception.DNSException, UnicodeError, ValueError):
        return str(name.to_text())


def fqdn_rev(text: str, origin: str | dns.name.Name | None = None) -> str:
    """Labels reversed, dot-joined, lower case, no trailing dot (``www.example.com.`` -> ``com.example.www``).

    The root name yields an empty string.
    """
    labels = to_name(text, origin).canonicalize().labels[:-1]
    return ".".join(dns.name.Name((label,)).to_text(omit_final_dot=True) for label in reversed(labels))


def is_wildcard(text: str, origin: str | dns.name.Name | None = None) -> bool:
    """True when the first label is exactly ``*`` (RFC 4592)."""
    name = to_name(text, origin)
    return len(name.labels) > 1 and name.labels[0] == b"*"


def canonical_ip(text: str) -> str:
    """Canonical IP string: IPv4 dotted quad, IPv6 compressed lower case. Scope identifiers are rejected."""
    if not isinstance(text, str) or "%" in text:
        raise InvalidAddressError("invalid IP address")
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise InvalidAddressError("invalid IP address") from None


def address_to_ptr_name(address: str) -> str:
    """Reverse-lookup owner name (absolute) for an IPv4 or IPv6 address."""
    return ipaddress.ip_address(canonical_ip(address)).reverse_pointer + "."


def ptr_owner_to_address(owner: str, origin: str | dns.name.Name | None = None) -> str | None:
    """Derive the IP address a PTR owner name stands for, or ``None``.

    Only complete names qualify: exactly four decimal labels under ``in-addr.arpa.`` or exactly 32 hex nibble labels
    under ``ip6.arpa.``. Partial names, RFC 2317 classless forms (``1.0-25.2.0.192.in-addr.arpa.``), leading-zero
    octets and anything else return ``None``; a wrong address is never produced.
    """
    labels = to_name(owner, origin).canonicalize().labels[:-1]
    if len(labels) == _IPV4_REVERSE_LABELS and labels[4:] == _IN_ADDR_SUFFIX:
        octets: list[int] = []
        for label in labels[3::-1]:
            if not (label.isascii() and label.isdigit()) or (len(label) > 1 and label[:1] == b"0"):
                return None
            value = int(label)
            if value > _MAX_OCTET:
                return None
            octets.append(value)
        return str(ipaddress.IPv4Address(bytes(octets)))
    if len(labels) == _IPV6_REVERSE_LABELS and labels[32:] == _IP6_SUFFIX:
        nibbles = labels[31::-1]
        if any(len(label) != 1 or label[0] not in _HEX_DIGITS for label in nibbles):
            return None
        return str(ipaddress.IPv6Address(int(b"".join(nibbles), 16)))
    return None
