"""RDATA normalization: presentation text, SHA-256 digest and helper fields.

Pure Python on dnspython; no Django imports. Only the IN class is handled.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, cast

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from .errors import InvalidNameError, RdataError
from .names import canonical_ip, fqdn_ci, ptr_owner_to_address, to_name

_IDNA = dns.name.IDNA_2008

# Provider-specific, non-wire types. WINS and WINS-R use the numbers Microsoft DNS assigns (private-use range,
# 65281 and 65282). ALIAS and ANAME have no registered number; the two values below are internal markers of this
# plugin from the private-use range and are never put on the wire.
PSEUDO_TYPES: dict[str, int] = {"WINS": 65281, "WINS-R": 65282, "ALIAS": 65400, "ANAME": 65401}
_PSEUDO_BY_NUMBER = {number: name for name, number in PSEUDO_TYPES.items()}
_PSEUDO_ALIASES = {"WINSR": "WINS-R"}
_PSEUDO_TARGET_TYPES = frozenset({"ALIAS", "ANAME"})
_MAX_RRTYPE = 65535
_NONSTANDARD_PREFIX = b"netbox-dns-inventory:nonstandard:v1\x00"

DEFAULT_DNSSEC_DROP: frozenset[int] = frozenset(
    {
        int(dns.rdatatype.RRSIG),
        int(dns.rdatatype.NSEC),
        int(dns.rdatatype.NSEC3),
        int(dns.rdatatype.NSEC3PARAM),
    }
)
"""Types dropped by default; DNSKEY and DS are kept (RRSIG/NSEC* churn on every re-sign)."""

_TARGET_ATTR = {
    dns.rdatatype.CNAME: "target",
    dns.rdatatype.DNAME: "target",
    dns.rdatatype.PTR: "target",
    dns.rdatatype.NS: "target",
    dns.rdatatype.MX: "exchange",
    dns.rdatatype.SRV: "target",
    dns.rdatatype.SVCB: "target",
    dns.rdatatype.HTTPS: "target",
}
_PRIORITY_ATTR = {
    dns.rdatatype.MX: "preference",
    dns.rdatatype.SRV: "priority",
    dns.rdatatype.SVCB: "priority",
    dns.rdatatype.HTTPS: "priority",
}


@dataclass(frozen=True, slots=True)
class NormalizedRdata:
    """Normalized record data. ``rdata_digest`` is the record-identity component (32 bytes)."""

    rrtype: int
    rdata_text: str
    rdata_digest: bytes
    standard: bool
    address: str | None = None
    target_ci: str | None = None
    port: int | None = None
    priority: int | None = None

    @property
    def rrtype_text(self) -> str:
        """Mnemonic (``A``, ``WINS``) or generic ``TYPEnnn`` form."""
        return rrtype_to_text(self.rrtype)


def parse_rrtype(rrtype: int | str) -> int:
    """Resolve a type number or mnemonic (``MX``, ``TYPE65280``, ``WINS``) to its number. Raises ``RdataError``."""
    if isinstance(rrtype, bool):
        raise RdataError("invalid record type")
    if isinstance(rrtype, int):
        number = rrtype
    elif isinstance(rrtype, str):
        key = rrtype.strip().upper()
        key = _PSEUDO_ALIASES.get(key, key)
        if key in PSEUDO_TYPES:
            return PSEUDO_TYPES[key]
        try:
            number = int(dns.rdatatype.from_text(key))
        except (dns.exception.DNSException, ValueError):
            raise RdataError("unknown record type") from None
    else:
        raise RdataError("invalid record type")
    if not 0 < number <= _MAX_RRTYPE:
        raise RdataError("record type out of range")
    return number


def rrtype_to_text(rrtype: int) -> str:
    """Mnemonic for *rrtype*, ``TYPEnnn`` when unknown, pseudo-type names for provider-specific types."""
    if rrtype in _PSEUDO_BY_NUMBER:
        return _PSEUDO_BY_NUMBER[rrtype]
    try:
        return str(dns.rdatatype.to_text(dns.rdatatype.RdataType(rrtype)))
    except ValueError:
        raise RdataError("record type out of range") from None


def is_rrtype_kept(rrtype: int | str, drop_types: Iterable[int | str] | None = None) -> bool:
    """DNSSEC/record-type policy: ``False`` when *rrtype* is in the drop set.

    The default drop set is RRSIG, NSEC, NSEC3 and NSEC3PARAM; DNSKEY and DS are kept. Pass *drop_types* (numbers or
    mnemonics) to replace the default set; an empty iterable keeps everything.
    """
    drop = DEFAULT_DNSSEC_DROP if drop_types is None else frozenset(parse_rrtype(item) for item in drop_types)
    return parse_rrtype(rrtype) not in drop


def _origin_name(origin: str | dns.name.Name | None) -> dns.name.Name:
    if origin is None:
        return dns.name.root
    return origin if isinstance(origin, dns.name.Name) else to_name(origin)


def _target_ci(name: dns.name.Name) -> str | None:
    return None if name == dns.name.root else name.canonicalize().to_text()


def _normalize_pseudo(kind: str, rdata_text: str, origin: dns.name.Name) -> tuple[str, str | None]:
    text = " ".join(rdata_text.split())
    if not text:
        raise RdataError(f"empty {kind} data")
    target: str | None = None
    if kind in _PSEUDO_TARGET_TYPES:
        if " " in text:
            raise RdataError(f"{kind} data must be a single hostname")
        try:
            target = fqdn_ci(text, origin)
        except InvalidNameError:
            raise RdataError(f"invalid {kind} target") from None
        text = target
    return text, target


def normalize_rdata(
    owner: str,
    rrtype: int | str,
    rdata_text: str,
    origin: str | dns.name.Name | None = None,
) -> NormalizedRdata:
    """Normalize one record's data.

    *owner* is the owner name (relative names are completed with *origin*); it is validated and, for PTR, supplies the
    derived address. Relative names inside *rdata_text* are completed with *origin* too (root when omitted).
    Raises ``NormalizationError`` subclasses; messages never include the input.
    """
    origin_name = _origin_name(origin)
    owner_name = to_name(owner, origin_name)
    number = parse_rrtype(rrtype)
    if not isinstance(rdata_text, str):
        raise RdataError("record data must be text")

    if number in _PSEUDO_BY_NUMBER:
        kind = _PSEUDO_BY_NUMBER[number]
        text, target = _normalize_pseudo(kind, rdata_text, origin_name)
        digest = hashlib.sha256(_NONSTANDARD_PREFIX + kind.encode("ascii") + b"\x00" + text.encode("utf-8")).digest()
        return NormalizedRdata(rrtype=number, rdata_text=text, rdata_digest=digest, standard=False, target_ci=target)

    rdtype = dns.rdatatype.RdataType(number)
    if dns.rdatatype.is_metatype(rdtype):
        raise RdataError("meta record types cannot be stored")
    try:
        parsed = dns.rdata.from_text(
            dns.rdataclass.IN, rdtype, rdata_text, origin=origin_name, relativize=False, idna_codec=_IDNA
        )
        if rdtype in (dns.rdatatype.SVCB, dns.rdatatype.HTTPS):
            # SVCB/HTTPS targets are not lower-cased by dnspython's canonical form; names compare case-insensitively.
            parsed = parsed.replace(target=cast(Any, parsed).target.canonicalize())
        if rdtype == dns.rdatatype.CAA:
            # RFC 8659: property tags are case-insensitive; the lower-case form is the identity.
            parsed = parsed.replace(tag=cast(Any, parsed).tag.lower())
        elif rdtype == dns.rdatatype.NAPTR:
            # RFC 3403: flags are case-insensitive; the upper-case form is the identity.
            parsed = parsed.replace(flags=cast(Any, parsed).flags.upper())
        wire = parsed.to_digestable()
        # Re-reading the canonical wire form lower-cases the names, so differently cased input gets identical text.
        canonical = dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire))
        text = canonical.to_text(relativize=False).strip()
    except (dns.exception.DNSException, ValueError, TypeError, UnicodeError, IndexError, KeyError):
        raise RdataError(f"malformed {rrtype_to_text(number)} data") from None

    fields = cast(Any, canonical)
    address: str | None = None
    target_name: str | None = None
    port: int | None = None
    priority: int | None = None
    if rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        address = canonical_ip(fields.address)
    elif rdtype == dns.rdatatype.PTR:
        address = ptr_owner_to_address(owner_name.to_text())
    if rdtype in _TARGET_ATTR:
        target_name = _target_ci(getattr(fields, _TARGET_ATTR[rdtype]))
    if rdtype in _PRIORITY_ATTR:
        priority = int(getattr(fields, _PRIORITY_ATTR[rdtype]))
    if rdtype == dns.rdatatype.SRV:
        port = int(fields.port)

    return NormalizedRdata(
        rrtype=number,
        rdata_text=text,
        rdata_digest=hashlib.sha256(wire).digest(),
        standard=True,
        address=address,
        target_ci=target_name,
        port=port,
        priority=priority,
    )
