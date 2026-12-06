"""DNS normalization library: names, RDATA and RRset hashing. Pure Python on dnspython, no Django imports."""

from .errors import InvalidAddressError, InvalidNameError, NameLengthError, NormalizationError, RdataError
from .hashing import EMPTY_RRSET_HASH, rrset_content_hash
from .names import (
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
from .rdata import (
    DEFAULT_DNSSEC_DROP,
    PSEUDO_TYPES,
    NormalizedRdata,
    is_rrtype_kept,
    normalize_rdata,
    parse_rrtype,
    rrtype_to_text,
)

__all__ = [
    "DEFAULT_DNSSEC_DROP",
    "EMPTY_RRSET_HASH",
    "PSEUDO_TYPES",
    "InvalidAddressError",
    "InvalidNameError",
    "NameLengthError",
    "NormalizationError",
    "NormalizedRdata",
    "RdataError",
    "absolute_name",
    "address_to_ptr_name",
    "canonical_ip",
    "fqdn_ci",
    "fqdn_rev",
    "is_rrtype_kept",
    "is_wildcard",
    "normalize_rdata",
    "parse_rrtype",
    "ptr_owner_to_address",
    "rrset_content_hash",
    "rrtype_to_text",
    "to_name",
    "to_unicode",
]
