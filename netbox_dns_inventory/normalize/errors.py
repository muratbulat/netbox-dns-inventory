"""Typed errors of the normalization library.

Messages never contain the offending input verbatim (TXT data and similar may carry secrets); they name the
record type or the failure class only.
"""


class NormalizationError(Exception):
    """Base class of all normalization errors."""


class InvalidNameError(NormalizationError):
    """A DNS name could not be parsed or converted."""


class NameLengthError(InvalidNameError):
    """A name exceeds 253 characters (255 octets on the wire) or a label exceeds 63 octets."""


class InvalidAddressError(NormalizationError):
    """An IPv4 or IPv6 address could not be parsed."""


class RdataError(NormalizationError):
    """Record data is malformed for its type, or the type itself is unusable."""
