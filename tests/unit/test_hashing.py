import hashlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netbox_dns_inventory.normalize import EMPTY_RRSET_HASH, NormalizationError, rrset_content_hash

_DIGESTS = st.binary(min_size=32, max_size=32)


def test_empty_is_a_defined_constant():
    assert rrset_content_hash([]) == EMPTY_RRSET_HASH
    assert len(EMPTY_RRSET_HASH) == 32
    assert rrset_content_hash(iter(())) == EMPTY_RRSET_HASH


def test_known_value_layout():
    digest = hashlib.sha256(b"x").digest()
    expected = hashlib.sha256(b"netbox-dns-inventory:rrset-content:v1\x00" + (32).to_bytes(4, "big") + digest).digest()
    assert rrset_content_hash([digest]) == expected


def test_empty_member_differs_from_no_member():
    assert rrset_content_hash([b""]) != EMPTY_RRSET_HASH


def test_length_prefix_prevents_concatenation_ambiguity():
    assert rrset_content_hash([b"ab", b"c"]) != rrset_content_hash([b"a", b"bc"])


def test_non_bytes_rejected():
    with pytest.raises(NormalizationError):
        rrset_content_hash(["text"])  # type: ignore[list-item]


@given(st.lists(_DIGESTS, max_size=8), st.randoms())
def test_order_independent(digests, rnd):
    shuffled = list(digests)
    rnd.shuffle(shuffled)
    assert rrset_content_hash(digests) == rrset_content_hash(shuffled)


@given(st.lists(_DIGESTS, max_size=8))
def test_duplicate_insensitive(digests):
    assert rrset_content_hash(digests) == rrset_content_hash(digests + digests)


@given(st.lists(_DIGESTS, min_size=1, max_size=8, unique=True), _DIGESTS)
def test_changes_when_a_member_changes(digests, replacement):
    if replacement in digests:
        return
    changed = [replacement, *digests[1:]]
    assert rrset_content_hash(digests) != rrset_content_hash(changed)
    assert rrset_content_hash(digests) != rrset_content_hash([*digests, replacement])
